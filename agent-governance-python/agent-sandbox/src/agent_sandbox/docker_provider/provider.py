# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Docker-based sandbox provider implementing the ``SandboxProvider`` ABC.

Each agent gets its own Docker container scoped to a session.  Containers
are hardened by default: all capabilities dropped, ``no-new-privileges``,
optional read-only root filesystem, non-root user, ``pids_limit=128``.

Resource limits and mounts come from :class:`SandboxConfig`. Optional
governance decisions come from a native ACS runtime.
"""

from __future__ import annotations

import logging
import re
import shutil
import threading
import time
import uuid
from typing import Any, Callable

from agent_sandbox._hardening import (
    sanitize_env_vars as _sanitize_env_vars,
)
from agent_sandbox._hardening import (
    validate_mount_path as _validate_mount_path,
)
from agent_sandbox.code_scanner import enforce_no_subprocess_execution
from agent_sandbox.docker_provider.state import SandboxCheckpoint, SandboxStateManager
from agent_sandbox.isolation_runtime import IsolationRuntime
from agent_sandbox.sandbox_provider import (
    ExecutionHandle,
    ExecutionStatus,
    SandboxConfig,
    SandboxProvider,
    SandboxResult,
    SessionHandle,
    SessionStatus,
)

logger = logging.getLogger(__name__)


# Environment variable that tags a timed exec so the provider can find
# its processes from inside the container when the timeout expires. The
# ``Pid`` reported by ``exec_inspect`` is in the Docker daemon's PID
# namespace and cannot be signalled from inside the container, and the
# Docker API has no call to signal an exec. The value is a random
# per-exec id and carries no host information.
_EXEC_MARKER_ENV = "AGT_SANDBOX_EXEC_ID"

# cspell:ignore getpid listdir
# Run inside the container as ``python3 -c <script> <NAME=value>``:
# SIGKILLs every process whose environment carries the marker (the timed
# exec and any children that inherited it) and exits 0 if at least one
# process was signalled, 3 otherwise. Python rather than ``kill`` or a
# shell because the hardened image exposes neither, and the default
# image has no ``kill`` binary.
_KILL_MARKED_PROCESSES_SCRIPT = """\
import os
import signal
import sys

marker = sys.argv[1].encode()
own_pid = os.getpid()
signalled = 0
for entry in os.listdir("/proc"):
    if not entry.isdigit() or int(entry) == own_pid:
        continue
    try:
        with open("/proc/" + entry + "/environ", "rb") as handle:
            environ = handle.read()
    except OSError:
        continue
    if marker in environ.split(b"\\0"):
        try:
            os.kill(int(entry), signal.SIGKILL)
        except OSError:
            continue
        signalled += 1
sys.exit(0 if signalled else 3)
"""


# How long to wait for the exec stream to close after a kill before
# escalating (or giving up on) the worker thread.
_POST_KILL_JOIN_SECONDS = 2.0

# Time allowed, after a timeout or a stream error, for stopping the exec:
# the in-container kill, the container kill if that fails, and the final
# exec_inspect. Every Docker call made in that window is bounded by one
# deadline, so ``run`` returns within ``timeout_seconds`` plus this
# budget even when the Docker daemon stops answering. The in-container
# kill may use at most half of it, which keeps time for the container
# kill.
_CLEANUP_BUDGET_SECONDS = 5.0

# Poll interval while waiting for Docker to report a killed exec as
# no longer running.
_EXEC_STOP_POLL_SECONDS = 0.05


def _call_before_deadline(
    fn: Callable[[], Any],
    deadline: float,
    what: str,
    agent_id: str,
) -> tuple[bool, Any]:
    """Call ``fn`` in a worker thread and wait for it until ``deadline``.

    Returns ``(True, value)`` if ``fn`` returned in time, ``(False,
    None)`` if it raised, did not return before the deadline, or the
    deadline had already passed. A call that misses the deadline keeps
    running in its daemon thread, but the caller no longer waits for it.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        logger.warning(
            "Skipped %s for agent '%s': the cleanup deadline has passed.",
            what,
            agent_id,
        )
        return False, None
    holder: dict[str, Any] = {}

    def _target() -> None:
        try:
            holder["value"] = fn()
        except Exception as exc:
            holder["error"] = exc

    worker = threading.Thread(target=_target, daemon=True)
    worker.start()
    worker.join(timeout=remaining)
    if worker.is_alive():
        logger.warning(
            "%s for agent '%s' did not return before the cleanup "
            "deadline.",
            what,
            agent_id,
        )
        return False, None
    if "error" in holder:
        logger.warning(
            "%s for agent '%s' failed: %s", what, agent_id, holder["error"],
        )
        return False, None
    return True, holder.get("value")

_OUTPUT_TRUNCATED_MARKER = "\n[...output truncated at byte limit]\n"


def _consume_stream_capped(
    stream: Any,
    max_bytes: int,
) -> tuple[bytes | None, bytes | None, bool]:
    """Consume a demux ``exec_start(stream=True, demux=True)`` generator.

    Reads chunks until *max_bytes* is reached per channel, then stops.
    Returns ``(stdout_bytes, stderr_bytes, truncated)``.
    """
    stdout_parts: list[bytes] = []
    stderr_parts: list[bytes] = []
    stdout_len = 0
    stderr_len = 0
    truncated = False

    for chunk in stream:
        if not isinstance(chunk, tuple) or len(chunk) != 2:
            continue
        out_chunk, err_chunk = chunk

        if out_chunk and stdout_len < max_bytes:
            take = max_bytes - stdout_len
            stdout_parts.append(out_chunk[:take])
            stdout_len += min(len(out_chunk), take)

        if err_chunk and stderr_len < max_bytes:
            take = max_bytes - stderr_len
            stderr_parts.append(err_chunk[:take])
            stderr_len += min(len(err_chunk), take)

        if stdout_len >= max_bytes and stderr_len >= max_bytes:
            truncated = True
            break

    stdout = b"".join(stdout_parts) if stdout_parts else None
    stderr = b"".join(stderr_parts) if stderr_parts else None
    if truncated:
        marker = _OUTPUT_TRUNCATED_MARKER.encode()
        if stdout is not None:
            stdout += marker
        if stderr is not None:
            stderr += marker
    return stdout, stderr, truncated


def _cap_output_bytes(
    output: tuple[bytes | None, bytes | None] | None,
    max_bytes: int,
) -> tuple[bytes | None, bytes | None, bool]:
    """Cap an already-buffered ``(stdout, stderr)`` tuple to *max_bytes*."""
    if not output or not isinstance(output, tuple) or len(output) != 2:
        return None, None, False

    stdout, stderr = output
    truncated = False

    if stdout and len(stdout) > max_bytes:
        stdout = stdout[:max_bytes] + _OUTPUT_TRUNCATED_MARKER.encode()
        truncated = True
    if stderr and len(stderr) > max_bytes:
        stderr = stderr[:max_bytes] + _OUTPUT_TRUNCATED_MARKER.encode()
        truncated = True

    return stdout, stderr, truncated

# Docker resource-name pattern (containers, image repos, tags).
# Must start with [a-zA-Z0-9] and may include _.- afterwards, max 128 chars.
_DOCKER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")


def _validate_resource_name(value: str, label: str) -> None:
    """Validate *value* is safe to interpolate into a Docker resource name.

    Raises ``ValueError`` if *value* contains characters that could cause
    name collisions, Docker API errors, or shell-style injection when used
    as a container name, image repo, or image tag.
    """
    if not isinstance(value, str) or not _DOCKER_NAME_RE.match(value):
        raise ValueError(
            f"Invalid {label} '{value}': must match "
            f"[a-zA-Z0-9][a-zA-Z0-9_.-]{{0,127}}"
        )


def has_iptables() -> bool:
    """Return ``True`` if iptables is available on this host."""
    return shutil.which("iptables") is not None


_fallback_apparmor_warned = False
_fallback_apparmor_lock = threading.Lock()


def _fallback_apparmor_profile() -> str:
    global _fallback_apparmor_warned
    with _fallback_apparmor_lock:
        if not _fallback_apparmor_warned:
            logger.warning(
                "Docker daemon does not report AppArmor support; falling back to "
                "docker-default. To enable the agt-sandbox profile on an AppArmor "
                "Docker host, install with "
                "'sudo apparmor_parser -r -W "
                "agent-governance-python/agent-sandbox/docker/apparmor/agt-sandbox'. "
                "Set require_apparmor_profile=True to fail closed."
            )
            _fallback_apparmor_warned = True
    return "docker-default"


class DockerSandboxProvider(SandboxProvider):
    """``SandboxProvider`` backed by hardened Docker containers.

    Parameters
    ----------
    image:
        Base Docker image. When ``None`` (default), the provider auto-
        selects the hardened ``HARDENED_IMAGE_TAG`` if it is locally
        available, and falls back to ``_LEGACY_DEFAULT_IMAGE`` otherwise.
    require_hardened_image:
        When ``True``, require the local hardened image and fail instead of
        falling back to the legacy image. Cannot be combined with ``image``.
    require_apparmor_profile:
        When ``True``, require the Docker daemon to support AppArmor and
        verify that the container uses ``agt-sandbox`` in enforce mode.
    docker_url:
        Docker daemon URL (default: auto-detect via env).
    runtime:
        OCI runtime to use (default ``IsolationRuntime.AUTO``).
    tools:
        Host-side tool callables keyed by name.  Passed to the
        ``ToolCallProxy`` when a policy has a ``tool_allowlist``.
    """

    # Hardened, minimal-PATH image built from docker/Dockerfile.sandbox.
    # Preferred when available; selected by ``_select_default_image``.
    HARDENED_IMAGE_TAG: str = "agt-sandbox/python-minimal-path:3.11"

    # Legacy fallback used when the hardened image is not on the local
    # daemon. Kept stable so existing deployments do not break.
    _LEGACY_DEFAULT_IMAGE: str = "python:3.11-slim"

    _APPARMOR_PROFILE_NAME: str = "agt-sandbox"
    _require_apparmor_profile: bool = False

    def __init__(
        self,
        image: str | None = None,
        docker_url: str | None = None,
        runtime: IsolationRuntime = IsolationRuntime.AUTO,
        tools: dict[str, Callable[..., Any]] | None = None,
        require_hardened_image: bool = False,
        require_apparmor_profile: bool = False,
    ) -> None:
        if image is not None and require_hardened_image:
            raise ValueError(
                "image and require_hardened_image cannot be used together; "
                "omit image to require the built-in hardened image"
            )
        if require_hardened_image:
            self._image = self._select_default_image(
                require_hardened_image=True,
                docker_url=docker_url,
            )
        else:
            self._image = image if image is not None else self._select_default_image()
        self._tools: dict[str, Callable[..., Any]] = tools or {}
        self._requested_runtime = runtime
        self._require_apparmor_profile = require_apparmor_profile

        # Session state.  Guarded by ``_state_lock`` because async variants
        # call into sync methods via ``asyncio.to_thread`` and can race.
        self._state_lock = threading.RLock()
        self._containers: dict[tuple[str, str], Any] = {}
        self._evaluators: dict[tuple[str, str], Any] = {}
        self._session_configs: dict[tuple[str, str], SandboxConfig] = {}
        self._ring_enforcers: dict[tuple[str, str], Any] = {}  # (#2666)
        self._ring_breach_detectors: dict[tuple[str, str], Any] = {}  # (#2666)
        # Per-container exec lock — serialises ``run`` calls against the
        # same container so a timeout-on-exec-A cannot accidentally
        # disrupt exec-B running concurrently in the same container.
        # Map keyed on (agent_id, session_id), same as ``_containers``.
        self._exec_locks: dict[tuple[str, str], threading.Lock] = {}
        self._tool_proxy: Any | None = None
        self._network_proxy: Any | None = None
        self._state_manager: SandboxStateManager | None = None

        # Docker client
        self._client: Any | None = None
        self._available: bool = False
        self._runtime: IsolationRuntime = (
            IsolationRuntime.RUNC
            if runtime == IsolationRuntime.AUTO
            else runtime
        )

        try:
            import docker  # type: ignore[import-untyped]

            if docker_url:
                self._client = docker.DockerClient(base_url=docker_url)
            else:
                self._client = docker.from_env()

            self._client.ping()
            self._available = True

            # Auto-detect best runtime
            if runtime == IsolationRuntime.AUTO:
                self._runtime = self._detect_runtime()

            # Validate explicit runtime is installed
            if runtime not in (
                IsolationRuntime.AUTO,
                IsolationRuntime.RUNC,
            ):
                self._validate_runtime(runtime)

        except Exception as exc:
            logger.warning("Docker daemon not available: %s", exc)
            self._available = False

    # ------------------------------------------------------------------
    # Runtime detection
    # ------------------------------------------------------------------

    @classmethod
    def _select_default_image(
        cls,
        *,
        require_hardened_image: bool = False,
        docker_url: str | None = None,
    ) -> str:
        """Pick the hardened image if it's available locally, else legacy.

        Tries to query the local Docker daemon for ``HARDENED_IMAGE_TAG``.
        Any failure (no Docker, image not built, permission denied) falls
        back to ``python:3.11-slim`` with a warning so existing setups keep
        working unless ``require_hardened_image`` is true.
        """
        try:
            import docker  # type: ignore[import-untyped]
            client = (
                docker.DockerClient(base_url=docker_url)
                if docker_url
                else docker.from_env()
            )
            client.images.get(cls.HARDENED_IMAGE_TAG)
            return cls.HARDENED_IMAGE_TAG
        except Exception as exc:
            if require_hardened_image:
                raise RuntimeError(
                    f"Hardened sandbox image '{cls.HARDENED_IMAGE_TAG}' is "
                    "required but is not available locally. Build it from "
                    "agent-sandbox/docker/Dockerfile.sandbox before creating "
                    "the provider."
                ) from exc
            logger.warning(
                "Hardened sandbox image '%s' is unavailable; falling back to "
                "'%s'. Minimal-PATH command restrictions are not active. "
                "Set require_hardened_image=True to fail closed.",
                cls.HARDENED_IMAGE_TAG,
                cls._LEGACY_DEFAULT_IMAGE,
            )
            return cls._LEGACY_DEFAULT_IMAGE

    def _detect_runtime(self) -> IsolationRuntime:
        """Auto-detect the strongest available OCI runtime."""
        if self._client is None:
            return IsolationRuntime.RUNC
        try:
            info = self._client.info()
            runtimes = info.get("Runtimes", {})
            if "kata-runtime" in runtimes:
                return IsolationRuntime.KATA
            if "runsc" in runtimes:
                return IsolationRuntime.GVISOR
        except Exception as exc:
            logger.debug(
                "Failed to auto-detect Docker runtime; "
                "falling back to runc: %s",
                exc,
            )
        return IsolationRuntime.RUNC

    def _validate_runtime(self, runtime: IsolationRuntime) -> None:
        """Raise if the requested runtime is not installed."""
        if self._client is None:
            raise RuntimeError("Docker daemon is not available")
        try:
            info = self._client.info()
            runtimes = info.get("Runtimes", {})
            if runtime.value not in runtimes:
                raise RuntimeError(
                    f"OCI runtime '{runtime.value}' is not installed. "
                    f"Available runtimes: {list(runtimes.keys())}"
                )
        except RuntimeError:
            raise
        except Exception as exc:
            raise RuntimeError(
                f"Failed to query Docker runtimes: {exc}"
            ) from exc

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def runtime(self) -> IsolationRuntime:
        return self._runtime

    @property
    def kernel_isolated(self) -> bool:
        return self._runtime in (
            IsolationRuntime.GVISOR,
            IsolationRuntime.KATA,
        )

    # ------------------------------------------------------------------
    # Image management
    # ------------------------------------------------------------------

    def ensure_image(self, image: str | None = None) -> None:
        """Pull *image* if it is not already present locally.

        Authentication is resolved through Docker's standard credential
        chain (``docker login``, credential helpers, ``~/.docker/config.json``).
        For private registries, configure credentials via ``docker login``
        before creating the provider.

        Parameters
        ----------
        image:
            Image name to pull (defaults to the provider's configured image).
        """
        if self._client is None:
            raise RuntimeError("Docker daemon is not available")

        target = image or self._image
        try:
            self._client.images.get(target)
            logger.debug("Image '%s' already present locally", target)
            return
        except Exception:
            pass

        logger.info("Pulling image '%s' ...", target)

        # Split image:tag for the pull API. We treat references that
        # include neither an explicit tag nor a digest as unpinned and
        # warn loudly: ``image:latest`` resolves differently on every
        # pull and undermines reproducibility, which is precisely the
        # property a sandbox image needs.
        if "@sha256:" in target:
            repo, tag = target, None
        elif ":" in target and not target.startswith("sha256:"):
            repo, tag = target.rsplit(":", 1)
        else:
            repo, tag = target, "latest"
            logger.warning(
                "Image '%s' has no tag or digest; pulling '%s:latest'. "
                "Pin to a digest (image@sha256:...) for reproducible "
                "sandbox provisioning.",
                target,
                target,
            )

        if tag is None:
            self._client.images.pull(repo)
        else:
            self._client.images.pull(repo, tag=tag)
        logger.info("Pulled image '%s' successfully", target)

    # ------------------------------------------------------------------
    # SandboxProvider interface
    # ------------------------------------------------------------------

    def create_session(
        self,
        agent_id: str,
        *,
        runtime: Any | None = None,
        config: SandboxConfig | None = None,
    ) -> SessionHandle:
        if not self._available:
            raise RuntimeError("Docker daemon is not available")

        # ``agent_id`` is interpolated into Docker container and image
        # names; reject anything outside the safe character set up front.
        _validate_resource_name(agent_id, "agent_id")

        session_id = uuid.uuid4().hex[:8]
        cfg = config or SandboxConfig()

        if cfg.tool_allowlist:
            raise ValueError(
                "DockerSandboxProvider does not expose a tool-registration "
                "channel; enforce tool access through the ACS runtime"
            )
        if cfg.network_allowlist:
            raise ValueError(
                "DockerSandboxProvider cannot enforce host allowlists; use "
                "a provider with filtered egress support"
            )
        cfg.network_enabled = bool(
            cfg.network_enabled and cfg.network_default == "allow"
        )

        evaluator = None
        if runtime is not None:
            from agent_control_specification import HostSession

            evaluator = HostSession(
                runtime, agent_id=agent_id, session_id=session_id
            )

        # 2. Apply hypervisor ring constraints (#2666)
        ring = getattr(cfg, 'ring', None)
        if ring is not None:
            try:
                from hypervisor.rings.breach_detector import RingBreachDetector
                from hypervisor.rings.enforcer import RingEnforcer
                enforcer = RingEnforcer()
                constraints = enforcer.get_constraints(ring)
                # Override network and filesystem from ring constraints
                cfg.network_enabled = constraints.network_allowed
                if not constraints.filesystem_scope or constraints.filesystem_scope == 'none':
                    cfg.read_only_fs = True
                # Attach enforcer and breach detector to session state
                self._ring_enforcers[(agent_id, session_id)] = enforcer
                self._ring_breach_detectors[(agent_id, session_id)] = RingBreachDetector()
                logger.info(
                    'Ring %s applied for agent=%s session=%s '
                    '(network=%s fs_scope=%s subprocess=%s)',
                    ring, agent_id, session_id,
                    constraints.network_allowed,
                    constraints.filesystem_scope,
                    constraints.subprocess_allowed,
                )
            except ImportError:
                logger.warning(
                    'agent-hypervisor not installed — ring enforcement skipped '
                    'for agent=%s', agent_id
                )

        # 3. Create hardened container
        container = self._create_container(agent_id, session_id, cfg)
        with self._state_lock:
            self._containers[(agent_id, session_id)] = container
            self._session_configs[(agent_id, session_id)] = cfg
            if evaluator is not None:
                self._evaluators[(agent_id, session_id)] = evaluator

        return SessionHandle(
            agent_id=agent_id,
            session_id=session_id,
            status=SessionStatus.READY,
        )

    def execute_code(
        self,
        agent_id: str,
        session_id: str,
        code: str,
        *,
        context: dict[str, Any] | None = None,
    ) -> ExecutionHandle:
        key = (agent_id, session_id)
        with self._state_lock:
            if key not in self._containers:
                raise RuntimeError(
                    f"No active session for agent '{agent_id}' with "
                    f"session_id '{session_id}'. Call create_session() first."
                )
            evaluator = self._evaluators.get(key)
            session_cfg = self._session_configs.get(key)

        # Policy gate
        if evaluator is not None:
            eval_ctx: dict[str, Any] = {
                "agent_id": agent_id,
                "action": "execute",
                "code": code,
            }
            if context:
                eval_ctx.update(context)
            decision = evaluator.pre_tool_call(
                tool_name="sandbox_execute", args=eval_ctx, call_id=uuid.uuid4().hex[:8]
            )
            # A transform verdict permits but carries a replacement, and this
            # gate cannot rewrite the code it is about to execute. Treating it
            # as allowed would run the original, so it is refused instead.
            if decision.verdict.decision.applies_transform:
                raise PermissionError(
                    "Governance returned a transform verdict, which the sandbox "
                    "cannot apply to code it is about to execute"
                )
            if not decision.verdict.decision.permits:
                raise PermissionError(
                    f"Governance denied: {decision.verdict.message or decision.verdict.reason}"
                )

        enforce_no_subprocess_execution(code)
        # Ring subprocess gate (#2666)
        ring_enforcer = self._ring_enforcers.get(key)
        breach_detector = self._ring_breach_detectors.get(key)
        cfg_ring = getattr(session_cfg, 'ring', None) if session_cfg else None
        if ring_enforcer is not None and cfg_ring is not None:
            try:
                from hypervisor.models import ExecutionRing
                from hypervisor.rings.enforcer import ResourceType
                result_ring = ring_enforcer.check_resource(cfg_ring, ResourceType.SUBPROCESS)
                if breach_detector is not None:
                    breach_detector.record_call(
                        agent_id, session_id, cfg_ring, ExecutionRing.RING_3_SANDBOX
                    )
                    if breach_detector.is_breaker_tripped(agent_id, session_id):
                        raise PermissionError(
                            f'Ring breach circuit-breaker tripped for agent {agent_id!r}'
                        )
                if not result_ring.allowed:
                    raise PermissionError(
                        f'Ring enforcement denied subprocess for agent {agent_id!r}: '
                        + result_ring.reason
                    )
            except ImportError:
                # hypervisor not installed; ring gate already skipped at create_session
                pass
        # Run code with the session's configured timeout/env, not defaults.
        result = self.run(
            agent_id,
            ["python", "-c", code],
            config=session_cfg,
            session_id=session_id,
        )

        status = (
            ExecutionStatus.COMPLETED
            if result.success
            else ExecutionStatus.FAILED
        )
        return ExecutionHandle(
            execution_id=uuid.uuid4().hex[:8],
            agent_id=agent_id,
            session_id=session_id,
            status=status,
            result=result,
        )

    def destroy_session(self, agent_id: str, session_id: str) -> None:
        key = (agent_id, session_id)
        # Look up the container without popping — we only remove it
        # from the registry once both Docker calls succeed. The
        # previous version popped first and left a leaked container
        # with no recovery handle if both stop() and remove() failed.
        with self._state_lock:
            container = self._containers.get(key)

        if container is None:
            # No container to destroy. Auxiliary per-session state may
            # still exist if create_session failed mid-way, so clean
            # those up unconditionally.
            with self._state_lock:
                self._evaluators.pop(key, None)
                self._session_configs.pop(key, None)
                self._ring_enforcers.pop(key, None)  # (#2666)
                self._ring_breach_detectors.pop(key, None)  # (#2666)
            return

        stop_ok = False
        remove_ok = False
        try:
            container.stop(timeout=5)
            stop_ok = True
        except Exception as exc:
            logger.warning(
                "Failed to stop container for agent '%s' session '%s': %s",
                agent_id,
                session_id,
                exc,
            )
        try:
            container.remove(force=True)
            remove_ok = True
        except Exception as exc:
            logger.warning(
                "Failed to remove container for agent '%s' session '%s': %s",
                agent_id,
                session_id,
                exc,
            )

        if remove_ok:
            # remove(force=True) actually deletes the container from
            # Docker (and kills it first if needed), so the container
            # is gone regardless of whether stop() succeeded. Drop
            # the registry entry and all per-session bookkeeping.
            with self._state_lock:
                self._containers.pop(key, None)
                self._evaluators.pop(key, None)
                self._session_configs.pop(key, None)
                self._exec_locks.pop(key, None)
                self._ring_enforcers.pop(key, None)  # (#2666)
                self._ring_breach_detectors.pop(key, None)  # (#2666)
        else:
            # remove() failed: the container is still alive in Docker
            # somewhere. Keep the entry so a follow-up
            # destroy_session() can find it and retry, instead of
            # leaking the container with no recovery handle.
            logger.error(
                "destroy_session: agent='%s' session='%s' could not be "
                "removed (stop_ok=%s remove_ok=%s); container retained in "
                "registry for retry. Call destroy_session again once the "
                "underlying Docker issue is resolved.",
                agent_id,
                session_id,
                stop_ok,
                remove_ok,
            )

    def is_available(self) -> bool:
        return self._available

    def get_session_status(
        self, agent_id: str, session_id: str
    ) -> SessionStatus:
        with self._state_lock:
            if (agent_id, session_id) in self._containers:
                return SessionStatus.READY
        return SessionStatus.DESTROYED

    # ------------------------------------------------------------------
    # Low-level run
    # ------------------------------------------------------------------

    def run(
        self,
        agent_id: str,
        command: list[str],
        config: SandboxConfig | None = None,
        *,
        session_id: str | None = None,
    ) -> SandboxResult:
        """Execute *command* inside the session's container."""
        # Find the container
        container = None
        container_key: tuple[str, str] | None = None
        with self._state_lock:
            if session_id is not None:
                container_key = (agent_id, session_id)
                container = self._containers.get(container_key)
            else:
                for key, c in self._containers.items():
                    if key[0] == agent_id:
                        container_key = key
                        container = c
                        break
            # Per-container exec lock so concurrent run() calls against
            # the SAME container serialise. Without this, a timeout
            # killing one exec could disrupt another exec running in
            # parallel inside the same container.
            exec_lock = (
                self._exec_locks.setdefault(container_key, threading.Lock())
                if container_key is not None
                else None
            )

        if container is None:
            return SandboxResult(
                success=False,
                exit_code=-1,
                stderr=f"No container found for agent '{agent_id}'",
            )

        cfg = config or SandboxConfig()
        start = time.monotonic()
        timed_out = threading.Event()

        # Acquire the per-container exec lock for the whole exec
        # lifecycle. Blocking acquire is fine — the caller already
        # signed up for blocking semantics by calling run().
        if exec_lock is not None:
            exec_lock.acquire()
        try:
            # Refresh container state
            container.reload()
            if container.status != "running":
                container.start()

            sanitized_env = (
                _sanitize_env_vars(cfg.env_vars)
                if cfg.env_vars
                else {}
            )

            if cfg.timeout_seconds and cfg.timeout_seconds > 0:
                # Timeout path: drive exec_create + exec_start through
                # the low-level API so the exec can be tagged and its
                # processes killed on timeout instead of
                # ``container.kill()``ing the whole container — which
                # would destroy guest state shared across multiple
                # execute_code calls in the same session.
                exec_result = self._run_with_exec_timeout(
                    container=container,
                    agent_id=agent_id,
                    command=command,
                    sanitized_env=sanitized_env,
                    timeout_seconds=cfg.timeout_seconds,
                    timed_out=timed_out,
                    output_max_bytes=cfg.output_max_bytes,
                )
            else:
                # No timeout: use the high-level wrapper unchanged.
                exec_result = container.exec_run(
                    cmd=command,
                    environment=sanitized_env,
                    workdir="/workspace",
                    demux=True,
                )

            killed = timed_out.is_set()
            kill_reason = (
                f"Execution exceeded timeout of "
                f"{cfg.timeout_seconds}s"
                if killed
                else ""
            )

            duration = time.monotonic() - start
            # Cap output bytes before decoding to prevent memory
            # exhaustion from adversarial container output.
            raw_output = exec_result.output or (None, None)
            stdout_bytes, stderr_bytes, _ = _cap_output_bytes(
                raw_output, cfg.output_max_bytes,
            )
            max_chars = cfg.output_max_bytes  # 1 char ≈ 1 byte for ASCII
            stdout = (
                stdout_bytes.decode("utf-8", errors="replace")[:max_chars]
                if stdout_bytes
                else ""
            )
            stderr = (
                stderr_bytes.decode("utf-8", errors="replace")[:max_chars]
                if stderr_bytes
                else ""
            )

            return SandboxResult(
                success=exec_result.exit_code == 0 and not killed,
                exit_code=exec_result.exit_code,
                stdout=stdout,
                stderr=stderr,
                duration_seconds=round(duration, 3),
                killed=killed,
                kill_reason=kill_reason,
            )

        except Exception as exc:
            duration = time.monotonic() - start
            return SandboxResult(
                success=False,
                exit_code=-1,
                stderr=str(exc),
                duration_seconds=round(duration, 3),
            )
        finally:
            if exec_lock is not None:
                exec_lock.release()

    def _run_with_exec_timeout(
        self,
        container: Any,
        agent_id: str,
        command: list[str],
        sanitized_env: dict[str, str],
        timeout_seconds: float,
        timed_out: threading.Event,
        output_max_bytes: int = 1_048_576,
    ) -> Any:
        """Run ``command`` in a thread with a timeout.

        The exec is tagged with a random ``_EXEC_MARKER_ENV`` value. On
        timeout, :meth:`_kill_timed_out_exec` SIGKILLs the processes
        carrying that value from inside the container, which leaves the
        container and any state from earlier calls in the session
        intact. If that does not stop the exec, the whole container is
        killed instead: guest state is lost, but the timeout holds.

        ``command`` is started at most once. After the exec has been
        started, a timeout or a stream error is reported as the result
        and never retried through another path.

        Uses ``stream=True`` with a byte cap to prevent memory
        exhaustion from adversarial container output.
        """
        from types import SimpleNamespace

        result_holder: dict[str, Any] = {}
        marker = uuid.uuid4().hex
        api = self._client.api
        # Real Docker returns ``{"Id": "..."}``. Tests that mock only the
        # high-level API return a Mock here; nothing has been started in
        # that case, so falling back to ``container.exec_run`` is safe.
        exec_id: Any = None
        create_result = api.exec_create(
            container.id,
            command,
            environment={**sanitized_env, _EXEC_MARKER_ENV: marker},
            workdir="/workspace",
            stdout=True,
            stderr=True,
        )
        if isinstance(create_result, dict):
            exec_id = create_result.get("Id")

        if exec_id is None:
            return self._run_with_legacy_timeout(
                container=container,
                agent_id=agent_id,
                command=command,
                sanitized_env=sanitized_env,
                timeout_seconds=timeout_seconds,
                timed_out=timed_out,
            )

        def _stream() -> None:
            try:
                gen = api.exec_start(
                    exec_id, stream=True, demux=True,
                )
                stdout, stderr, truncated = _consume_stream_capped(
                    gen, output_max_bytes,
                )
                result_holder["output"] = (stdout, stderr)
                result_holder["truncated"] = truncated
            except Exception as exc:
                result_holder["error"] = exc

        thread = threading.Thread(target=_stream, daemon=True)
        thread.start()
        thread.join(timeout=timeout_seconds)

        # From here on every wait and Docker call is bounded by one
        # cleanup deadline; see _CLEANUP_BUDGET_SECONDS.
        cleanup_deadline = time.monotonic() + _CLEANUP_BUDGET_SECONDS

        if thread.is_alive():
            timed_out.set()
            exec_kill_deadline = time.monotonic() + _CLEANUP_BUDGET_SECONDS / 2
            if self._kill_timed_out_exec(
                container=container,
                marker=marker,
                agent_id=agent_id,
                deadline=exec_kill_deadline,
            ):
                thread.join(
                    timeout=self._time_left(
                        exec_kill_deadline, _POST_KILL_JOIN_SECONDS,
                    )
                )
            if thread.is_alive():
                # The exec is still running: stopping it matters more
                # than keeping the session's guest state.
                logger.warning(
                    "Timed-out exec for agent '%s' could not be stopped "
                    "on its own; killing the container. Guest state in "
                    "this session is lost.",
                    agent_id,
                )
                self._kill_container(container, agent_id, cleanup_deadline)
                thread.join(
                    timeout=self._time_left(
                        cleanup_deadline, _POST_KILL_JOIN_SECONDS,
                    )
                )

        output = result_holder.get("output")
        if not (isinstance(output, tuple) and len(output) == 2):
            captured = result_holder.get("error")
            if captured is not None and not timed_out.is_set():
                # The exec failed after it was started. Docker may have
                # started the command, so stop it before surfacing the
                # error through the caller's handler. The command is
                # never run again.
                self._stop_failed_exec(
                    container=container,
                    exec_id=exec_id,
                    marker=marker,
                    agent_id=agent_id,
                    deadline=cleanup_deadline,
                )
                raise captured
            output = (None, None)

        inspect_after: Any = None
        if timed_out.is_set():
            _, inspect_after = _call_before_deadline(
                lambda: api.exec_inspect(exec_id),
                cleanup_deadline,
                "exec_inspect after timeout",
                agent_id,
            )
        else:
            try:
                inspect_after = api.exec_inspect(exec_id)
            except Exception:
                inspect_after = None
        if isinstance(inspect_after, dict):
            exit_code = inspect_after.get("ExitCode")
        else:
            exit_code = None
        if exit_code is None:
            exit_code = -1 if timed_out.is_set() else 0

        return SimpleNamespace(exit_code=exit_code, output=output)

    @staticmethod
    def _time_left(deadline: float, cap: float) -> float:
        """Seconds until ``deadline``, at most ``cap`` and never negative."""
        return max(0.0, min(cap, deadline - time.monotonic()))

    def _run_exec_kill_script(
        self,
        container: Any,
        marker: str,
        agent_id: str,
        deadline: float,
    ) -> int | None:
        """Run :data:`_KILL_MARKED_PROCESSES_SCRIPT` in the container.

        Returns the script's exit code: 0 if it signalled at least one
        process carrying ``marker``, 3 if none was found. Any other value
        means the script did not run as intended (``exec_run`` reports a
        missing ``python3`` through the exit code, not an exception).
        Returns ``None`` if the call raised or missed ``deadline``.
        """
        ok, result = _call_before_deadline(
            lambda: container.exec_run(
                [
                    "python3",
                    "-c",
                    _KILL_MARKED_PROCESSES_SCRIPT,
                    f"{_EXEC_MARKER_ENV}={marker}",
                ]
            ),
            deadline,
            "Exec kill",
            agent_id,
        )
        if not ok:
            return None
        exit_code = getattr(result, "exit_code", None)
        return exit_code if isinstance(exit_code, int) else None

    def _kill_timed_out_exec(
        self,
        container: Any,
        marker: str,
        agent_id: str,
        deadline: float,
    ) -> bool:
        """SIGKILL the timed-out exec's processes inside the container.

        Returns ``True`` only if the kill script reports that it
        signalled at least one process before ``deadline``. Images
        without ``python3``, a failed call or a missed deadline give
        ``False``, and the caller falls back to killing the container.
        """
        exit_code = self._run_exec_kill_script(
            container, marker, agent_id, deadline,
        )
        if exit_code == 0:
            return True
        logger.warning(
            "Exec kill for agent '%s' did not stop the timed-out exec "
            "(exit code %r).",
            agent_id,
            exit_code,
        )
        return False

    def _kill_container(
        self,
        container: Any,
        agent_id: str,
        deadline: float,
    ) -> bool:
        """``container.kill()``, bounded by ``deadline``."""
        ok, _ = _call_before_deadline(
            container.kill, deadline, "Container kill", agent_id,
        )
        return ok

    def _exec_running(
        self, exec_id: str, agent_id: str, deadline: float,
    ) -> bool | None:
        """Docker's ``Running`` flag for ``exec_id``, or ``None`` if unknown."""
        ok, info = _call_before_deadline(
            lambda: self._client.api.exec_inspect(exec_id),
            deadline,
            "exec_inspect",
            agent_id,
        )
        if not ok or not isinstance(info, dict):
            return None
        running = info.get("Running")
        return running if isinstance(running, bool) else None

    def _stop_failed_exec(
        self,
        container: Any,
        exec_id: str,
        marker: str,
        agent_id: str,
        deadline: float,
    ) -> None:
        """Make sure an exec whose stream failed is no longer running.

        The stream can fail after Docker has already started the
        command, so the error alone says nothing about whether it still
        runs. Ask Docker first; if it is or may be running, SIGKILL its
        marked processes and wait for Docker to report it stopped. If
        that cannot be confirmed before ``deadline``, kill the
        container: guest state is lost, but nothing is left running.
        """
        # Split the budget so a hanging Docker call in one step cannot
        # starve the next: the first inspect gets at most a quarter, the
        # in-container kill and its confirmation run until three
        # quarters, and the container kill keeps the rest.
        started = time.monotonic()
        inspect_deadline = min(deadline, started + _CLEANUP_BUDGET_SECONDS / 4)
        if self._exec_running(exec_id, agent_id, inspect_deadline) is False:
            return
        exec_kill_deadline = min(
            deadline,
            started + _CLEANUP_BUDGET_SECONDS * 3 / 4,
        )
        exit_code = self._run_exec_kill_script(
            container, marker, agent_id, exec_kill_deadline,
        )
        if exit_code == 3:
            # Nothing in the container carries the marker: the command
            # never started or has already exited.
            return
        if exit_code == 0:
            while time.monotonic() < exec_kill_deadline:
                if self._exec_running(
                    exec_id, agent_id, exec_kill_deadline,
                ) is False:
                    return
                time.sleep(_EXEC_STOP_POLL_SECONDS)
        logger.warning(
            "Exec for agent '%s' failed after it was started and could "
            "not be confirmed stopped; killing the container. Guest "
            "state in this session is lost.",
            agent_id,
        )
        self._kill_container(container, agent_id, deadline)

    def _run_with_legacy_timeout(
        self,
        container: Any,
        agent_id: str,
        command: list[str],
        sanitized_env: dict[str, str],
        timeout_seconds: float,
        timed_out: threading.Event,
    ) -> Any:
        """Fallback path when the low-level API isn't available.

        Mirrors the prior watchdog behaviour: run ``container.exec_run``
        in a thread, ``container.kill()`` on timeout. Used only when
        the low-level exec API could not create an exec, i.e. before
        anything has been started.
        """
        result_holder: dict[str, Any] = {}

        def _run_high_level() -> None:
            try:
                result_holder["result"] = container.exec_run(
                    cmd=command,
                    environment=sanitized_env,
                    workdir="/workspace",
                    demux=True,
                )
            except Exception as exc:  # pragma: no cover - defensive
                result_holder["error"] = exc

        thread = threading.Thread(target=_run_high_level, daemon=True)
        thread.start()
        thread.join(timeout=timeout_seconds)

        if thread.is_alive():
            timed_out.set()
            cleanup_deadline = time.monotonic() + _CLEANUP_BUDGET_SECONDS
            self._kill_container(container, agent_id, cleanup_deadline)
            thread.join(
                timeout=self._time_left(
                    cleanup_deadline, _POST_KILL_JOIN_SECONDS,
                )
            )

        result = result_holder.get("result")
        if result is not None:
            return result

        # Re-raise any exception captured by the worker thread so the
        # caller's except-handler can surface it in the SandboxResult.
        captured = result_holder.get("error")
        if captured is not None:
            raise captured

        # Thread is alive past the timeout — synthesize a killed result.
        from types import SimpleNamespace
        return SimpleNamespace(exit_code=-1, output=(None, None))

    # ------------------------------------------------------------------
    # Container creation
    # ------------------------------------------------------------------

    def _select_apparmor_profile(self) -> str:
        security_options = self._client.info().get("SecurityOptions", [])
        if "name=apparmor" in security_options:
            return self._APPARMOR_PROFILE_NAME
        if self._require_apparmor_profile:
            raise RuntimeError(
                "agt-sandbox AppArmor profile is required, but the Docker daemon "
                "does not report AppArmor support in SecurityOptions"
            )
        return _fallback_apparmor_profile()

    def _verify_apparmor_profile(self, container: Any) -> None:
        result = container.exec_run(
            [
                "python3",
                "-c",
                "from pathlib import Path; print(Path('/proc/self/attr/current').read_text(encoding='utf-8'), end='')",
            ]
        )
        if (
            result.exit_code != 0
            or not isinstance(result.output, bytes)
            or result.output.strip() != b"agt-sandbox (enforce)"
        ):
            raise RuntimeError(
                "Docker container did not report agt-sandbox in enforce mode; "
                "refusing to use an unverified AppArmor profile"
            )

    def _create_container(
        self,
        agent_id: str,
        session_id: str,
        config: SandboxConfig,
        image: str | None = None,
    ) -> Any:
        """Create a hardened Docker container for the session.

        Args:
            agent_id: Validated agent identifier.
            session_id: Internally generated session identifier.
            config: Per-session sandbox configuration.
            image: Override for the base image. Defaults to
                ``self._image`` (the provider's configured base).
                Used by checkpoint restore to launch from a session-
                specific snapshot without mutating ``self._image``,
                which would race with concurrent restores.
        """
        apparmor_profile = self._select_apparmor_profile()

        # Ensure the base image is available locally before creating
        self.ensure_image()

        # ``agent_id`` is already validated by ``create_session``; the
        # 8-char hex ``session_id`` is generated internally.  Re-validate
        # in case ``_create_container`` is reached via another path.
        _validate_resource_name(agent_id, "agent_id")
        container_name = f"agent-sandbox-{agent_id}-{session_id}"

        # Determine runtime
        runtime_value: str | None = None
        if config.runtime:
            runtime_value = config.runtime
        elif self._runtime != IsolationRuntime.RUNC:
            runtime_value = self._runtime.value

        # Build volume mounts
        volumes: dict[str, dict[str, str]] = {}
        if config.input_dir:
            _validate_mount_path(config.input_dir, "input_dir")
            volumes[config.input_dir] = {"bind": "/input", "mode": "ro"}
        if config.output_dir:
            _validate_mount_path(config.output_dir, "output_dir")
            volumes[config.output_dir] = {"bind": "/output", "mode": "rw"}

        # tmpfs mounts
        tmpfs: dict[str, str] = {
            "/workspace": "size=128m,uid=65534,gid=65534",
        }
        if config.read_only_fs:
            tmpfs["/tmp"] = "size=64m,uid=65534,gid=65534"

        run_kwargs: dict[str, Any] = {
            "image": image or self._image,
            "name": container_name,
            "command": ["sleep", "infinity"],
            "detach": True,
            "labels": {
                "agent-sandbox.managed": "true",
                "agent-sandbox.agent-id": agent_id,
            },
            "mem_limit": f"{config.memory_mb}m",
            # Disable swap by setting memswap_limit == mem_limit so that
            # the cgroup memory cap cannot be bypassed by spilling to swap.
            "memswap_limit": f"{config.memory_mb}m",
            "nano_cpus": int(config.cpu_limit * 1e9),
            "network_disabled": not config.network_enabled,
            "read_only": config.read_only_fs,
            "tmpfs": tmpfs,
            # Docker daemon capability is authoritative for remote Docker and
            # non-root clients; verify the selected profile inside the container.
            # Install on the Docker host with apparmor_parser -r -W
            # agent-governance-python/agent-sandbox/docker/apparmor/agt-sandbox.
            "security_opt": [
                "no-new-privileges",
                "seccomp=default",
                f"apparmor={apparmor_profile}",
            ],
            "cap_drop": ["ALL"],
            "user": "65534:65534",
            "working_dir": "/workspace",
            # 128 covers Python interpreters with thread pools and modest
            # subprocess fan-out; 256 was generous enough to mask fork-bomb
            # style misbehavior in tests.
            "pids_limit": 128,
            # Resolve host.docker.internal on native Linux Docker
            # (Docker Desktop on macOS/Windows does this automatically)
            "extra_hosts": {"host.docker.internal": "host-gateway"},
        }

        if config.env_vars:
            run_kwargs["environment"] = _sanitize_env_vars(config.env_vars)
        if volumes:
            run_kwargs["volumes"] = volumes
        if runtime_value:
            run_kwargs["runtime"] = runtime_value

        container = self._client.containers.run(**run_kwargs)
        if apparmor_profile == self._APPARMOR_PROFILE_NAME:
            try:
                self._verify_apparmor_profile(container)
            except Exception:
                try:
                    container.remove(force=True)
                except Exception:
                    logger.exception("Failed to remove container with unverified AppArmor profile")
                raise
        logger.info(
            "Created container '%s' for agent '%s' session '%s'",
            container_name,
            agent_id,
            session_id,
        )
        return container

    # ------------------------------------------------------------------
    # Checkpoint methods (Docker-specific, not on the ABC)
    # ------------------------------------------------------------------

    def _get_state_manager(self) -> SandboxStateManager:
        if self._state_manager is None:
            self._state_manager = SandboxStateManager(self)
        return self._state_manager

    def save_state(
        self, agent_id: str, session_id: str, name: str
    ) -> SandboxCheckpoint:
        """Snapshot the session's container via ``docker commit``."""
        _validate_resource_name(agent_id, "agent_id")
        _validate_resource_name(name, "checkpoint name")
        return self._get_state_manager().save(agent_id, session_id, name)

    def restore_state(
        self,
        agent_id: str,
        session_id: str,
        name: str,
        config: SandboxConfig | None = None,
    ) -> None:
        """Restore a checkpoint — destroy current, recreate from image."""
        _validate_resource_name(agent_id, "agent_id")
        _validate_resource_name(name, "checkpoint name")
        self._get_state_manager().restore(
            agent_id, session_id, name, config
        )

    def list_checkpoints(
        self, agent_id: str
    ) -> list[SandboxCheckpoint]:
        """List all checkpoint images for the agent."""
        _validate_resource_name(agent_id, "agent_id")
        return self._get_state_manager().list_checkpoints(agent_id)

    def delete_checkpoint(self, agent_id: str, name: str) -> None:
        """Remove a checkpoint image."""
        _validate_resource_name(agent_id, "agent_id")
        _validate_resource_name(name, "checkpoint name")
        self._get_state_manager().delete_checkpoint(agent_id, name)
