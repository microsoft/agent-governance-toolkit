# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Comprehensive tests for the agent-sandbox package.

Covers the SandboxProvider ABC, data types, enums, DockerSandboxProvider
(with mocked Docker), SandboxStateManager, IsolationRuntime, container
hardening, policy integration, async interface, multi-session isolation,
and edge cases.

All Docker interactions are mocked so tests run without a Docker daemon.
"""
from __future__ import annotations

import asyncio
import ntpath
import random
import re
import shutil
import string
import subprocess
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from agent_control_specification import Decision, InterventionPointResult, Verdict

from agent_sandbox._hardening import BLOCKED_ENV_VARS as _BLOCKED_ENV_VARS
from agent_sandbox._hardening import is_protected_path as _is_protected_path
from agent_sandbox._hardening import sanitize_env_vars as _sanitize_env_vars
from agent_sandbox._hardening import validate_mount_path as _validate_mount_path
from agent_sandbox.code_scanner import SandboxCodeViolation
from agent_sandbox.docker_provider.provider import (
    _EXEC_MARKER_ENV,
    _KILL_MARKED_PROCESSES_SCRIPT,
    DockerSandboxProvider,
    _validate_resource_name,
)
from agent_sandbox.docker_provider.state import SandboxCheckpoint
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


class TestSessionStatus:

    def test_all_values(self):
        assert SessionStatus.PROVISIONING == 'provisioning'
        assert SessionStatus.READY == 'ready'
        assert SessionStatus.EXECUTING == 'executing'
        assert SessionStatus.DESTROYING == 'destroying'
        assert SessionStatus.DESTROYED == 'destroyed'
        assert SessionStatus.FAILED == 'failed'

    def test_is_string_enum(self):
        assert isinstance(SessionStatus.READY, str)

class TestExecutionStatus:

    def test_all_values(self):
        assert ExecutionStatus.PENDING == 'pending'
        assert ExecutionStatus.RUNNING == 'running'
        assert ExecutionStatus.COMPLETED == 'completed'
        assert ExecutionStatus.CANCELLED == 'cancelled'
        assert ExecutionStatus.FAILED == 'failed'

class TestSandboxConfig:

    def test_defaults(self):
        cfg = SandboxConfig()
        assert cfg.timeout_seconds == 60.0
        assert cfg.memory_mb == 512
        assert cfg.cpu_limit == 1.0
        assert cfg.network_enabled is False
        assert cfg.read_only_fs is True
        assert cfg.env_vars == {}
        assert cfg.input_dir is None
        assert cfg.output_dir is None
        assert cfg.runtime is None

    def test_custom_values(self):
        cfg = SandboxConfig(timeout_seconds=30, memory_mb=1024, cpu_limit=2.0, network_enabled=True, read_only_fs=False, env_vars={'KEY': 'VAL'}, input_dir='/data/in', output_dir='/data/out', runtime='runsc')
        assert cfg.memory_mb == 1024
        assert cfg.input_dir == '/data/in'
        assert cfg.runtime == 'runsc'

class TestSandboxResult:

    def test_defaults(self):
        r = SandboxResult(success=True)
        assert r.exit_code == 0
        assert r.stdout == ''
        assert r.stderr == ''
        assert r.killed is False

    def test_failure_result(self):
        r = SandboxResult(success=False, exit_code=1, stderr='error', killed=True, kill_reason='oom')
        assert not r.success
        assert r.kill_reason == 'oom'

class TestSessionHandle:

    def test_creation(self):
        h = SessionHandle(agent_id='a1', session_id='s1')
        assert h.agent_id == 'a1'
        assert h.session_id == 's1'
        assert h.status == SessionStatus.READY

    def test_custom_status(self):
        h = SessionHandle(agent_id='a1', session_id='s1', status=SessionStatus.FAILED)
        assert h.status == SessionStatus.FAILED

class TestExecutionHandle:

    def test_creation(self):
        h = ExecutionHandle(execution_id='e1', agent_id='a1', session_id='s1')
        assert h.execution_id == 'e1'
        assert h.status == ExecutionStatus.COMPLETED
        assert h.result is None

    def test_with_result(self):
        r = SandboxResult(success=True, stdout='hello')
        h = ExecutionHandle(execution_id='e1', agent_id='a1', session_id='s1', result=r)
        assert h.result.stdout == 'hello'

class TestIsolationRuntime:

    def test_values(self):
        assert IsolationRuntime.RUNC == 'runc'
        assert IsolationRuntime.GVISOR == 'runsc'
        assert IsolationRuntime.KATA == 'kata-runtime'
        assert IsolationRuntime.AUTO == 'auto'

    def test_is_str_enum(self):
        assert isinstance(IsolationRuntime.RUNC, str)

class TestSandboxCheckpoint:

    def test_creation(self):
        cp = SandboxCheckpoint(agent_id='a1', name='cp1', image_tag='agent-sandbox-a1:cp1')
        assert cp.agent_id == 'a1'
        assert cp.name == 'cp1'
        assert cp.image_tag == 'agent-sandbox-a1:cp1'
        assert cp.created_at

class TestSandboxProviderABC:

    def test_cannot_instantiate(self):
        with pytest.raises(TypeError):
            SandboxProvider()

    def test_default_get_session_status(self):
        """Default returns DESTROYED for unknown sessions."""

        class Minimal(SandboxProvider):

            def create_session(self, agent_id, *, runtime=None, config=None):
                return SessionHandle(agent_id=agent_id, session_id='x')

            def execute_code(self, agent_id, session_id, code, *, context=None):
                return ExecutionHandle(execution_id='x', agent_id=agent_id, session_id=session_id)

            def destroy_session(self, agent_id, session_id):
                pass

            def is_available(self):
                return True
        p = Minimal()
        assert p.get_session_status('a', 's') == SessionStatus.DESTROYED

    def test_default_cancel(self):

        class Minimal(SandboxProvider):

            def create_session(self, agent_id, *, runtime=None, config=None):
                return SessionHandle(agent_id=agent_id, session_id='x')

            def execute_code(self, agent_id, session_id, code, *, context=None):
                return ExecutionHandle(execution_id='x', agent_id=agent_id, session_id=session_id)

            def destroy_session(self, agent_id, session_id):
                pass

            def is_available(self):
                return True
        assert Minimal().cancel_execution('a', 's', 'e') is False

    def test_default_run_raises(self):

        class Minimal(SandboxProvider):

            def create_session(self, agent_id, *, runtime=None, config=None):
                return SessionHandle(agent_id=agent_id, session_id='x')

            def execute_code(self, agent_id, session_id, code, *, context=None):
                return ExecutionHandle(execution_id='x', agent_id=agent_id, session_id=session_id)

            def destroy_session(self, agent_id, session_id):
                pass

            def is_available(self):
                return True
        with pytest.raises(NotImplementedError, match='does not support'):
            Minimal().run('a', ['echo'])

    def test_async_delegates_to_sync(self):

        class Minimal(SandboxProvider):

            def create_session(self, agent_id, *, runtime=None, config=None):
                return SessionHandle(agent_id=agent_id, session_id='abc')

            def execute_code(self, agent_id, session_id, code, *, context=None):
                return ExecutionHandle(execution_id='x', agent_id=agent_id, session_id=session_id, result=SandboxResult(success=True, stdout=code))

            def destroy_session(self, agent_id, session_id):
                pass

            def is_available(self):
                return True
        p = Minimal()
        h = asyncio.run(p.create_session_async('a1'))
        assert h.session_id == 'abc'
        eh = asyncio.run(p.execute_code_async('a1', 'abc', 'hello'))
        assert eh.result.stdout == 'hello'
        asyncio.run(p.destroy_session_async('a1', 'abc'))
        r = asyncio.run(p.cancel_execution_async('a1', 'abc', 'e1'))
        assert r is False

class TestPathValidation:

    @pytest.mark.parametrize('path', ['/', '/etc', '/proc', '/sys', '/usr', '/var', '/boot', '/dev', '/sbin', '/bin', '/lib'])
    @patch('os.path.realpath', side_effect=lambda p: p)
    @patch('agent_sandbox._hardening.platform')
    def test_unix_protected_paths(self, mock_platform, _mock_realpath, path):
        mock_platform.system.return_value = 'Linux'
        assert _is_protected_path(path) is True

    @patch('os.path.realpath', side_effect=lambda p: p)
    @patch('agent_sandbox._hardening.platform')
    def test_unix_safe_path(self, mock_platform, _mock_realpath):
        mock_platform.system.return_value = 'Linux'
        assert _is_protected_path('/home/user/data') is False

    @patch('os.path.realpath', side_effect=lambda p: p)
    @patch('agent_sandbox._hardening.platform')
    def test_validate_mount_raises_for_protected(self, mock_platform, _mock_realpath):
        mock_platform.system.return_value = 'Linux'
        with pytest.raises(ValueError, match='protected system directory'):
            _validate_mount_path('/etc', 'input_dir')

    @patch('os.path.realpath', side_effect=lambda p: p)
    @patch('agent_sandbox._hardening.platform')
    def test_validate_mount_safe(self, mock_platform, _mock_realpath):
        mock_platform.system.return_value = 'Linux'
        _validate_mount_path('/home/user/data', 'input_dir')

class TestSandboxConfigNetworkControls:

    def test_network_controls_default_deny(self):
        cfg = SandboxConfig()
        assert cfg.network_allowlist == []
        assert cfg.tool_allowlist == []
        assert cfg.network_default == 'deny'

    def test_invalid_network_default_rejected(self):
        with pytest.raises(ValueError, match='network_default'):
            SandboxConfig(network_default='audit')

    def test_empty_allowlist_entry_rejected(self):
        with pytest.raises(ValueError, match='network_allowlist'):
            SandboxConfig(network_allowlist=[''])

def _make_mock_docker_client():
    """Create a mock Docker client with sensible defaults."""
    client = MagicMock()
    client.ping.return_value = True
    client.info.return_value = {'Runtimes': {'runc': {}}}
    return client

def _make_mock_container(agent_id='a1', session_id='s1'):
    """Create a mock container with exec_run support."""
    container = MagicMock()
    container.name = f'agent-sandbox-{agent_id}-{session_id}'
    container.status = 'running'
    container.attrs = {'NetworkSettings': {'IPAddress': '172.17.0.2'}}
    container.exec_run.return_value = MagicMock(exit_code=0, output=(b'hello\n', b''))
    container.labels = {'agent-sandbox.managed': 'true', 'agent-sandbox.agent-id': agent_id}
    return container

@pytest.fixture
def docker_provider():
    """DockerSandboxProvider with a fully mocked Docker client."""
    with patch('agent_sandbox.docker_provider.provider.DockerSandboxProvider.__init__', return_value=None):
        provider = DockerSandboxProvider.__new__(DockerSandboxProvider)
        provider._image = 'python:3.11-slim'
        provider._tools = {}
        provider._requested_runtime = IsolationRuntime.AUTO
        provider._state_lock = threading.RLock()
        provider._containers = {}
        provider._evaluators = {}
        provider._session_configs = {}
        provider._exec_locks = {}
        provider._ring_enforcers = {}
        provider._ring_breach_detectors = {}
        provider._tool_proxy = None
        provider._network_proxy = None
        provider._state_manager = None
        provider._client = _make_mock_docker_client()
        provider._available = True
        provider._runtime = IsolationRuntime.RUNC

        def _create_container(agent_id, session_id, config, image=None):
            return _make_mock_container(agent_id, session_id)
        provider._create_container = MagicMock(side_effect=_create_container)
        return provider

class TestDockerCreateSession:

    def test_basic_create(self, docker_provider):
        h = docker_provider.create_session('a1')
        assert h.agent_id == 'a1'
        assert len(h.session_id) == 8
        assert h.status == SessionStatus.READY
        assert (h.agent_id, h.session_id) in docker_provider._containers

    def test_unique_sessions(self, docker_provider):
        h1 = docker_provider.create_session('a1')
        h2 = docker_provider.create_session('a1')
        assert h1.session_id != h2.session_id

    def test_unavailable_raises(self, docker_provider):
        docker_provider._available = False
        with pytest.raises(RuntimeError, match='not available'):
            docker_provider.create_session('a1')

    def test_with_config(self, docker_provider):
        cfg = SandboxConfig(memory_mb=1024, cpu_limit=2.0)
        h = docker_provider.create_session('a1', config=cfg)
        assert h.status == SessionStatus.READY
        call_args = docker_provider._create_container.call_args
        assert call_args[0][2].memory_mb == 1024

    def test_without_policy_no_evaluator(self, docker_provider):
        h = docker_provider.create_session('a1')
        assert ('a1', h.session_id) not in docker_provider._evaluators

class TestDockerExecuteCode:

    def test_basic_execution(self, docker_provider):
        h = docker_provider.create_session('a1')
        eh = docker_provider.execute_code('a1', h.session_id, "print('hello')")
        assert eh.status == ExecutionStatus.COMPLETED
        assert eh.result.success
        assert 'hello' in eh.result.stdout

    def test_without_session_raises(self, docker_provider):
        with pytest.raises(RuntimeError, match='No active session'):
            docker_provider.execute_code('a1', 'nonexistent', 'pass')

    def test_failure(self, docker_provider):
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        c.exec_run.return_value = MagicMock(exit_code=1, output=(b'', b'error\n'))
        eh = docker_provider.execute_code('a1', h.session_id, 'bad')
        assert eh.status == ExecutionStatus.FAILED
        assert 'error' in eh.result.stderr

    def test_with_context(self, docker_provider):
        h = docker_provider.create_session('a1')
        eh = docker_provider.execute_code('a1', h.session_id, 'pass', context={'task': 'test'})
        assert eh.status == ExecutionStatus.COMPLETED

    def test_native_runtime_denial_blocks_execution(self, docker_provider):
        class DenyRuntime:
            manifest = None

            async def evaluate_intervention_point(self, intervention_point, snapshot, mode=None):
                return InterventionPointResult(verdict=Verdict(decision=Decision('deny'), reason='sandbox_denied', message='blocked by native runtime'))

            def close(self):
                return None

        h = docker_provider.create_session('a1', runtime=DenyRuntime())
        container = docker_provider._containers[h.agent_id, h.session_id]
        with pytest.raises(PermissionError, match='Governance denied'):
            docker_provider.execute_code('a1', h.session_id, 'pass')
        container.exec_run.assert_not_called()

    def test_static_scan_blocks_subprocess_before_container_exec(self, docker_provider):
        h = docker_provider.create_session('a1')
        container = docker_provider._containers[h.agent_id, h.session_id]
        with pytest.raises(SandboxCodeViolation, match='subprocess.run'):
            docker_provider.execute_code('a1', h.session_id, "import subprocess\nsubprocess.run(['az', 'account', 'list'])")
        container.exec_run.assert_not_called()

    def test_execution_handle_fields(self, docker_provider):
        h = docker_provider.create_session('a1')
        eh = docker_provider.execute_code('a1', h.session_id, 'pass')
        assert eh.agent_id == 'a1'
        assert eh.session_id == h.session_id
        assert len(eh.execution_id) == 8
        assert eh.result is not None

class TestDockerDestroySession:

    def test_basic_destroy(self, docker_provider):
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        docker_provider.destroy_session('a1', h.session_id)
        c.stop.assert_called_once_with(timeout=5)
        c.remove.assert_called_once_with(force=True)
        assert ('a1', h.session_id) not in docker_provider._containers

    def test_nonexistent_is_noop(self, docker_provider):
        docker_provider.destroy_session('a1', 'nonexistent')

    def test_tolerates_stop_error(self, docker_provider):
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        c.stop.side_effect = Exception('already stopped')
        docker_provider.destroy_session('a1', h.session_id)
        assert ('a1', h.session_id) not in docker_provider._containers

    def test_tolerates_remove_error(self, docker_provider):
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        c.remove.side_effect = Exception('already removed')
        docker_provider.destroy_session('a1', h.session_id)

    def test_idempotent(self, docker_provider):
        h = docker_provider.create_session('a1')
        docker_provider.destroy_session('a1', h.session_id)
        docker_provider.destroy_session('a1', h.session_id)

    def test_remove_failure_keeps_entry_for_retry(self, docker_provider):
        """Regression: previously the container was popped from the
        registry BEFORE stop()/remove() were called, so if both Docker
        calls failed there was no handle left to retry. Now the entry
        is retained when remove() fails, and a follow-up destroy_session
        can complete the cleanup once the underlying Docker issue
        clears.
        """
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        c.stop.side_effect = Exception('daemon unreachable')
        c.remove.side_effect = Exception('daemon unreachable')
        docker_provider.destroy_session('a1', h.session_id)
        assert ('a1', h.session_id) in docker_provider._containers
        c.stop.side_effect = None
        c.remove.side_effect = None
        docker_provider.destroy_session('a1', h.session_id)
        assert ('a1', h.session_id) not in docker_provider._containers

class TestDockerSessionStatus:

    def test_active(self, docker_provider):
        h = docker_provider.create_session('a1')
        assert docker_provider.get_session_status('a1', h.session_id) == SessionStatus.READY

    def test_destroyed(self, docker_provider):
        assert docker_provider.get_session_status('a1', 'missing') == SessionStatus.DESTROYED

class TestDockerRun:

    def test_no_container_returns_failure(self, docker_provider):
        r = docker_provider.run('a1', ['echo', 'hi'])
        assert not r.success
        assert 'No container found' in r.stderr

    def test_with_session_id(self, docker_provider):
        h = docker_provider.create_session('a1')
        r = docker_provider.run('a1', ['python', '-c', 'pass'], session_id=h.session_id)
        assert r.success

    def test_restarts_stopped_container(self, docker_provider):
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        c.status = 'exited'
        r = docker_provider.run('a1', ['python', '-c', 'pass'], session_id=h.session_id)
        c.start.assert_called_once()
        assert r.success

    def test_handles_exception(self, docker_provider):
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        c.exec_run.side_effect = Exception('docker error')
        r = docker_provider.run('a1', ['python', '-c', 'pass'], session_id=h.session_id)
        assert not r.success
        assert 'docker error' in r.stderr

    def test_output_truncation(self, docker_provider):
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        c.exec_run.return_value = MagicMock(exit_code=0, output=(b'x' * 20000, b''))
        cfg = SandboxConfig(output_max_bytes=10000)
        r = docker_provider.run('a1', ['echo'], session_id=h.session_id, config=cfg)
        assert len(r.stdout) == 10000

    def test_none_output_handled(self, docker_provider):
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        c.exec_run.return_value = MagicMock(exit_code=0, output=(None, None))
        r = docker_provider.run('a1', ['echo'], session_id=h.session_id)
        assert r.success
        assert r.stdout == ''
        assert r.stderr == ''

    def test_legacy_lookup_by_agent_id(self, docker_provider):
        """Without session_id, finds any container for the agent."""
        docker_provider.create_session('a1')
        r = docker_provider.run('a1', ['python', '-c', 'pass'])
        assert r.success

class TestDockerProperties:

    def test_runtime(self, docker_provider):
        assert docker_provider.runtime == IsolationRuntime.RUNC

    def test_kernel_isolated_runc(self, docker_provider):
        assert docker_provider.kernel_isolated is False

    def test_kernel_isolated_gvisor(self, docker_provider):
        docker_provider._runtime = IsolationRuntime.GVISOR
        assert docker_provider.kernel_isolated is True

    def test_kernel_isolated_kata(self, docker_provider):
        docker_provider._runtime = IsolationRuntime.KATA
        assert docker_provider.kernel_isolated is True

    def test_is_available(self, docker_provider):
        assert docker_provider.is_available() is True

    def test_not_available(self, docker_provider):
        docker_provider._available = False
        assert docker_provider.is_available() is False

class TestContainerCreationHardening:

    def _make_raw_provider(self):
        with patch('agent_sandbox.docker_provider.provider.DockerSandboxProvider.__init__', return_value=None):
            p = DockerSandboxProvider.__new__(DockerSandboxProvider)
            p._image = 'python:3.11-slim'
            p._runtime = IsolationRuntime.RUNC
            mock_client = _make_mock_docker_client()
            mock_client.containers.run.return_value = _make_mock_container()
            p._client = mock_client
            return (p, mock_client)

    def test_hardening_flags(self):
        p, client = self._make_raw_provider()
        p._create_container('a1', 's1', SandboxConfig())
        kw = client.containers.run.call_args[1]
        assert kw['security_opt'] == ['no-new-privileges', 'seccomp=default', 'apparmor=docker-default']
        assert kw['cap_drop'] == ['ALL']
        assert kw['read_only'] is True
        assert kw['user'] == '65534:65534'
        assert kw['working_dir'] == '/workspace'
        assert kw['pids_limit'] == 128
        assert kw['network_disabled'] is True
        assert kw['mem_limit'] == '512m'
        assert kw['detach'] is True
        assert kw['command'] == ['sleep', 'infinity']

    def test_tmpfs_mounts_readonly(self):
        p, client = self._make_raw_provider()
        p._create_container('a1', 's1', SandboxConfig(read_only_fs=True))
        kw = client.containers.run.call_args[1]
        assert '/workspace' in kw['tmpfs']
        assert '/tmp' in kw['tmpfs']

    def test_tmpfs_no_tmp_when_writable(self):
        p, client = self._make_raw_provider()
        p._create_container('a1', 's1', SandboxConfig(read_only_fs=False))
        kw = client.containers.run.call_args[1]
        assert '/workspace' in kw['tmpfs']
        assert '/tmp' not in kw['tmpfs']

    @patch('os.path.realpath', side_effect=lambda p: p)
    @patch('agent_sandbox._hardening.platform')
    def test_volume_mounts(self, mock_platform, _mock_realpath):
        mock_platform.system.return_value = 'Linux'
        p, client = self._make_raw_provider()
        cfg = SandboxConfig(input_dir='/data/in', output_dir='/data/out')
        p._create_container('a1', 's1', cfg)
        kw = client.containers.run.call_args[1]
        assert '/data/in' in kw['volumes']
        assert kw['volumes']['/data/in']['mode'] == 'ro'
        assert kw['volumes']['/data/out']['mode'] == 'rw'

    @patch('os.path.realpath', side_effect=lambda p: p)
    @patch('agent_sandbox._hardening.platform')
    def test_protected_input_dir_raises(self, mock_platform, _mock_realpath):
        mock_platform.system.return_value = 'Linux'
        p, _ = self._make_raw_provider()
        with pytest.raises(ValueError, match='protected system directory'):
            p._create_container('a1', 's1', SandboxConfig(input_dir='/etc'))

    def test_runtime_gvisor(self):
        p, client = self._make_raw_provider()
        p._runtime = IsolationRuntime.GVISOR
        p._create_container('a1', 's1', SandboxConfig())
        kw = client.containers.run.call_args[1]
        assert kw['runtime'] == 'runsc'

    def test_config_runtime_overrides(self):
        p, client = self._make_raw_provider()
        p._create_container('a1', 's1', SandboxConfig(runtime='kata-runtime'))
        kw = client.containers.run.call_args[1]
        assert kw['runtime'] == 'kata-runtime'

    def test_network_enabled(self):
        p, client = self._make_raw_provider()
        p._create_container('a1', 's1', SandboxConfig(network_enabled=True))
        kw = client.containers.run.call_args[1]
        assert kw['network_disabled'] is False

    def test_container_name_format(self):
        p, client = self._make_raw_provider()
        p._create_container('research-agent', 'abc12345', SandboxConfig())
        kw = client.containers.run.call_args[1]
        assert kw['name'] == 'agent-sandbox-research-agent-abc12345'

    def test_labels(self):
        p, client = self._make_raw_provider()
        p._create_container('a1', 's1', SandboxConfig())
        kw = client.containers.run.call_args[1]
        assert kw['labels']['agent-sandbox.managed'] == 'true'
        assert kw['labels']['agent-sandbox.agent-id'] == 'a1'

    def test_nano_cpus_calculation(self):
        p, client = self._make_raw_provider()
        p._create_container('a1', 's1', SandboxConfig(cpu_limit=2.5))
        kw = client.containers.run.call_args[1]
        assert kw['nano_cpus'] == 2500000000

class TestMinimalPathSandboxImage:
    """Smoke tests for the hardened minimal-PATH sandbox image.

    The image lives at ``agent-sandbox/docker/Dockerfile.sandbox`` and pins
    PATH to a single explicit directory containing only the binaries that
    sandboxed code is allowed to invoke. These tests verify the policy as
    written in the Dockerfile — they do not require a Docker daemon.
    """

    @staticmethod
    def _dockerfile_path():
        import pathlib
        return pathlib.Path(__file__).resolve().parent.parent / 'docker' / 'Dockerfile.sandbox'

    @staticmethod
    def _read():
        return TestMinimalPathSandboxImage._dockerfile_path().read_text(encoding='utf-8')

    def test_dockerfile_exists(self):
        path = self._dockerfile_path()
        assert path.is_file(), f'expected hardened sandbox image at {path}'

    def test_path_is_explicit_and_minimal(self):
        import re
        content = self._read()
        path_lines = [line for line in content.splitlines() if re.match('^ENV\\s+PATH=', line)]
        assert path_lines, 'Dockerfile must set PATH via `ENV PATH=`'
        path_value = path_lines[-1].split('=', 1)[1].strip().strip('"\'')
        for forbidden in ('$PATH', '${PATH}', ':/sbin', ':/usr/sbin'):
            assert forbidden not in path_value, f'PATH must not include {forbidden!r}: {path_value!r}'
        assert '/usr/local/sandbox-bin' in path_value, f'PATH must include the pinned sandbox-bin directory: {path_value!r}'

    def test_dangerous_binaries_are_addressed(self):
        import re
        content = self._read()
        for bin_name in ('curl', 'wget', 'ssh', 'az', 'kubectl', 'terraform', 'git', 'apt'):
            assert re.search(f'\\b{re.escape(bin_name)}\\b', content), f'Dockerfile must address {bin_name!r} explicitly'

    def test_runs_as_nobody(self):
        import re
        content = self._read()
        assert re.search('^USER\\s+65534:65534\\s*$', content, flags=re.MULTILINE), 'Dockerfile must drop privileges to UID 65534 (nobody)'

    def test_allowed_binaries_include_python_and_minimal_utilities(self):
        import re
        content = self._read()
        match = re.search('ARG\\s+ALLOWED_BIN_NAMES\\s*=\\s*"([^"]+)"', content)
        assert match, 'Dockerfile must declare an ALLOWED_BIN_NAMES build-arg so the permitted set can be extended without editing image internals'
        allowed = set(match.group(1).split())
        assert {'python3', 'cat', 'echo', 'sleep'} <= allowed, f'ALLOWED_BIN_NAMES must include python3/cat/echo/sleep: {allowed!r}'
        forbidden_in_allowlist = {'curl', 'wget', 'ssh', 'az', 'aws', 'gcloud', 'kubectl', 'terraform', 'git'}
        leaked = allowed & forbidden_in_allowlist
        assert not leaked, f'these binaries must never appear in the default ALLOWED_BIN_NAMES: {leaked!r}'

class TestRuntimeDetection:

    def test_detect_kata(self, docker_provider):
        docker_provider._client.info.return_value = {'Runtimes': {'runc': {}, 'kata-runtime': {}}}
        assert docker_provider._detect_runtime() == IsolationRuntime.KATA

    def test_detect_gvisor(self, docker_provider):
        docker_provider._client.info.return_value = {'Runtimes': {'runc': {}, 'runsc': {}}}
        assert docker_provider._detect_runtime() == IsolationRuntime.GVISOR

    def test_detect_fallback_runc(self, docker_provider):
        docker_provider._client.info.return_value = {'Runtimes': {'runc': {}}}
        assert docker_provider._detect_runtime() == IsolationRuntime.RUNC

    def test_detect_no_client(self, docker_provider):
        docker_provider._client = None
        assert docker_provider._detect_runtime() == IsolationRuntime.RUNC

    def test_detect_exception(self, docker_provider):
        docker_provider._client.info.side_effect = Exception('oops')
        assert docker_provider._detect_runtime() == IsolationRuntime.RUNC

    def test_detect_prefers_kata_over_gvisor(self, docker_provider):
        docker_provider._client.info.return_value = {'Runtimes': {'runc': {}, 'runsc': {}, 'kata-runtime': {}}}
        assert docker_provider._detect_runtime() == IsolationRuntime.KATA

    def test_validate_installed(self, docker_provider):
        docker_provider._client.info.return_value = {'Runtimes': {'runc': {}, 'runsc': {}}}
        docker_provider._validate_runtime(IsolationRuntime.GVISOR)

    def test_validate_not_installed(self, docker_provider):
        docker_provider._client.info.return_value = {'Runtimes': {'runc': {}}}
        with pytest.raises(RuntimeError, match='not installed'):
            docker_provider._validate_runtime(IsolationRuntime.GVISOR)

    def test_validate_no_client(self, docker_provider):
        docker_provider._client = None
        with pytest.raises(RuntimeError, match='not available'):
            docker_provider._validate_runtime(IsolationRuntime.GVISOR)

class TestSandboxStateManager:

    @pytest.fixture
    def provider_with_session(self, docker_provider):
        h = docker_provider.create_session('a1')
        return (docker_provider, h)

    def test_save_checkpoint(self, provider_with_session):
        provider, h = provider_with_session
        cp = provider.save_state('a1', h.session_id, 'cp1')
        assert cp.agent_id == 'a1'
        assert cp.name == 'cp1'
        assert cp.image_tag == 'agent-sandbox-a1:cp1'
        c = provider._containers[h.agent_id, h.session_id]
        c.commit.assert_called_once()
        kw = c.commit.call_args[1]
        assert kw['repository'] == 'agent-sandbox-a1'
        assert kw['tag'] == 'cp1'

    def test_save_no_container_raises(self, docker_provider):
        with pytest.raises(RuntimeError, match='No active container'):
            docker_provider.save_state('a1', 'nonexistent', 'cp1')

    def test_list_checkpoints(self, docker_provider):
        mock_img = MagicMock()
        mock_img.tags = ['agent-sandbox-a1:cp1', 'agent-sandbox-a1:cp2']
        mock_img.labels = {'agent-sandbox.created-at': '2026-04-20T00:00:00+00:00'}
        docker_provider._client.images.list.return_value = [mock_img]
        cps = docker_provider.list_checkpoints('a1')
        assert len(cps) == 2
        assert cps[0].name == 'cp1'
        assert cps[1].name == 'cp2'

    def test_list_checkpoints_empty(self, docker_provider):
        docker_provider._client.images.list.return_value = []
        assert docker_provider.list_checkpoints('a1') == []

    def test_list_checkpoints_exception(self, docker_provider):
        docker_provider._client.images.list.side_effect = Exception('err')
        assert docker_provider.list_checkpoints('a1') == []

    def test_delete_checkpoint(self, docker_provider):
        docker_provider.delete_checkpoint('a1', 'cp1')
        docker_provider._client.images.remove.assert_called_once_with(image='agent-sandbox-a1:cp1', force=True)

    def test_delete_checkpoint_error(self, docker_provider):
        docker_provider._client.images.remove.side_effect = Exception('not found')
        with pytest.raises(RuntimeError, match='Failed to delete'):
            docker_provider.delete_checkpoint('a1', 'cp1')

    def test_restore_checkpoint(self, provider_with_session):
        provider, h = provider_with_session
        provider._client.images.get.return_value = MagicMock()
        provider.restore_state('a1', h.session_id, 'cp1')
        assert ('a1', h.session_id) in provider._containers

    def test_restore_nonexistent_raises(self, provider_with_session):
        provider, h = provider_with_session
        provider._client.images.get.side_effect = Exception('not found')
        with pytest.raises(RuntimeError, match='not found'):
            provider.restore_state('a1', h.session_id, 'missing')

    def test_restore_does_not_mutate_provider_image(self, provider_with_session):
        """Regression: restore previously swapped self._image to the
        checkpoint tag for the duration of _create_container, restoring
        in finally. Two concurrent restores could interleave and one
        would create a container from the OTHER restore's image. The
        fix removes the global mutation entirely; image is passed
        explicitly to _create_container.
        """
        provider, h = provider_with_session
        provider._client.images.get.return_value = MagicMock()
        original_image = provider._image
        provider.restore_state('a1', h.session_id, 'cp1')
        assert provider._image == original_image

    def test_restore_passes_checkpoint_image_to_create_container(self, provider_with_session):
        """The checkpoint image tag must be passed to _create_container
        as an explicit ``image=`` argument so concurrent restores
        cannot race on a shared mutable attribute.
        """
        provider, h = provider_with_session
        provider._client.images.get.return_value = MagicMock()
        provider.restore_state('a1', h.session_id, 'cp1')
        last_call = provider._create_container.call_args
        assert last_call.kwargs.get('image') == 'agent-sandbox-a1:cp1'

    # Repository name grammar from the distribution reference spec: lowercase
    # path components joined by "/", each made of alphanumerics joined by
    # ".", "_", "__" or runs of "-".
    _REPO_RE = re.compile(r'^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$')

    @pytest.mark.parametrize('agent_id', ['Agent-1', 'agent-', 'agent_', 'a..b', 'a.-b', 'A'])
    def test_checkpoint_repository_is_valid_for_any_agent_id(self, docker_provider, agent_id):
        """agent_id accepts uppercase letters and leading, trailing or repeated
        separators, which an image repository cannot hold, so the checkpoint
        repository used to be agent-sandbox-<agent_id> and docker commit
        rejected it."""
        h = docker_provider.create_session(agent_id)
        cp = docker_provider.save_state(agent_id, h.session_id, 'cp1')
        repo = docker_provider._containers[agent_id, h.session_id].commit.call_args[1]['repository']
        assert self._REPO_RE.match(repo), repo
        assert len(repo) <= 255
        assert cp.image_tag == f'{repo}:cp1'

        docker_provider._client.images.get.return_value = MagicMock()
        docker_provider.restore_state(agent_id, h.session_id, 'cp1')
        assert docker_provider._create_container.call_args.kwargs.get('image') == f'{repo}:cp1'

        docker_provider.list_checkpoints(agent_id)
        assert docker_provider._client.images.list.call_args.kwargs == {'name': repo}
        docker_provider.delete_checkpoint(agent_id, 'cp1')
        docker_provider._client.images.remove.assert_called_with(image=f'{repo}:cp1', force=True)

    def test_checkpoint_repositories_differ_for_ids_differing_in_case(self, docker_provider):
        repos = set()
        for agent_id in ('agent', 'Agent', 'AGENT'):
            h = docker_provider.create_session(agent_id)
            docker_provider.save_state(agent_id, h.session_id, 'cp1')
            repos.add(docker_provider._containers[agent_id, h.session_id].commit.call_args[1]['repository'])
        assert 'agent-sandbox-agent' in repos
        assert len(repos) == 3

    def test_checkpoint_repository_for_long_agent_id(self, docker_provider):
        # 55 escaped characters is the most a 128-character id can carry
        # within Docker's 255-character repository limit.
        agent_id = 'A' * 55 + 'a' * 73
        h = docker_provider.create_session(agent_id)
        docker_provider.save_state(agent_id, h.session_id, 'cp1')
        repo = docker_provider._containers[agent_id, h.session_id].commit.call_args[1]['repository']
        assert self._REPO_RE.match(repo), repo
        assert len(repo) <= 255

    def test_checkpoint_repository_too_long_raises_before_commit(self, docker_provider):
        agent_id = 'A' * 128
        h = docker_provider.create_session(agent_id)
        with pytest.raises(ValueError, match="limit of 255"):
            docker_provider.save_state(agent_id, h.session_id, 'cp1')
        docker_provider._containers[agent_id, h.session_id].commit.assert_not_called()

    @staticmethod
    def _decode_repo(repo):
        """Read the agent id back from a checkpoint repository name."""
        if not repo.startswith('agent-sandbox/id'):
            return repo[len('agent-sandbox-'):]
        encoded = repo[len('agent-sandbox/id'):]
        chars, i = [], 0
        while i < len(encoded):
            if encoded[i] == '_':
                chars.append(chr(int(encoded[i + 1:i + 3], 16)))
                i += 3
            else:
                chars.append(encoded[i])
                i += 1
        return ''.join(chars)

    def test_checkpoint_repository_encoding_is_reversible(self):
        from agent_sandbox.docker_provider.state import SandboxStateManager

        rng = random.Random(4370)
        alphabet = string.ascii_letters + string.digits + '_.-'
        ids = {'agent', 'Agent', 'AGENT', 'a-b', 'a_b', 'a.b', 'a--b', 'a-.b', 'a._b', 'agent-', 'id', 'Id', '_5f', 'a_41'}
        for _ in range(5000):
            length = rng.randint(1, 40)
            ids.add(rng.choice(string.ascii_letters + string.digits) + ''.join(rng.choice(alphabet) for _ in range(length - 1)))
        repos = {}
        for agent_id in ids:
            repo = SandboxStateManager._repo_name(agent_id)
            assert self._REPO_RE.match(repo), (agent_id, repo)
            assert self._decode_repo(repo) == agent_id, (agent_id, repo)
            assert repo not in repos, (agent_id, repos.get(repo), repo)
            repos[repo] = agent_id

class TestMultiSessionIsolation:

    def test_separate_containers(self, docker_provider):
        h1 = docker_provider.create_session('a1')
        h2 = docker_provider.create_session('a2')
        assert h1.session_id != h2.session_id
        c1 = docker_provider._containers['a1', h1.session_id]
        c2 = docker_provider._containers['a2', h2.session_id]
        assert c1 is not c2

    def test_destroy_one_preserves_other(self, docker_provider):
        h1 = docker_provider.create_session('a1')
        h2 = docker_provider.create_session('a2')
        docker_provider.destroy_session('a1', h1.session_id)
        assert ('a1', h1.session_id) not in docker_provider._containers
        assert ('a2', h2.session_id) in docker_provider._containers

    def test_same_agent_multiple_sessions(self, docker_provider):
        h1 = docker_provider.create_session('a1')
        h2 = docker_provider.create_session('a1')
        assert h1.session_id != h2.session_id
        assert ('a1', h1.session_id) in docker_provider._containers
        assert ('a1', h2.session_id) in docker_provider._containers

class TestDockerProviderAsync:

    def test_create_session_async(self, docker_provider):
        h = asyncio.run(docker_provider.create_session_async('a1'))
        assert h.agent_id == 'a1'
        assert h.status == SessionStatus.READY

    def test_execute_code_async(self, docker_provider):
        h = asyncio.run(docker_provider.create_session_async('a1'))
        eh = asyncio.run(docker_provider.execute_code_async('a1', h.session_id, 'pass'))
        assert eh.status == ExecutionStatus.COMPLETED

    def test_destroy_session_async(self, docker_provider):
        h = asyncio.run(docker_provider.create_session_async('a1'))
        asyncio.run(docker_provider.destroy_session_async('a1', h.session_id))
        assert ('a1', h.session_id) not in docker_provider._containers

    def test_cancel_execution_async(self, docker_provider):
        r = asyncio.run(docker_provider.cancel_execution_async('a1', 's', 'e'))
        assert r is False

class TestEdgeCases:

    def test_exec_run_exception(self, docker_provider):
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        c.exec_run.side_effect = Exception('OOM killed')
        eh = docker_provider.execute_code('a1', h.session_id, 'pass')
        assert eh.status == ExecutionStatus.FAILED
        assert 'OOM killed' in eh.result.stderr

    def test_empty_code(self, docker_provider):
        h = docker_provider.create_session('a1')
        eh = docker_provider.execute_code('a1', h.session_id, '')
        assert eh.status == ExecutionStatus.COMPLETED

    def test_destroy_twice(self, docker_provider):
        h = docker_provider.create_session('a1')
        docker_provider.destroy_session('a1', h.session_id)
        docker_provider.destroy_session('a1', h.session_id)

    def test_different_configs(self, docker_provider):
        cfg1 = SandboxConfig(memory_mb=256)
        cfg2 = SandboxConfig(memory_mb=1024, cpu_limit=4.0)
        docker_provider.create_session('a1', config=cfg1)
        docker_provider.create_session('a2', config=cfg2)
        calls = docker_provider._create_container.call_args_list
        assert calls[0][0][2].memory_mb == 256
        assert calls[1][0][2].memory_mb == 1024

    def test_duration_measured(self, docker_provider):
        h = docker_provider.create_session('a1')
        eh = docker_provider.execute_code('a1', h.session_id, 'pass')
        assert eh.result.duration_seconds >= 0

    def test_full_lifecycle(self, docker_provider):
        """End-to-end: create → execute → checkpoint → destroy."""
        h = docker_provider.create_session('a1')
        eh = docker_provider.execute_code('a1', h.session_id, "print('step1')")
        assert eh.result.success
        cp = docker_provider.save_state('a1', h.session_id, 'step1')
        assert cp.name == 'step1'
        docker_provider.destroy_session('a1', h.session_id)
        assert ('a1', h.session_id) not in docker_provider._containers

    def test_package_import(self):
        """Verify top-level package exports work."""
        from agent_sandbox import DockerSandboxProvider, SandboxProvider
        assert SandboxProvider is not None
        assert DockerSandboxProvider is not None

class TestContainerEnvVarsAndHosts:
    """Verify env_vars are passed to containers.run() and extra_hosts is set."""

    def _make_raw_provider(self):
        with patch('agent_sandbox.docker_provider.provider.DockerSandboxProvider.__init__', return_value=None):
            p = DockerSandboxProvider.__new__(DockerSandboxProvider)
            p._image = 'python:3.11-slim'
            p._runtime = IsolationRuntime.RUNC
            mock_client = _make_mock_docker_client()
            mock_client.containers.run.return_value = _make_mock_container()
            p._client = mock_client
            return (p, mock_client)

    def test_env_vars_passed_to_container(self):
        p, client = self._make_raw_provider()
        cfg = SandboxConfig(env_vars={'HTTP_PROXY': 'http://host:9101', 'FOO': 'bar'})
        p._create_container('a1', 's1', cfg)
        kw = client.containers.run.call_args[1]
        assert kw['environment'] == {'HTTP_PROXY': 'http://host:9101', 'FOO': 'bar'}

    def test_empty_env_vars_not_passed(self):
        p, client = self._make_raw_provider()
        p._create_container('a1', 's1', SandboxConfig())
        kw = client.containers.run.call_args[1]
        assert 'environment' not in kw

    def test_extra_hosts_always_set(self):
        p, client = self._make_raw_provider()
        p._create_container('a1', 's1', SandboxConfig())
        kw = client.containers.run.call_args[1]
        assert kw['extra_hosts'] == {'host.docker.internal': 'host-gateway'}

    def test_env_vars_are_defensive_copy(self):
        """Mutating config.env_vars after creation must not affect container."""
        p, client = self._make_raw_provider()
        env = {'KEY': 'val'}
        cfg = SandboxConfig(env_vars=env)
        p._create_container('a1', 's1', cfg)
        kw = client.containers.run.call_args[1]
        env['INJECTED'] = 'bad'
        assert 'INJECTED' not in kw['environment']

class TestRestorePreservesEvaluator:
    """restore_state must reattach the native runtime session."""

    def test_evaluator_preserved_across_restore(self, docker_provider):
        h = docker_provider.create_session('a1')
        fake_evaluator = MagicMock()
        docker_provider._evaluators['a1', h.session_id] = fake_evaluator
        docker_provider._client.images.get.return_value = MagicMock()
        docker_provider.restore_state('a1', h.session_id, 'cp1')
        assert ('a1', h.session_id) in docker_provider._evaluators
        assert docker_provider._evaluators['a1', h.session_id] is fake_evaluator

    def test_no_evaluator_stays_none_after_restore(self, docker_provider):
        h = docker_provider.create_session('a1')
        assert ('a1', h.session_id) not in docker_provider._evaluators
        docker_provider._client.images.get.return_value = MagicMock()
        docker_provider.restore_state('a1', h.session_id, 'cp1')
        assert ('a1', h.session_id) not in docker_provider._evaluators

class TestGetExecutionStatus:
    """ABC default and DockerSandboxProvider behavior."""

    def test_abc_default_returns_completed(self):

        class Minimal(SandboxProvider):

            def create_session(self, agent_id, *, runtime=None, config=None):
                return SessionHandle(agent_id=agent_id, session_id='x')

            def execute_code(self, agent_id, session_id, code, *, context=None):
                return ExecutionHandle(execution_id='x', agent_id=agent_id, session_id=session_id)

            def destroy_session(self, agent_id, session_id):
                pass

            def is_available(self):
                return True
        p = Minimal()
        eh = p.get_execution_status('a1', 's1', 'e1')
        assert eh.execution_id == 'e1'
        assert eh.status == ExecutionStatus.COMPLETED

    def test_docker_provider_inherits_default(self, docker_provider):
        eh = docker_provider.get_execution_status('a1', 's1', 'e1')
        assert eh.execution_id == 'e1'
        assert eh.status == ExecutionStatus.COMPLETED

class TestOutputTruncation:
    """Both stdout and stderr are capped to output_max_bytes."""

    def test_stderr_truncated(self, docker_provider):
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        c.exec_run.return_value = MagicMock(exit_code=1, output=(b'', b'e' * 20000))
        cfg = SandboxConfig(output_max_bytes=10000)
        r = docker_provider.run('a1', ['bad'], session_id=h.session_id, config=cfg)
        assert len(r.stderr) == 10000

    def test_both_truncated(self, docker_provider):
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        c.exec_run.return_value = MagicMock(exit_code=0, output=(b'o' * 20000, b'e' * 20000))
        cfg = SandboxConfig(output_max_bytes=10000)
        r = docker_provider.run('a1', ['cmd'], session_id=h.session_id, config=cfg)
        assert len(r.stdout) == 10000
        assert len(r.stderr) == 10000

    def test_default_cap_allows_normal_output(self, docker_provider):
        """Default output_max_bytes (1 MiB) doesn't truncate normal output."""
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        c.exec_run.return_value = MagicMock(exit_code=0, output=(b'x' * 500, b'y' * 300))
        r = docker_provider.run('a1', ['echo'], session_id=h.session_id)
        assert len(r.stdout) == 500
        assert len(r.stderr) == 300

class TestStreamCappedConsumer:
    """Unit tests for _consume_stream_capped and _cap_output_bytes."""

    def test_stream_under_cap(self):
        from agent_sandbox.docker_provider.provider import _consume_stream_capped
        stream = iter([(b'hello', b'world'), (b' more', None)])
        stdout, stderr, truncated = _consume_stream_capped(stream, 1024)
        assert stdout == b'hello more'
        assert stderr == b'world'
        assert not truncated

    def test_stream_over_cap(self):
        from agent_sandbox.docker_provider.provider import (
            _OUTPUT_TRUNCATED_MARKER,
            _consume_stream_capped,
        )
        stream = iter([(b'a' * 100, b'b' * 100), (b'a' * 100, b'b' * 100)])
        stdout, stderr, truncated = _consume_stream_capped(stream, 50)
        marker = _OUTPUT_TRUNCATED_MARKER.encode()
        assert stdout == b'a' * 50 + marker
        assert stderr == b'b' * 50 + marker
        assert truncated

    def test_stream_empty(self):
        from agent_sandbox.docker_provider.provider import _consume_stream_capped
        stream = iter([])
        stdout, stderr, truncated = _consume_stream_capped(stream, 1024)
        assert stdout is None
        assert stderr is None
        assert not truncated

    def test_cap_output_bytes_under_limit(self):
        from agent_sandbox.docker_provider.provider import _cap_output_bytes
        stdout, stderr, truncated = _cap_output_bytes((b'hello', b'world'), 1024)
        assert stdout == b'hello'
        assert stderr == b'world'
        assert not truncated

    def test_cap_output_bytes_over_limit(self):
        from agent_sandbox.docker_provider.provider import (
            _OUTPUT_TRUNCATED_MARKER,
            _cap_output_bytes,
        )
        stdout, stderr, truncated = _cap_output_bytes((b'x' * 2000, b'y' * 2000), 1000)
        marker = _OUTPUT_TRUNCATED_MARKER.encode()
        assert stdout == b'x' * 1000 + marker
        assert stderr == b'y' * 1000 + marker
        assert truncated

    def test_cap_output_bytes_none_input(self):
        from agent_sandbox.docker_provider.provider import _cap_output_bytes
        stdout, stderr, truncated = _cap_output_bytes(None, 1024)
        assert stdout is None
        assert stderr is None
        assert not truncated

class TestSessionLifecyclePattern:
    """Test patterns from the design doc's session lifecycle section."""

    def test_create_execute_checkpoint_restore_destroy(self, docker_provider):
        """Full lifecycle: create → execute → save → restore → execute → destroy."""
        h = docker_provider.create_session('a1')
        eh1 = docker_provider.execute_code('a1', h.session_id, 'pass')
        assert eh1.result.success
        cp = docker_provider.save_state('a1', h.session_id, 'mid')
        assert cp.name == 'mid'
        docker_provider._client.images.get.return_value = MagicMock()
        docker_provider.restore_state('a1', h.session_id, 'mid')
        assert ('a1', h.session_id) in docker_provider._containers
        eh2 = docker_provider.execute_code('a1', h.session_id, 'pass')
        assert eh2.result.success
        docker_provider.destroy_session('a1', h.session_id)
        assert ('a1', h.session_id) not in docker_provider._containers

    def test_execute_after_destroy_raises(self, docker_provider):
        h = docker_provider.create_session('a1')
        docker_provider.destroy_session('a1', h.session_id)
        with pytest.raises(RuntimeError, match='No active session'):
            docker_provider.execute_code('a1', h.session_id, 'pass')

    def test_save_state_after_destroy_raises(self, docker_provider):
        h = docker_provider.create_session('a1')
        docker_provider.destroy_session('a1', h.session_id)
        with pytest.raises(RuntimeError, match='No active container'):
            docker_provider.save_state('a1', h.session_id, 'cp1')

    def test_concurrent_agents_isolated(self, docker_provider):
        """Two agents with different configs don't interfere."""
        h1 = docker_provider.create_session('agent-a', config=SandboxConfig(memory_mb=256))
        h2 = docker_provider.create_session('agent-b', config=SandboxConfig(memory_mb=1024))
        eh1 = docker_provider.execute_code('agent-a', h1.session_id, 'a')
        eh2 = docker_provider.execute_code('agent-b', h2.session_id, 'b')
        assert eh1.result.success
        assert eh2.result.success
        docker_provider.destroy_session('agent-a', h1.session_id)
        assert docker_provider.get_session_status('agent-a', h1.session_id) == SessionStatus.DESTROYED
        assert docker_provider.get_session_status('agent-b', h2.session_id) == SessionStatus.READY

class TestWindowsPathProtection:

    @patch('agent_sandbox._hardening.platform')
    @patch('agent_sandbox._hardening.os.path.realpath', side_effect=ntpath.realpath if hasattr(ntpath, 'realpath') else lambda p: p)
    @patch('agent_sandbox._hardening.os.path.normpath', side_effect=ntpath.normpath)
    def test_drive_root_blocked(self, mock_normpath, mock_realpath, mock_platform):
        mock_platform.system.return_value = 'Windows'
        assert _is_protected_path('C:\\') is True

    @patch('agent_sandbox._hardening.platform')
    @patch('agent_sandbox._hardening.os.path.realpath', side_effect=ntpath.realpath if hasattr(ntpath, 'realpath') else lambda p: p)
    @patch('agent_sandbox._hardening.os.path.normpath', side_effect=ntpath.normpath)
    def test_drive_letter_only_blocked(self, mock_normpath, mock_realpath, mock_platform):
        mock_platform.system.return_value = 'Windows'
        assert _is_protected_path('D:') is True

    @patch('agent_sandbox._hardening.platform')
    @patch('agent_sandbox._hardening.os.path.realpath', side_effect=ntpath.realpath if hasattr(ntpath, 'realpath') else lambda p: p)
    @patch('agent_sandbox._hardening.os.path.normpath', side_effect=ntpath.normpath)
    def test_windows_safe_path(self, mock_normpath, mock_realpath, mock_platform):
        mock_platform.system.return_value = 'Windows'
        assert _is_protected_path('C:\\Users\\agent\\data') is False

class TestEnvVarSanitization:
    """Verify _sanitize_env_vars blocks dangerous environment variables."""

    def test_blocks_ld_preload(self):
        env = {'LD_PRELOAD': '/evil.so', 'APP_KEY': 'val'}
        result = _sanitize_env_vars(env)
        assert 'LD_PRELOAD' not in result
        assert result['APP_KEY'] == 'val'

    def test_blocks_ld_library_path(self):
        env = {'LD_LIBRARY_PATH': '/evil', 'SAFE': '1'}
        result = _sanitize_env_vars(env)
        assert 'LD_LIBRARY_PATH' not in result
        assert result['SAFE'] == '1'

    def test_blocks_pythonstartup(self):
        env = {'PYTHONSTARTUP': '/evil.py'}
        result = _sanitize_env_vars(env)
        assert len(result) == 0

    def test_blocks_pythonpath(self):
        env = {'PYTHONPATH': '/evil'}
        result = _sanitize_env_vars(env)
        assert len(result) == 0

    def test_blocks_all_ld_variants(self):
        env = {'LD_AUDIT': '/x', 'LD_DEBUG': 'all', 'LD_PROFILE': 'x', 'LD_SHOW_AUXV': '1', 'LD_DYNAMIC_WEAK': '1'}
        result = _sanitize_env_vars(env)
        assert len(result) == 0

    def test_case_insensitive_blocking(self):
        env = {'ld_preload': '/evil.so'}
        result = _sanitize_env_vars(env)
        assert 'ld_preload' not in result

    def test_safe_vars_pass_through(self):
        env = {'HTTP_PROXY': 'http://proxy:8080', 'APP_MODE': 'prod'}
        result = _sanitize_env_vars(env)
        assert result == env

    def test_empty_env(self):
        assert _sanitize_env_vars({}) == {}

    def test_blocked_vars_constant_complete(self):
        """Ensure all known dangerous vars are in the blocklist."""
        expected = {'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'LD_DEBUG', 'LD_PROFILE', 'LD_SHOW_AUXV', 'LD_DYNAMIC_WEAK', 'BASH_ENV', 'ENV', 'PYTHONSTARTUP', 'PYTHONPATH', 'PYTHONHOME', 'NODE_OPTIONS', 'RUBYOPT', 'PERL5LIB', 'PERL5OPT', 'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS'}
        assert _BLOCKED_ENV_VARS == expected

    def test_sanitized_env_in_container(self):
        """Verify _create_container applies sanitization."""
        with patch('agent_sandbox.docker_provider.provider.DockerSandboxProvider.__init__', return_value=None):
            p = DockerSandboxProvider.__new__(DockerSandboxProvider)
            p._image = 'python:3.11-slim'
            p._runtime = IsolationRuntime.RUNC
            mock_client = _make_mock_docker_client()
            mock_client.containers.run.return_value = _make_mock_container()
            p._client = mock_client
        cfg = SandboxConfig(env_vars={'LD_PRELOAD': '/evil.so', 'APP_KEY': 'safe'})
        p._create_container('a1', 's1', cfg)
        kw = mock_client.containers.run.call_args[1]
        assert 'LD_PRELOAD' not in kw['environment']
        assert kw['environment']['APP_KEY'] == 'safe'

class TestSymlinkResolution:
    """_is_protected_path must resolve symlinks before checking."""

    @patch('agent_sandbox._hardening.platform')
    @patch('os.path.realpath')
    def test_symlink_to_etc_blocked(self, mock_realpath, mock_platform):
        mock_platform.system.return_value = 'Linux'
        mock_realpath.return_value = '/etc'
        assert _is_protected_path('/tmp/sneaky-link') is True

    @patch('agent_sandbox._hardening.platform')
    @patch('os.path.realpath')
    def test_symlink_to_proc_blocked(self, mock_realpath, mock_platform):
        mock_platform.system.return_value = 'Linux'
        mock_realpath.return_value = '/proc'
        assert _is_protected_path('/tmp/proc-link') is True

    @patch('agent_sandbox._hardening.platform')
    @patch('os.path.realpath')
    def test_symlink_to_safe_path_allowed(self, mock_realpath, mock_platform):
        mock_platform.system.return_value = 'Linux'
        mock_realpath.return_value = '/home/agent/data'
        assert _is_protected_path('/tmp/safe-link') is False

    @patch('agent_sandbox._hardening.platform')
    @patch('os.path.realpath')
    def test_validate_mount_path_symlink_blocked(self, mock_realpath, mock_platform):
        mock_platform.system.return_value = 'Linux'
        mock_realpath.return_value = '/usr'
        with pytest.raises(ValueError, match='protected system directory'):
            _validate_mount_path('/tmp/usr-link', 'input_dir')

class TestTimeoutWatchdog:
    """Verify timeout_seconds is enforced via a watchdog thread."""

    @staticmethod
    def _blocking_exec(api, release, exit_code=137):
        """Make the low-level exec block until *release* is set."""
        api.exec_create.return_value = {'Id': 'exec-abc'}

        def exec_start(exec_id, stream=False, demux=True):

            def _gen():
                release.wait(5)
                yield (b'partial', None)
            return _gen()
        api.exec_start.side_effect = exec_start
        api.exec_inspect.return_value = {'Pid': 4242, 'ExitCode': exit_code}

    @staticmethod
    def _is_exec_kill(call):
        argv = call.args[0] if call.args else call.kwargs.get('cmd')
        return list(argv[:3]) == ['python3', '-c', _KILL_MARKED_PROCESSES_SCRIPT]

    def test_timeout_kills_exec_process_not_container(self, docker_provider):
        """When an exec exceeds its timeout, only the offending exec
        process is killed — NOT the entire container. This preserves
        guest state from prior execute_code calls in the same session.
        """
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        api = docker_provider._client.api
        release = threading.Event()
        self._blocking_exec(api, release)

        def exec_run(argv, *args, **kwargs):
            release.set()
            return MagicMock(exit_code=0, output=b'')
        c.exec_run.side_effect = exec_run
        cfg = SandboxConfig(timeout_seconds=0.1, env_vars={'KEEP': '1'})
        r = docker_provider.run('a1', ['python', '-c', 'pass'], config=cfg, session_id=h.session_id)
        assert r.killed is True
        assert r.success is False
        assert r.exit_code == 137
        assert r.stdout == 'partial'
        assert not c.kill.called
        kill_calls = [call for call in c.exec_run.call_args_list if self._is_exec_kill(call)]
        assert len(kill_calls) == 1, c.exec_run.call_args_list
        # The kill targets the marker the exec was started with, not the
        # daemon-namespace Pid from exec_inspect.
        exec_env = api.exec_create.call_args.kwargs['environment']
        assert exec_env['KEEP'] == '1'
        marker = exec_env[_EXEC_MARKER_ENV]
        assert kill_calls[0].args[0][3] == f'{_EXEC_MARKER_ENV}={marker}'
        assert '4242' not in kill_calls[0].args[0]

    def test_exec_marker_is_unique_per_run(self, docker_provider):
        h = docker_provider.create_session('a1')
        api = docker_provider._client.api
        api.exec_create.return_value = {'Id': 'exec-abc'}
        api.exec_start.side_effect = lambda *a, **k: iter([(b'ok', None)])
        api.exec_inspect.return_value = {'ExitCode': 0}
        for _ in range(2):
            r = docker_provider.run('a1', ['python', '-c', 'pass'], config=SandboxConfig(timeout_seconds=5), session_id=h.session_id)
            assert r.success is True
        first, second = (call.kwargs['environment'][_EXEC_MARKER_ENV] for call in api.exec_create.call_args_list)
        assert first and second and first != second

    @pytest.mark.parametrize('kill_outcome', ['missing-binary', 'nothing-signalled', 'raises'])
    def test_timeout_never_reruns_command_when_exec_kill_fails(self, docker_provider, kill_outcome):
        """Regression: a failed in-container kill used to be mistaken for
        an unavailable exec API, and the command was started a second
        time through ``container.exec_run``. It must run once, and the
        container is killed so the timeout still holds.
        """
        import time as _time
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        api = docker_provider._client.api
        release = threading.Event()
        self._blocking_exec(api, release)
        command = ['python', '-c', 'side_effect()']
        started = []

        def exec_run(argv=None, *args, **kwargs):
            argv = argv if argv is not None else kwargs.get('cmd')
            if list(argv) == command:
                started.append(argv)
                release.wait(5)
                return MagicMock(exit_code=137, output=(None, None))
            if kill_outcome == 'raises':
                raise RuntimeError('exec API error')
            # exec_run reports a missing or failing command through the
            # exit code; it does not raise.
            return MagicMock(exit_code=127 if kill_outcome == 'missing-binary' else 3, output=b'')
        c.exec_run.side_effect = exec_run
        c.kill.side_effect = release.set
        start = _time.monotonic()
        r = docker_provider.run('a1', command, config=SandboxConfig(timeout_seconds=0.2), session_id=h.session_id)
        elapsed = _time.monotonic() - start
        assert started == [], 'timed-out command was executed again'
        assert api.exec_create.call_count == 1
        assert api.exec_start.call_count == 1
        c.kill.assert_called_once_with()
        assert r.killed is True
        assert r.success is False
        # One timeout, not two (the re-run used to wait a second one).
        assert elapsed < 2.0

    def test_timeout_kills_container_when_exec_survives_kill(self, docker_provider, monkeypatch):
        """The kill reports success but the stream stays open (e.g. a
        child that dropped the marker holds the pipe): fall back to
        killing the container.
        """
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        api = docker_provider._client.api
        release = threading.Event()
        self._blocking_exec(api, release)
        c.exec_run.return_value = MagicMock(exit_code=0, output=b'')
        c.kill.side_effect = release.set
        monkeypatch.setattr('agent_sandbox.docker_provider.provider._POST_KILL_JOIN_SECONDS', 0.2)
        r = docker_provider.run('a1', ['python', '-c', 'pass'], config=SandboxConfig(timeout_seconds=0.1), session_id=h.session_id)
        c.kill.assert_called_once_with()
        assert r.killed is True

    @staticmethod
    def _failing_stream(api, inspect_states):
        """The exec stream fails after start; exec_inspect reports
        *inspect_states* in turn (the last one repeats).
        """
        api.exec_create.return_value = {'Id': 'exec-abc'}
        api.exec_start.side_effect = RuntimeError('stream reset')
        states = list(inspect_states)

        def exec_inspect(exec_id):
            state = states.pop(0) if len(states) > 1 else states[0]
            return {'Running': state, 'ExitCode': None if state else 0}
        api.exec_inspect.side_effect = exec_inspect

    @pytest.mark.parametrize(
        ('inspect_states', 'kill_exit', 'expect_kill_script', 'expect_container_kill'),
        [
            pytest.param([False], None, False, False, id='docker-reports-stopped'),
            pytest.param([True, False], 0, True, False, id='killed-in-container'),
            pytest.param([True], 3, True, False, id='nothing-left-to-kill'),
            pytest.param([True], 127, True, True, id='kill-script-unavailable'),
            pytest.param([True], 0, True, True, id='still-running-after-kill'),
        ],
    )
    def test_stream_error_after_start_stops_exec_without_rerun(
        self, docker_provider, monkeypatch, inspect_states, kill_exit,
        expect_kill_script, expect_container_kill,
    ):
        """Docker may have started the command before the stream
        failed. The exec is stopped (in the container if possible, else
        by killing the container), the error is reported, and the
        command is never started again.
        """
        monkeypatch.setattr('agent_sandbox.docker_provider.provider._CLEANUP_BUDGET_SECONDS', 0.4)
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        api = docker_provider._client.api
        self._failing_stream(api, inspect_states)
        command = ['python', '-c', 'side_effect()']
        c.exec_run.return_value = MagicMock(exit_code=kill_exit, output=b'')
        r = docker_provider.run('a1', command, config=SandboxConfig(timeout_seconds=5), session_id=h.session_id)
        assert r.success is False
        assert r.exit_code == -1
        assert 'stream reset' in r.stderr
        assert r.killed is False
        assert api.exec_create.call_count == 1
        assert api.exec_start.call_count == 1
        runs = [call.args[0] if call.args else call.kwargs.get('cmd') for call in c.exec_run.call_args_list]
        assert command not in runs, 'failed command was executed again'
        kill_calls = [call for call in c.exec_run.call_args_list if self._is_exec_kill(call)]
        assert len(kill_calls) == (1 if expect_kill_script else 0)
        if expect_kill_script:
            marker = api.exec_create.call_args.kwargs['environment'][_EXEC_MARKER_ENV]
            assert kill_calls[0].args[0][3] == f'{_EXEC_MARKER_ENV}={marker}'
        assert c.kill.called is expect_container_kill

    def test_timeout_cleanup_is_bounded_when_docker_hangs(self, docker_provider, monkeypatch):
        """After a timeout, a Docker daemon that stops answering must
        not hold run() past timeout_seconds plus the cleanup budget:
        the kill script, the container kill and exec_inspect all hang
        here.
        """
        import time as _time
        monkeypatch.setattr('agent_sandbox.docker_provider.provider._CLEANUP_BUDGET_SECONDS', 0.6)
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        api = docker_provider._client.api
        hang = threading.Event()
        try:
            self._blocking_exec(api, hang)
            api.exec_inspect.side_effect = lambda exec_id: hang.wait(30)
            c.exec_run.side_effect = lambda *a, **k: hang.wait(30)
            c.kill.side_effect = lambda *a, **k: hang.wait(30)
            start = _time.monotonic()
            r = docker_provider.run('a1', ['python', '-c', 'pass'], config=SandboxConfig(timeout_seconds=0.2), session_id=h.session_id)
            elapsed = _time.monotonic() - start
        finally:
            hang.set()
        assert r.killed is True
        assert r.success is False
        assert r.exit_code == -1
        # The in-container kill gave up within its half of the budget,
        # leaving time to try the container kill.
        assert c.kill.called
        assert elapsed < 0.2 + 0.6 + 0.4, elapsed

    def test_stream_error_cleanup_is_bounded_when_docker_hangs(self, docker_provider, monkeypatch):
        import time as _time
        monkeypatch.setattr('agent_sandbox.docker_provider.provider._CLEANUP_BUDGET_SECONDS', 0.6)
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        api = docker_provider._client.api
        hang = threading.Event()
        try:
            api.exec_create.return_value = {'Id': 'exec-abc'}
            api.exec_start.side_effect = RuntimeError('stream reset')
            api.exec_inspect.side_effect = lambda exec_id: hang.wait(30)
            c.exec_run.side_effect = lambda *a, **k: hang.wait(30)
            c.kill.side_effect = lambda *a, **k: hang.wait(30)
            start = _time.monotonic()
            r = docker_provider.run('a1', ['python', '-c', 'pass'], config=SandboxConfig(timeout_seconds=5), session_id=h.session_id)
            elapsed = _time.monotonic() - start
        finally:
            hang.set()
        assert r.success is False
        assert 'stream reset' in r.stderr
        assert elapsed < 0.6 + 0.4, elapsed
        # A hanging inspect must not use up the budget: the exec kill and
        # then the container kill are still attempted.
        assert any(self._is_exec_kill(call) for call in c.exec_run.call_args_list)
        assert c.kill.called

    def test_stream_error_kills_exec_when_inspect_hangs(self, docker_provider, monkeypatch):
        """If Docker cannot say whether the failed exec is running, the
        in-container kill still runs, and when it finds nothing left the
        container is kept.
        """
        monkeypatch.setattr('agent_sandbox.docker_provider.provider._CLEANUP_BUDGET_SECONDS', 0.6)
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        api = docker_provider._client.api
        hang = threading.Event()
        try:
            api.exec_create.return_value = {'Id': 'exec-abc'}
            api.exec_start.side_effect = RuntimeError('stream reset')
            api.exec_inspect.side_effect = lambda exec_id: hang.wait(30)
            c.exec_run.return_value = MagicMock(exit_code=3, output=b'')
            r = docker_provider.run('a1', ['python', '-c', 'pass'], config=SandboxConfig(timeout_seconds=5), session_id=h.session_id)
        finally:
            hang.set()
        assert r.success is False
        assert 'stream reset' in r.stderr
        assert [call for call in c.exec_run.call_args_list if self._is_exec_kill(call)]
        assert not c.kill.called

    def test_falls_back_to_exec_run_only_when_no_exec_was_created(self, docker_provider):
        """Without an exec id nothing has started, so the high-level
        path may run the command (once).
        """
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        api = docker_provider._client.api
        api.exec_create.return_value = {}
        c.exec_run.return_value = MagicMock(exit_code=0, output=(b'ok', b''))
        r = docker_provider.run('a1', ['echo', 'ok'], config=SandboxConfig(timeout_seconds=5), session_id=h.session_id)
        assert r.success is True
        assert r.stdout == 'ok'
        assert c.exec_run.call_count == 1
        api.exec_start.assert_not_called()

    @pytest.mark.skipif(not sys.platform.startswith('linux'), reason='reads /proc/<pid>/environ')
    def test_kill_script_signals_only_marked_processes(self):
        sleeper = [sys.executable, '-c', 'import time; time.sleep(60)']
        marked = subprocess.Popen(sleeper, env={_EXEC_MARKER_ENV: 'wanted'})
        other = subprocess.Popen(sleeper, env={_EXEC_MARKER_ENV: 'wanted-not'})
        try:
            killer = [sys.executable, '-c', _KILL_MARKED_PROCESSES_SCRIPT]
            assert subprocess.run([*killer, f'{_EXEC_MARKER_ENV}=wanted'], env={}).returncode == 0
            assert marked.wait(timeout=5) == -9
            assert other.poll() is None
            # Nothing left to signal: report it so the caller falls back.
            assert subprocess.run([*killer, f'{_EXEC_MARKER_ENV}=wanted'], env={}).returncode == 3
        finally:
            for proc in (marked, other):
                if proc.poll() is None:
                    proc.kill()
                proc.wait()

    def test_concurrent_runs_serialise_per_container(self, docker_provider):
        """Concurrent run() calls against the same session must
        serialise so a timeout in one cannot disrupt another in
        flight.
        """
        import threading
        import time as _time
        h = docker_provider.create_session('a1')
        c = docker_provider._containers[h.agent_id, h.session_id]
        in_progress = 0
        max_in_progress = 0
        lock = threading.Lock()

        def tracked_exec(*args, **kwargs):
            nonlocal in_progress, max_in_progress
            with lock:
                in_progress += 1
                max_in_progress = max(max_in_progress, in_progress)
            _time.sleep(0.05)
            with lock:
                in_progress -= 1
            return MagicMock(exit_code=0, output=(b'ok', b''))
        c.exec_run.side_effect = tracked_exec
        threads = [threading.Thread(target=docker_provider.run, args=('a1', ['echo']), kwargs={'session_id': h.session_id, 'config': SandboxConfig()}) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert max_in_progress == 1

class TestResourceNameValidation:
    """``_validate_resource_name`` rejects unsafe Docker name fragments."""

    @pytest.mark.parametrize('name', ['agent1', 'agent-001', 'Agent_42', 'a.b.c', 'X'])
    def test_valid_names_pass(self, name):
        _validate_resource_name(name, 'agent_id')

    @pytest.mark.parametrize('name', ['', '_starts-with-underscore', '-starts-with-dash', '.starts-with-dot', 'has space', 'has/slash', 'has\\backslash', 'has:colon', 'has;semicolon', 'has$shell', 'x' * 200])
    def test_invalid_names_rejected(self, name):
        with pytest.raises(ValueError, match='Invalid agent_id'):
            _validate_resource_name(name, 'agent_id')

    def test_create_session_rejects_bad_agent_id(self, docker_provider):
        with pytest.raises(ValueError, match='Invalid agent_id'):
            docker_provider.create_session('bad agent/../../etc')

    def test_save_state_rejects_bad_checkpoint_name(self, docker_provider):
        h = docker_provider.create_session('a1')
        with pytest.raises(ValueError, match='checkpoint name'):
            docker_provider.save_state('a1', h.session_id, '../etc/passwd')

    def test_delete_checkpoint_rejects_bad_name(self, docker_provider):
        with pytest.raises(ValueError, match='checkpoint name'):
            docker_provider.delete_checkpoint('a1', 'name with space')

class TestMemswapLimit:
    """``_create_container`` sets memswap_limit == mem_limit so swap cannot
    bypass the cgroup memory cap."""

    def test_memswap_equals_mem_limit(self):
        from unittest.mock import MagicMock
        provider = DockerSandboxProvider.__new__(DockerSandboxProvider)
        provider._image = 'python:3.11-slim'
        provider._client = MagicMock()
        provider._runtime = IsolationRuntime.RUNC
        provider.ensure_image = MagicMock()
        provider._create_container('a1', 's1', SandboxConfig(memory_mb=256))
        kwargs = provider._client.containers.run.call_args.kwargs
        assert kwargs['mem_limit'] == '256m'
        assert kwargs['memswap_limit'] == '256m'

class TestWindowsProtectedPathsExtended:
    """Windows protection covers system dirs, not just drive roots."""

    @pytest.mark.parametrize('path', ['C:\\Windows', 'C:\\Windows\\System32', 'C:\\Program Files', 'C:\\Program Files (x86)\\Foo', 'C:\\ProgramData\\Bar', 'c:\\windows\\system32'])
    def test_windows_system_dirs_blocked(self, path, monkeypatch):
        monkeypatch.setattr('platform.system', lambda: 'Windows')
        monkeypatch.setattr('os.path.realpath', lambda p: p)
        assert _is_protected_path(path) is True

    def test_windows_user_dirs_allowed(self, monkeypatch):
        monkeypatch.setattr('platform.system', lambda: 'Windows')
        monkeypatch.setattr('os.path.realpath', lambda p: p)
        assert _is_protected_path('C:\\Users\\agent\\workspace') is False

class TestSessionConfigPropagation:
    """``execute_code`` must use the session''s SandboxConfig (timeout, env),
    not a fresh default ``SandboxConfig()``."""

    def test_execute_code_uses_session_timeout(self, docker_provider):
        cfg = SandboxConfig(timeout_seconds=7.0, memory_mb=256)
        h = docker_provider.create_session('a1', config=cfg)
        captured = {}
        original_run = docker_provider.run

        def spy_run(agent_id, command, config=None, *, session_id=None):
            captured['config'] = config
            return original_run(agent_id, command, config=config, session_id=session_id)
        docker_provider.run = spy_run
        docker_provider.execute_code('a1', h.session_id, 'print(1)')
        assert captured['config'] is not None
        assert captured['config'].timeout_seconds == 7.0
        assert captured['config'].memory_mb == 256

    def test_destroy_clears_session_config(self, docker_provider):
        cfg = SandboxConfig(timeout_seconds=5.0)
        h = docker_provider.create_session('a1', config=cfg)
        assert (h.agent_id, h.session_id) in docker_provider._session_configs
        docker_provider.destroy_session(h.agent_id, h.session_id)
        assert (h.agent_id, h.session_id) not in docker_provider._session_configs

class TestThreadSafety:
    """Concurrent create/destroy must not corrupt the internal dicts."""

    def test_concurrent_create_destroy(self, docker_provider):
        import threading as _t
        errors: list[Exception] = []

        def worker(i):
            try:
                for _ in range(20):
                    h = docker_provider.create_session(f'agent{i}')
                    docker_provider.get_session_status(h.agent_id, h.session_id)
                    docker_provider.destroy_session(h.agent_id, h.session_id)
            except Exception as e:
                errors.append(e)
        threads = [_t.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []
        assert docker_provider._containers == {}
        assert docker_provider._evaluators == {}
        assert docker_provider._session_configs == {}

class TestHardeningAdditions:
    """Regression coverage for the audit-driven hardening changes."""

    def test_security_opt_includes_seccomp_and_apparmor(self):
        from agent_sandbox.docker_provider.provider import DockerSandboxProvider
        with patch('agent_sandbox.docker_provider.provider.DockerSandboxProvider.__init__', return_value=None):
            p = DockerSandboxProvider.__new__(DockerSandboxProvider)
            p._image = 'python:3.11-slim'
            p._runtime = IsolationRuntime.RUNC
            client = MagicMock()
            client.images.get.return_value = MagicMock()
            client.containers.run.return_value = MagicMock()
            p._client = client
        p._create_container('a1', 's1', SandboxConfig())
        kw = client.containers.run.call_args[1]
        assert 'seccomp=default' in kw['security_opt']
        assert 'apparmor=docker-default' in kw['security_opt']

    def test_pids_limit_tightened_to_128(self):
        from agent_sandbox.docker_provider.provider import DockerSandboxProvider
        with patch('agent_sandbox.docker_provider.provider.DockerSandboxProvider.__init__', return_value=None):
            p = DockerSandboxProvider.__new__(DockerSandboxProvider)
            p._image = 'python:3.11-slim'
            p._runtime = IsolationRuntime.RUNC
            client = MagicMock()
            client.images.get.return_value = MagicMock()
            client.containers.run.return_value = MagicMock()
            p._client = client
        p._create_container('a1', 's1', SandboxConfig())
        kw = client.containers.run.call_args[1]
        assert kw['pids_limit'] == 128

    def test_blocked_envs_new_loaders(self):
        env = {'BASH_ENV': '/x', 'PYTHONHOME': '/x', 'NODE_OPTIONS': '--inspect', 'RUBYOPT': '-rmal', 'PERL5LIB': '/x', 'JAVA_TOOL_OPTIONS': '-javaagent:/x', '_JAVA_OPTIONS': '-X', 'APP_SAFE': 'ok'}
        result = _sanitize_env_vars(env)
        for k in ('BASH_ENV', 'PYTHONHOME', 'NODE_OPTIONS', 'RUBYOPT', 'PERL5LIB', 'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS'):
            assert k not in result, f'{k} must be blocked'
        assert result['APP_SAFE'] == 'ok'

    def test_users_root_blocked_but_subdir_allowed(self, monkeypatch):
        monkeypatch.setattr('platform.system', lambda: 'Windows')
        monkeypatch.setattr('os.path.realpath', lambda p: p)
        assert _is_protected_path('C:\\Users') is True
        assert _is_protected_path('C:\\Users\\agent\\workspace') is False

    def test_ensure_image_warns_when_unpinned(self, caplog):
        from agent_sandbox.docker_provider.provider import DockerSandboxProvider
        with patch('agent_sandbox.docker_provider.provider.DockerSandboxProvider.__init__', return_value=None):
            p = DockerSandboxProvider.__new__(DockerSandboxProvider)
            p._image = 'python'
            client = MagicMock()
            client.images.get.side_effect = Exception('not present')
            client.images.pull.return_value = MagicMock()
            p._client = client
        with caplog.at_level('WARNING', logger='agent_sandbox.docker_provider.provider'):
            p.ensure_image()
        warnings = [r for r in caplog.records if r.levelname == 'WARNING']
        assert any(('digest' in r.getMessage() for r in warnings))
        client.images.pull.assert_called_once_with('python', tag='latest')

    def test_ensure_image_no_warning_when_tagged(self, caplog):
        from agent_sandbox.docker_provider.provider import DockerSandboxProvider
        with patch('agent_sandbox.docker_provider.provider.DockerSandboxProvider.__init__', return_value=None):
            p = DockerSandboxProvider.__new__(DockerSandboxProvider)
            p._image = 'python:3.11-slim'
            client = MagicMock()
            client.images.get.side_effect = Exception('not present')
            client.images.pull.return_value = MagicMock()
            p._client = client
        with caplog.at_level('WARNING', logger='agent_sandbox.docker_provider.provider'):
            p.ensure_image()
        assert not any(('digest' in r.getMessage() for r in caplog.records if r.levelname == 'WARNING'))

    def test_ensure_image_digest_uses_no_tag(self):
        from agent_sandbox.docker_provider.provider import DockerSandboxProvider
        with patch('agent_sandbox.docker_provider.provider.DockerSandboxProvider.__init__', return_value=None):
            p = DockerSandboxProvider.__new__(DockerSandboxProvider)
            p._image = 'python@sha256:abc123'
            client = MagicMock()
            client.images.get.side_effect = Exception('not present')
            client.images.pull.return_value = MagicMock()
            p._client = client
        p.ensure_image()
        client.images.pull.assert_called_once_with('python@sha256:abc123')

class TestDefaultImageSelection:
    """The DockerSandboxProvider prefers the hardened minimal-PATH image
    when it is locally available, and falls back to python:3.11-slim
    otherwise so existing deployments keep working. Callers can opt into
    fail-closed selection when command restrictions are required."""

    def test_prefers_hardened_image_when_available(self, monkeypatch):
        from agent_sandbox.docker_provider.provider import DockerSandboxProvider

        def fake_select() -> str:
            return DockerSandboxProvider.HARDENED_IMAGE_TAG
        monkeypatch.setattr(DockerSandboxProvider, '_select_default_image', classmethod(lambda cls: fake_select()))
        p = DockerSandboxProvider()
        assert p._image == DockerSandboxProvider.HARDENED_IMAGE_TAG

    def test_falls_back_to_legacy_when_hardened_not_built(self, caplog):
        from agent_sandbox.docker_provider.provider import DockerSandboxProvider
        docker_module = MagicMock()
        docker_module.from_env.return_value.images.get.side_effect = Exception('image not found')
        with patch.dict('sys.modules', {'docker': docker_module}):
            with caplog.at_level('WARNING', logger='agent_sandbox.docker_provider.provider'):
                selected = DockerSandboxProvider._select_default_image()
        assert selected == 'python:3.11-slim'
        assert 'Minimal-PATH command restrictions are not active' in caplog.text
        assert 'require_hardened_image=True' in caplog.text

    def test_explicit_image_overrides_default_without_fallback_warning(self, caplog):
        from agent_sandbox.docker_provider.provider import DockerSandboxProvider
        with patch.object(DockerSandboxProvider, '_select_default_image') as select_default:
            with caplog.at_level('WARNING', logger='agent_sandbox.docker_provider.provider'):
                p = DockerSandboxProvider(image='my-custom:tag')
        assert p._image == 'my-custom:tag'
        select_default.assert_not_called()
        assert 'Minimal-PATH command restrictions are not active' not in caplog.text

    def test_require_hardened_image_selects_hardened_image(self, monkeypatch):
        from agent_sandbox.docker_provider.provider import DockerSandboxProvider
        selected_with = []

        def fake_select(cls, *, require_hardened_image=False, docker_url=None):
            selected_with.append((require_hardened_image, docker_url))
            return cls.HARDENED_IMAGE_TAG
        monkeypatch.setattr(DockerSandboxProvider, '_select_default_image', classmethod(fake_select))
        p = DockerSandboxProvider(require_hardened_image=True)
        assert p._image == DockerSandboxProvider.HARDENED_IMAGE_TAG
        assert selected_with == [(True, None)]

    def test_require_hardened_image_uses_configured_docker_url(self):
        from agent_sandbox.docker_provider.provider import DockerSandboxProvider
        docker_module = MagicMock()
        with patch.dict('sys.modules', {'docker': docker_module}):
            selected = DockerSandboxProvider._select_default_image(require_hardened_image=True, docker_url='tcp://docker.example:2376')
        assert selected == DockerSandboxProvider.HARDENED_IMAGE_TAG
        docker_module.DockerClient.assert_called_once_with(base_url='tcp://docker.example:2376')
        docker_module.from_env.assert_not_called()

    def test_require_hardened_image_fails_when_unavailable(self):
        from agent_sandbox.docker_provider.provider import DockerSandboxProvider
        docker_module = MagicMock()
        docker_module.from_env.return_value.images.get.side_effect = Exception('image not found')
        with patch.dict('sys.modules', {'docker': docker_module}):
            with pytest.raises(RuntimeError, match='required but is not available locally'):
                DockerSandboxProvider(require_hardened_image=True)

    def test_require_hardened_image_rejects_custom_image(self):
        from agent_sandbox.docker_provider.provider import DockerSandboxProvider
        with pytest.raises(ValueError, match='image and require_hardened_image cannot be used together'):
            DockerSandboxProvider(image='my-custom:tag', require_hardened_image=True)

    def test_hardened_image_tag_documented(self):
        from agent_sandbox.docker_provider.provider import DockerSandboxProvider
        assert DockerSandboxProvider.HARDENED_IMAGE_TAG == 'agt-sandbox/python-minimal-path:3.11'


class TestAppArmorProfileSelection:
    @pytest.fixture(autouse=True)
    def reset_fallback_warning(self, monkeypatch):
        from agent_sandbox.docker_provider import provider as provider_module

        monkeypatch.setattr(provider_module, '_fallback_apparmor_warned', False)

    def _make_raw_provider(self):
        with patch('agent_sandbox.docker_provider.provider.DockerSandboxProvider.__init__', return_value=None):
            provider = DockerSandboxProvider.__new__(DockerSandboxProvider)
            provider._image = 'python:3.11-slim'
            provider._runtime = IsolationRuntime.RUNC
            provider._client = MagicMock()
            provider._client.info.return_value = {'SecurityOptions': []}
            provider._client.containers.run.return_value.exec_run.return_value = MagicMock(
                exit_code=0, output=b'agt-sandbox (enforce)\n'
            )
            return provider

    def test_uses_daemon_profile_as_non_root_client(self):
        provider = self._make_raw_provider()
        provider._client.info.return_value = {
            'SecurityOptions': ['name=seccomp,profile=default', 'name=apparmor']
        }
        with patch('builtins.open', side_effect=PermissionError('client cannot read profiles')) as local_open:
            provider._create_container('a1', 's1', SandboxConfig())
        options = provider._client.containers.run.call_args.kwargs['security_opt']
        assert options == ['no-new-privileges', 'seccomp=default', 'apparmor=agt-sandbox']
        exec_call = provider._client.containers.run.return_value.exec_run.call_args
        assert exec_call.args[0][:2] == ['python3', '-c']
        assert "/proc/self/attr/current" in exec_call.args[0][2]
        local_open.assert_not_called()

    def test_remote_daemon_profile_is_used(self):
        client = self._make_raw_provider()._client
        client.info.return_value = {'SecurityOptions': ['name=apparmor']}
        docker_module = MagicMock()
        docker_module.DockerClient.return_value = client
        with patch.dict('sys.modules', {'docker': docker_module}):
            provider = DockerSandboxProvider(image='python:3.11-slim', docker_url='tcp://docker.example:2376')
        provider._create_container('a1', 's1', SandboxConfig())
        docker_module.DockerClient.assert_called_once_with(base_url='tcp://docker.example:2376')
        assert 'apparmor=agt-sandbox' in client.containers.run.call_args.kwargs['security_opt']

    def test_fallback_warns_only_once_without_daemon_support(self, caplog):
        provider = self._make_raw_provider()
        with caplog.at_level('WARNING', logger='agent_sandbox.docker_provider.provider'):
            provider._create_container('a1', 's1', SandboxConfig())
            provider._create_container('a1', 's2', SandboxConfig())
        options = provider._client.containers.run.call_args.kwargs['security_opt']
        assert 'apparmor=docker-default' in options
        provider._client.containers.run.return_value.exec_run.assert_not_called()
        warnings = [record.message for record in caplog.records if 'falling back to docker-default' in record.message]
        assert len(warnings) == 1
        assert 'Docker daemon does not report AppArmor support' in warnings[0]

    def test_required_profile_fails_closed(self):
        provider = self._make_raw_provider()
        provider._require_apparmor_profile = True
        with pytest.raises(RuntimeError, match='does not report AppArmor support'):
            provider._create_container('a1', 's1', SandboxConfig())
        provider._client.images.get.assert_not_called()
        provider._client.containers.run.assert_not_called()

    def test_required_profile_accepts_enforcing_profile(self):
        provider = self._make_raw_provider()
        provider._require_apparmor_profile = True
        provider._client.info.return_value = {'SecurityOptions': ['name=apparmor']}
        provider._create_container('a1', 's1', SandboxConfig())
        assert 'apparmor=agt-sandbox' in provider._client.containers.run.call_args.kwargs['security_opt']

    @pytest.mark.parametrize('require_profile', [False, True])
    @pytest.mark.parametrize(
        ('exit_code', 'output'),
        [
            (0, b'agt-sandbox (complain)\n'),
            (0, b'unconfined\n'),
            (1, b''),
            (0, b''),
        ],
    )
    def test_unverified_profile_removes_container(self, exit_code, output, require_profile):
        provider = self._make_raw_provider()
        provider._require_apparmor_profile = require_profile
        provider._client.info.return_value = {'SecurityOptions': ['name=apparmor']}
        container = provider._client.containers.run.return_value
        container.exec_run.return_value = MagicMock(exit_code=exit_code, output=output)
        with pytest.raises(RuntimeError, match='did not report agt-sandbox in enforce mode'):
            provider._create_container('a1', 's1', SandboxConfig())
        container.remove.assert_called_once_with(force=True)

    def test_daemon_rejects_missing_profile_without_downgrade(self):
        provider = self._make_raw_provider()
        provider._client.info.return_value = {'SecurityOptions': ['name=apparmor']}
        provider._client.containers.run.side_effect = RuntimeError('profile not loaded')
        with pytest.raises(RuntimeError, match='profile not loaded'):
            provider._create_container('a1', 's1', SandboxConfig())
        provider._client.containers.run.assert_called_once()
        assert 'apparmor=agt-sandbox' in provider._client.containers.run.call_args.kwargs['security_opt']

    def test_daemon_info_error_is_not_treated_as_no_apparmor(self):
        provider = self._make_raw_provider()
        provider._client.info.side_effect = OSError('Docker info unavailable')
        with pytest.raises(OSError, match='Docker info unavailable'):
            provider._create_container('a1', 's1', SandboxConfig())
        provider._client.containers.run.assert_not_called()

    def test_constructor_records_strict_requirement(self):
        with patch.object(DockerSandboxProvider, '_select_default_image', return_value='python:3.11-slim'):
            provider = DockerSandboxProvider(require_apparmor_profile=True)
        assert provider._require_apparmor_profile is True


class TestAppArmorProfileRules:
    _profile = Path(__file__).resolve().parents[1] / 'docker' / 'apparmor' / 'agt-sandbox'
    _dockerfile = Path(__file__).resolve().parents[1] / 'docker' / 'Dockerfile.sandbox'

    def test_logged_binaries_have_exec_denials(self):
        profile = self._profile.read_text(encoding='utf-8')
        dockerfile = self._dockerfile.read_text(encoding='utf-8')
        logged = set(re.search(r'^ARG DENIED_LOGGED_BIN_NAMES="([^"]+)"', dockerfile, re.M).group(1).split())
        denied = set(re.findall(r'^\s*deny /usr/bin/([\w-]+)\s+mrx,', profile, re.M))
        assert logged <= denied

    @pytest.mark.parametrize('path', ['/tmp', '/var/tmp', '/workspace', '/output', '/dev/shm'])
    def test_writable_staging_paths_deny_exec_not_read(self, path):
        profile = self._profile.read_text(encoding='utf-8')
        assert re.search(rf'^\s*deny {re.escape(path)}/\*\*\s+mx,', profile, re.M)

    def test_profile_parses_if_apparmor_tools_installed(self):
        parser = shutil.which('apparmor_parser')
        if parser is None:
            pytest.skip('apparmor_parser is not installed on this host')
        subprocess.run([parser, '-Q', '-K', str(self._profile)], check=True, capture_output=True, text=True)
