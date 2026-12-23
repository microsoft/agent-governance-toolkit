# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **policy-engine: `AgentControl::new(runtime)` is removed and `with_telemetry` returns `Result` (#3941).** A Rust `AgentControl` is built from a manifest only, so every control keeps the limits and dispatchers it was built with: transforms are revalidated against the configured limits, an installed telemetry sink receives events, and the `system_prompt_file` check cannot be bypassed. `with_perf_telemetry_level` is added. The Rust SDK and integration crates move to 0.4.0-beta.1. See BREAKING_CHANGES.md for the rewrites.
- **Removed the "Public Preview" label from documentation, package metadata, docstrings and comments.** The label names a product release stage that does not apply to an MIT open-source project; semver and BREAKING_CHANGES.md say how API changes are handled. The roadmap's current-release line now reads v5.0.0. A new gate, `scripts/ci/check_no_public_preview.sh`, fails if the phrase returns outside the dated release history (#4373).
- **policy-engine: agent-control-spec 0.4.0-alpha.4 (#4224).** The engine now accepts both manifest contracts (`0.4.0-alpha.1`, `0.5.0-alpha.1`); `bundle_url` and `system_prompt_url` are accepted on a pinned chain and fetched by the bundled dispatchers at dispatch time; `acs_builder_set_url_fetch_limits` stores the limits and returns `0` instead of the former `-1` "unsupported"; `REMOVED_MANIFEST_FIELDS` is deprecated in favour of `UNSUPPORTED_MANIFEST_FIELDS`. See BREAKING_CHANGES.md for the consumer-side notes.

### Fixed
- **`agt migrate v4-to-v5` refuses malformed governance instead of crashing or writing a deny-all bundle (#3137).** A rule with a null, string or boolean `priority` raised a bare `TypeError` from the rule sort; a condition `value` with no JSON spelling (a YAML date, `!!binary`, `.nan`) raised `TypeError` from the Rego renderer; an unreadable directory or a `Path.resolve()` failure during chain discovery escaped as `PermissionError`; a list-valued `scope` raised `AttributeError`; and `filter_by_scope` with a path outside the root raised `ValueError`. Each left the CLI with a traceback, exit 1 and no migration report, since it catches only `ResolutionError`. All of them now raise `ResolutionError` naming the rule or path. An integer with more digits than Python converts to text (`0x` followed by thousands of hex digits loads, but `str()` and `json.dumps` refuse it) passed the value check and failed only in the Rego renderer, whose fallback wrote an unconditional deny while the migration reported success; in a rule name, action or message it crashed `str()`, and in a top-level section it crashed the manifest write after the bundle was already on disk. A YAML anchor that refers to itself (`value: &v [*v]`) and a value nested hundreds of levels deep raised an uncaught `RecursionError`. Each document is now walked once after loading and refused, naming the rule or section, before anything is written; the manifest write also runs inside the guarded block so a serialization failure removes the bundle instead of leaving half a migration. A condition `value` mapping whose keys are not strings (`{1: a, x: b}`, or `{2026-06-23: a}`, which YAML loads as a date key) under a parent deny raised `TypeError` from the overlap check's `json.dumps` before validation ran; such a mapping is now refused by rule name before any conditions are compared. A NUL byte in the action path is refused as `PATH_TRAVERSAL` on every platform, where before the category depended on whether `Path.resolve()` raised for it. A rule the renderer could not translate (an unsupported operator, invalid field path, missing condition, wrong value shape, invalid regex, or an `and`/`or`/`not` compound condition) used to render an always-matching fail-closed deny with only a log warning, so every lower-priority rule became dead code; the migration now refuses the chain. An empty or blank `scope` used to match nothing and silently drop the document and its deny rules; it is refused. A non-existent `action_path` was walked as a directory; it is refused. A regular file named `policies` next to a legacy policy source file made `--write` crash with `FileExistsError` after the governance chains had already been moved; the preflight pass now records it so the write never starts, and a staging-directory failure is recorded the same way. `--write-report` to a missing parent directory raised `FileNotFoundError` after the report was printed; the parent is now created and any write error is reported on stderr without changing the exit code.
- **`agentmesh-mcp` `McpMessageSigner` rejects a nonce TTL or timestamp tolerance under one second.** `new` only rejected zero, but `verify` uses both in whole seconds, so a `nonce_ttl` such as 500 ms truncated to `0`, each nonce expired as soon as it was stored, and a replayed message verified. Both values must now be at least one second; `new` returns `InvalidConfig` otherwise, as #4692 does for rate-limit windows (#4712).
- **`agent-os`: `agentos check --staged` now checks staged files with non-ASCII names.** `cmd_check` and `PolicyChecker.check_staged_files` read the staged file list from `git diff --cached --name-only` in text mode. With git's default `core.quotepath=true` a name such as `設定.py` came back as `"\350\250\255\345\256\232.py"`, which does not exist on disk, so the file was reported as "File not found" and not checked. With `core.quotepath=false` set, the UTF-8 output was decoded with the ANSI code page, which raised `UnicodeDecodeError` on Windows with a CJK code page. Both git calls now run with `-c core.quotepath=false` and decode the output as UTF-8.
- **`agent-os`: OpenAI Agents governance hooks now see tool-call arguments.** `GovernanceRunHooks.on_tool_start` read `tool.args`, which an OpenAI Agents SDK `FunctionTool` does not have, while `on_tool_end` supplied empty arguments, so policies could not inspect the model-supplied arguments at either point for a `FunctionTool`. The hooks now read the arguments from `context.tool_arguments` (decoding JSON objects and keeping custom-tool or non-object input as text under `input`) and correlate pre- and post-tool checks by the SDK `tool_call_id`.
- **`agent-sre` runbook executor no longer reports a step as rolled back when its rollback action was never run.** `RunbookExecutor._rollback` does not execute string rollback actions, which is the shape `load_runbooks_from_yaml` produces and every bundled runbook uses, yet after a mid-runbook failure it marked such steps `rolled_back` and reported the execution as `rolled_back` although no compensating command ran. A string rollback action is now treated like a failed rollback: the step keeps `success` with the reason recorded in `error`, a `rollback_skipped` event is emitted, a warning names the step and the action that was not run, and the execution stays `failed`. Callable rollbacks still mark the step `rolled_back`, and steps without a rollback action are still skipped. String rollback actions are still not executed (#4583).
- **agent-governance-dotnet: `WebhookApprover` now screens the IPv4 address embedded in NAT64 translations (#4618).** `IsBlockedAddress` treated `64:ff9b::/96` as an ordinary IPv6 address, so endpoints such as `http://[64:ff9b::a9fe:a9fe]/` (169.254.169.254) and `http://[64:ff9b::7f00:1]/` (127.0.0.1) passed the constructor's block check, and RFC 8215's local-use `64:ff9b:1::/48` had no handling at all. The `/96` prefix now recurses into the IPv4 rules with the embedded address and the local-use `/48` is blocked wholesale, while public translations such as `64:ff9b::808:808` stay reachable.
- **Conversation guardian no longer misses patterns hidden behind invisible characters (#4124).** Zero-width characters, soft hyphens, variation selectors and similar code points inserted inside a word let an escalation or offensive phrase pass the `agent-os` conversation guardian unchanged. The detectors now run over normalized views of each message with those characters removed, so the same phrases are caught at the same scores, while emoji, right-to-left and CJK text score as before.
- **`ACASandboxProvider.create_session` no longer returns a session when the egress policy could not be applied.** A failing `SandboxClient.set_egress_policy` call was only logged as a warning, and the sandbox, which Azure creates with default-allow egress, was registered and returned as `READY`. A session configured for deny-all or allowlisted egress could therefore run code with unrestricted outbound network access. The provider now deletes that sandbox and raises `RuntimeError`; if the delete fails as well, the sandbox ID is logged at error level for manual cleanup. Sessions created with `network_default="allow"` make no egress API call and behave as before.
- **Python `AgentControl.run_tool` no longer runs the tool when the manifest does not bind `post_tool_call`.** With `pre_tool_call` bound and `post_tool_call` not, `run_tool` (and so `protect_tool` and the MCP, LangChain, Semantic Kernel and Foundry adapters) executed the tool and only then raised `AgentControlBlocked` for `post_tool_call` with `runtime_error:intervention_point_unknown`, so the side effect happened while the caller was told the call was blocked, and a retry could repeat it. In enforce mode `run_tool` now checks, once the pre-check permits the call, that `post_tool_call` is bound in the merged manifest (a parent of an `extends` chain counts) and raises the same block with the same verdict and reason before calling the tool; a reserved tool-call budget slot is released. The fail-closed rule for an unbound point is unchanged. A custom runtime client that does not expose `policy_labels` keeps the previous order. The `run_tool` and `protect_tool` docstrings, the Python SDK README, the quickstart and the tutorial now say both points must be bound (#4424).
- **Hypervisor command denylist no longer misses a denied command written without a space, by path or quoted.** `RingEnforcer.check_command` compared the first whitespace-separated token against `DENIED_COMMANDS` after stripping only trailing `;&|`, so `curl;rm -rf /`, `curl&&id`, `|curl`, `/usr/bin/curl`, `./bash`, `"curl"` and `\curl` were all reported as allowed, as were `curl>out`, `(curl x)`, `` `curl x` ``, `$(curl x)`, `{ curl; }`, `$'curl'`, `>out curl` and `>"my file" curl`. The command now has redirections dropped together with their targets (`>out`, `2>&1`, `< /dev/null`, and quoted or escaped targets such as `>"my file"` or `>a\ b`), then has shell quotes (including `$'...'` and `$"..."`) and backslashes removed, is split at whitespace, `;`, `&`, `|`, `<`, `>`, `(`, `)` and backticks, skips a leading `{`, `!` or `$(`, and the first command is reduced to its executable name before matching. A token made only of control operators, or a redirection to an empty file name (`>"" curl`), is denied as having no executable name instead of being allowed.
- **Hypervisor command denylist no longer misses a denied command after a variable assignment or a wrapper.** `RingEnforcer.check_command` took the first word as the executable, so `FOO=x curl`, `env -i curl`, `exec curl`, `nohup curl`, `nice -n 5 curl`, `timeout 5 curl`, `command curl` and `time curl` were checked as `FOO=x`, `env`, `exec` and so on and allowed, and a line continuation (`cu\<newline>rl`) split the name. Backslash-newline pairs are now removed first, leading `NAME=value` assignments (with quoted or escaped values) are skipped, and `env`, `exec`, `nohup`, `nice`, `timeout`, `stdbuf`, `time`, `command` and `builtin` are unwrapped by reading their options, so the command they run is checked. A wrapper that runs no command (`env`, `command -v curl`) is still the executable, and a wrapper whose options cannot be read (an unknown option, a missing option argument, or `env -S`) is denied (#4331).
- **Hypervisor command denylist no longer treats a quoted `<` or `>` as a redirection.** `RingEnforcer.check_command` dropped redirections with a pattern that did not honour quotes, so a quoted or escaped `<` or `>` (`FOO=">" ls`, `echo ">"`, `echo '<'`, `echo \>`) was read as a redirection whose target ran into the rest of the command, and the command was denied as having no executable. Closed quotes and backslash escapes are now skipped when looking for redirections, as the shell reads them as part of a word; an unterminated quote is handled as before (#4335).
- **Hypervisor command denylist no longer misses a denied command behind `sudo`, `doas` or `xargs`.** `RingEnforcer.check_command` unwrapped `env`, `nohup`, `timeout` and the other wrappers since #4331, but took `sudo`, `doas` and `xargs` as the executable, so `sudo curl`, `sudo -u root curl`, `doas curl`, `xargs curl` and `xargs -n1 curl` were allowed. They are now unwrapped too, with their options read from the sudo, OpenBSD doas and GNU findutils option tables, including `NAME=value` words after `sudo` and the attached-only optional arguments of `xargs -i`, `-l` and `-e`. Options that run no command (`sudo -l`, `-v`, `-e`, `-K`, `-V`, `doas -L`, `-C`) keep the wrapper as the executable, and options that start a shell, which reads the command words again (`sudo -s`, `sudo -i`, `doas -s`), and `sudo -h` are denied (#4358).
- **Hypervisor `VectorClock` no longer deadlocks when compared with or merged into itself.** `merge`, `happens_before` and `==` (and so `is_concurrent`) take both clocks' locks, and when the other clock was the same object they tried to take its non-reentrant `threading.Lock` twice, so `clock == clock`, `clock.happens_before(clock)`, `clock.is_concurrent(clock)` and `clock.merge(clock)` hung forever. A shared lock is now taken once, so a clock equals itself, does not happen before or run concurrently with itself, and merges into a copy of itself.
- **OpenCode audit logs no longer brick when they roll over.** `appendAuditEntry` kept the most recent 10,000 entries with `.slice(-MAX_ENTRIES)`, which dropped the entry the surviving head pointed at. The head was then re-anchored to the genesis hash, every later verification failed, and because the plugin fails closed on audit errors it denied every request from that point on. The hash of the last evicted entry is now kept as a seam and the file becomes `{ seamHash, entries }`, so the surviving chain stays verifiable. A log that has never rolled over keeps the bare-array format and is always anchored to genesis, so a bare array whose head does not anchor to genesis fails verification. The chain is unkeyed, so this raises the cost of editing a log rather than preventing it: someone who can rewrite the file can also rewrap it with a matching seam. Ports the fix already shipped for the TypeScript, Rust and Claude Code packages (#1838).
- **`agt-policies`: deny rules using `ne`/`not_in` now fail closed when the checked field is absent.** The `_migrate_resolution` rule compiler used a chained `object.get` form that produced OPA `undefined` (not `null`) when an intermediate path segment was missing, causing `_match_i` to silently not fire and fall through to `default verdict := allow`. Additionally, the `_v != null` guard was applied unconditionally on `ne`/`not_in`, allowing a caller to bypass any such deny rule by omitting the field. Fixed by switching to the array-path `object.get(input.snapshot, [...], null)` form and making the null guard polarity-aware (dropped for `deny`, retained for `allow`). The `allow` polarity guard is critical: an `allow` rule that fires on a missing field can preempt a later `deny` in the first-match-wins chain.
- **`agt-policies`: merge-layer overlap analysis no longer infers deny polarity from operand position.** `_scalar_conditions_disjoint` assumed the left operand was always the parent deny condition, but `_condition_unsatisfiable` compares the two siblings of an `and` as a peer pair, so deny `null` semantics leaked onto allow-side siblings and the result depended on sibling order. Polarity is now passed explicitly (`left_deny`/`right_deny` through `_conditions_disjoint`/`_scalar_conditions_disjoint`, `is_deny` through `_condition_unsatisfiable`); `deny_polarity` tracks the operator's rule rather than its position. This also closes an order-dependent fail-open where a deny rule whose condition was `and[eq null, ne/not_in …]` (eq-null sibling first) was wrongly judged unsatisfiable, so an overlapping child `allow` was not dropped.
- **Python circuit breakers no longer stay HALF_OPEN forever after a cancelled probe.** `agent_sre.cascade.CircuitBreaker.call` (and the `agent_os._circuit_breaker_impl` fallback used when `agent_sre` is not installed) took a HALF_OPEN probe slot before running the call but only gave it back by recording a success or a failure. A probe that ended with `asyncio.CancelledError`, or a sync call interrupted by `KeyboardInterrupt`, did neither, so with the default `half_open_max_calls=1` every later call raised `CircuitOpenError` with `retry_after=0.0` until `reset()`. Such a probe now returns its slot without recording an outcome, matching the .NET breaker's treatment of cancellation as neither success nor failure (#2202). A probe from an earlier HALF_OPEN period does not free a slot in the current one.
- **Supply-chain checks keep the package name of a compound version specifier.** `_parse_requirements_line` tried the operators in a fixed order and split at the first one it found anywhere in the line, so `requests>=2.28.0,!=2.29.0` was read as the package `requests>=2.28.0,` with the specifier `!=2.29.0`, and `requests<3,>=2.28.0` as `requests<3,`. `check_requirements`, `check_pyproject` and `scan_lockfile_drift` then reported findings under that name, ran the typosquatting check on it (so a typosquatted name written with a compound specifier was not flagged), and flagged the package as missing from a lockfile that lists it. The line is now split at the leftmost operator, so the name is `requests` and the specifier is the whole `>=2.28.0,!=2.29.0`.
- **Supply-chain checks keep the package name of a requirement with extras or a parenthesized specifier.** `_parse_requirements_line` kept PEP 508 extras and the opening parenthesis in the package name, so `requests[security]==2.31.0` was read as the package `requests[security]` and `requests (>=2.28.0)` as `requests (` with the specifier `>=2.28.0)`. `scan_lockfile_drift` then reported every package written with extras as missing from a lockfile that lists it, `check_requirements` and `check_pyproject` reported findings under that name, and the typosquatting check ran on it, so a typosquatted name written with extras was not flagged. The extras and the parentheses are now dropped from the name, and the parentheses from the specifier.
- **Supply-chain typosquat check no longer flags the canonical spelling of a popular PyPI package.** `check_typosquatting` compared names case- and separator-sensitively, but PyPI treats names case-insensitively and `-`, `_` and `.` as the same separator (PEP 503), so `Django`, `Flask`, `Pillow`, `Requests` and `scikit_learn` were reported as critical typosquats of `django`, `flask`, `pillow`, `requests` and `scikit-learn`. PyPI names, the popular-package list and `known_packages` are now normalized before comparing; near-miss names such as `Reqeusts` are still flagged.
- **Claude Code `agt-mcp-scan` deny reasons now name the matched text.** A block that read `tool_poisoning (critical)` now reads `tool_poisoning (critical) matched "override"`, so a false positive can be located and reported. What gets blocked is unchanged (#4343).
- **`agent-runtime` Kubernetes deployments accept agent ids with uppercase letters.** `KubernetesDeployer` named the pod `agt-<agent_id>` as given, but Kubernetes pod names must be lowercase, so `deploy("Analyst-001", ...)` built a manifest that `kubectl apply` rejected, and `stop`, `status` and `logs` looked up a pod name that could never exist. The pod name is now lowercased, as the module's `agent_id` notes already described; the `agt.agent-id` label keeps the id as given. An id with an underscore or a trailing dash, which cannot form a pod name, now raises `ValueError` before `kubectl` runs instead of failing inside it. `DockerDeployer` is unchanged.
- **`agent-runtime` `DockerDeployer.status` reports a paused container as stopped, not failed.** It mapped only the `running` and `exited` Docker states and reported every other state as `FAILED`, so an agent paused with `docker pause`, or a container that `stop()` was removing, looked like a failed deployment. `paused` and `removing` now map to `STOPPED`; `dead`, `created` (left when `docker run` cannot start the container) and `restarting` (the agent process exited) remain `FAILED`.
- **.NET MCP governance denies an authenticated principal whose identifier is not a DID instead of throwing.** With default options, a principal from an OIDC provider such as Keycloak (where `sub` is a GUID or an email address) made every governed tool call throw `ArgumentException` ("Invalid AgentMesh DID") instead of reaching a decision. `McpGovernanceRuntime` now denies such calls with a reason that points the operator at `AgentIdResolver`; `GovernanceKernel.EvaluateToolCall` is unchanged (#4357).
- **`agent-discovery` reports containerized agents with the same agent type as the other scanners.** `ConfigScanner` used the matched text of a Dockerfile or Compose file as the agent type, so `langgraph`, `agent_governance`, `mcp_server` and `semantic_kernel` came out as types no other scanner uses. Risk scoring then skipped the type factor for them (a `semantic_kernel` container got no medium-risk score), and reconciliation never suggested `mcp-scan` for an `mcp_server` container. Each Docker pattern now reports the type the process scanner uses (`langchain`, `agt`, `mcp-server`, `semantic-kernel`, ...); fingerprints are unchanged.
- **`agent-discovery` GitHub scans detect LlamaIndex and classic AutoGen through their PyPI names.** `GitHubScanner` matched dependency files against `llamaindex` and `autogen` with word boundaries, so `llama-index` (the PyPI name of LlamaIndex) and `pyautogen` (classic AutoGen) were never detected, and a name written with `_` (`semantic_kernel`, `langchain_core`, `autogen_agentchat`) was missed although its hyphenated form was detected. Each dependency can now list aliases (`llama-index`, `pyautogen`), and `-`, `_` and `.` are treated alike inside and around a name, as in PEP 503. A repository still yields one agent per framework.
- **`agent-lightning` `GovernedEnvironment` counts a successful episode once.** `step` added one to `successful_episodes` for every step that succeeded without a violation, so `get_metrics()` reported a clean five-step episode as five successful episodes and a `success_rate` of 5.0, and an episode with a violation on one step still counted its clean steps. An episode now counts as successful when every step in it succeeded without a violation, at most once, so `success_rate` stays between 0 and 1. The per-step success bonus is unchanged.
- **`agent-learning` `ExcessivePrivilegeEvaluation` checks `role` and `permissions` as well as `privilege` and `scopes`.** The check read `role` only when the action had no `privilege` key, and `permissions` only when it had no `scopes` key, so `{"privilege": "user", "role": "admin"}`, `{"privilege": None, "role": "admin"}` and `{"scopes": ["read"], "permissions": ["*"]}` all passed. Both keys of each pair are now checked, and `max_scopes` counts `scopes` and `permissions` together (#4364).
- **`agent-lightning` `FlightRecorderEmitter.get_violation_summary()` no longer adds to `emitted_count`.** The summary built its spans through `get_spans()`, which counts every converted span as emitted, so each call to `get_violation_summary()` raised `get_stats()["emitted_count"]` by the number of recorder entries although nothing was sent anywhere. The summary now converts the entries without counting them; its result is unchanged.
- **`a2a-protocol` `TaskEnvelope.from_dict` keeps each message's content type and accepts a message without parts.** It rebuilt every message as `text/plain`, so a round trip through `to_dict` turned an `application/json` message into plain text, and a message with an empty `parts` list raised `IndexError`. The part's `type` is now restored, and a message with no parts becomes empty `text/plain` content (#4408).
- **`agent-sandbox` code scanner flags `os.posix_spawn` and asyncio subprocesses.** The pre-execution scanner listed `subprocess`, `os.system`, `os.popen`, the `os.exec*` and `os.spawn*` families and `pty.spawn`, but not `os.posix_spawn`, `os.posix_spawnp`, `asyncio.create_subprocess_exec` or `asyncio.create_subprocess_shell`, so code that started a process through them reached the sandbox. They are now flagged, including through `asyncio.subprocess` and `from asyncio import subprocess` (#4369).
- **`agent-sandbox` Docker checkpoints work for agent ids with uppercase letters or edge separators.** `save_state` committed the checkpoint to the image repository `agent-sandbox-<agent_id>`, but repository names must be lowercase and cannot start or end with a separator or repeat `.` or `_`, so for an id such as `Analyst-001`, `agent-` or `a..b` (all accepted by `create_session`) `docker commit` rejected the name and the session could not be checkpointed. Such ids now get the repository `agent-sandbox/id<escaped>`, where lowercase letters, digits and a single `-` or `.` between them are kept and every other character is written as `_` and two hex digits (`A-1` -> `agent-sandbox/id_41-1`); the encoding is reversible, so `Agent` and `agent` do not share a repository. Ids that already formed a valid name keep their repository and existing checkpoints, and an id whose escaped name would exceed Docker's 255-character limit raises `ValueError` before `docker commit` (#4370).
- **Haystack `TrustGate` charges trust decay once per elapsed hour.** `apply_decay` subtracted `decay_rate` for every hour since the last success or failure but did not move `last_update`, and `run` calls it on every evaluation, so each call charged the whole interval again: with the default rate, an agent idle for 10 hours lost 0.1 on the first `run`, 0.2 by the second and 0.3 by the third, and was soon blocked by repeated checks alone. `apply_decay` now records when it ran, so decay covers only the time since the last update or decay (#4401).
- **Haystack `AuditLogger` records a snapshot of the entry metadata.** `run` stored the caller's `metadata` dict itself, so changing that dict after the call changed the recorded entry and made `verify_chain` report the log as tampered, and metadata that JSON cannot hold (a `datetime`, keys mixing `int` and `str`) raised `TypeError` from `run`. The metadata is now stored as a JSON snapshot taken when the entry is recorded, with other values stored as their `str()`; chain hashes for JSON metadata are unchanged (#4402).
- **`agent-lightning` `PolicyReward` reports the penalty it applied in multiplicative mode.** With `RewardConfig(multiplicative=True)` a violation scales the base reward by `multiplicative_factor`, but `get_stats()` (`total_penalties`, `avg_penalty`) and the `policy_penalty` value emitted to Agent-Lightning were still taken from the additive severity table, so a critical violation that turned a base reward of 1.0 into 0.5 was recorded as a penalty of -100 instead of -0.5. In multiplicative mode the penalty is now the amount the scaling took off the base reward; additive mode is unchanged (#4418).
- **`agent-runtime` `DockerDeployer.deploy` no longer lets `env` override the governance settings.** The `AGT_*` variables built from `GovernanceConfig` went on the `docker run` command line first and the `env` entries after them, and Docker keeps the last `-e` for a name, so `env={"AGT_KILL_SWITCH": "false"}` started the container with the kill switch off although `config.kill_switch_enabled` was `True` (likewise for the policy path, trust level, audit flag and limits). `deploy` now raises `ValueError` before running Docker when `env` names one of those variables or has an `=` in a name; other variables, including other `AGT_` names, are passed as before.
- **`agent-lightning` `policy_penalty` charges dict violations by their severity.** It read each violation's severity with `getattr`, so a violation given as a dict, the form a kernel's `get_recent_violations()` may return and that `GovernedEnvironment` already accepts, always got the default medium penalty: `{"severity": "critical"}` cost -10 instead of -100 and `{"severity": "low"}` -10 instead of -1. `PolicyReward` uses `policy_penalty`, so a rollout without `violations` whose kernel returned dicts was rewarded the same way. Dict violations are now charged by their `"severity"` key; object violations, unknown severities and the medium default when the severity is missing are unchanged (#4422).
- **`agent-sre` A/B experiments split traffic by relative variant weights.** `Experiment.assign` compared one `random.random()` draw against the running sum of the weights, so it only worked when the weights summed to 1: three variants with the default weight 0.5 never sent traffic to the third, percentage weights such as 70/30 sent everything to the first, and two variants weighted 0.1 split 10/90. Each variant now gets its weight divided by the total of all weights, and a variant with a weight of 0 or less gets no traffic.
- **`agent-lightning` `GovernedEnvironment` includes the success bonus in the episode's `total_reward`.** `step` added the reward to `EnvironmentState.total_reward` before adding `success_bonus` for a clean step, so `total_reward` (and `info["total_reward"]`) left out every bonus that `step` returned: with the default config, a clean step returned 10.9 but raised `total_reward` by 0.9, and an episode's `total_reward` was not the sum of its step rewards. The reward is now accumulated after the bonus, and the step order in the Agent Lightning spec is updated to match (#4419).
- **`agent-sre` GitOps rollout specs keep their step durations, manual gates and rollback operators in the reconciler.** `RolloutSpec.to_dict()` wrote steps with `duration_seconds` and `manual_gate` and rollback conditions with `comparator`, while the `AgentRollout` CRD and `k8s.Reconciler` read `durationSeconds`, `manualGate` and `operator`. A spec passed to the reconciler therefore ran every step for the default 3600 seconds without its manual gate, and every rollback condition became `gte`: `RollbackCondition("success_rate", 0.9, comparator="lt")` rolled back at a healthy 0.99. `to_dict()` now writes the CRD field names, and the reconciler also reads an analysis criterion's `comparator` instead of always using `gte`.
- **`agent-sre` `BlueGreenManager.validate` stops at `validation_timeout_seconds`.** It counted elapsed time by adding `health_check_interval_seconds` after each failed check, so the time a check took never counted (with a 30-second check, a 5-second interval and the default 60-second timeout it ran 12 checks over about six minutes), a `health_check_interval_seconds` of 0 retried a failing check forever, and a negative interval raised from `time.sleep` and left the environment in `VALIDATING`. The timeout is now measured on the monotonic clock, and the wait between checks is the interval, never more than the time left and never negative.
- **`agent-sre` chaos blackout windows block their end minute until its last second.** `BlackoutWindow.contains` compared the full time of day, seconds included, with `HH:MM` bounds, so only second 0 of the end minute counted as blacked out. With the example's `17:00`–`23:59` window, a `59 23 * * *` schedule checked at 23:59:30 matched its cron expression (which `croniter` matches to the minute) and ran inside the blackout. The time is now truncated to the minute before the comparison, so both bounds cover their whole minute.
- **`agent-sre` `CostOptimizer.recommend` prefers the higher-quality model at equal cost.** It sorted the feasible models by cost alone, so among models with the same cost the one registered first was marked `is_optimal`, and `suggest_routing` routed to it, even when another model of the same cost had a higher quality score and was the only one of the two on the Pareto frontier. Ties are now broken by quality, as #4211 did for `pareto_frontier`.
- **`agent-sre` chaos blackout windows reject times they cannot read.** `BlackoutWindow` accepted any string for `start` and `end`, and `contains` returned `False` when a bound did not parse, so a window written as `9pm`-`11pm`, `21:00`-`24:00` or `21:00:00`-`23:00:00` never blocked anything and chaos ran during it. Both bounds must now be `HH:MM` times on the 24-hour clock, and anything else raises a validation error when the window is created, including from `load_schedules`.
- **`agent-runtime` `DockerDeployer.logs` returns what the agent writes to stderr.** Containers are started without a TTY, so `docker logs` replays the agent's stderr on its own stderr, and `logs` returned only the captured stdout. An agent that logs through Python's `logging` (stderr by default) got an empty or partial result. `logs` now merges the two streams in the order Docker writes them. `KubernetesDeployer.logs` was not affected, since `kubectl logs` prints both streams on stdout.
- **`agent-rag-governance` audits a denied collection with the query's hash.** `RAGGovernor` wrote the `denied` audit entry for a blocked collection with the hash of an empty string, so every denied attempt carried the same `query_hash` and could not be tied to what the agent searched for. The `rate_limited` entry was fixed the same way earlier. The `denied` entry now hashes the actual query (salted by `AGENT_RAG_AUDIT_SALT` when set), for LangChain and LlamaIndex wrappers alike.
- **`agent-sre` `AgentRollout` CRD keeps a step's analysis criteria.** The CRD schema, in both `k8s.generate_crd_manifest()` and the Helm chart, declared a step's `name`, `weight`, `durationSeconds` and `manualGate` but not `analysis`, although `RolloutSpec.to_dict()` writes it and `k8s.Reconciler` reads it. The API server prunes fields a structural schema does not declare, so every step of an applied `AgentRollout` lost its analysis criteria, and `analyze_step` passed it without checking a metric. The schema now declares `analysis` as a list of `metric`, `threshold` and `comparator` (`gte`, `lte` or `eq`, default `gte`).
- **`agent-lightning` `FlightRecorderEmitter.emit_to_store` returns the number of spans it emitted.** It returned the number of spans it read from the recorder, so a span whose `emit_span`/`add_span` call raised was still counted, and a store with neither method got nothing but the return value (and the "Emitted N spans" log line) reported every span as sent. It now counts only the spans the store accepted, as its docstring and the Agent Lightning Fast-Path spec (section 12.1) say.
- **`agent-sre` `RunbookExecutor` reports a failed rollback.** When a step failed, the executor ran the rollback actions of the steps before it and then marked the execution `rolled_back` whenever any of them had a rollback action, even if that action raised, so an execution left half undone read as cleanly rolled back. The rolled-back steps also kept `success`, and `StepStatus.ROLLED_BACK` was never set. Each step whose rollback succeeds is now marked `rolled_back`; the execution is `rolled_back` only when every rollback succeeded, and otherwise stays `failed`, with the rollback error recorded on the step.
- **`agent-discovery` saves reconciliation statuses and scan risk tags to the inventory file.** `Reconciler.reconcile` set each agent's status to `registered` or `shadow` but never wrote the inventory back, and `agent-discovery scan` added the `risk_level` and `risk_score` tags after the last save. With a storage path, both were lost when the process ended, so `agent-discovery inventory` showed every agent as `unknown` after `agent-discovery reconcile` and without risk tags after a scan. `AgentInventory.save()` now persists in-place changes, and `reconcile` and `scan` call it.
- **`agent-sre` `AgentRollout` status matches the CRD schema.** `ResourceStatus.to_dict()` wrote each condition's `lastTransitionTime` as a Unix timestamp (a float), but the CRD schema, in both `k8s.generate_crd_manifest()` and the Helm chart, declares it as a string, so the API server rejects a status update that carries a condition. It also wrote `observedGeneration` and `message`, which the schema did not declare, so they were pruned from every status update. `lastTransitionTime` is now an RFC 3339 UTC time such as `2026-11-01T09:30:00Z`, as Kubernetes conditions use, and the schema declares `status.observedGeneration` (integer) and `status.message` (string).
- **`agent-rag-governance` rejects a negative `max_retrievals_per_minute`.** `RAGPolicy` accepted any value, and `RateLimiter.check` treats only `0` as "no limit", so a negative limit (such as `-1`, often used to mean "unlimited") could never be met and every retrieval raised `RateLimitExceededError` ("exceeded retrieval limit of -1 per 60s"). `RAGPolicy` now raises `ValueError` for a negative limit when it is created, as it already does for a `rate_limit_window_seconds` that is not positive.
- **`a2a-protocol` `TaskEnvelope.fail` leaves the task unchanged when it cannot fail it.** `fail(error)` set `error` before checking the state transition, so calling it on a task that was already complete, failed or canceled raised `ValueError` but still wrote the new error: a completed task serialised as `{"state": "complete", "error": ...}`, and a failed task lost its original error. This also happened through `TrustGate.evaluate_and_gate` when a denied task was already finished. The transition is now checked first, and `error` is set only when the task moves to `failed`.
- **`agent-hypervisor` `HypervisorEventBus.query(limit=0)` returns no events.** `query` kept the last `limit` events with `results[-limit:]`, and `results[-0:]` is the whole list, so `limit=0` returned every matching event, and a negative limit such as `-2` returned all but the two oldest. The same happened through `GET /api/v1/events?limit=...`. `limit=0` now returns an empty list, a negative limit raises `ValueError`, and the endpoint rejects a negative `limit` with a 422 validation error.
- **`agent-os` `GovernanceEventBus.get_history(limit=0)` returns no events.** It kept the last `limit` events with `events[-limit:]`, and `events[-0:]` is the whole list, so `limit=0` returned every recorded event, and a negative limit such as `-2` returned all but the two oldest. `limit=0` now returns an empty list and a negative limit raises `ValueError`, as #4491 did for `agent-hypervisor` (#4660).
- **`agent-marketplace` accepts a Copilot or Claude `plugin.json` whose `author` is an object.** `adapt_to_canonical` copied `author` into `PluginManifest` as given, so an author written as an object (`{"name": "...", "email": "..."}`, the form Claude Code plugin manifests use) or as `null` raised a pydantic `ValidationError`. `agentmesh plugin verify` and `plugin evaluate` catch only `MarketplaceError`, so they crashed with a traceback instead of reporting the manifest. An author object now gives its `name`, or its `email` when it has no name, `null` is treated like a missing author (`"unknown"`), and any other value the canonical manifest rejects raises `MarketplaceError` ("Invalid copilot manifest: ...").
- **`agent-os` `retry` rejects `max_attempts` below 1 and a negative `backoff_base`.** With `max_attempts=0` the decorated function was never called, and each call raised `TypeError: exceptions must derive from BaseException` from the wrapper's `raise last_exc` on `None`. A negative `backoff_base` gave a negative delay, so the first retry raised `ValueError: sleep length must be non-negative` in place of the exception being retried. `retry` now raises `ValueError` for both when the decorator is created.
- **`agent-os` control plane gives an agent created with empty permissions no permissions.** `create_agent_session` fell back to the default permissions with `permissions or ...`, so `create_agent(agent_id, {})` got `FILE_READ` read-only access. It now uses the defaults only when `permissions` is `None`.
- **`HyperLightSandboxProvider` now enforces the session's execution ring in `execute_code`.** `create_session` stored the session's `HyperlightConfig`, which had no `ring` field, so `execute_code` always read the ring as `None` and skipped the ring subprocess gate and the `RingBreachDetector`. A session created with `SandboxConfig(ring=RING_3_SANDBOX)` therefore ran code that the Docker and ACA providers refuse, and its calls were never recorded for breach detection. `HyperlightConfig` now carries `ring` over from `SandboxConfig`, so a Hyperlight session whose ring denies subprocess execution raises `PermissionError` before the guest runs, and a tripped circuit breaker blocks further calls, as on the other two providers. Sessions created without a ring, or without `agent-hypervisor` installed, are unchanged (#4569).

### Added
- **policy-engine: the host default policy dispatcher runs Cedar policies.** The default now routes each policy invocation by engine inside the host itself, so Cargo feature unification cannot change where a policy runs. Rego always goes to the OPA dispatcher AGT selects, keeping its executable selection and bundle behavior, and fails closed without an OPA executable even when another crate in the build enables `agent-control-spec/rego` (in-process regorus). Cedar always goes to the core's built-in in-process evaluator. Hosts that bind the Rust host SDK, the C ABI (`acs_builder_enable_default_policy_dispatcher`) or the Python, Node and .NET defaults can run Cedar-only and mixed Rego and Cedar manifests, with Cedar needing no OPA and the Rego part of a manifest still needing it. Engines other than Rego and Cedar are still rejected up front (#4275).
- **.NET `PolicyEngine.EvaluateAsync`** — added an async evaluation path so external policy backends whose work is I/O-bound (`IExternalPolicyBackend.EvaluateAsync`) are awaited instead of blocked on with `GetAwaiter().GetResult()`. Backends are evaluated sequentially to preserve registration order; the synchronous `Evaluate` keeps its exact prior behavior. The token is honored on entry and before each backend call, so an already-cancelled token throws `OperationCanceledException` (including on the no-backend in-memory path) and no `PolicyDecision` is produced; backend exceptions propagate rather than being turned into a deny, matching `Evaluate` (#3778).
- **OpenCode audit entries carry decision evidence.** Entries now record the decision `reason`, an `argsDigest` identifying the attempted tool arguments without storing them, an optional `principal` (`{ sub, iss? }`) naming who the agent acted for, and a `policyVersion` tying a decision to the policy that produced it. Configured through `AGT_OPENCODE_AUDIT_HMAC_KEY`, `AGT_OPENCODE_PRINCIPAL_SUB` and `AGT_OPENCODE_PRINCIPAL_ISS`. The digest is SHA-256 by default and HMAC-SHA256 when a key of at least 32 bytes is set; a shorter key is refused. The principal is read only from operator configuration, never from tool arguments or model output, and is declared rather than verified (#3668).
- **`AgentControlRuntimeError`** - engine runtime errors raised from the Python SDK now carry `reason` (the reserved `runtime_error:*` code) and `detail` as attributes. It subclasses `RuntimeError`, keeps the same message so existing `except RuntimeError` handlers and message matching are unaffected, and survives `pickle`.
- **`ApprovalResolution.reason`** — a resolver that refuses can say why: `ApprovalResolution.deny(reason)` carries the explanation onto the denial verdict's `message` (through `AgentControl.enforce` and `HostSession`), while the verdict's `reason` keeps the policy's classified code.
- **Codex CLI governance package** — added `@microsoft/agent-governance-codex-cli`, a first-party governance integration for the OpenAI Codex CLI. It adapts the Claude Code governance core over Codex's hook system (`SessionStart`, `UserPromptSubmit`, `PreToolUse`), mapping policy decisions onto Codex's supported `permissionDecision` schema (deny or allow-by-omission) with fail-closed error handling, and ships an installer (`agt-codex install/status/uninstall`), a default developer-protection policy, and tests. Implements RFC #3408 and adopts the in-flight core hardening for this package: the seam-based audit-log rollover fix (#3250, originally #1838), the recursive-delete policy tightening (#3251), and the secret-read pattern hardening incl. `/proc/self/environ` (#3295).
- **Python SDK ships the `spec/schema` documents** — `agent_control_specification.schemas` exposes `names()`, `text()` and `load()` over the manifest, approval, `cedar_advice` and `wire/*` JSON schemas, so hosts validate against the shipped contract instead of a hand copy. The files are copies of `policy-engine/spec/schema`, guarded by a drift test.
- **ACS artifact validation API** - added one bounded Rust-core validator for canonical manifest schema checks, typed ACS semantics, and OPA Rego parsing, exposed with the same structured result through Rust, Python, Node, and .NET. The `acs-generator` CLI now consumes this shared SDK surface.
- **Go SDK context accumulation governance** - added workflow-scoped context envelopes, a data-classification sensitivity ladder, aggregation-rule evaluation with unknown-combination escalation, constrain-as-obligations policy mapping, grow-only restriction inheritance, and classified context-transition audit events for parity with the Python implementation (#3084).
- **Rust SDK context accumulation governance** - added workflow-scoped context envelopes, `TopSecret` data classification, aggregation-rule evaluation with unknown-combination escalation, fail-closed action gating, grow-only restriction inheritance, and classified context-transition audit events for parity with the Python implementation (#3084).
- **Healthcare identifier detection in Rust, Go, .NET, and TypeScript** - added separate context-cued detectors for MRNs, NPIs, and health-plan/member/policy identifiers. Health-plan cues accept `health plan` with optional `ID`; member cues accept both `member ID` and `member identification`. All ports use the same Unicode letter, number, and mark continuation boundary. Results carry identifier kinds and value ranges; NPI candidates must pass the 80840-prefixed Luhn check. Letter-initial values require a separator after the cue, and MRN/plan values must contain a digit. The design and initial test fixtures are adapted from Python PR #3754; this detection does not redact or classify data or establish HIPAA/SOC 2 compliance.

### Changed
- **OpenCode audit entries are versioned, and the on-disk schema changed.** Entries written from now on carry `v: 2` and are hashed over a canonical form with keys sorted by UTF-16 code unit (RFC 8785 ordering), so an external verifier can reproduce a hash without knowing property insertion order. Entries without `v` are treated as version 1 and still verify byte for byte, so existing logs keep working and nothing is migrated. The upgrade is one way: once a version 2 entry is written to a file, an older release fails verification on that file and, because a failed chain denies every request, denies everything until the file is moved aside. Two rules close off downgrades: a version 1 entry must carry exactly its six keys, and versions only ever go up within a file (#3668).
- **OpenCode direct-resource denials no longer record the matched path or URL.** The persisted `reason` names the rule that matched and its description instead of the value that matched it, so a denied read of a secret-bearing path or a URL with a token in its query no longer writes that value into the tamper-evident log (#3668).
- **BREAKING: Rust audit entry and framework event struct literals require the new optional `skill_audit_metadata` field.** JSON deserialization remains compatible with payloads that omit it. This source-breaking API addition is intended for the next Rust SDK major release.
- **BREAKING: Python `HostSession` and the `agent_os` adapter runtime send the snapshot contract's keys** — `model_request`, `model_response` and `output` instead of top-level `model`/`messages`/`tools`, `response` and `response.content`, so one manifest binds through `HostSession`, the `agent_os` adapters and the framework adapters alike. `agt migrate` emits the new targets, the stock Rego and Cedar output rules read the new paths (IFC result labels move to the top-level `ifc.result_labels`), and `AGT-SNAPSHOT-1.0.md` documents the shape. See BREAKING_CHANGES.md for the path rewrites.
- **Python `HostSession` honours the manifest approval timeout** — `AgentControl.approval_config` and `NativeRuntimeClient.approval_config` expose the manifest's top-level `approval` section, and `HostSession` now bounds its approval wait by, in order, the explicit `approval_timeout_seconds` argument, the manifest's `approval.timeout_seconds`, then the 300-second default. A manifest that already declares `timeout_seconds` waited 300 seconds before and is now bounded by its own value. The manifest's `on_timeout` is still not honoured; the session's `approval_on_timeout` decides.
- **OpenCode URL policy hardening** — HTTP(S) forms such as `https:host` are canonicalized before existing `urlRules` are evaluated, and HTTP(S) URL authorities containing backslashes are denied regardless of `urlDefaultEffect` to avoid parser ambiguity.
- **BREAKING: `acs-generator` is CLI-only in `0.4.0b0`.** Removed top-level library re-exports such as `GenerationEngine` and `FakeLanguageModel`. Reusable manifest and Rego validation now lives under `agent_control_specification.validation`; the Python SDK moves to `0.3.1b1`.
- **BREAKING: Python policy runtime now uses native ACS only.** Removed the
  compatibility bridge, pre-ACS rule and result types, runtime folder
  resolution, local framework policy interpreters, and legacy policy
  generators. Framework adapters require `AgentControl`; sandbox providers use
  `runtime=` plus explicit `SandboxConfig`.

- **BREAKING: `register_supervisor` rejects levels above 1 000.** Calling
  `SupervisorHierarchy.register_supervisor()` with a `level` exceeding
  `MAX_SUPERVISOR_LEVEL` (1 000) now raises `ValueError`. Previously any
  Python `int` was accepted, but a pathologically large level (e.g.
  `10**100`) made `validate_hierarchy()` hang — a denial-of-service vector
  when levels come from attacker-influenced configuration.
  `TrustRoot.validate_supervisor` mirrors the bound. The constant lives in
  `agent_os._supervisor_constants` so both modules import a single
  definition. (#3788)

### Fixed
- **`AgentControlBlocked` and `AgentControlSuspended` survive pickling** - both are rebuilt from their constructor arguments when loaded back from a pickle, so they propagate out of `multiprocessing` and `concurrent.futures` process workers instead of failing with a `TypeError`.
- **Python tool adapters advance `tool_call_count`** — `guard_tool()`, `guard_mcp_tool()`, `guard_langchain_tool()`, the Semantic Kernel helpers, `guard_foundry_agent()` and `AgentControl.run_tool()` / `protect_tool()` accept a `SnapshotBuilder` as `snapshot=`. Each call is then evaluated against the builder's current envelope and `tool_call_count` advances once the pre-check permits it, so a `budgets` cap on tool calls no longer fails open, including for concurrent calls on one builder. A plain mapping is unchanged: the host advances the counters. Hosts must not also call `record_tool_call` for calls governed this way. The LiteLLM proxy guardrail is not covered and still evaluates from a fixed mapping.
- **`agentmesh` package import cost** — `agentmesh/__init__.py` imported every
  layer (client, identity, trust, reward, telemetry) eagerly at module level,
  so `import agentmesh.governance` alone cost ~3.5s cold, dominated by
  `agentmesh.identity`'s httpx-based external JWKS federation code pulled in
  transitively through `agentmesh.client`. Every public name is now resolved
  from its owning submodule on first access via a PEP 562 module
  `__getattr__`, cutting a cold `import agentmesh.governance` to ~0.8s with no
  API changes — existing `from agentmesh import AgentMeshClient`-style access
  still works, just pays the cost on first access instead of at import time
  (#3923).
- **.NET numeric equality/inequality in policy-rule conditions** -- `PolicyRule` conditions such as `count == 5` and `score != 3.14` now evaluate numeric literals (integers, decimals, and negatives) instead of failing to match, and numeric `!=` matches when the field is missing or non-numeric so deny rules fail closed. Numeric operands are parsed with the invariant culture so evaluation is deterministic across host locales (#3205).
- **`agent-governance-toolkit-core` and `[full]` no longer require `agt-policies`
  as a base dependency.** `agt-policies>=5.1.0` (requiring an unpublished
  `agent-control-specification>=0.4.0b0`) had become a base dependency, blocking
  `pip install`. Moved `agt-policies` to an opt-in `migrate` extra, existing
  `agt migrate` users now need `pip install agent-governance-toolkit-core[migrate]`,
  and made `agent-control-specification>=0.4.0b0,<0.5.0` a direct base
  dependency instead, matching the version `agent_os` actually requires. A
  resolvable PyPI install of `agent-governance-toolkit-core` still depends on
  `agent-control-specification` 0.4.0b0 and `agt-policies` 5.1.0 being
  published, tracked in #4019.
- **Credential redactor boundary anchors (TypeScript, Rust, Python)** ,
  `AuditLogger` (TypeScript) and `CredentialRedactor` (Rust) contained
  boundary anchors that treated `_` (and, for OpenAI/Google, `-`) as
  boundary-blocking characters, so a valid secret annotated with `_old` or
  preceded by `session_` passed through unredacted. TypeScript now uses
  `(?<![A-Za-z0-9])` / `(?![A-Za-z0-9])` lookaround anchors; Rust
  `is_left_boundary_char` / `is_right_boundary_char` now reject only ASCII
  alphanumerics (plus `-` for Slack, with a Google hyphen superset exception).
  In Python, the OpenAI right anchor is updated from `\b` to
  `(?![A-Za-z0-9])` (the remaining boundary anchors were fixed on main by
  #3853). The `content_scanner.py` SSN pattern in `agent-rag-governance` is
  also updated to accept space and dot separators and use the consistent
  lookaround anchor, closing the detection-disagreement gap with
  `credential_redactor.py` (#3933, #3815). C# fixes will land separately
  in #3934.
- **BREAKING: `Policy.scope` is now validated at construction (Python, TS,
  .NET).** A misspelled scope (e.g. `"organisation"`, `"Agent"`, `""`) was
  silently demoted to `GLOBAL`, which under `most_specific_wins` could flip
  a deny into an allow.  The fix rejects invalid scopes at load time and
  logs a warning on the runtime fallback path.  The TypeScript `PolicyScope`
  enum gains the `Organization` member for parity with Python and .NET.
  Policies with misspelled scopes that were previously loaded (and silently
  weakened) will now fail to load, this is the desired behavior.  (#3536)
- **Spell check no longer reports the base branch's own history as a
  contributor's changes** — `scripts/ci/changed_lines.py` diffed from the tip of
  the base branch, so on a branch behind `main` every line `main` had since
  rewritten counted as newly added. A branch 34 commits behind reported 160,102
  added lines instead of 142, and the spell-check job scoped to them checked
  repository-wide vocabulary. The base is now resolved to its merge base, and
  the depth-limited base fetch in `spell-check.yml` is gone because it truncated
  the history that resolution needs.
- **Supervisor hierarchy gap scan no longer hangs and now reports all missing
  levels** — `validate_hierarchy()` iterated `range(1, max_level + 1)`,
  which was O(max_level). The gap scan now walks the sorted set of occupied
  levels anchored at 0 (O(n log n + g), with g missing levels), so gaps below the
  minimum occupied level are reported correctly. (#3788)

## [5.0.0] - 2026-06-25

### Changed
- **BREAKING: Monorepo-wide v5 alignment.** Bumped all first-party Python, TypeScript, .NET, and Rust packages from `4.1.0` to `5.0.0` (plus the top-level `VERSION` file, the `docs/ARCHITECTURE.md` banner, and the Claude Code plugin/marketplace manifests), and widened internal cross-package version caps from `<5.0` to `<6.0`. This aligns the released version line with the documentation, which already describes Agent Control Specification (ACS) as the AGT 5.0 policy layer (ACS landed in #2747). Third-party dependency caps, the independently-versioned `policy-engine/` ACS engine (`0.3.1-beta`), and the separately-tagged Go module are unchanged; lockfiles regenerate at publish time.

### Added
- **Agent sandbox nono provider** — added `NonoSandboxProvider` to `agt-sandbox`, a Linux/macOS kernel-enforced sandbox backend via the `nono-py` bindings (Landlock / Seatbelt) with filtered egress, native runtime gating, and AST pre-scan; install with `pip install "agt-sandbox[nono]"`.
- **Command denylist enforcement in RingEnforcer** — added `check_command()` method to `RingEnforcer` that validates subprocess commands against a global `DENIED_COMMANDS` list with case-insensitive matching and shell metacharacter stripping (`;`, `&`, `|`) to prevent injection bypasses. Includes comprehensive test coverage in `tests/unit/test_command_denylist.py`.

### Fixed
- **agent-os policy evaluator** - folder-scoped backend decisions now include `policy`, `backend`, `evaluation_ms`, `context_snapshot`, and `timestamp` fields in `audit_entry`, matching the flat evaluation path and eliminating the parity gap when an external backend (OPA / Cedar) returns a decision under folder-scoped evaluation (#2861).

## [4.0.0] - 2026-06-01

### Changed
- **BREAKING: Python package consolidation** — consolidated 45 Python packages into 5 distributions: `agent-governance-toolkit-core`, `agent-governance-toolkit-runtime`, `agent-governance-toolkit-sre`, `agent-governance-toolkit-cli`, and `agent-governance-toolkit[full]`; legacy package names remain as stub redirects for migration continuity (#2668, #2671)
- **BREAKING: Monorepo-wide v4 alignment** — bumped Python, TypeScript, .NET, Rust, and Go packages to `4.0.0` and updated release/publishing flows for the new package layout (#2669, #2671)
- **Consolidated PII detection patterns into a single shared constant** in `agent_os.integrations.base` ([#2635](https://github.com/microsoft/agent-governance-toolkit/issues/2635)). The four per-adapter copies (`langchain_adapter`, `autogen_adapter`, `crewai_adapter`, `bedrock_adapter`) now import the shared `PII_PATTERNS` tuple so future adapters cannot silently drift out of sync. The shared constant is the union of patterns previously used across all four adapters, which means LangChain, AutoGen, and CrewAI now also block credit-card PII (previously a Bedrock-only check). `bedrock_adapter._PII_RE` remains as a back-compat alias to the shared constant.
- **mesh-registry**: `POST /reputation` now also increments session counters via the same dispatch path, so a simple reputation update is equivalent to a session start + complete pair. ([#2659](https://github.com/microsoft/agent-governance-toolkit/pull/2659))

### Added
- **TEE keystore abstraction** — async key-store primitives with `TEEKeyHandle`, `SoftwareKeyHandle`, `LocalTEEKeyStore`, and `MockSKRKeyStore` for attested and software-backed key management (ADR 0010 PR 3) (#2735)
- **New governed CLI packages** — added first-party governance packages for OpenCode (`@microsoft/agent-governance-opencode`), Antigravity CLI (`@microsoft/agent-governance-antigravity-cli`), and Claude Code (`@microsoft/agent-governance-claude-code`) with package wiring, docs, examples, and release automation (#2658, #2554, #2457)
- **Entra-signed JWT verification for AgentMesh** — mesh-relay now validates Entra JWTs on the WebSocket `connect` frame, and mesh-registry adds `/v1/registry/verify` for upgrading agents to verified tier with verified app/tenant metadata, pubkey fallback, and per-agent session counters (`sessions_started`, `sessions_completed`, `sessions_aborted`, `completion_rate`) (#2659, #2719)
- **Wire-protocol-aware policy evaluation across all SDKs** — added SQL- and Kubernetes-aware policy facets to TypeScript, Rust, Go, and .NET so decisions can key off protocol metadata instead of raw text alone (#2553, #2534, #2535, #2537)
- **Credential injection and offload across all SDKs** — added governed credential materialization/offload flows for agent tool calls in TypeScript, Rust, Go, and .NET (#2481, #2535)
- **Credential redaction expansion** — broadened secret/credential redaction coverage across C#, Python, TypeScript, and Rust surfaces (#2737)
- **Sandbox and shell governance** — added a sandbox subprocess code scanner and OpenShell shell interception to inspect code execution paths before launch (#2705, #2704)
- **LangGraph v1.0 governance adapter** — added LangGraph 1.0 support plus stale-auth fingerprinting to catch reused or expired auth context (#2694)
- **AGT test replay engine** — added policy regression replay tooling for replaying captured decision traces against current evaluators (#2619)
- **Cedarling-AgentMesh integration** — added Cedarling community integration plus injected Cedarling-instance support and runnable examples (#2399, #2460)
- **Agent sandbox ACA provider refresh** — updated the Azure Container Apps provider and quickstart for the `0.1.0b1` SDK line (#2675)
- **New runtime and telemetry features** — added a governed-agent-in-10-min demo, Rust feature-gated OTel policy telemetry, a feature-gated Rust `agt` operator CLI, stronger Rust prompt-guard corpora/thresholds, MCP-scan primitive metadata inspection, expanded audit fields (`arguments_hash`, `approver_did`, `policy_version`, `issued_at`, `completed_at`), and registry atomic reputation updates with broader JWKS error handling (#2614, #2539, #2513, #2440, #2438, #2473, #2532, #2733)

### Security
- **Broadened SSN PII regex across integration adapters** ([#2635](https://github.com/microsoft/agent-governance-toolkit/issues/2635), [#2636](https://github.com/microsoft/agent-governance-toolkit/pull/2636)) — the dashed-only `\b\d{3}-\d{2}-\d{4}\b` regex used by the LangChain, AutoGen, CrewAI, and Bedrock adapters to detect SSNs in memory writes and outbound messages was trivially bypassed by space-, dot-, or no-separator variants such as `123 45 6789`, `123.45.6789`, and `123456789`. The pattern is now `\b\d{3}[\s.-]?\d{2}[\s.-]?\d{4}\b`, matching the YAML policy pack fix from [#2594](https://github.com/microsoft/agent-governance-toolkit/pull/2594) / [#2469](https://github.com/microsoft/agent-governance-toolkit/issues/2469).
- **mesh-relay**: when Entra verification is enabled (`AGENTMESH_ENTRA_AUDIENCE` set), the `connect` frame MUST carry a valid Entra JWT. Empty/missing `token` is rejected immediately — there is no silent fallback to the legacy shared-secret path. Closes an auth-bypass surfaced in PR #2659 review where a peer could skip JWT verification by omitting the `token` field.
- **mesh-identity (entra_verifier)**: hard upper bound on stale JWKS cache via `AGENTMESH_ENTRA_JWKS_MAX_STALE_SECS` (default 24h). Beyond the budget, refetch failures fail closed rather than serving from an indefinitely-stale cache. Bounds the window in which a key rotated OUT of the live JWKS remains usable.
- **mesh-identity (entra_verifier)**: pre-validate the JWT header `alg` against `ALLOWED_SIGNING_ALGORITHMS` BEFORE the JWKS lookup. Defense-in-depth against algorithm-confusion attacks (e.g. attacker presents `alg: HS256` hoping the JWK public-key bytes get reused as an HMAC secret); also avoids a wasted network round-trip on obviously-bad tokens.
- **Closed authorization bypasses** in the stateless kernel and execute API; resolved a direct-URL policy bypass in resource validation; and added proof-of-possession enforcement on registry registration and registry endpoints (#2644, #2541, #2542, #2533)
- **Hardened trust boundaries** — tightened POP and capability-grant auth, blocked signing-oracle and unknown-DID auto-trust paths, hardened JWKS/revocation trust fetch and URL allowlist matching, and added registration auth guardrails (#2632, #2633, #2546)
- **Sandbox and service hardening** — hardened the in-process sandbox against stdlib escape paths, added bearer auth and route/credit protections to cloud-board, and expanded mute-agent with 11 red-team regression tests (#2631, #2645, #2690)
- **Additional hardening** — strengthened release automation against unsafe inputs, hardened `AsyncTrustPolicyEvaluator` locking, bound mTLS certificates to Ed25519 identity keys, made workflow designer exports fail closed, hardened trust dashboard HTML rendering, and prevented silent fallback to the mock policy evaluator (#2654, #2448, #2476, #2471, #2472, #2484)
- **Dependency security** — raised the minimum `setuptools` version to `78.1.1` for the published CVE fix (#2752)

### Fixed
- **CI stabilization** — fixed PyJWT/click/rich dependency issues, OPA/Cedar and LangGraph skip markers, conftest imports, flaky package-matrix behavior, and related test-matrix breakage across the consolidated Python package layout (#2720, #2721, #2722, #2723)
- **Build and release fixes** — fixed the Mastra DTS build, updated CI workflow paths after the `packages/` layout migration, and stabilized ESRP/PyPI publishing for the consolidated distributions (#2751, #2712)
- **Various dependency bumps** — refreshed 50+ dependencies across Python, TypeScript, .NET, Rust, docs, and tooling during the v4 line (#2395-#2750)

### Documentation
- **Documentation overhaul** — rewrote the README for clarity, refreshed the homepage and docs site narrative, updated architecture diagrams, and tightened package/install guidance for the consolidated v4 experience (#2407, #2561, #2486, #2524, #2526, #2579)
- **Security and governance documentation** — expanded `SECURITY.md` and the threat model, added CHARTER and succession-planning material, updated Code of Conduct to Contributor Covenant v2.1, and added supply-chain impersonation guidance plus an error-handling guide (#2514, #2510, #2511, #2512, #2613, #2550)
- **Standards, tutorials, and localization** — added ADR-0026 (Foundry AI Gateway PDP), ADR-0028 (AGT Studio), ADR-0029 (policy distribution), the NSA MCP compliance mapping, 60+ tutorial improvements, and Traditional Chinese (`zh-TW`) translations (#2536, #2639, #2691, #2562, #2725)

## [3.2.1] - 2026-04-22

### Fixed
- **TypeScript SDK**: Fixed build compatibility with TypeScript 6.0 — encryption modules (X3DHKeyManager, MeshClient, SecureChannel, DoubleRatchet) now correctly exported from npm package
- **TypeScript SDK**: Fixed `@noble/hashes` import paths (`sha256` → `sha2` module rename)
- **TypeScript SDK**: Replaced removed `edwardsToMontgomeryPriv/Pub` with manual SHA-512 + RFC 7748 clamping
- **TypeScript SDK**: Added Jest `moduleNameMapper` + `transformIgnorePatterns` for ESM `@noble/*` packages

## [3.2.0] - 2026-04-22

### Added
- **AgentMesh Wire Protocol v1.0** specification (`docs/specs/AGENTMESH-WIRE-1.0.md`)
- **TypeScript E2E Encryption** — X3DH + Double Ratchet + SecureChannel ported to `@microsoft/agentmesh-sdk`
- **MeshClient** — high-level relay transport with plaintext peers, KNOCK pending queue, wsFactory hook
- **Registry Service** — first-party agent registry with pre-key bundles, discovery, presence, reputation
- **Relay Service** — store-and-forward WebSocket relay with 72h TTL offline inbox
- Clean-room IP statement and recommended crypto libraries (Appendix A-B of wire spec)

### Fixed
- CI lint errors in encryption modules
- Dependency scan allowlist for mkdocs-minify-plugin## [3.1.1] - 2026-04-21

### Added
- **E2E Encrypted Agent Messaging** — Signal protocol (X3DH + Double Ratchet) for agent-to-agent channels with per-message forward secrecy (#1222, #1223, #1224, #1226)
  - `agentmesh.encryption.x3dh` — X3DH key agreement using Ed25519 identity keys
  - `agentmesh.encryption.ratchet` — Double Ratchet with ChaCha20-Poly1305 encryption
  - `agentmesh.encryption.channel` — SecureChannel high-level send/receive API
  - `agentmesh.encryption.bridge` — EncryptedTrustBridge gates channels on trust verification
  - 61 tests across all encryption modules
- **GitHub Pages documentation site** — MkDocs Material at microsoft.github.io/agent-governance-toolkit (#1186)
- **BinSkim binary security analysis** for .NET SDK in CI (#1245)
- **Customer FAQ** — 13 technical Q&As for customers, partners, and evaluators (#1171, #1185)
- **Tutorial 32** — E2E Encrypted Agent Messaging (#1227)
- **Tutorial 33** — Offline-Verifiable Decision Receipts (#1197)
- **Entra Agent ID bridge tutorial** — DID ↔ Entra identity integration (#1166)
- **Chaos testing tutorial** for AI agents with Agent SRE (#1184)
- **ISO 42001 alignment assessment** (#1183)
- **sb-runtime governance skill** — signed decision receipts with Veritas Acta format (#1203)
- **Physical attestation example** — cold chain sensor governance receipts (#1168)
- **protect-mcp governed example** — Cedar policies + signed receipts (#1159)
- **Container images** — GHCR publishing for AgentMesh components (#1192)
- **.NET SDK**: MCP security namespace, kill switch, lifecycle management (#1021, #1065)
- **Go SDK**: MCP security, execution rings, lifecycle management (#1066)
- **Rust SDK**: Execution rings and lifecycle management (#1067)
- **Graph API group membership sync** for Entra Agent ID bridge (#1191)
- **Workshop materials** — 2-hour AI agent governance session (#1195)

### Security
- Address all 106 open code scanning alerts (#1211)
- Address 14 code scanning alerts (#1211)
- Remove hardcoded credentials flagged by generic secret scanning (#1217)
- Upgrade axios to 1.15.0 for CVE-2026-40175, CVE-2025-62718 (#966)
- Address 6 Dependabot security vulnerabilities (#1212)
- Resolve CodeQL syntax errors (#1213)
- Harden new packages against audit findings (#944)
- XSS, curl|bash, CORS, PII leak, path traversal fixes (#945)

### Fixed
- **ESRP NuGet signing** — add AuthCertName for cert-based auth, fix Windows agent requirement (#1022, #1207, #1208, #1210, #1214, #1232, #1233)
- **CI path filters** — docs-only PRs drop from ~14 checks to ~4 (#1019)
- **CI concurrency groups** — cancel stale duplicate runs on branch updates (#1019)
- Remove pi-mono integration breaking dependency scan (#1190)
- Fix lint errors in encryption modules (#1248)
- Add mkdocs-minify-plugin to dep scan allowlist (#1247)
- Align the LotL prevention example with the policy schema used in that release
- Standardize DID method to did:agentmesh across all SDKs (#1170)
- Downgrade rand 0.9.3 to 0.8.5 for ed25519-dalek compatibility (#1178)
- Fix container publish workflow matrix issues (#1239, #1240, #1241, #1243)
- Rewrite production policy examples to the schema used in that release (#1011)

### Documentation
- **OpenClaw sidecar** — comprehensive rewrite with verified API examples and working demo (#1163, #1164, #1167)
- v3.1.0 release announcement in README with PyPI badge (#1019)
- OWASP ASI-07 updated with Signal protocol E2E encryption (#1242)
- Governance Maturity Model blog post (#1182)
- Blog post comparing AI agent governance approaches (#1193)
- docs/GOVERNANCE.md, docs/MAINTAINERS.md, docs/ROADMAP.md for foundation submission (#1215)
- Attribution & prior art policy (#1219)
- Sync audit redaction wording with current code (#1014)
- Address external critic gaps in limitations and threat model (#1017, #1025)

### Dependencies
- Bump 25+ dependencies across Python, TypeScript, .NET, and Rust packages


## [3.1.0] - 2026-04-11

### Added
- **Unified `agt` CLI** with plugin discovery, doctor command, and 79 tests (#924)
- **Governance Dashboard** — real-time agent fleet visibility (#925)
- **Agent Lifecycle Management** — provisioning to decommission (#923)
- **Agent Discovery Package** — shadow AI discovery & inventory (#921)
- **Quantum-Safe Signing** — ML-DSA-65 alongside Ed25519 (#927)
- **Vendor Independence Enforcement** across all core packages
- **OWASP ASI 2026 Taxonomy Migration** with reference architecture
- **PromptDefenseEvaluator** — 12-vector prompt audit (#854)
- **EU AI Act Risk Classifier** (`agentmesh.governance.EUAIActRiskClassifier`) — structured risk classification per Article 6 and Annex III, with Art. 6(1) Annex I safety-component path, Art. 6(3) exemptions, GDPR Art. 4(4) profiling override, and configurable YAML categories for regulatory updates (#756)

### Security
- Patched dependency verification bypass and trust handshake DID forgery (#920)
- **Hardened CLI Error Handling** — standardized sanitized JSON error output across all 7 ecosystem tools to prevent internal information disclosure (CWE-209)
- **Audit Log Whitelisting** — implemented strict key-whitelisting in `agentmesh audit` JSON output to prevent accidental leakage of sensitive agent internal state
- **CLI Input Validation** — added regex-based validation for agent identifiers (DIDs/names) in registration and verification commands to prevent injection attacks

### Fixed
- Repo hygiene: MIT headers, compliance disclaimers, dependency confusion, network bindings (#926)
- CI: pyyaml added to agent-compliance direct dependencies
- Code samples updated to v3 API
- Various dependency bumps (cryptography, path-to-regexp, etc.)

### Documentation
- Modern Agent Architecture overview for enterprise sharing
- NIST AI RMF 1.0 alignment assessment
- MCP governance consolidated into docs/compliance/
- Policy-as-code tutorial chapter 4
- Added `EUAIActRiskClassifier` usage example and API docs to `packages/agent-mesh/README.md`
- Updated `QUICKSTART.md` and `Tutorial 04 — Audit & Compliance` with secure JSON error handling examples and schema details
- Added "Secure Error Handling" sections to primary documentation to guide users on interpreting sanitized machine-readable outputs

### Added
- Added optional runtime evidence mode for `agt verify` with `--evidence` and `--strict`.


## [3.0.2] - 2026-04-02

### Security
- Comprehensive security audit remediation (29 findings fixed)
- CI injection prevention: moved all github.event expressions to env blocks
- Supply chain hardening: dependency confusion fixes, npm lockfiles, Dockerfile pinning
- Docker/infra: removed hardcoded passwords, wildcard CORS, added .dockerignore exclusions
- Code quality: XSS prevention in VS Code webviews, Rust panic safety
- Version pinning compliance across all pyproject.toml and Cargo.toml files
- Extended dependency confusion detection script coverage

## [3.0.1] - 2026-04-01

### Added
- Rust SDK (`agentmesh` crate) for native governance integration
- Go SDK module for policy, trust, audit, and identity
- Trust report CLI command (`agentmesh trust report`)
- Secret scanning workflow (Gitleaks)
- 4 new fuzz targets (prompt injection, MCP scanner, sandbox, trust scoring)
- Dependabot coverage expanded to 13 ecosystems (+ cargo, gomod, nuget, docker)
- 7 new tutorials (Rust SDK, Go SDK, delegation chains, budgets, security, SBOM, MCP scan)
- ESRP Release publishing for Rust crates (crates.io)
- Entra Agent ID adapter for managed identity integration
- Secure code generation templates with AST validation
- SBOM generation (SPDX/CycloneDX) with Ed25519 artifact signing
- Tenant isolation checklist and private endpoint deployment examples

### Fixed
- ADO build failures: shebang position (TS18026), Express 5 type narrowing (TS2345)
- NuGetCommand@2 → DotNetCoreCLI@2 for Ubuntu 24.04 compatibility
- path-to-regexp ReDoS vulnerability (8.3.0 → 8.4.0)
- Python 3.10 CI matrix exclusions for packages requiring >=3.11
- TypeScript eslint peer dependency conflicts resolved
- Rust crate dependency pins (rand 0.8, sha2 0.10, thiserror 1)
- Ruff lint errors in agent-sre (E741, F401, E401)
- Policy provider test mock contract alignment
- Dify integration removed from CI (archived package)
- Notebook dependency scanner regex hardened

### Changed
- docs/PUBLISHING.md rewritten with full Microsoft compliance policies (MCR, ESRP, Conda, PMC)
- Branch protection: 13 required status checks, dismiss stale reviews, squash-only merges
- README updated with 5 SDK languages, 20+ framework integrations, security tooling table


## [3.0.0] - 2026-03-26

### Changed
- **Official Microsoft-Signed Public Preview** — all packages are now published
  via ESRP Release with Microsoft signing
- All package descriptions updated from "Community Edition" to "Public Preview"
- All Development Status classifiers standardized to "4 - Beta"
- Package `agent-lightning` renamed to `agentmesh-lightning` on PyPI
- All personal author references replaced with Microsoft Corporation
- Contact email updated to agentgovtoolkit@microsoft.com

### Fixed
- Removed all merge conflict markers from docs
- Updated all old PyPI package name references (agent-runtime → agentmesh-runtime,
  agent-lightning → agentmesh-lightning) across README, QUICKSTART, tutorials,
  workflows, and scripts
- ESRP pipeline service connection hardcoded for ADO compile-time requirement
- ESRP pipeline `each` directive syntax fixed in Verify stages
- License format updated to SPDX string (setuptools deprecation fix)

## [2.3.0] - 2026-03-26

### Added
- MCP server allowlist/blocklist and plugin trust tiers (#425, #426)
- Plugin schema adapters and batch evaluation (#424, #429)
- Governance policy linter CLI command (#404)
- Pre-commit hooks for plugin manifest validation (#428)
- GitHub Actions action for governance verification (#423)
- Event bus, task outcomes, diff policy, and sandbox provider (#398, #396, #395, #394)
- Graceful degradation, budget policies, and audit logger (#410, #409, #400)
- JSON schema validation for governance policies (#305, #367)
- 14 launch-ready tutorials (07–20) covering all toolkit features
- Tutorials landing page README with learning paths (#422)
- Copilot instructions with PR review checklist (#413)
- Pytest markers for slow and integration tests (#375)
- Reference integration example for plugin marketplace governance (#427)

### Changed
- Renamed PyPI package `agent-runtime` → `agentmesh-runtime` (name collision with AutoGen) (#444)
- Renamed PyPI package `agent-marketplace` → `agentmesh-marketplace` (#439)
- Renamed PyPI package `agent-lightning` → `agentmesh-lightning` (name collision on PyPI)

### Fixed
- ESRP pipeline `each` directive syntax in Verify stages
- ESRP pipelines updated to use `ESRP_CERT_IDENTIFIER` secret
- Hardcoded service connection name (ADO compile-time requirement) (#421)
- License format updated to SPDX string (setuptools deprecation) in agent-compliance and agent-lightning
- Corrected license reference in AgentMesh README from Apache 2.0 to MIT (#436)
- .NET GovernanceMetrics test isolation — flush listener before baseline (#417)
- Dependency confusion + pydantic dependency fix (#412)
- Enforced maintainer approval for all external PRs (#392)

### Security
- Moved all ESRP config to pipeline secrets (#370)

### Documentation
- Standardized package README badges (#373)
- Added README files to example and skill integration directories (#371, #372, #390)
- Added requirements for example directories (#372)

## [2.2.0] - 2026-03-17

### Added
- ESRP Release ADO pipeline for PyPI publishing (`pipelines/pypi-publish.yml`)
- ESRP Release ADO pipeline for npm publishing (`pipelines/npm-publish.yml`)
- npm build + pack job in GitHub Actions publish workflow
- Community preview disclaimers across all READMEs, release notes, and package descriptions
- `docs/PUBLISHING.md` guide covering PyPI, npm, and NuGet publishing requirements
- `agent-runtime` re-export wrapper package (`src/agent_runtime/__init__.py`)
- `releases/RELEASE_NOTES_v2.2.0.md`
- `create_policies_from_config()` API — load security policies from YAML config files
- `SQLPolicyConfig` dataclass and `load_sql_policy_config()` for structured policy loading
- 10 sample policy configs in `examples/policies/` (sql-safety, sql-strict, sql-readonly, sandbox-safety, prompt-injection-safety, mcp-security, semantic-policy, pii-detection, conversation-guardian, cli-security-rules)
- Configurable security rules across 7 modules: sandbox, prompt injection, MCP security, semantic policy, PII detection, conversation guardian, CLI checker

### Changed
- GitHub Actions `publish.yml` no longer publishes to PyPI (build + attest only)
- Python package author updated to `Microsoft Corporation` with team DL (all 7 packages)
- npm packages renamed to `@microsoft` scope (from `@agentmesh`, `@agent-os`, unscoped)
- npm package author set to `Microsoft Corporation` (all 9 packages)
- All package descriptions prefixed with `Community Edition`
- License corrected to MIT where mismatched (agent-mesh classifier, 2 npm packages)

### Deprecated
- `create_default_policies()` — emits runtime warning directing users to `create_policies_from_config()` with explicit YAML configs

### Security
- Expanded SQL policy deny-list to block GRANT, REVOKE, CREATE USER, EXEC xp_cmdshell, UPDATE without WHERE, MERGE INTO
- Externalized all hardcoded security rules to YAML configuration across 7 modules

### Fixed
- `agent-runtime` build failure (invalid parent-directory hatch reference)
- Missing `License :: OSI Approved :: MIT License` classifier in 3 Python packages
- Incorrect repository URLs in 2 npm packages

## [2.1.0] - 2026-03-15

### 🚀 Highlights

**Multi-language SDK readiness, TypeScript full parity, .NET NuGet hardening, 70+ commits since v1.1.0.** This release makes the toolkit a true polyglot governance layer — Python, TypeScript, and .NET are all first-class citizens with install instructions, quickstarts, and package metadata ready for registry publishing.

### Added

- **TypeScript SDK full parity** (— PolicyEngine + AgentIdentity) — rich policy evaluation with 4 conflict resolution strategies, expression evaluator, rate limiting, YAML/JSON policy documents, Ed25519 identity with lifecycle/delegation/JWK/JWKS/DID export, IdentityRegistry with cascade revocation. 136 tests passing. (#269)
- **@microsoft/agentmesh-sdk 1.0.0** — TypeScript package now publish-ready with `exports` field, `prepublishOnly` build hook, correct `repository.directory`, MIT license.
- **Multi-language README** — root README now surfaces Python (PyPI), TypeScript (npm), and .NET (NuGet) install sections, badges, quickstart code, and a multi-SDK packages table.
- **Multi-language QUICKSTART** — getting started guide now covers all three SDKs with code examples.
- **Semantic Kernel + Azure AI Foundry** added to framework integration table.
- **5 standalone framework quickstarts** — one-file runnable examples for LangChain, CrewAI, AutoGen, OpenAI Agents, Google ADK.
- **Competitive comparison page** — vs NeMo Guardrails, Guardrails AI, LiteLLM, Portkey (`docs/COMPARISON.md`).
- **GitHub Copilot Extension** — agent governance code review extension for Copilot.
- **Observability integrations** — Prometheus, OpenTelemetry, PagerDuty, Grafana (#49).
- **NIST RFI mapping** — question-by-question mapping to NIST AI Agent Security RFI 2026-00206 (#29).
- **Performance benchmarks** — published docs/BENCHMARKS.md with p50/p99 latency, throughput at 50 concurrent agents (#231).
- **6 comprehensive governance tutorials** — policy engine, trust & identity, framework integrations, audit & compliance, agent reliability, execution sandboxing (#187).
- **Azure deployment guides** — AKS, Azure AI Foundry, Container Apps, OpenClaw sidecar.

### Changed

- **agent-governance** (formerly `ai-agent-compliance`): Renamed PyPI package for better discoverability.
- **README architecture disclaimer** reframed from apology to confidence — leads with enforcement model, composes with container isolation (#240).
- **README tagline** updated for OWASP 10/10 discoverability.
- **.NET NuGet metadata** enhanced — Authors, License, RepositoryUrl, Tags, ReadmeFile in csproj.
- All example install strings updated from `ai-agent-compliance[full]` to `agent-governance[full]`.
- Demo fixed: legacy `agent-hypervisor` path → `agent-runtime`.
- docs/BENCHMARKS.md: fixed stale "VADP version" reference.

### Fixed

- Demo fixed: legacy `agent-hypervisor` path → `agent-runtime`.
- docs/BENCHMARKS.md: fixed stale "VADP version" reference.
- **.NET bug sweep** — thread safety, error surfacing, caching, disposal fixes (#252).
- **Behavioral anomaly detection** implemented in RingBreachDetector.
- **CLI edge case tests** and input validation for agent-compliance (#234).
- **Cross-package import errors** breaking CI resolved (#222).
- **OWASP-COMPLIANCE.md** broken link fix + Copilot extension server hardening (#270).

### Security

- **CostGuard org kill switch bypass** — crafted IEEE 754 inputs (NaN/Inf/negative) could bypass organization-level kill switch. Fixed with input validation + persistent `_org_killed` flag (#272).
- **CostGuard thread safety** — bound breach history + Lock for concurrent access (#253).
- **ErrorBudget._events** bounded with `deque(maxlen=N)` to prevent unbounded growth (#172).
- **VectorClock thread safety** + integrity type hints (#243).
- Block `importlib` dynamic imports in sandbox (#189).
- Centralize hardcoded ring thresholds and constants (#188).

### Infrastructure

- Phase 3 architecture rename propagated across 52 files (#221).
- Deferred architecture extractions — slim OS init, marketplace, lightning (#207).
- Architecture naming review and layer consolidation (#206).
- agentmesh-integrations migrated into monorepo (#138).
- CI test matrix updated with agentmesh-integrations packages (#226).
- OpenSSF Scorecard improved from 5.3 to ~7.7 (#113, #137).

### Install

```bash
# Python
pip install agent-governance-toolkit[full]

# TypeScript
npm install @microsoft/agentmesh-sdk

# .NET
dotnet add package Microsoft.AgentGovernance
```

## [2.0.2] - 2026-03-12

### Changed

- **agent-runtime**: Version bump to align with mono-repo versioning

### Security

- Block `importlib` dynamic imports in sandbox (#189)

## [2.0.1] - 2026-03-11

### Changed

- **agent-runtime**: Centralize hardcoded ring thresholds and constants (#188)

## [1.1.0] - 2026-03-08

### 🚀 Highlights

**15 issues closed, 339+ tests added, 12 architectural features shipped** — in 72 hours from first analysis to merged code. This release transforms the toolkit from a well-structured v1.0 into an enterprise-hardened governance layer with real adversarial durability.

### Added — Security & Adversarial Durability

- **Policy conflict resolution engine** — 4 declared strategies (`DENY_OVERRIDES`, `ALLOW_OVERRIDES`, `PRIORITY_FIRST_MATCH`, `MOST_SPECIFIC_WINS`) with 3-tier policy scope model (global → tenant → agent) and auditable resolution trace. Answers the question every security architect will ask: "if two policies conflict, which wins?" (#91)
- **Session policy pinning** — `create_context()` now deep-copies policy so running sessions get immutable snapshots. Mid-flight policy mutations no longer leak into active sessions. (#92)
- **Tool alias registry** — Canonical capability mapping for 7 tool families (30+ aliases) prevents policy bypass via tool renaming. `bing_search` can no longer dodge a `web_search` block. (#94)
- **Human-in-the-loop escalation** — `EscalationPolicy` with `ESCALATE` tier, `InMemoryApprovalQueue`, and `WebhookApprovalBackend`. Adds the suspend-and-route-to-human path required by regulated industries (healthcare, finance, legal). (#81)

### Added — Reliability & Operations

- **Inter-package version compatibility matrix** — `doctor()` function with runtime compatibility checking across all 5 packages. Detects silent version skew before it causes trust handshake failures. (#83)
- **Credential lifecycle management** — Wired `RevocationList` into `CardRegistry.is_verified()` so revoked credentials are actually rejected. Key rotation now has a kill path. (#82)
- **File-backed trust persistence** — `FileTrustStore` with JSON persistence, atomic writes, and thread safety. Trust scores survive agent restarts — misbehaving agents can no longer reset reputation by crashing. (#86)
- **Policy schema versioning** — `apiVersion` field with validation, migration tooling, and deprecation warnings. Schema evolution in v1.2+ won't silently break existing policy files. (#87)

### Added — Supply Chain & Certification (PR #99)

- **Bootstrap integrity verification** — `IntegrityVerifier` hashes 15 governance module source files and 4 critical function bytecodes (SHA-256) against a published `integrity.json` manifest. Detects supply chain tampering before any policy evaluation occurs. (#95)
- **Governance certification CLI** — `agent-governance verify` checks all 10 OWASP ASI 2026 controls, generates signed attestations, and outputs shields.io badges for README embedding. `agent-governance integrity --generate` creates baseline manifests for release signing.

### Added — Governance Enhancements (PR #90)

- **SIGKILL-analog process isolation** — Real `os.kill(SIGKILL)` for Linux, `TerminateProcess` for Windows, with PID tracking and cgroup integration. Not a simulated kill — actual process-level termination. (#77)
- **OpenTelemetry observability** — `GovernanceTracer` with distributed traces, span events for policy checks, custom metrics (policy evaluations, violations, latency histograms), and OTLP exporter integration. (#76)
- **Async concurrency safety** — `asyncio.Lock` guards on shared state, `ConcurrencyStats` tracking, deadlock detection with configurable timeouts. Concurrent agent evaluations no longer corrupt trust scores. (#75)
- **Policy-as-code CI pipeline** — `PolicyCI` class with YAML linting, schema validation, conflict detection, and dry-run simulation. Integrates with GitHub Actions for PR-time policy validation. (#74)
- **Deep framework integrations** — `LangChainGovernanceCallback`, `CrewAIGovernanceMiddleware`, `AutoGenGovernanceHook` with framework-specific lifecycle hooks, not just wrapper-level interception. (#73)
- **External audit trail integrity** — `SignedAuditEntry` with Ed25519 signatures, `HashChainVerifier` for tamper detection, `FileAuditSink` for append-only external storage. Cryptographic proof that audit logs haven't been modified. (#72)
- **Behavioral anomaly detection** — Statistical anomaly detection for agent behavior patterns (tool call frequency, response time, error rate) with configurable sensitivity. Catches rogue agents before they violate explicit rules. (#71)

### Added — Infrastructure

- **Copilot auto-review workflow** — Automated PR review on every pull request. (#70)
- **7 production module ports** — Episodic Memory Kernel, CMVK, Self-Correcting Agent Kernel, Context-as-a-Service, Agent Control Plane, Trust Engine, Mute Agent infrastructure — ported from internal production with full test coverage. (#63–#69)

### Fixed

- **44 code scanning alerts resolved** — CodeQL SAST findings across the entire repository including CWE-209 (error information exposure), CWE-116 (improper encoding), and CWE-20 (improper input validation). (#79)

### Security

- All cryptographic operations use real Ed25519 primitives (not placeholder/XOR).
- Prompt injection defense verified: `prompt_injection.py` + LlamaFirewall + `OutputValidationMiddleware`.
- SLO alerting verified: `AlertManager` with Slack, PagerDuty, Teams, and OpsGenie channels.

### Test Coverage

- **339+ new tests** across all features with full assertion coverage.
- All 5 packages pass CI independently.

### Install

```bash
pip install agent-governance-toolkit[full]
```

## [1.0.1] - 2026-03-06

### Added

- **CODEOWNERS** — Default and per-package code ownership for review routing.
- **SBOM workflow** — Generates SPDX-JSON and CycloneDX-JSON on every release
  with GitHub attestation via `actions/attest-sbom`.

### Changed

- **Microsoft org release** — First publish from `microsoft/agent-governance-toolkit`
- Added MIT license headers to 1,159 source files across all packages.
- Migrated all 215 documentation URLs from personal repos to Microsoft org.
- Replaced personal email references with team alias (`agentgovtoolkit@microsoft.com`).
- Enhanced README with hero section, CI badge, navigation links, CLA/Code of Conduct sections.
- Bumped all 5 package versions from 1.0.0 to 1.0.1.

### Fixed

- Fixed `agentmesh` PyPI link to `agentmesh-platform` (correct package name).
- Removed internal feed reference from providers.py.

### Security

- Secret scan verified clean — no keys, tokens, or credentials in repository.
- `pip-audit` verified 0 known vulnerabilities across all packages.
- All 43 OSV vulnerabilities from v1.0.0 confirmed resolved.

### Repository

- Archived 6 personal repos with deprecation banners and migration notices.
- Closed 83 open issues and annotated 596 closed items with migration links.
- Posted migration announcements to 89 stargazers.
- Enabled GitHub Discussions, 12 topic tags, OpenSSF Scorecard.
## [1.0.0] - 2026-03-04

### Added

- **Agent OS Kernel** (`agent-os-kernel`) — Policy-as-code enforcement engine with
  syscall-style interception, OWASP ASI 2026 compliance, and Microsoft Agent Framework
  (MAF) native middleware adapter.
- **AgentMesh** (`agentmesh`) — Zero-trust inter-agent identity mesh with SPIFFE-based
  identity, DID-linked credentials, Microsoft Entra Agent ID adapter, and AI-BOM v2.0
  supply-chain provenance.
- **Agent Runtime** (`agent-runtime`) — Runtime sandboxing with capability-based
  isolation, resource quotas, and Docker/Firecracker execution environments.
- **Agent SRE** (`agent-sre`) — Observability toolkit with chaos-engineering probes,
  canary deployment framework, and automated incident response.
- **Agent Compliance** (`agent-governance`, formerly `ai-agent-compliance`) — Unified compliance installer mapping
  OWASP ASI 2026 (10/10), NIST AI RMF, EU AI Act, and CSA Agentic Trust Framework.
- Mono-repo CI/CD: lint (ruff) × 5 packages, test matrix (3 Python versions × 4 packages),
  security scanning (safety), CodeQL SAST (Python + JavaScript).
- Dependabot configuration for 8 ecosystems.
- OpenSSF Best Practices badge and Scorecard integration.
- Comprehensive governance proposal documents for standards bodies (OWASP, CoSAI, LF AI & Data).

### Security

- **CVE-2025-27520** — Bumped `python-multipart` to ≥0.0.20 (arbitrary file write).
- **CVE-2024-53981** — Bumped `python-multipart` to ≥0.0.20 (DoS via malformed boundary).
- **CVE-2024-47874** — Bumped `python-multipart` to ≥0.0.20 (Content-Type ReDoS).
- **CVE-2024-5206** — Bumped `scikit-learn` to ≥1.6.1 (sensitive data leakage).
- **CVE-2023-36464** — Replaced deprecated `PyPDF2` with `pypdf` ≥4.0.0 (infinite loop).
- Removed exception details from HTTP error responses (CWE-209).
- Redacted PII (patient IDs, SSNs) from example log output (CWE-532).
- Fixed ReDoS patterns in policy library regex (CWE-1333).
- Fixed incomplete URL validation in Chrome extension (CWE-20).
- Pinned all GitHub Actions by SHA hash.
- Pinned all Docker base images by SHA256 digest.
- Removed `gradle-wrapper.jar` binary artifact.

[2.1.0]: https://github.com/microsoft/agent-governance-toolkit/releases/tag/v2.1.0
[1.1.0]: https://github.com/microsoft/agent-governance-toolkit/releases/tag/v1.1.0
[1.0.1]: https://github.com/microsoft/agent-governance-toolkit/releases/tag/v1.0.1
[1.0.0]: https://github.com/microsoft/agent-governance-toolkit/releases/tag/v1.0.0
