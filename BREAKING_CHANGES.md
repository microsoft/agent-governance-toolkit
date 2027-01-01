# Breaking Changes

This file records breaking changes that require consumer-side updates. Newer
entries appear first.

---

## `agent-control-spec` 0.4.0-beta.2 and `agent-hooks-sdk` 0.1.0-beta.3 behavioral updates

**Date:** 2026-12-31 (agent-control-spec 0.4.0-beta.2, agent-hooks-sdk 0.1.0-beta.3)

Upgrading the pinned Rust engine from `0.4.0-alpha.4` to `0.4.0-beta.2` and
`agent-hooks-sdk` from `0.1.0-alpha.5` to `0.1.0-beta.3` preserves all AGT
host SDK signatures, but tightens several runtime validation and security rules:

- **Unknown policy-output members fail closed.** Raw policy output carrying
  unknown root, warning, or transform keys now fails closed with
  `runtime_error:policy_output_invalid` instead of silently dropping extra keys.
- **`$policy_target` transform paths fail closed in the engine.** Policies must
  root `transform.path` at `$target`; `$policy_target` now returns
  `runtime_error:transform_invalid`.
- **Annotator HTTP error bodies are redacted and redirects are refused.** Non-2xx
  responses from bundled annotators report status, canonical reason, byte size,
  and a SHA-256 digest prefix instead of echoing the raw response body into
  `verdict.message`, control characters are stripped and annotation failure
  details are truncated at 256 bytes, and 3xx responses fail closed instead of
  following redirects.
- **Stricter `extends` merging and fetched manifests.** Fetched manifests
  (including manifests loaded through `from_url`) may not declare `tools`, and
  intervention points named in multiple `extends` documents must carry identical
  `policy_target`, `policy_target_kind`, `tool_name_from`, and `policy` fields.
- **Cedar principal resolution, conflict guard, and caching.** The bundled Cedar
  dispatcher now accepts wire-shaped snapshots carrying top-level `agent.id`
  (falling back to `envelope.agent.id`), and AGT's host policy router fails
  closed with `runtime_error:policy_invocation_failed` when `envelope` is
  non-object or when both identities are present and differ so hook bodies
  cannot override the host-owned envelope identity. The policy dispatcher
  returned by `default_host_policy_dispatcher` forwards `PolicyDispatcher::warm`,
  so callers activating through `ActivatedPolicy::activate_with` (passing
  `default_host_policy_dispatcher`) fail on malformed Cedar policies at
  activation while preserving AGT's Cedar principal conflict guard; note that
  `ActivatedPolicy::activate_from_path`, `ActivatedPolicy::activate_manifest`,
  and `ActivatedPolicy::activate_from_memory` use upstream's default dispatcher
  and therefore bypass AGT's Cedar principal conflict guard. `AgentControl`
  builds a plain `Runtime` and continues to parse Cedar policy/entities/schema
  files on the first decision, caching them until the control is rebuilt.
- **Opt-in in-process Rego and direct `agent-hooks-sdk` callers.** Enabling the
  opt-in `rego` feature now shadows the nondeterministic Rego builtins for
  current time, random integers, UUID generation, and OPA runtime info (default
  OPA CLI evaluation is unaffected). Direct callers
  of `agent-hooks-sdk` wire verdict parsing get strict rejection of unknown
  members, duplicate JSON keys, and excessive nesting
  (`host_error:verdict_invalid`), and direct callers of upstream
  `wire::telemetry_event_json` now receive wire names (`pre_tool_call`,
  `evaluate_only`).

**How to update:** rewrite any custom policy outputting `$policy_target`
transform paths to `$target`, remove extra non-schema keys from raw policy
outputs, stop matching raw HTTP response body text or long detail strings in
`annotation_failed` diagnostics, move `tools` declarations out of fetched
manifests (if migrating from `from_url` to a local root manifest that `extends`
the remote URL via `from_path`, note that `from_path` does not apply
`from_url`'s destination/SSRF guard or forced zero-redirect budget — pin the
remote manifest's SHA-256, set `max_manifest_url_redirects = 0`, and enforce
network egress controls), restate identical intervention-point definitions
across `extends` overlays, send matching `agent.id` (or omit `agent.id` from
startup metadata) when evaluating Cedar with an AGT envelope, and rebuild
`AgentControl` when updating Cedar entity or schema files on disk.

---

## `AgentControl::new(runtime)` is removed; `with_telemetry` returns `Result`

**Date:** 2026-10-23 (agent_control_specification 0.4.0-beta.1, #3941)

The Rust SDK no longer offers `AgentControl::new(runtime)`. A control is built
from a manifest through `from_path`, `from_manifest`, `from_manifest_chain` and
their `_with_dispatchers` and `_and_limits` forms, all of which reject
`system_prompt_file` and keep the annotator dispatcher and `Limits` the runtime
was built with. `AgentControl::with_telemetry` now returns
`Result<AgentControl, RuntimeError>` instead of `AgentControl`. The new builder
`AgentControl::with_perf_telemetry_level(level)` sets the perf telemetry level
(`Off`, `External`, `Full`), the knob the FFI, Python and Node hosts already had.

`agent_control_spec::Runtime` exposes no accessor for the annotator dispatcher
or limits it was built with, so a control wrapping a caller-built runtime could
not keep them. Three paths then failed open. A transform was revalidated
against `Limits::default()` rather than the caller's limits, so a tightened
`max_snapshot_bytes` did not apply to the transformed snapshot and the guarded
body ran. `with_telemetry` could not rebuild the runtime and kept the old sink
without saying so, so the installed sink received no events. The
`system_prompt_file` rejection in the manifest constructors was bypassed.
Removing the constructor closes all three for every control. The retargeted
0.4.0-beta.0 crate was not published, so no deprecation window is kept.

**How to update:**

```rust
// before
let control = AgentControl::new(Runtime::new(manifest, annotator, policy)?);
// after
let control =
    AgentControl::from_manifest_with_dispatchers(manifest, Some(annotator), Some(policy))?;

// before
let control = AgentControl::new(Runtime::with_limits(manifest, annotator, policy, limits)?);
// after
let control = AgentControl::from_manifest_with_dispatchers_and_limits(
    manifest, Some(annotator), Some(policy), limits,
)?;

// before
let control = control.with_telemetry(sink);
// after
let control = control.with_telemetry(sink)?;
```

The error from `with_telemetry` is reachable only if the upstream rebuild fails
on a manifest that already built once; it is surfaced rather than swallowed. The
Rust SDK crate moves to 0.4.0-beta.1 together with the integration crates
(`_rig`, `_otel`, `_mcp`, `_openai`, `_annotators`) and the
`agent-governance-rust` path dependency requirement.

---

## `acs_builder_set_url_fetch_limits` returns 0 on success; `bundle_url` and `system_prompt_url` are accepted again

**Date:** 2026-10-08 (agent-control-spec 0.4.0-alpha.4, #4224)

The C ABI setter `acs_builder_set_url_fetch_limits` used to return `-1` with an
"unsupported" error because the pinned engine could not pass download limits to
its bundled dispatchers. Alpha.4 supports them, so the setter now stores the
limits and returns `0`. Callers (including the .NET and Node bindings) that
treated `-1` from this call as "feature unavailable" and skipped limit handling
now get success and must apply the limits they pass.

In the same release the manifest fields `bundle_url` and `system_prompt_url`,
rejected by AGT since the engine retarget, are accepted on a pinned manifest
chain and fetched by the bundled dispatchers at dispatch time. `system_prompt_file`
remains rejected. `REMOVED_MANIFEST_FIELDS` is deprecated in favour of
`UNSUPPORTED_MANIFEST_FIELDS`, which lists only `system_prompt_file`.

**How to update:** treat a `0` return from `acs_builder_set_url_fetch_limits` as
success and keep passing explicit limits; `-1` now means only a null builder or
an out-of-range value. Review any policy that relied on URL fields being rejected:
they are honoured when the chain is pinned, and dispatcher-time downloads follow
the host redirect budget (see `policy-engine/docs/acs-retarget.md`). Replace
uses of `REMOVED_MANIFEST_FIELDS` with `UNSUPPORTED_MANIFEST_FIELDS`.

---

## URL sourced manifests are rejected if they declare a local filesystem path field

**Date:** TBD

A manifest loaded from a URL through `AgentControl::from_url` / `from_url` /
`fromUrl` / `acs_builder_from_url` (Rust, Python, Node, and the C ABI all funnel
through `manifest_from_url`) now fails closed with `runtime_error:manifest_invalid`
if it declares a rego `bundle`, a cedar `policy_path`/`entities_path`/`schema_path`,
or a `data`/`data_paths` document on a policy or intervention-point binding. Such a
path has no manifest root to resolve against and would otherwise resolve against the
process working directory at dispatch, letting a remote manifest read local files.

**How to update:** a URL sourced manifest must supply its policy inline. From Rust,
attach an in-memory Rego bundle with `Manifest::set_rego_bundle_in_memory`, or use a
cedar `policy_set`. The Python, Node, and C ABI bindings have no in-memory Rego
bundle API, so a URL sourced rego policy has no legal form from those hosts yet; load
such a manifest from disk instead. These fields remain valid for a file-based
manifest.

---

## Python `HostSession` and the AGT adapter runtime send the snapshot contract's keys

**Date:** TBD

**Affected**

- Python hosts evaluating `pre_model_call`, `post_model_call` or `output`
  through `HostSession`, and every `agent_os` framework adapter, which
  reaches the same points through `NativeAdapterRuntime`
- Manifests whose policy targets were written against the keys those seams
  used to send, including every manifest `agt migrate v4-to-v5` produced
  before this change
- Rego or Cedar that reads those keys in its body rather than through
  `policy_target`, and the stock `data.agt.ifc`, `ifc.cedar` and
  `patterns.cedar` output rules

**What changed**

`HostSession.pre_model_call` sent the request spread over top-level `model`,
`messages` and `tools`, `post_model_call` sent `response`, and `output` sent
`response.content`; the `agent_os` adapter runtime did the same. The snapshot
contract, the wire schema and the framework adapters in every SDK use
`model_request`, `model_response` and `output`, so a manifest written from the
contract failed closed with `runtime_error:path_missing` when driven through
either seam. Both now send the contract keys: the request under
`model_request` (the adapter runtime nests its `model`, `messages` and `tools`
there; `HostSession` forwards the caller's request unchanged), the response
under `model_response`, and the final content under `output`. IFC result
labels at `output` move from `response.ifc.result_labels` to the top-level
`ifc.result_labels`, since `output` is the bare content. `agt migrate` emits
the new targets, the stock libraries read the new paths, and
`AGT-SNAPSHOT-1.0.md` §2.3, §2.4 and §2.7 document them.

**How to update**

Rewrite policy targets, in hand-written manifests and in anything `agt
migrate` produced earlier (or re-run the migration, which binds
`pre_model_call` to `$snap.model_request` and scans every prompt key but
`model` and `tools`):

| Before | After |
|---|---|
| `$snap.messages` at `pre_model_call` | `$snap.model_request.messages` (or `$snap.model_request` to cover `system` and `contents`) |
| `$snap.model`, `$snap.tools` at `pre_model_call` | `$snap.model_request.model`, `$snap.model_request.tools` |
| `$snap.response` at `post_model_call` | `$snap.model_response` |
| `$snap.response.content` at `output` | `$snap.output` |

Rego that reads the snapshot directly needs the same rename:
`input.snapshot.response.content` → `input.snapshot.output`,
`input.snapshot.response` → `input.snapshot.model_response`,
`input.snapshot.messages` → `input.snapshot.model_request.messages`, and
`input.snapshot.response.ifc.result_labels` → `input.snapshot.ifc.result_labels`
(the `data.agt.ifc` `result_labels` helper already follows). Cedar reads
`context.output` and `context.ifc.result_labels` in place of
`context.response.content` and `context.response.ifc.result_labels`. Check
these reads before upgrading: a rule under `default verdict := {"decision":
"allow"}` that reads an old path never fires, so it fails open rather than
closed. Manifests already written against the adapters or the contract need
no change.

---

## Python manifests declaring annotators require an explicit dispatcher

**Date:** TBD

**Affected**

- Python hosts loading manifests with a non-empty `annotators` section using
  the default wheel or a source build without `bundled-dispatchers`

**What changed**

After the ACS retarget, the credential-reading bundled annotator dispatcher
is opt-in. Without it, constructing `AgentControl` with a manifest that
declares annotators fails unless the host supplies `annotator_dispatcher`.
This applies even if those annotators are not used by an interception point.
Manifests without annotators still construct without an annotator dispatcher,
and the default OPA policy dispatcher remains available.

**How to update**

Pass a host dispatcher with a `dispatch(annotator_name, annotator_config,
preliminary_policy_input)` method, for example
`AgentControl.from_path("manifest.yaml", annotator_dispatcher=host_annotator)`.
Alternatively, build the Python extension with the `bundled-dispatchers`
Cargo feature to opt into the bundled dispatcher and its access to host
environment credentials. This is a build-time feature, not a Python package extra.

See [the Python SDK dispatcher guidance](policy-engine/sdk/python/README.md#annotator-dispatchers).

---

## `Policy.scope` is validated at construction, invalid scopes are rejected

**Date:** TBD

**Affected**

- Any `Policy` YAML/JSON file or programmatic construction that uses a
  `scope` value other than `global`, `tenant`, `organization`, or `agent`
  (case-sensitive)
- Python: `Policy(scope="organisation")` now raises `ValueError`
- TypeScript: `engine.loadYaml(...)` / `engine.loadJson(...)` now throws
  `Error` for invalid scope
- .NET: `Policy.FromYaml(...)` / `Policy.FromJson(...)` now throws
  `ArgumentException` for invalid scope

**What changed**

Previously, an unrecognised `scope` value (British spelling, wrong case,
invented value, empty string) was silently demoted to `GLOBAL` at evaluation
time.  Under the `most_specific_wins` conflict strategy this demotion could
flip a deny into an allow, the wrong failure direction for a governance
component.

The fix validates `scope` at the earliest possible point: model construction
(Python), `dataToPolicy` (TypeScript), and `FromDocument` (.NET).  The set
of accepted values is derived from the `PolicyScope` enum so the validator
and the enum cannot drift apart.

**Migration**

Fix the typo.  If you used `"organisation"`, change it to `"organization"`.
If you relied on the silent demotion to `GLOBAL`, set the scope explicitly to
`"global"`.

**Additional TypeScript change:** The `PolicyScope` enum now includes
`Organization = 'organization'`.  The `SCOPE_SPECIFICITY` map adds
`Organization: 2` and bumps `Agent` from `2` to `3` to match the Python and
.NET SDKs.  The numeric specificity values are an internal implementation
detail, the string-based `resolutionTrace` is the stable contract, but if
you logged or stored numeric specificity values, they will change.

---

## Manifests declaring `bundle_url`, `system_prompt_file` or `system_prompt_url` are rejected

**Date:** TBD

**Affected**

- manifests with a rego policy, or a policy binding, that declares `bundle_url`
- manifests with an `llm` annotator, or an annotation binding, that declares
  `system_prompt_file` or `system_prompt_url`
- tooling that validates manifests against `policy-engine/spec/schema/manifest.schema.json`

**What changed**

The embedded engine implemented these three fields. `agent-control-spec`
0.4.0-alpha.3 does not, and its policy and annotator configuration maps are
open, so after the retarget a manifest declaring one of them was accepted with
the feature silently missing: the `llm` annotator ran with the default system
prompt, and a `bundle_url` rego policy denied every request with
`runtime_error:policy_invocation_failed` and no diagnostic.

Such a manifest now fails at load with `runtime_error:manifest_invalid` naming
the field and its location, from every constructor in Rust, Python, Node and
the C ABI, and from `validate_manifest_yaml` and
`validate_manifest_overlay_yaml`. The schema marks the three keys as rejected
properties, so schema-only validators reject them as well.

**How to update**

| Before | After |
|--------|-------|
| `system_prompt_file: prompts/judge.txt` | `system_prompt: <the file's text>` |
| `system_prompt_url: {url: ..., sha256: ...}` | `system_prompt: <the fetched text>` |
| `bundle_url: {url: ..., sha256: ...}` | `bundle: ./policy` shipped with the manifest, or a host policy dispatcher that fetches the bundle (for a URL sourced manifest a local `bundle` is rejected; supply the bundle in memory or via a dispatcher) |

See `policy-engine/docs/acs-retarget.md`, "Removed manifest fields".

---

## `manifest_from_url` blocks private and unique-local literals and local names

**Date:** TBD

**Affected**

- hosts that load a manifest with `manifest_from_url` (Rust), `AgentControl.from_url`
  (Python), `AgentControl.fromUrl` (Node) or `acs_builder_from_url` (C ABI) from an
  RFC 1918, `100.64.0.0/10`, `fc00::/7` or `fec0::/10` IP literal, or from
  `localhost`, a `*.localhost` name or a `*.local` name

**What changed**

The SSRF guard on the top level manifest URL now parses the URL with the same
parser the fetcher uses and evaluates the canonical host, so non canonical
loopback and link-local literals (`127.1`, `2130706433`, `0x7f000001`,
`0177.0.0.1`, an embedded tab) are refused instead of walking past a
dotted-quad-only check. While closing that, the blocked set widened. Private,
shared address space, unique-local and site-local addresses, and the three
local name patterns, now fail closed with `runtime_error:manifest_invalid`.
The previous engine allowed private literals so a manifest could be hosted on
an internal HTTPS server by IP.

**How to update**

| Before | After |
|--------|-------|
| `https://10.0.0.5/manifest.yaml` | `https://policies.internal.example/manifest.yaml` |
| `https://localhost:8443/manifest.yaml` (local testing) | load the file with `from_path`, or serve it under a public name |

The guard still checks only the URL a caller passes. It does not resolve
hostnames and it does not re-check redirect hops. Redirects on a URL-sourced
manifest are always disabled in `manifest_from_url`, in the SDK `from_url`
methods, and in the C ABI `acs_builder_from_url`, all of which force the
redirect budget to zero. The `max_url_redirects` (Python) and `maxRedirects`
(Node) arguments, and the `Limits::max_manifest_url_redirects` field, now
have no effect on URL sourcing and no longer need to be set. See
`policy-engine/docs/acs-retarget.md`.

---

## The policy engine moves to `agent-control-spec` and a three verdict contract

**Date:** TBD

**Affected**

- every manifest, because `agent_control_specification_version` accepts exactly
  one value and rejects the rest at parse time
- manifests using the `$policy_target` path root
- callers reading `warn` or `escalate` off a verdict
- callers that relied on the engine applying a transform, honouring
  `evaluate_only`, or resolving an approval
- Rust, Python, Node and .NET code importing from `policy-engine`

**What changed**

AGT no longer carries its own policy engine. It depends on `agent-control-spec`,
the same engine extracted from this tree and rebased onto the agent-hooks control
contract.

The verdict set closed to `allow`, `deny` and `transform`. A policy may still
express `warn` and `escalate`, but the engine normalizes them. `warn` becomes an
`allow` with an entry in `warnings[]`. `escalate` becomes a `deny` carrying an
`approval` block, which the spec calls a liftable deny. A `deny` without that
block is final.

The engine also stopped mutating anything. Applying a transform, honouring
`evaluate_only`, resolving an approval, and deriving the identity trio are host
obligations now, discharged by `HostEvaluation`.

`policy-engine/core` retains compatibility aliases for one release cycle.
These retain names, not the old signatures or behavior.

**How to update**

| Before | After |
|--------|-------|
| `agent_control_specification_version: 0.3.1-beta` | `agent_control_specification_version: 0.4.0-alpha.1` |
| `$policy_target` | `$target` |
| `decision: warn` | `decision: allow` with `warnings[]` |
| `decision: escalate` | `decision: deny` with `approval` |

A host that tested `decision == "warn"` should read `warnings` instead. A host
that tested for `escalate` should test for the `approval` block on a `deny`.

Host-synthesized reasons moved from the engine's `runtime_error:` namespace to
the reserved `host_error:` namespace, and one was renamed. A host matching on
the old strings must update:

| Before | After |
|--------|-------|
| `runtime_error:approval_resolver_failed` | `host_error:approval_resolver_failed` |
| `runtime_error:approval_action_mismatch` | `host_error:approval_identity_mismatch` |
| (none) | `host_error:approval_unresolved`, a liftable deny with no resolver or a timed-out one |
| `runtime_error:effect_invalid`, `runtime_error:effect_target_forbidden` | gone with the effects plane. The engine keeps `runtime_error:transform_invalid` and `runtime_error:transform_target_forbidden`; a transform the host rejects while applying it reports `host_error:transform_invalid` or `host_error:transform_target_forbidden` |
| `runtime_error:adapter_unsupported`, `runtime_error:streaming_unsupported` | `host_error:adapter_unsupported`, `host_error:streaming_unsupported` |

`policy-engine/spec/reserved-reasons.json` is the registry.

Rust `use` paths inside `agent_control_specification_core` moved. The root
re-exports still resolve; module-qualified imports must change:

| Before | After |
|--------|-------|
| `manifest::{parse_manifest_yaml_value, validate_manifest_yaml, validate_manifest_overlay_yaml}` | `manifest_yaml::{...}` |
| `telemetry::{InMemoryTelemetrySink, MultiSink, StdoutJsonTelemetrySink}` | `telemetry_sinks::{...}` |
| `policy_input::action_identity` | `identity::action_identity` |
| `intervention_point`, `verdict`, `ffi` modules | removed from the core crate root; the C ABI is `agent_control_specification::ffi` |
| core `crate-type = ["lib", "cdylib"]` | `lib` only; the `cdylib` is built from `agent_control_specification` |

Python consumers need `agent-control-specification>=0.4.0b0,<0.5.0`.
`agt-policies` 5.1.0 and the generator declare that requirement so an installed
0.3.1b1 wheel cannot satisfy it. Publish the new SDK before these consumers.
The .NET SDK and adapters move together to 0.4.0-beta.0, and their native
library is now `agent_control_specification`, without the `_core` suffix.

`policy-engine/docs/acs-retarget.md` carries the full symbol mapping and the
list of gaps filed upstream.

---

## `TrustMiddleware` requires signed requests and an explicit trust anchor

**Date:** TBD

**Affected**

- `agentmesh.integrations.TrustMiddleware` and the Flask/FastAPI decorators
  `flask_trust_required` / `fastapi_trust_required`
- any client that authenticated by sending only an `X-Agent-DID` header

**What changed**

`TrustMiddleware` treated a caller-supplied `X-Agent-DID` header as proof of
identity: `verify_request` started from a trust score of `1.0` and only lowered
it inside an `except` branch that could never run, because
`AgentIdentity.verify_signature` returns a `bool` and never raises. Any caller
who set the header was verified with full trust, and `X-Agent-Capabilities` was
honoured as self-asserted authorization.

Callers now prove possession of a registered Ed25519 key over a canonical
envelope binding DID, audience, timestamp, nonce, method, undecoded request
target, target mode, covered request headers, and body digest, with single-use
nonce replay protection. Verification keys and capabilities come only from a
peer resolver, never from headers — `did:mesh` identifiers are random rather
than key-derived, so a DID is not self-certifying and a presented public key can
never authenticate anyone.

**How to update**

Servers:

| Before | After |
|--------|-------|
| `TrustMiddleware(identity)` | `TrustMiddleware.from_registry(registry, TrustConfig(audience=...))`; `audience`, `peer_resolver` and `replay_cache` are required and raise `ValueError` when missing |
| `verify_request(headers)` | Pass `method`, `request_target` and `body`; omitting them fails closed with `500` |
| `TrustConfig(permissive_mode=True)` | Also set `required_trust_score=0.0` and remove `required_capabilities` |
| Anonymous callers reached `*_trust_required` | Use `flask_trust_optional` / `fastapi_trust_optional` and branch on `result.authenticated` |
| `err["reason"]` on a `401` | Removed from the client-visible body; read `result.reason` server-side |
| `VerificationResult` was mutable | Now frozen, and gained `authenticated` |
| `TrustConfig` was mutable | Now frozen; assigning a field after construction raises `FrozenInstanceError` |
| `TrustConfig(required_capabilities="admin")` | Rejected with `ValueError`; pass a sequence such as `("admin",)`. A bare string was silently expanded into five single-character capabilities |
| A raising `peer_resolver` yielded `401` | Now `503`. A registry outage is a server fault, not a credential failure |
| Custom `replay_cache` returned `False` when full | Must now raise `ReplayCacheFull`, which yields `503`. `False` still means "nonce already used" and yields `401` |
| FastAPI body limit | Build the dependency with `install_fastapi_trust(app, middleware)`, which installs the pre-routing `SignedBodyLimitMiddleware` guard and binds the dependency to it. The dependency alone runs after FastAPI has buffered the body, and now fails closed with `500` if the guard is absent |
| The signed target was the percent-decoded path | It is now the undecoded target, read from `RAW_URI`/`REQUEST_URI`/`scope["raw_path"]`. Servers that publish none of these fail with `500` until you set `request_target_mode="decoded"` (or `AGENTMESH_REQUEST_TARGET_MODE`). Django's `runserver` and `RequestFactory` are in this group; gunicorn, uWSGI and mod_wsgi are not |
| `build_request_signature_payload(..., content_type=...)` | Pass `target_mode=` and `signed_headers=` instead. Covered headers are chosen by the server via `TrustConfig.signed_header_names` (default `("content-type",)`), and an absent header is omitted rather than signed as `""` |
| Verification had no time bound | `TrustConfig.io_timeout_seconds` (default `5.0`) budgets the whole verification. Resolvers and replay caches that declare a `timeout_seconds` parameter receive the remaining budget; exhaustion denies with `503` before the nonce is consumed |
| Django exempt views saw `request.agent_did` | Exempt views and exempt path prefixes verify nothing and now set `agent_did=None`, `agent_trust_score=None`, `agent_authenticated=False`. Check `request.agent_authenticated` first |

Clients must sign each request; `build_request_signature_payload` in
`agent-governance-python/agent-mesh/src/agentmesh/integrations/request_auth.py`
builds the canonical envelope and is the authority on its contents.

Both sides must be upgraded together: an unpatched client cannot authenticate
against a patched server, by design.
## MerkleAuditChain now records a canonical, reproducible Merkle root

**Date:** TBD (next release of `microsoft/agent-governance-toolkit`)

**Affected:**

- `agent-governance-python` (`agentmesh.governance.audit`):
  `MerkleAuditChain.add_entry`, `MerkleAuditChain.get_root_hash`,
  `AuditLog.export` (`merkle_root` / `chain_root` fields), and Merkle inclusion
  proofs from `MerkleAuditChain.get_proof`.
- `agent-governance-python` (`agentmesh.governance.trace_sink`):
  `session_to_trust_record` and `TRACEAuditSink.emit`, which derive the TRACE
  Trust Record `runtime.measurement` (and, when `build_provenance_digest` is
  unset, `build_provenance.digest`) from the Merkle root.
- `agent-governance-python` (`agentmesh.services.audit`):
  `AuditService.summary` (`root_hash` field).

**What changed:**

The incremental tree builder padded interior levels with the leaf sentinel
`'0' * 64` rather than the empty-subtree constant `E(k)` (where `E(0) = '0' * 64`
and `E(k+1) = SHA-256(E(k) || E(k))`). The recorded root therefore diverged from
a from-scratch rebuild of the same leaves for most chain sizes (22 of the first
32: n = 5, 6, 9-14, 17-30, and so on), so an exported `merkle_root` could not be
reproduced by a verifier that rebuilt the tree. Interior padding now uses `E(k)`,
so the incremental root, a from-scratch rebuild, and an independent textbook
recomputation all agree, and the update stays amortized O(log n) per append
(worst-case O(n) when tree capacity doubles).

**Impact / required action:**

For the affected chain sizes the exported `merkle_root` (and the corresponding
inclusion proofs) now differ from values produced by earlier releases. Consumers
who archived `AuditLog.export()` output as compliance evidence will see a
mismatch when re-verifying old exports against a current build. Re-export and
re-anchor any archived roots, or pin the prior version to verify pre-existing
evidence. Entry hashes and the linear `previous_hash` chain (`verify_chain`) are
unchanged.

The TRACE Trust Records emitted by `TRACEAuditSink` carry this root in
`runtime.measurement` and are Ed25519-signed before being written out for
external relying parties. For the affected chain sizes a relying party that
re-derives the measurement from the same audit entries now computes a different
value, so those records must be re-issued (rebuilt and re-signed), not merely
re-exported. `AuditService.summary()` likewise reports the new `root_hash` for
the affected sizes.

---

## Hypervisor session lifecycle methods are synchronous

**Date:** TBD

**Affected**

- `agent-hypervisor` (`hypervisor.Hypervisor`)
- callers of `create_session`, `join_session`, `activate_session`,
  `terminate_session`, `verify_behavior`, and `monitor_sessions`

**What changed**

The following `Hypervisor` methods are now synchronous:

- `create_session`
- `join_session`
- `activate_session`
- `terminate_session`
- `verify_behavior`
- `monitor_sessions`

They previously returned coroutines despite having no internal await points.
They now return their result directly.

**How to migrate**

Remove `await` when calling these methods:

```python
session = hv.create_session(config=config, creator_did="did:mesh:admin")
ring = hv.join_session(session.sso.session_id, "did:mesh:agent", sigma_raw=0.85)
hv.activate_session(session.sso.session_id)
hash_root = hv.terminate_session(session.sso.session_id)
```

Keep awaiting unrelated async APIs such as `SagaOrchestrator.execute_step` and
`SagaOrchestrator.compensate`.

---

## `HostSession.post_tool_call` and `pre_model_call` emit the adapter snapshot shape

**Date:** TBD

**Affected**

- manifests binding `post_tool_call` to `$.tool_result`
- manifests binding `pre_model_call` to `$.request`
- anything constructing `HostSession` directly rather than going through an
  `agent_os.integrations` adapter

**What changed**

`HostSession` sent the tool result as a bare value and nested the model request
under `request`, while the `agent_os.integrations` adapters send `tool_result`
as `{"value": ..., "error": ..., "duration_ms": ...}` and spread the model
request over `model`, `messages` and `tools`. Because those two seams
disagreed, no manifest could bind a policy target that resolved for both:
whichever seam the policy author did not target failed closed with a
missing-path error.

`HostSession` now emits the adapter shape at both points, which is also the
shape AGT-SNAPSHOT-1.0 §2.6 specifies.

This aligns `HostSession` with `agent_os.integrations` only. Other SDK entry
points, including `AgentControl.run_tool` and the LiteLLM adapter, still send
the older flat `tool_result` and are not covered by this change.

**How to update**

Repoint the affected policy targets:

| Before | After |
|--------|-------|
| `$.tool_result` | `$.tool_result.value` |
| `$.request` | `$.messages` (or `$.model`, `$.tools`) |

A manifest left on `$.tool_result` still loads and still returns a verdict, but
its target is now the whole `{"value": ..., "error": ..., "duration_ms": ...}`
object rather than the result value. Pattern rules generated by
`agt migrate v4-to-v5` check every string inside that object, so they still
match the result and still deny. A rule that only applies when the whole target
is a single string no longer matches and stops denying. Repoint it before
upgrading.

---

## `agt.policies` is removed; hosts call the ACS runtime directly

**Date:** TBD

**Affected**

- anything importing `agt.policies`
- hosts relying on the wrapper's approval-timeout default
- audit records keyed on the `policy:` reason-code prefix

**What changed**

`agt.policies` wrapped the ACS runtime to re-expose it under AGT names. The
wrapper is deleted and every module now calls
`agent_control_specification` directly. The `agt` package keeps only the CLI,
including the v4 migration tool.

The following public symbols are removed:

- runtime and manifest: `AgtRuntime`, `AgtManifest`, `AdapterRuntimeSession`,
  `AdapterManifestContract`, `ManifestCompatibilityError`, `ManifestProvenance`
- results: `PolicyEvaluation`, `ApprovalDecision`, `PolicyAuditRecord`,
  `TransformResult`, `EvidenceResult`
- snapshot builders: `SnapshotBuilder`, `agent_startup_snapshot`,
  `agent_shutdown_snapshot`, `input_snapshot`, `output_snapshot`,
  `pre_model_call_snapshot`, `post_model_call_snapshot`,
  `pre_tool_call_snapshot`, `post_tool_call_snapshot`

**Replacements**

| Removed | Use instead |
|---------|-------------|
| `AgtRuntime(path)` | `AgentControl.from_path(str(path))` |
| `AdapterRuntimeSession` | `HostSession` |
| `AgtManifest` | `parse_manifest` / `validate_manifest` |
| `PolicyEvaluation` | `InterventionPointResult` and `Verdict` |
| `ApprovalDecision` | `ApprovalResolution` |
| `*_snapshot()` helpers | `SnapshotBuilder` from `agent_control_specification` |
| `evaluation.is_allowed()` | `result.verdict.decision.permits` |

**Three deliberate behaviour changes**

1. Reason codes lose the `policy:` prefix. A Pydantic validator on the wrapper
   added it; the engine never emitted it. Anything matching on `policy:` needs
   updating.
2. `agt validate` now applies the runtime's own contract, so a manifest with no
   intervention points is an error rather than a warning.
3. The approval timeout moved onto the session. `HostSession` denies on
   expiry and bounds the wait by, in order: an explicit
   `approval_timeout_seconds` argument, the manifest's
   `approval.timeout_seconds` (read through `AgentControl.approval_config`),
   then a 300-second default. The manifest's `on_timeout` is not applied; the
   session's own `approval_on_timeout` (default `deny`) decides what happens
   on expiry.

---

## acs-generator is now a CLI-only package

**Date:** TBD (next `acs-generator` release)

**Affected:**

- `acs-generator` top-level Python imports such as `GenerationEngine`,
  `GenerationError`, `FakeLanguageModel`, `LanguageModel`, and
  `OpenAICompatibleLanguageModel`

**What changed:**

`acs-generator` `0.4.0b0` no longer re-exports implementation classes from its
package initializer. The package remains the `acs` and `acs-generate` command
line artifact generator. Reusable artifact validation moved to
`agent_control_specification.validation`.

**Why:**

The generator is an authoring CLI, not the owner of reusable runtime-facing
APIs. Keeping validation in the Python SDK gives API consumers one supported
surface and prevents the generator package from becoming a second SDK.

**How to migrate:**

- Replace `from acs_generator import validate_acs_artifacts` with
  `from agent_control_specification.validation import validate_acs_artifacts`.
- Invoke generation through `acs` or `acs-generate`. Code that imported
  generator implementation classes must move to the CLI or maintain its own
  integration with the internal modules.
## The rest of the Python policy surface follows the rule model out

**Date:** TBD

**Affected**

- `agt-policies` (`agt.manifest_resolution`, `agt._harness.opa_runner`)
- `agent-os` (`agent_os.policies` evaluators, decisions, and conflict types)
- `agentmesh-integrations`
- The unreleased `cedarling-agentmesh` backend and its package extra

**What changed**

The entry titled "Python runtime policy APIs drop the pre-ACS rule model"
records the rule model itself, the conversion helpers, and the sandbox
policy-to-config helpers. What goes here is everything that depended on them
and could only leave once they had.

Manifest resolution is gone as a module. It walked a folder tree, merged the
documents it found, and filtered them by scope, all of which described a
layout the ACS manifest does not have. `resolve_manifest`, `discover_policies`,
`merge_documents`, `filter_by_scope`, `ResolutionError`, and `ResolutionReason`
go with it, along with the `agt._harness.opa_runner` module. Point `AgentControl`
at a manifest instead.

`agent_os.policies` loses the evaluators and backends that read the rule model
(`PolicyEvaluator`, `ExternalPolicyBackend`, `ConcurrencyStats`), the decision
and conflict types they produced (`PolicyDecision`, `CandidateDecision`,
`PolicyCheckResult`, `PolicyConflictResolver`, `ConflictResolutionStrategy`,
`ResolutionResult`), and the remaining rule types (`PolicyRule`, `PolicyScope`,
`Condition`). Names that survive elsewhere are unrelated: `agent_os.base_agent`
keeps its own `PolicyDecision` enum, `agent_os` re-exports a `PolicyRule` from
`agent_control_plane`, and `agentmesh.governance` keeps a separate trust-policy
system that was never part of the v4 language.

Framework integrations lose their local policy surfaces: `GovernancePolicy`,
`GovernancePolicyChecker`, `GovernanceComponent`, `GovernanceSkill`,
`GovernanceToolset`, `PolicyGuardrailConfig`, `PatternType`,
`ShellPolicyViolation`, `load_policy_yaml`, `governed_shell`,
`policy_input_guardrail`, and `content_output_guardrail`. Each took a local
policy object; each now takes an `AgentControl`.

The `cedarling-agentmesh` backend and `CedarlingBackend` are removed with the
consolidated package extra that pulled them in. The backend implemented the
deleted backend contract and was never released.

**Migration**

Build the manifest with `agt migrate`, construct `AgentControl` from it, and
pass that wherever a policy object used to go. Read `evaluation_result` and
the ACS audit record in place of the compatibility exception fields.

---

## Rust and Mastra framework policy surfaces now use ACS manifests

**Date:** TBD

**Affected:**

- Rust `agentmesh::FrameworkGovernanceAdapter`
- `@microsoft/agentmesh-mastra`

**What changed:**

The Rust framework adapter no longer accepts its local policy struct and
pattern enum. It accepts native `AgentControl` or `Manifest` input. The Mastra
wrapper no longer exports a local policy middleware. It requires a Node ACS
`AgentControl` and delegates tool execution to `runTool`.

**Migration:**

Move tool catalogs, bindings, budgets, content policies, and approval rules
into an ACS manifest. Rust callers construct `AgentControl::from_manifest` or
`FrameworkGovernanceAdapter::from_path`. Mastra callers pass
`AgentControl.fromPath(...)` as the `control` option to `createGovernedTool`.

---

## Python runtime policy APIs drop the pre-ACS rule model

**Date:** TBD

**Affected**

- `agent-os` (`agent_os.policies`, `agent_os.integrations`, `agent_os.compat`, `agent_os.providers`)
- `agt-sandbox` (`agent_sandbox`)
- `agt-policies` (`agt.policies`, `agt._harness`)
- `agent-marketplace` (`agent_marketplace.hooks`)

**What changed**

The Python runtime no longer carries its own rule model, its own evaluators and
external backends, or the bridge that translated between that model and ACS.
The ACS runtime evaluates policy, so the parallel model and every helper that
converted between the two are gone rather than deprecated. Framework
adapters take an `AgentControl`. Sandbox providers take `runtime=` alongside an
explicit `SandboxConfig` instead of deriving one from a policy document.

These 75 public names are removed. The list is computed from the export diff
against the merge base, not assembled by hand.

`agent_os.policies` (39):
`AsyncPolicyEvaluator`, `BackendDecision`, `BudgetPolicy`, `CedarBackend`,
`DynamicBudgetTracker`, `DynamicCondition`, `DynamicConditionEvaluator`,
`DynamicConditionType`, `OPABackend`, `PolicyAction`, `PolicyCondition`,
`PolicyDefaults`, `PolicyDocument`, `PolicyOperator`, `SandboxMounts`,
`SharedPolicyDecision`, `SharedPolicyEvaluator`, `SharedPolicyRule`,
`SharedPolicySchema`, `ViolationCategory`, `deny_blocked_pattern_input`,
`deny_blocked_pattern_memory`, `deny_blocked_pattern_output`,
`deny_blocked_pattern_tool`, `deny_blocked_tool`, `deny_confidence_threshold`,
`deny_drift`, `deny_human_approval`, `deny_max_tool_calls`,
`deny_not_allowed_tool`, `deny_policy_error`, `deny_timeout`,
`document_to_governance`, `get_effective_defaults`, `governance_to_document`,
`merge_policies`, `policy_document_to_shared`, `shared_to_policy_document`,
`to_policy_action`

`agent_os.integrations` (20):
`ADKPolicyConfig`, `AdapterRegistry`, `AdapterRuntimeBridge`,
`AsyncGovernedWrapper`, `BridgeResult`, `DetectionEnforcementAction`,
`DetectionModuleConfig`, `EscalationResult`, `GovernancePolicyMiddleware`,
`HumanApprovalRequired`, `MAFGovernancePolicyMiddleware`, `PolicyConfig`,
`PolicyHierarchy`, `PolicyInterceptor`, `PolicyTemplates`, `TransformOutcome`,
`compose_policies`, `get_runtime_bridge`, `override_policy`, `register_adapter`

`agent_sandbox` (8): `aca_config_from_policy`, `docker_config_from_policy`,
`hyperlight_config_from_policy`, `mxc_config_from_policy`,
`nono_config_from_policy`, `policy_to_mxc_json`, `policy_yaml_to_mxc_json`,
`policy_yaml_to_nono_config`

Elsewhere (8): `NoOpGovernanceMiddleware`, `NoOpPolicyEvaluator`,
`get_evaluator` (`agent_os.compat`); `get_policy_engine`
(`agent_os.providers`); `governance_to_acs_manifest` (`agt.policies`);
`evaluate_policy_cli` (`agent_marketplace.hooks`); `EvaluationResult`; and the
`agt._harness.opa_runner` module.

**A manifest must bind every intervention point the adapter evaluates**

The bridge rewrote an unconfigured intervention point to an allow, so a
manifest could bind nothing and every path still ran. The ACS runtime denies
it instead, with reason `runtime_error:intervention_point_unknown`, and the
adapters pass that denial through.

This bites on a minimal manifest. An adapter evaluates a fixed set of points:
`input` on every call, `pre_tool_call` on every tool call, `output` after
every response. A manifest binding only `input` therefore denies the tool and
output paths, which reads as the adapter being broken.

Bind each point the adapter uses. The Rust guidance in
`agent-governance-rust/agentmesh/MIGRATION_V5.md` says the same thing and
shows the shape.

Do not read the reason as "no policy here, carry on". A `post_*` block still
stops the result propagating even though the guarded action already ran, so
permitting an unconfigured `output` or `post_tool_call` forwards model
responses and tool results no policy was consulted about.

**A tool-call budget now counts one call differently**

The bridge reported the tool-call count *including* the call under evaluation,
so `max_tool_calls: 3` denied the third call and allowed two. The ACS runtime
reports calls already completed, so `max_tool_calls: 3` now allows three. The
bridge carried this as a compatibility override and recorded it as temporary.
A deployed policy therefore permits one more tool call than it used to. Lower
the limit by one to keep the behaviour you have.

**Migration**

Run `agt migrate` on a supported literal policy, then build an `AgentControl`
from the manifest it writes. Sandbox resources, mounts, network settings, and
tool exposure move into `SandboxConfig`. Read `evaluation_result` and the ACS audit
record where you used to read the compatibility exception fields.

---

## MuteAgentValidator now runs capability validators consistently and honors strict_mode

**Date:** TBD (next release of `microsoft/agent-governance-toolkit`)

**Affected:**

- `agent-governance-python` (`agent_control_plane.mute_agent`):
  `MuteAgentValidator.validate_request`, `MuteAgentValidator.validate_action`,
  `MuteAgentConfig.strict_mode`

**What changed:**

Three input-handling defects that silently weakened validation are fixed. Each
changes the outcome for inputs that previously slipped through:

1. **Dict-shaped requests are now validated.** `validate_request` previously ran
   a capability's parameter validator only when the request was an
   `ExecutionRequest` object (it gated on `hasattr(request, "action_type")`). A
   dict request carries `action_type` as a key, so validators were skipped and a
   dict request with dangerous parameters was approved. Requests are now
   normalized to a shape-independent view and validated the same way whether they
   are objects or dicts. A dict request that fails a validator is now rejected.
2. **`validate_action` now runs validators.** The lightweight
   `validate_action(action_type, parameters)` path previously ignored
   `parameters` and returned success on an action-type match alone. It now runs
   the matching capabilities' validators against `parameters` and can reject.
3. **`strict_mode` is now honored.** `MuteAgentConfig.strict_mode` was never
   read; out-of-capability actions were always rejected. `strict_mode=False` now
   allows well-formed out-of-capability actions (as documented), while
   `strict_mode=True` (the default) continues to reject them. Malformed or
   unrecognized `action_type` is rejected in both modes.

**Why:**

Validation strength must not depend on the in-memory shape of the request, a
config flag that was silently ignored, or which entry point a caller used. All
three were fail-open gaps in a validator whose job is to reject.

**How to migrate:**

- If you send dict requests or use `validate_action` and relied on validators
  being skipped, ensure your requests satisfy the capability validators.
- If you set `strict_mode=False` assuming it was inert, note it now relaxes
  out-of-capability actions; set `strict_mode=True` (the default) to keep strict
  enforcement.

---

## GovernanceLayer.check_alignment fails closed; get_audit_log(0) returns zero entries

**Date:** TBD (next release of `microsoft/agent-governance-toolkit`)

**Affected:**

- `agent-governance-python` (`agent_control_plane.governance_layer`):
  `GovernanceLayer.check_alignment`, `GovernanceLayer.get_audit_log`

**What changed:**

1. **A raising alignment validator is no longer treated as compliant.**
   `check_alignment` previously logged an audit event when a rule's validator
   raised but did not record a violation, so a validator that threw was silently
   reported as `aligned=True` with no violations. It now records a
   `validator_error` violation and returns `aligned=False`.
2. **`get_audit_log(0)` now returns an empty list.** A `limit` of `0` was falsy
   and returned the entire log (`self._audit_log[-0:]` is the whole list). It now
   returns `[]`. `get_audit_log(None)` still returns the full log; a negative
   limit now raises `ValueError`.

**Why:**

An alignment gate that reports a throwing validator as compliant is fail-open,
and a limit of `0` returning everything is a silent wrong result for any caller
that computes a limit which can legitimately be `0`.

**How to migrate:**

- If you relied on `check_alignment` returning `aligned=True` when a validator
  raised, fix the validator; a raise is now a violation.
- If you called `get_audit_log(0)` expecting the full log, pass `None` (or no
  argument) instead.

---

## KernelSpace fails closed when no policy engine is configured

**Date:** TBD (next release of `microsoft/agent-governance-toolkit`)

**Affected:**

- `agent-governance-python` (`agent_control_plane.kernel_space`,
  Layer 3 control plane): `KernelSpace`, `create_kernel`

**What changed:**

A `KernelSpace` constructed without a policy engine previously allowed every
syscall (fail-open), including `SYS_EXEC` tool execution. It now fails closed:

1. **External syscalls are denied by default.** With no `policy_engine`,
   syscalls that reach outside the agent's own sandbox (`SYS_EXEC`, IPC,
   signal delivery, agent spawn) are denied. The denial is returned as a clean
   `SyscallResult(success=False)`; it does not raise a kernel panic and is not
   counted as a policy violation.
2. **Self-scoped syscalls stay allowed.** `SYS_EXIT` and the agent's own VFS
   operations (`SYS_READ`, `SYS_WRITE`, `SYS_OPEN`, `SYS_CLOSE`, `SYS_STAT`)
   remain allowed so an agent can still use its own memory and exit cleanly.
3. **New `permissive` parameter.** `KernelSpace(..., permissive=True)` and
   `create_kernel(..., permissive=True)` restore the previous allow-all
   behavior as an explicit, auditable opt-in.

**Why:**

For a governance kernel, a missing policy engine allowing arbitrary tool
execution is a fail-open trust-boundary hole. The safe default for a missing
governance dependency is to refuse externally-visible actions.

**How to migrate:**

If you construct `KernelSpace()` or `create_kernel()` without a policy engine
and rely on tool execution or other external syscalls, either wire a policy
engine or pass `permissive=True` to keep the previous behavior. Agents that
only read and write their own VFS and exit need no change.

---

## Policy engines: default-deny and consistent warn/log semantics

**Date:** TBD (next release of `microsoft/agent-governance-toolkit`)

**Affected:**

- `agent-governance-python` (`agent_os.policies`)
- `agent-governance-typescript` (`src/policy.ts`)
- `agent-governance-dotnet` (`AgentGovernance.Policy`)

**What changed:**

The three SDKs previously disagreed on authorization outcomes for the same
policy input. This release standardizes all three on fail-closed semantics:

1. **Default action is now deny.** When `defaults.action` is omitted, or when
   no policies are loaded at all, the decision is now `deny` in every SDK.
   - Python native ACS evaluation fails closed when no valid binding can
     produce a decision.
   - .NET: the zero-policy path now returns `PolicyDecision.DenyDefault`
     (previously `AllowDefault`).
   - TypeScript already defaulted to `deny`; no change.

2. **`warn` and `log` rules are advisory and still allow the request.** In
   TypeScript a matched `warn` or `log` rule now produces `allowed: true`,
   matching the existing .NET and Python behavior (previously TS denied them).

**Why:**

For a governance toolkit, an omitted default or an empty policy set producing
`allow` in one language and `deny` in another is a trust-boundary
inconsistency, not just a style difference. Fail-closed is the safe default.

**How to migrate:**

If you relied on the previous fail-open behavior (an empty or default policy
allowing requests), opt back in explicitly by setting the default action to
allow in your policy document:

```yaml
defaults:
  action: allow
```

No migration is required for consumers who already define explicit rules and
a default action.

---

## `agent-hypervisor` removes joint-liability, blockchain-commitment, and advanced-saga symbols

**Date:** TBD (next release of `microsoft/agent-governance-toolkit`)

**Affected:**

- `agent-hypervisor` (`hypervisor`)
- `agentmesh-runtime` (`agent_runtime`, which re-exported these symbols)

**What changed:**

The following public symbols are removed from `hypervisor` and from the
`agent_runtime` re-exports. Each backed a documented no-op stub (the ledger
always admitted, slashing and quarantine recorded events but enforced nothing,
the commitment engine stored in memory with no anchoring, and the saga DSL,
fan-out, and checkpoint modules had no runtime), so the removal is behavior
preserving:

- Joint liability: `VouchingEngine`, `VouchRecord`, `SlashingEngine`,
  `LiabilityLedger`, `LedgerEntryType`, `LiabilityMatrix`, `QuarantineManager`,
  `QuarantineReason`, `CausalAttributor`, `AttributionResult`
- Session intent locks: `IntentLockManager`, `LockIntent`,
  `LockContentionError`, `DeadlockError`
- Advanced saga: `FanOutOrchestrator`, `FanOutPolicy`, `SagaDSLParser`,
  `SagaDefinition`, `CheckpointManager`, `SemanticCheckpoint`
- Audit and clock internals: `CommitmentEngine`, `EphemeralGC`,
  `VectorClockManager`

**Why:**

These surfaces were Public Preview stubs that advertised capabilities the
runtime never applied, so keeping them exported implied enforcement that did
not exist. Public Preview status permits removal without a deprecation cycle.

**How to migrate:**

Remove imports of these symbols. The supported runtime surface is unchanged:
execution rings, session isolation, the hash-chained delta audit trail,
`SagaOrchestrator` (ordered steps, retries, timeout handling, and reverse-order
compensation), the kill switch, rate limiting, and observability.

---

## Composite action: `toolkit-version` is now **required**

**Date:** TBD (next release of `microsoft/agent-governance-toolkit`)

**Affected:**

- `microsoft/agent-governance-toolkit/action`

**What changed:**

The `toolkit-version` input was previously optional and defaulted to the
latest published toolkit release at action-update time. That behaviour created
a silent supply-chain coupling: a compromised, yanked, or unintentionally
broken toolkit release could land in any consumer's CI on the next workflow
run, with no version pin under the consumer's control.

`toolkit-version` is now **required**, and the action validates the value
against a strict regex that accepts only `X.Y.Z`, `X.Y.ZaN`, `X.Y.ZbN`, and
`X.Y.ZrcN`. Floating refs (`3.7.*`, `>=3.7`), post-releases (`3.7.0.post1`),
dev-releases (`3.7.0.dev0`), local-version identifiers (`3.7.0+local`), URL /
VCS references, and environment markers are all rejected.

**Why:**

This closes a class of supply-chain finding raised during the
`jackbatzner/harden-ci-review-automation` review: an attacker who can
republish or yank a toolkit release should not automatically execute in
consumer pipelines, and the version pin must be explicit and auditable in
the consumer's repository.

**How to migrate:**

1. **Pin the action to the major tag you were already using.** The major tag
   (e.g. `@v3`) continues to point at the latest release within that major,
   so the toolkit-version requirement does not break your pipeline at
   action-update time:

   ```yaml
   - uses: microsoft/agent-governance-toolkit/action@v3
     with:
       toolkit-version: "3.7.0"          # <-- now required
   ```

2. **Bump `toolkit-version` deliberately** when a new release ships. Treat
   it the same way you would a pinned npm or pip dependency: review the
   changelog and the release notes before bumping.

3. **Consider Dependabot** for the version-bump itself. `toolkit-version` is
   a string, so a small ecosystem-specific updater or a regex-based custom
   updater is the easiest fit.

If your workflow run fails with:

```
::error::toolkit-version must be an exact release or pre-release (e.g. 3.7.0 or 3.7.0rc1); got: ...
```

then the value you supplied does not match the accepted syntax. See
[`action/README.md`](action/README.md#accepted-version-syntax) for the full
list of accepted and rejected forms.

**Operational note:** the action's own version (`@v3`, `@v3.7.0`, or a
commit SHA) is independent of `toolkit-version`. Pinning the action to a
commit SHA is recommended for high-trust pipelines (see GitHub's
[hardening guide for third-party actions](https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#using-third-party-actions)).
