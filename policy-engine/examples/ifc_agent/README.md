# Information flow control example

This Rust example uses `AgentControl::from_path` with a Rego policy bundle and no annotators. It enforces a no write down label policy at `pre_tool_call` by comparing `snapshot.ifc.source_labels` with the projected tool clearance.

## Threat or governance need

A host that tracks data provenance needs a deterministic sink check before data leaves the agent through a tool. ACS stays stateless. The host supplies source labels on each call, and the policy returns `result_labels` for the host to persist with produced data.

## Run

```sh
cargo run -p agent_control_specification --example ifc_agent --quiet
```

`opa` must be available on `PATH`.

## Expected verdicts

Public data sent to `public_egress` allows. The propagated public label then allows into `trusted_archive`. Confidential data sent to `public_egress` denies with `ifc_clearance_violation`.

## Where to look

`manifest.yaml` declares tool clearances and the `pre_tool_call` target. `policy/ifc_agent.rego` imports `policy/lib/ifc.rego`. `demo.rs` shows host label propagation and zero configuration construction.

## Check recall across sessions

Run the [Python recall tests](../../sdk/python/tests/test_ifc_recall.py) from the
repository root with the native Python SDK, pytest and OPA on `PATH`.

```sh
AGENT_CONTROL_REQUIRE_OPA=1 python -m pytest -q policy-engine/sdk/python/tests/test_ifc_recall.py
```

A writer saves a confidential report and a separate public report with the
labels returned by the policy. A fresh session can send both to the trusted
archive. Only the public report can go to public egress.

The in-memory example trusts the writer to supply the correct labels on save.
It checks a SHA-256 digest of the report ID, labels and bytes before each release.
Missing labels, a weaker replacement label or changed bytes stop release before
policy evaluation. Anyone who can also replace the digest can bypass this check.
The store has no version history or protection against rollback and lasts only
for the current process.

### Run against another host

Create a test file beside `test_ifc_recall.py` and run the command above with
that filename. Use the in-memory fixture as a guide for the test adapter.

```python
import pytest
from test_ifc_recall import RecallContract
from my_adapter import MyHost


class TestMyHost(RecallContract):
    @pytest.fixture
    def host(self):
        return MyHost()
```

Each fixture starts with isolated storage. Implement `host.session()` to open
a fresh session over that storage. Its `save(key, content, labels)` persists the
bytes and their evidence. For fault injection, `host.corrupt(key, **changes)`
replaces only the supplied field, preserving the original digest.

Route `session.release(key, destination, policy, invoke)` through the host's
actual recall path. Call `policy(destination, content, labels)` for verified
data and `invoke(destination, content)` only on allow. Map outcomes to
`allow`, the policy denial reason, `missing_labels` or `digest_mismatch`.
The adapter should translate the host API and leave verification to the host.
