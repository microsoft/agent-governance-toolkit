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

## Reopen a SQLite host

Run the [recall contract](../../docs/ifc-label-flow.md#check-recall-across-sessions)
from the repository root with the native Python SDK, pytest and OPA installed.

```sh
AGENT_CONTROL_REQUIRE_OPA=1 python -m pytest -q policy-engine/sdk/python/tests/test_ifc_recall.py::TestSQLiteHost
```

The [reference host](sqlite_host.py) opens a file database for each operation.
Only the database persists between sessions. The host appends the report bytes,
SHA-256 digest and labels in one row keyed by workspace, artifact ID and version.
Pass zero as the expected version for creation and use the returned version
for the next write. A SQLite immediate transaction serializes writers.
A stale version or a reduction in the maximum label under the default IFC
lattice aborts the write.

Recall checks the latest row before supplying its labels to the example policy.
The tool receives the verified bytes even if another writer appends a new
version during evaluation. The next recall sees that new version.
The host trusts the workspace supplied by the caller and the database itself.
The digest detects mismatched bytes but cannot authenticate a replaced record.

## Trace a summary across agents

The first agent supplies exact input versions to a trusted local transformation.
The host passes the corresponding verified bytes to the function in order.
The function must use only those inputs and perform no external writes.
Here `evaluate` is the native SDK callback in the [recall tests](../../sdk/python/tests/test_ifc_recall.py).

```python
writer = SQLiteSession(path, "team")
report = writer.save("report", b"Quarterly results", ("confidential",))
template = writer.save("template", b"Summary: ", ("public",))
summary = writer.derive(
    "summary", [("report", report), ("template", template)],
    lambda text, prefix: prefix + text.split()[0], evaluate,
)
writer.save("report", b"New results", ("secret",), expected_version=report)

exporter = SQLiteSession(path, "team")
assert exporter.trace("summary", summary)[("summary", summary)] == [
    ("report", report), ("template", template)
]
assert exporter.release("summary", "public_egress", evaluate, send) == "ifc_clearance_violation"
```

The host checks the output against `trusted_archive` with all input labels.
On allow, it validates `verdict.result_labels` and commits the output and
its parent references together. Each edge contains only the workspace,
artifact IDs and versions. Trace and release verify the reachable versions
and reject cycles, missing parents and incomplete label evidence.

For independent categories, configure each session with the same
`categories=("pii", "pci")` and use a policy that returns their union.
The category test shows this with Rego. The host rejects any result that
drops an input category or lowers the highest sensitivity level.

## Attribute edits

Create a session with an `Actor` from the host's authenticated identity
context. The example trusts that boundary. Never populate it from model
output, document metadata or a file timestamp.

```python
agent = SQLiteSession(path, "team", actor=Actor("agent", "drafter", "alice"))
draft = agent.save("draft", b"Results", ("confidential",))
editor = SQLiteSession(path, "team", actor=Actor("human", "bob"))
editor.save("draft", b"Updated results", ("confidential",), expected_version=draft)
events = editor.history("draft")
```

Each event records the operation, prior and new versions, UTC timestamp,
actor and optional delegated user. The host writes the event, artifact
and any parent references in one transaction. A failed write can retry
with the same expected version. A committed retry fails as stale.

Route external changes through `import_external`. The trusted verifier
must approve the exact workspace, ID, expected version, bytes and inherited
labels before the host appends a version. The author remains unknown even
when the reviewer is authenticated. A digest mismatch in stored data
blocks recall and import until the trusted record is restored.
