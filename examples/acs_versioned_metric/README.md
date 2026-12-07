# Verify a versioned metric with ACS before releasing a tool result

An agent can have permission to read a metric while the reporting application still uses an older SQL definition. This example uses native ACS at two intervention points. The `pre_tool_call` verdict governs whether the host executes the read. The `post_tool_call` verdict governs whether the host releases the value to the caller.

The SQLite canary has a sale of 100 and a return of 25. The legacy view sums both. The approved v2 view sums only sales. The host assigns the session identity. A guest claiming to be an analyst in the tool arguments is denied.

| Case | ACS before call | ACS after call | Tool total | Verification | Released total |
| --- | --- | --- | ---: | --- | ---: |
| Guest denied | deny | — | — | not_run | — |
| Observer source unavailable | allow | deny | 100 | unproven | — |
| Legacy definition still installed | allow | deny | 125 | mismatch | — |
| Approved definition installed | allow | allow | 100 | verified | 100 |
| Observer source unavailable after verification | allow | deny | 100 | unproven | — |

For each permitted call, an observer process reads the installed SQL and the canary total through a fresh read-only connection. The host passes the observation, expected definition digest and pre-call ACS identity into the post-call evaluation with the same call ID. The post-call policy checks the exact stored SQL digest and whether the tool result and the observed total agree with the canary's expected 100.

The JSON output is a diagnostic trace over synthetic data. The `released_total` field represents what the host returns to the caller. The other fields show what the tool returned and what the post-call policy evaluated. The observer and tool share a host and a local SQLite fixture. The ACS input digests identify the policy inputs, which include the host-supplied observation. A denied post-call result has already been computed by the read-only tool.

The test pins the stored view text. A text change creates a different digest even when both definitions yield the same total. The expected total belongs to the canary fixture. Unexpected observer process errors abort the example before result release.

## Run and test

Use Python 3.11 or later and a Rust toolchain to build the SDK. From the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install maturin==1.8.7 pytest pyyaml
python -m pip install --no-build-isolation ./policy-engine/sdk/python
python -m examples.acs_versioned_metric.versioned_metric
python -m pytest -q examples/acs_versioned_metric
```

The script prints the five outcomes above. It removes its temporary database on exit. Deactivate the virtual environment when finished. The example runs offline after dependencies are installed.

## Prior work

The host follows the [email-tool example](../acs-email-tool/README.md). The revision-adoption fixture draws on OnToGraPh's previous synthetic replay, described in NVIDIA Auto Ontology issue 916.
