# Critical Infrastructure Example Policies

Starter policies for an AI agent that helps a small water utility or a small telecom operator with daily field work. The agent may read data and close routine tasks. It may not move physical equipment, and it stops for a person when a change could reach many sites.

> These are examples, not a certified control or a substitute for an engineering review. Replace the tool names with your own and test them with your operators before use.

## What the rules decide

Each tool in the sector file has one of three kinds.

| Kind | Example | Decision |
|---|---|---|
| `read` | Read the pump history | Allow |
| `control` | Change a pump speed | Deny, even with a work order |
| `change` | Close an alarm, move a port | Allow, escalate or deny, as described below |

A `change` is denied unless all of these are true:

1. A work order is open and has not expired.
2. The work order names this tool and this item.
3. The work order sets the same value for the arguments that matter, such as the VLAN number.
4. The monitoring system reports the facts the action depends on, such as the link being up.

If those checks pass, the change still escalates to a person when the tool always needs one, when more sites depend on the item than `max_sites`, or when that number is unknown. Any tool that is not in the table is denied.

## Files

| File | Purpose |
|---|---|
| `water-utility.yaml`, `rural-telecom.yaml` | ACS manifests. Load one of these. |
| `rego/water-utility.rego`, `rego/rural-telecom.rego` | The tool table for each sector. Edit these first. |
| `rego/field-operations.rego` | The shared checks. |
| `rego/field-operations_test.rego` | OPA tests. |
| `demo.py` | Eleven scenarios with sample data. |
| `test_critical_infrastructure.py` | The same scenarios and a few more checks through the native runtime. |

## What your host must supply

The rules read two objects from `snapshot.metadata`. Your host fills them from its own ticketing and monitoring systems. **Never copy them from the model or from the tool arguments.** The rules ignore values with these names inside the arguments.

```json
{
  "metadata": {
    "work_order": {
      "status": "open",
      "expires_at": "2026-06-01T12:00:00Z",
      "tools": ["move_customer_port"],
      "items": ["S3/14"],
      "values": {"vlan": 120}
    },
    "facts": {
      "S3/14": {"sites_served": 1}
    }
  }
}
```

`facts` is keyed by the item in the request. The expiry is compared with `envelope.timestamp`, which the SDK sets. Missing data leads to a denial, or to an escalation when only the number of sites is missing.

`HostSession.pre_tool_call` does not take extra fields, so pass the metadata through `evaluate`:

```python
from agent_control_specification import AgentControl, HostSession

control = AgentControl.from_path("examples/policies/critical-infrastructure/rural-telecom.yaml")
session = HostSession(control, agent_id="field-assistant")
result = session.evaluate(
    "pre_tool_call",
    tool_call={"name": "close_alarm", "args": {"link_id": "MW-7"}},
    metadata={
        "work_order": {
            "status": "open",
            "expires_at": "2099-01-01T00:00:00Z",
            "tools": ["close_alarm"],
            "items": ["MW-7"],
        },
        "facts": {"MW-7": {"link_state": "down"}},
    },
)
print(result.verdict.decision.value, "-", result.verdict.reason)
# deny - Monitoring does not report link_state as up
```

## Run it

You need the OPA binary on your `PATH` or in `ACS_OPA_PATH`, and the Python SDK. Run these from the repository root.

```bash
pip install ./policy-engine/sdk/python
python examples/policies/critical-infrastructure/demo.py
./examples/policies/critical-infrastructure/rego/run_tests.sh
pytest examples/policies/critical-infrastructure
```

The demo ends with `11 of 11 decisions as expected`. It contacts nothing and writes no files, so there is nothing to clean up.

## Known limits

- The rules are only as good as the work orders and facts the host supplies.
- A change checks one item per call. A tool that accepts a list of devices needs its own rule.
- The number of sites is a count. It does not measure how important each site is.
- The output rule looks for a few common credential patterns and will miss others.
- The process control tools are denied at the agent. Keep a separate barrier in the control network as well.

## Background

The choice to let the agent read a copy of plant data but never control the process follows the joint guidance from CISA, NSA and partner agencies, [Principles for the Secure Integration of Artificial Intelligence in Operational Technology](https://www.cisa.gov/resources-tools/resources/principles-secure-integration-artificial-intelligence-operational-technology) (December 2025). It advises limiting active control by AI without a person in the loop and pushing data out of the control network. These agencies have not reviewed this example.
