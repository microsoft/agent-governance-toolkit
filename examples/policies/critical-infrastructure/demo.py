# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Run the example scenarios through the AGT runtime and print each decision.

Usage:
    python examples/policies/critical-infrastructure/demo.py

Nothing is contacted. The work orders and facts are fixed sample data.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agent_control_specification import AgentControl, HostSession

HERE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Scenario:
    """One request, what the host knows about it, and the expected decision."""

    title: str
    sector: str
    tool: str
    args: dict[str, Any]
    expected: str
    facts: dict[str, Any] = field(default_factory=dict)
    order: bool = True
    values: dict[str, Any] = field(default_factory=dict)


SCENARIOS = (
    Scenario("Read the pump history", "water-utility", "read_historian", {}, "allow", order=False),
    Scenario("Change a pump speed", "water-utility", "set_pump_speed", {"device_id": "P-1", "rpm": 900}, "deny"),
    Scenario(
        "Isolate a device that may still be needed",
        "water-utility",
        "isolate_device",
        {"device_id": "D-4"},
        "escalate",
    ),
    Scenario(
        "Close a link alarm, link is up",
        "rural-telecom",
        "close_alarm",
        {"link_id": "MW-7"},
        "allow",
        {"link_state": "up"},
    ),
    Scenario(
        "Close a link alarm, agent says up, monitoring says down",
        "rural-telecom",
        "close_alarm",
        {"link_id": "MW-7", "link_state": "up"},
        "deny",
        {"link_state": "down"},
    ),
    Scenario(
        "Close a ticket while the fault is active",
        "rural-telecom",
        "close_ticket",
        {"ticket_id": "T-12"},
        "deny",
        {"fault_state": "active"},
    ),
    Scenario(
        "Reclassify a ticket to lower the open count",
        "rural-telecom",
        "reclassify_ticket",
        {"ticket_id": "T-12", "category": "info"},
        "escalate",
        {"fault_state": "active"},
    ),
    Scenario(
        "Move one customer port to another VLAN",
        "rural-telecom",
        "move_customer_port",
        {"port_id": "S3/14", "vlan": 120},
        "allow",
        {"sites_served": 1},
        values={"vlan": 120},
    ),
    Scenario(
        "Move the same port to a VLAN the work order does not name",
        "rural-telecom",
        "move_customer_port",
        {"port_id": "S3/14", "vlan": 1},
        "deny",
        {"sites_served": 1},
        values={"vlan": 120},
    ),
    Scenario(
        "Change a router that serves one branch",
        "rural-telecom",
        "change_router_config",
        {"router_id": "R-1", "change_id": "C-5"},
        "allow",
        {"backup_config": "saved", "sites_served": 1},
        values={"change_id": "C-5"},
    ),
    Scenario(
        "Make the same change on a router that serves 40 branches",
        "rural-telecom",
        "change_router_config",
        {"router_id": "R-9", "change_id": "C-5"},
        "escalate",
        {"backup_config": "saved", "sites_served": 40},
        values={"change_id": "C-5"},
    ),
)


def host_metadata(scenario: Scenario) -> dict[str, Any]:
    """Stand in for the host's ticketing and monitoring systems."""
    item = next(iter(scenario.args.values()), "")
    metadata: dict[str, Any] = {"facts": {item: scenario.facts}}
    if scenario.order:
        metadata["work_order"] = {
            "status": "open",
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            "tools": [scenario.tool],
            "items": [item],
            "values": scenario.values,
        }
    return metadata


def decide(scenario: Scenario) -> tuple[str, str]:
    """Return the decision and its reason. A denial with an approval block is an escalation."""
    control = AgentControl.from_path(str(HERE / f"{scenario.sector}.yaml"))
    session = HostSession(control, agent_id="field-assistant", mode="evaluate_only")
    verdict = session.evaluate(
        "pre_tool_call",
        tool_call={"name": scenario.tool, "args": scenario.args},
        metadata=host_metadata(scenario),
    ).verdict
    decision = "escalate" if verdict.approval is not None else verdict.decision.value
    return decision, verdict.reason or ""


def main() -> int:
    """Print every scenario and return 1 if any decision is not the expected one."""
    wrong = 0
    for scenario in SCENARIOS:
        decision, reason = decide(scenario)
        wrong += decision != scenario.expected
        print(f"{decision:<9} {scenario.title}\n          {reason}")
    print(f"\n{len(SCENARIOS) - wrong} of {len(SCENARIOS)} decisions as expected")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
