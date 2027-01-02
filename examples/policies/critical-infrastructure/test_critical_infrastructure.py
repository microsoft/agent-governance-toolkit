# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Check the critical infrastructure manifests through the native AGT runtime."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

pytest.importorskip("agent_control_specification", reason="the ACS Python SDK is not installed")
if not (os.environ.get("ACS_OPA_PATH") or shutil.which("opa")):
    pytest.skip("opa is not installed", allow_module_level=True)

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from agent_control_specification import AgentControl, Decision, HostSession  # noqa: E402
from demo import SCENARIOS, Scenario, decide, host_metadata  # noqa: E402


def _session(sector: str) -> HostSession:
    return HostSession(AgentControl.from_path(str(HERE / f"{sector}.yaml")))


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda scenario: scenario.title)
def test_scenario(scenario: Scenario) -> None:
    assert decide(scenario)[0] == scenario.expected


@pytest.mark.parametrize("scenario", [s for s in SCENARIOS if s.expected == "escalate"], ids=lambda s: s.title)
def test_escalation_is_blocked_when_nobody_can_approve(scenario: Scenario) -> None:
    result = _session(scenario.sector).evaluate(
        "pre_tool_call",
        tool_call={"name": scenario.tool, "args": scenario.args},
        metadata=host_metadata(scenario),
    )
    assert result.verdict.decision is Decision.DENY


def test_change_is_denied_when_the_host_sends_no_metadata() -> None:
    result = _session("rural-telecom").pre_tool_call(
        tool_name="close_alarm",
        args={"link_id": "MW-7", "link_state": "up"},
    )
    assert result.verdict.decision is Decision.DENY
    assert "No open work order" in (result.verdict.reason or "")


@pytest.mark.parametrize("sector", ["water-utility", "rural-telecom"])
def test_input_and_output_are_bound(sector: str) -> None:
    session = _session(sector)
    assert session.input("Why did the alarm open?").verdict.decision is Decision.ALLOW
    clear = session.evaluate("output", output={"content": "The link failed at 02:10."})
    leak = session.evaluate("output", output={"content": "password: example-only-1"})
    assert clear.verdict.decision is Decision.ALLOW
    assert leak.verdict.decision is Decision.DENY
