import re
import subprocess
from unittest.mock import patch

import pytest

from . import metric_scenario as scenario
from .versioned_metric import APPROVED_DEFINITION_SHA256, ReportPolicy, replay


def test_replay_with_native_acs(tmp_path):
    invocations = []
    evaluate = ReportPolicy.evaluate

    def capture(self, invocation):
        invocations.append(invocation)
        return evaluate(self, invocation)

    with (
        patch.object(scenario, "get_sales_total", wraps=scenario.get_sales_total) as invoke,
        patch.object(scenario, "observe", wraps=scenario.observe) as observe,
        patch.object(ReportPolicy, "evaluate", capture),
    ):
        results = list(replay(tmp_path / "sales.sqlite"))
    assert invoke.call_count == observe.call_count == 4
    assert [
        (r["pre_verdict"], r["post_verdict"], r["tool_executed"],
         r["tool_total"], r["verification"], r["released_total"])
        for r in results
    ] == [
        ("deny", None, False, None, "not_run", None),
        ("allow", "deny", True, 100, "unproven", None),
        ("allow", "deny", True, 125, "mismatch", None),
        ("allow", "allow", True, 100, "verified", 100),
        ("allow", "deny", True, 100, "unproven", None),
    ]
    assert results[0]["tool_args"] == {"agent_id": "analyst"}
    assert results[0]["pre_reason"] == "sales_report_not_authorised"
    assert results[1]["observation"]["reason"] == results[4]["observation"]["reason"] == "source_open_failed"
    assert len({r["pre_input_identity"] for r in results}) == len(results)
    for result in results:
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", result["pre_enforced_identity"])

    post_inputs = [inv for inv in invocations if inv["input"]["intervention_point"] == "post_tool_call"]
    for row, invocation in zip(results[1:], post_inputs, strict=True):
        request = invocation["input"]
        assert request["snapshot"]["tool_call"]["id"] == row["call_id"]
        target = request["policy_target"]["value"]["value"]
        assert target["pre_enforced_identity"] == row["pre_enforced_identity"]
        assert target["observation"] == row["observation"]
        assert target["approved_definition_sha256"] == APPROVED_DEFINITION_SHA256
        assert row["post_input_identity"] == "sha256:" + scenario.sha256(invocation["canonical_input"])


def test_matching_total_cannot_substitute_for_approved_definition(tmp_path):
    equivalent_view = scenario.APPROVED_VIEW + " AND 1=1"
    case = scenario.Case("equivalent-unapproved", "analyst", equivalent_view, True)
    row, = replay(tmp_path / "sales.sqlite", (case,))
    assert row["tool_total"] == row["observation"]["total"] == scenario.APPROVED_TOTAL
    assert row["post_verdict"] == "deny" and row["verification"] == "mismatch"
    assert row["released_total"] is None


def test_release_requires_tool_output_to_match_observation(tmp_path):
    case = scenario.Case("conflicting-result", "analyst", scenario.APPROVED_VIEW, True)
    with patch.object(scenario, "get_sales_total", return_value=scenario.APPROVED_TOTAL + 1):
        row, = replay(tmp_path / "sales.sqlite", (case,))
    assert row["observation"]["total"] == scenario.APPROVED_TOTAL
    assert row["post_verdict"] == "deny" and row["verification"] == "mismatch"
    assert row["released_total"] is None


def test_observer_query_failure_is_distinct_from_unavailable_source(tmp_path):
    database = tmp_path / "fixture.sqlite"
    scenario.seed(database)
    with pytest.raises(subprocess.CalledProcessError):
        scenario.observe(database)
