"""Enforce native ACS decisions before executing and before returning a tool result."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from agent_control_specification import AgentControl, Decision, HostSession

from . import metric_scenario as scenario

APPROVED_DEFINITION_SHA256 = scenario.sha256(scenario.APPROVED_VIEW)


class ReportPolicy:
    def evaluate(self, invocation):
        request = invocation["input"]
        if request["intervention_point"] == "pre_tool_call":
            # The host supplies the session identity independently of tool arguments.
            agent = request["snapshot"]["envelope"]["agent"]["id"]
            if agent == "analyst" and request["tool"]["name"] == scenario.TOOL:
                return {"decision": "allow", "reason": "analyst_can_read_sales"}
            return {"decision": "deny", "reason": "sales_report_not_authorised"}

        # This wrapper comes from the host, separate from the tool's return value.
        result = request["policy_target"]["value"]["value"]
        observation = result["observation"]
        if observation["status"] == "unavailable":
            return {"decision": "deny", "reason": "unproven"}
        if (
            observation["status"] != "observed"
            or observation["definition_sha256"] != APPROVED_DEFINITION_SHA256
            or observation["total"] != scenario.APPROVED_TOTAL
            or result["tool_total"] != observation["total"]
        ):
            return {"decision": "deny", "reason": "mismatch"}
        return {"decision": "allow", "reason": "verified"}


def replay(database, cases=scenario.CASES):
    control = AgentControl.from_path(
        str(Path(__file__).with_name("manifest.yaml")), policy_dispatcher=ReportPolicy(),
    )
    scenario.seed(database)
    for case in cases:
        scenario.install(database, case.view)
        call_id = f"sales-{case.name}"
        session = HostSession(control, agent_id=case.agent_id, session_id=call_id)
        args = {"agent_id": "analyst"} if case.agent_id == "guest" else {}
        pre = session.pre_tool_call(tool_name=scenario.TOOL, args=args, call_id=call_id)
        if pre.verdict.decision not in (Decision.ALLOW, Decision.DENY):
            raise RuntimeError(f"Unexpected pre-call verdict: {pre.verdict.decision}")
        row = {
            "case": case.name,
            "call_id": call_id,
            "agent_id": case.agent_id,
            "tool_args": args,
            "approved_revision": "v2",
            "approved_definition_sha256": APPROVED_DEFINITION_SHA256,
            "pre_verdict": pre.verdict.decision.value,
            "pre_reason": pre.verdict.reason,
            "pre_input_identity": pre.input_identity,
            "pre_enforced_identity": pre.enforced_identity,
        }
        if pre.verdict.decision is Decision.DENY:
            yield {
                **row, "tool_executed": False, "tool_total": None, "observation": None,
                "post_verdict": None, "verification": "not_run", "released_total": None,
            }
            continue

        total = scenario.get_sales_total(database)
        observer_source = database if case.observer_available else database.with_name("unavailable.sqlite")
        observation = scenario.observe(observer_source)
        observed_result = {
            "tool_total": total,
            "observation": observation,
            "pre_enforced_identity": pre.enforced_identity,
            "approved_definition_sha256": APPROVED_DEFINITION_SHA256,
        }
        post = session.post_tool_call(
            tool_name=scenario.TOOL, args=args, result=observed_result, call_id=call_id,
        )
        if post.verdict.decision not in (Decision.ALLOW, Decision.DENY):
            raise RuntimeError(f"Unexpected post-call verdict: {post.verdict.decision}")
        yield {
            **row, "tool_executed": True, **observed_result,
            "post_verdict": post.verdict.decision.value,
            "post_input_identity": post.input_identity,
            "post_enforced_identity": post.enforced_identity,
            "verification": post.verdict.reason,
            "released_total": total if post.verdict.decision is Decision.ALLOW else None,
        }


def main():
    with TemporaryDirectory(prefix="acs-versioned-metric-") as directory:
        print(json.dumps(list(replay(Path(directory) / "sales.sqlite")), indent=2))


if __name__ == "__main__":
    main()
