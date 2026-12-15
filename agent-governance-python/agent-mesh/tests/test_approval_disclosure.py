# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Tests for tool-identity and parameter disclosure on approval requests (#4363)."""

from datetime import datetime, timezone

import pytest

from agentmesh.governance.approval_protocol import (
    ActionBinding,
    ActionTarget,
    ApprovalChain,
    ApprovalCoordinator,
    ApprovalProtocolError,
    ApprovalRequest,
    ApprovalStage,
    ApproverKind,
    EntryDecision,
    InMemoryApprovalStore,
)
from agentmesh.governance.approval_webhook import build_webhook_request

ALICE = "did:web:example.com:users:alice"


class Clock:
    """Fixed clock so opened requests never expire mid-test."""

    def __init__(self) -> None:
        self.now = datetime(2026, 6, 11, 12, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now


def make_binding(**overrides) -> ActionBinding:
    params = overrides.pop("parameters", {"to": "ACME", "amount": 100})
    return ActionBinding(
        operation=overrides.pop("operation", "tool.invoke"),
        agent_id=overrides.pop("agent_id", "agent-123"),
        target=overrides.pop("target", ActionTarget("wire_transfer", "1")),
        parameters=params,
        subject_id=overrides.pop("subject_id", "user-456"),
    )


def make_coordinator() -> ApprovalCoordinator:
    chain = ApprovalChain(
        chain_id="high-risk-tools",
        version="3",
        stages=(ApprovalStage(0, allowed_identities=frozenset({ALICE})),),
    )
    return ApprovalCoordinator(
        InMemoryApprovalStore(), {chain.chain_id: chain}, clock=Clock()
    )


def open_request(coord: ApprovalCoordinator, binding: ActionBinding, **kwargs):
    kwargs.setdefault("policy_rule_id", "r")
    kwargs.setdefault("policy_version", "v1")
    kwargs.setdefault("chain_id", "high-risk-tools")
    kwargs.setdefault("ttl_seconds", 600)
    return coord.open_request(binding, **kwargs)


class TestToolIdentityDisclosure:
    def test_request_names_the_tool(self):
        coord = make_coordinator()
        _, request = open_request(coord, make_binding())
        assert request.target_tool_name == "wire_transfer"
        assert request.target_tool_schema_version == "1"
        presented = request.presented_canonical()
        assert presented["target_tool_name"] == "wire_transfer"
        assert presented["target_tool_schema_version"] == "1"

    def test_tool_identity_survives_target_resource_override(self):
        # The display override for target_resource must not hide the tool.
        coord = make_coordinator()
        binding = make_binding(
            target=ActionTarget("wire_transfer", "1", resource="account/42")
        )
        _, request = open_request(coord, binding, target_resource="Treasury")
        assert request.target_resource == "Treasury"
        assert request.target_tool_name == "wire_transfer"

    def test_webhook_payload_names_the_tool(self):
        coord = make_coordinator()
        _, request = open_request(coord, make_binding())
        payload = build_webhook_request(request)
        assert payload["operation"] == "tool.invoke"
        assert payload["target_tool_name"] == "wire_transfer"
        assert payload["target_tool_schema_version"] == "1"


class TestActionPreview:
    def test_preview_omitted_by_default(self):
        coord = make_coordinator()
        _, request = open_request(coord, make_binding())
        assert request.action_preview is None
        assert request.action_preview_partial is False

    def test_full_preview_when_opted_in(self):
        coord = make_coordinator()
        _, request = open_request(
            coord, make_binding(), include_action_preview=True
        )
        assert request.action_preview == {"to": "ACME", "amount": 100}
        assert request.action_preview_partial is False

    def test_backend_can_recompute_action_digest_from_presented_fields(self):
        # The point of the disclosure: what the approver sees must hash to
        # the digest they approve (issue #4363).
        coord = make_coordinator()
        binding = make_binding()
        _, request = open_request(coord, binding, include_action_preview=True)
        presented = request.presented_canonical()
        rebuilt = ActionBinding(
            operation=presented["operation"],
            agent_id=presented["agent_id"],
            subject_id=presented["subject_id"],
            target=ActionTarget(
                presented["target_tool_name"],
                presented["target_tool_schema_version"],
                resource=presented["target_resource"],
            ),
            parameters=presented["action_preview"],
        )
        assert rebuilt.digest() == request.action_digest

    def test_redacted_preview_is_marked_partial(self):
        coord = make_coordinator()
        _, request = open_request(
            coord, make_binding(), action_preview={"to": "ACME"}
        )
        assert request.action_preview == {"to": "ACME"}
        assert request.action_preview_partial is True

    def test_explicit_full_preview_is_not_partial(self):
        coord = make_coordinator()
        _, request = open_request(
            coord, make_binding(), action_preview={"amount": 100, "to": "ACME"}
        )
        assert request.action_preview_partial is False

    def test_non_json_preview_rejected_at_open(self):
        coord = make_coordinator()
        with pytest.raises(ApprovalProtocolError):
            open_request(coord, make_binding(), action_preview={"bad": object()})


class TestPresentedFieldsAreAttested:
    def _request(self, **overrides) -> ApprovalRequest:
        fields = dict(
            policy_decision_id="pd_1",
            action_digest="sha256:abc",
            agent_id="agent-1",
            operation="tool.invoke",
            policy_version="v1",
            approval_chain_id="high-risk-tools",
            approval_chain_version="3",
            expires_at=datetime(2026, 6, 11, 12, 10, 0, tzinfo=timezone.utc),
            approval_request_id="ar_fixed",
            requested_at=datetime(2026, 6, 11, 12, 0, 0, tzinfo=timezone.utc),
        )
        fields.update(overrides)
        return ApprovalRequest(**fields)

    def test_input_digest_changes_with_tool_name(self):
        a = self._request(target_tool_name="wire_transfer")
        b = self._request(target_tool_name="delete_database")
        assert a.input_digest() != b.input_digest()

    def test_input_digest_changes_with_preview(self):
        a = self._request(action_preview={"to": "ACME", "amount": 100})
        b = self._request(action_preview={"to": "ACME", "amount": 999})
        assert a.input_digest() != b.input_digest()


class TestFlowUnaffected:
    def test_allow_still_releases_execution_with_preview(self):
        coord = make_coordinator()
        binding = make_binding()
        _, request = open_request(coord, binding, include_action_preview=True)
        coord.submit_entry(
            request.approval_request_id,
            stage_index=0,
            approver_kind=ApproverKind.HUMAN,
            approver_identity=ALICE,
            identity_assurance="oidc",
            decision=EntryDecision.ALLOW,
        )
        verdict = coord.validate_for_execution(
            request.approval_request_id,
            current_action_digest=binding.digest(),
            current_policy_version="v1",
            current_chain_version="3",
        )
        assert verdict.allowed
