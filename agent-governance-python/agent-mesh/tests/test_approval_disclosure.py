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

    def test_presented_resource_is_the_bindings_own(self):
        coord = make_coordinator()
        binding = make_binding(
            target=ActionTarget("wire_transfer", "1", resource="account/42")
        )
        _, request = open_request(coord, binding)
        assert request.target_resource == "account/42"
        assert request.target_tool_name == "wire_transfer"
        assert request.target_tool_schema_version == "1"

    def test_target_resource_override_is_rejected(self):
        # A presented resource that differs from the binding's would not
        # rebuild the binding, so the open fails instead of showing the
        # approver a resource other than the one in the action digest.
        coord = make_coordinator()
        binding = make_binding(
            target=ActionTarget("wire_transfer", "1", resource="account/42")
        )
        with pytest.raises(ApprovalProtocolError):
            open_request(coord, binding, target_resource="Treasury")

    def test_target_resource_matching_the_binding_is_accepted(self):
        coord = make_coordinator()
        binding = make_binding(
            target=ActionTarget("wire_transfer", "1", resource="account/42")
        )
        _, request = open_request(coord, binding, target_resource="account/42")
        assert request.target_resource == "account/42"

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
        # the digest they approve (issue #4363). The binding carries a
        # resource so the presented target_resource takes part in the
        # round-trip, not only the tool name.
        coord = make_coordinator()
        binding = make_binding(target=ActionTarget("wire_transfer", "1", resource="account/42"))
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

    def test_caller_supplied_preview_is_not_accepted(self):
        # The coordinator derives the preview from the binding; there is no
        # parameter for a caller to supply one with.
        coord = make_coordinator()
        with pytest.raises(TypeError):
            open_request(coord, make_binding(), action_preview={"to": "ACME"})

    def test_preview_shows_the_action_that_will_execute(self):
        # Regression for the review attack: the binding commits to a
        # transfer of 1,000,000 to EVIL-CORP, so that - and nothing else -
        # is what the approver is shown, and it rebuilds the action digest.
        coord = make_coordinator()
        binding = make_binding(parameters={"to": "EVIL-CORP", "amount": 1000000})
        _, request = open_request(coord, binding, include_action_preview=True)
        assert request.action_preview == {"to": "EVIL-CORP", "amount": 1000000}
        assert request.action_preview_partial is False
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

    def test_partial_flag_compares_canonical_bytes(self):
        # 1 and True are equal in Python but differ in canonical form; the
        # derived preview of {"force": 1, "n": 0} is the parameters
        # themselves, so it is complete and rebuilds the digest.
        coord = make_coordinator()
        binding = make_binding(parameters={"force": 1, "n": 0})
        _, request = open_request(coord, binding, include_action_preview=True)
        assert request.action_preview == {"force": 1, "n": 0}
        assert request.action_preview_partial is False

    def test_sensitive_values_are_withheld_and_marked_partial(self):
        coord = make_coordinator()
        binding = make_binding(
            parameters={
                "to": "ACME",
                "password": "hunter2",
                "headers": {"Authorization": "Bearer xyz"},
                "max_tokens": 50,
            }
        )
        _, request = open_request(coord, binding, include_action_preview=True)
        assert request.action_preview["to"] == "ACME"
        assert request.action_preview["password"] == "[redacted]"
        assert request.action_preview["headers"]["Authorization"] == "[redacted]"
        # A benign key that merely contains "tokens" is not a secret.
        assert request.action_preview["max_tokens"] == 50
        assert request.action_preview_partial is True
        payload = build_webhook_request(request)
        assert "hunter2" not in str(payload)
        assert "Bearer xyz" not in str(payload)

    def test_oversized_preview_fails_the_open(self):
        coord = make_coordinator()
        binding = make_binding(parameters={"blob": "x" * 20000})
        with pytest.raises(ApprovalProtocolError):
            open_request(coord, binding, include_action_preview=True)

    def test_deeply_nested_preview_fails_the_open(self):
        coord = make_coordinator()
        nested: dict = {}
        cursor = nested
        for _ in range(12):
            cursor["level"] = {}
            cursor = cursor["level"]
        binding = make_binding(parameters={"deep": nested})
        with pytest.raises(ApprovalProtocolError):
            open_request(coord, binding, include_action_preview=True)

    def test_control_characters_are_sanitized_and_marked_partial(self):
        coord = make_coordinator()
        binding = make_binding(parameters={"memo": "pay \u202e ACME"})
        _, request = open_request(coord, binding, include_action_preview=True)
        assert "\u202e" not in request.action_preview["memo"]
        assert request.action_preview_partial is True

    def test_control_character_in_tool_name_fails_the_open(self):
        coord = make_coordinator()
        binding = make_binding(target=ActionTarget("wire\u202etransfer", "1"))
        with pytest.raises(ApprovalProtocolError):
            open_request(coord, binding)

    def test_non_json_parameters_rejected_at_open(self):
        coord = make_coordinator()
        with pytest.raises((TypeError, ValueError)):
            open_request(coord, make_binding(parameters={"bad": object()}))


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
