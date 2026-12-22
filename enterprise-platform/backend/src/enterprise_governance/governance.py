# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""AGT PolicyEngine integration and persisted governance decisions."""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from agentmesh.governance.policy import PolicyEngine

from .auth import Principal
from .database import (
    AgentRecord,
    ApprovalRecord,
    AuditRecord,
    DecisionRecord,
    PolicyRecord,
    new_id,
    utcnow,
)
from .errors import APIError, GovernanceUnavailable
from .policy_validation import parse_agt_policy

logger = logging.getLogger(__name__)


def _digest(action: dict[str, Any], context: dict[str, Any]) -> str:
    value = json.dumps(
        {"action": action, "context": context},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _outcome(action: str, allowed: bool) -> str:
    if action == "require_approval":
        return "approval_required"
    if action in {"allow", "warn"} and allowed:
        return "allow"
    return "deny"


def _risk_level(outcome: str) -> str:
    return {"allow": "low", "approval_required": "medium", "deny": "high"}[outcome]


def _record_audit(
    session: Session,
    *,
    event_type: str,
    actor: str,
    resource_type: str,
    resource_id: str,
    request_id: str,
    metadata: dict[str, Any],
) -> None:
    session.add(
        AuditRecord(
            event_type=event_type,
            actor=actor,
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=request_id,
            metadata_json=metadata,
        )
    )


class GovernanceService:
    def evaluate(
        self,
        session: Session,
        *,
        agent: AgentRecord,
        action: dict[str, Any],
        context: dict[str, Any],
        stage: str,
        principal: Principal,
        request_id: str,
    ) -> dict[str, Any]:
        request_digest = _digest(action, context)
        decision_id = new_id()
        try:
            engine = PolicyEngine(conflict_strategy="deny_overrides")
            policies = session.scalars(
                select(PolicyRecord)
                .where(PolicyRecord.enabled.is_(True))
                .order_by(PolicyRecord.created_at, PolicyRecord.id)
            ).all()
            for record in policies:
                engine.load_policy(parse_agt_policy(record.document))

            evaluation_context = dict(context)
            evaluation_context["action"] = action
            evaluation_context["agent_id"] = agent.id
            evaluation_context["department"] = agent.department
            agt_result = engine.evaluate(agent.id, evaluation_context, stage=stage)
        except Exception as exc:
            logger.error(
                "AGT policy evaluation failed (%s); persisting a deny decision",
                type(exc).__name__,
            )
            reason = "AGT policy evaluation failed; action denied"
            record = DecisionRecord(
                id=decision_id,
                agent_id=agent.id,
                action_type=action["type"],
                outcome="deny",
                reason=reason,
                risk_level="high",
                request_digest=request_digest,
                actor=principal.subject,
            )
            session.add(record)
            _record_audit(
                session,
                event_type="governance.evaluation_failed",
                actor=principal.subject,
                resource_type="governance_decision",
                resource_id=decision_id,
                request_id=request_id,
                metadata={
                    "action_type": action["type"],
                    "error_type": type(exc).__name__,
                    "outcome": "deny",
                    "request_digest": request_digest,
                },
            )
            session.commit()
            raise GovernanceUnavailable(decision_id) from exc

        outcome = _outcome(agt_result.action, agt_result.allowed)
        reason = agt_result.reason or "AGT policy decision"
        policy_name = agt_result.policy_name
        record = DecisionRecord(
            id=decision_id,
            agent_id=agent.id,
            action_type=action["type"],
            outcome=outcome,
            policy_name=policy_name,
            matched_rule=agt_result.matched_rule,
            reason=reason,
            risk_level=_risk_level(outcome),
            request_digest=request_digest,
            actor=principal.subject,
        )
        session.add(record)

        approval_id: str | None = None
        if outcome == "approval_required":
            approval_id = new_id()
            session.add(
                ApprovalRecord(
                    id=approval_id,
                    decision_id=decision_id,
                    action_type=action["type"],
                    request_digest=request_digest,
                    required_approvers=agt_result.approvers or ["admin"],
                    requested_by=principal.subject,
                )
            )

        _record_audit(
            session,
            event_type="governance.evaluated",
            actor=principal.subject,
            resource_type="governance_decision",
            resource_id=decision_id,
            request_id=request_id,
            metadata={
                "action_type": action["type"],
                "matched_rule": agt_result.matched_rule,
                "outcome": outcome,
                "policy_name": policy_name,
                "request_digest": request_digest,
            },
        )
        session.commit()
        return {
            "decision_id": decision_id,
            "agent_id": agent.id,
            "action_type": action["type"],
            "outcome": outcome,
            "policy_name": policy_name,
            "matched_rule": agt_result.matched_rule,
            "reason": reason,
            "risk_level": _risk_level(outcome),
            "request_digest": request_digest,
            "approval_request_id": approval_id,
            "created_at": record.created_at.isoformat(),
        }

    def decide_approval(
        self,
        session: Session,
        *,
        request_id: str,
        approve: bool,
        reason: str,
        principal: Principal,
        correlation_id: str,
    ) -> dict[str, Any]:
        approval = session.scalar(
            select(ApprovalRecord)
            .where(ApprovalRecord.id == request_id)
            .with_for_update()
        )
        if approval is None:
            raise APIError(404, "approval_not_found", "Approval request was not found")
        if approval.status != "pending":
            raise APIError(
                409,
                "approval_already_decided",
                "Approval request is no longer pending",
                {"status": approval.status},
            )
        if approval.requested_by == principal.subject:
            raise APIError(
                403,
                "self_approval_forbidden",
                "The requester cannot approve or reject their own request",
            )
        if not any(
            requirement in {principal.role, principal.subject}
            for requirement in approval.required_approvers
        ):
            raise APIError(
                403,
                "approver_not_authorized",
                "The current identity is not an authorized approver",
            )

        new_status = "approved" if approve else "rejected"
        updated = session.execute(
            ApprovalRecord.__table__.update()
            .where(
                ApprovalRecord.id == request_id,
                ApprovalRecord.status == "pending",
            )
            .values(
                status=new_status,
                decided_by=principal.subject,
                decision_reason=reason,
                decided_at=utcnow(),
            )
        )
        if updated.rowcount != 1:
            session.rollback()
            raise APIError(
                409,
                "approval_already_decided",
                "Approval request is no longer pending",
            )

        _record_audit(
            session,
            event_type=f"approval.{new_status}",
            actor=principal.subject,
            resource_type="approval_request",
            resource_id=request_id,
            request_id=correlation_id,
            metadata={
                "decision_id": approval.decision_id,
                "request_digest": approval.request_digest,
                "status": new_status,
            },
        )
        session.commit()
        return {
            "request_id": request_id,
            "decision_id": approval.decision_id,
            "status": new_status,
            "decided_by": principal.subject,
            "reason": reason,
            "decided_at": utcnow().isoformat(),
        }
