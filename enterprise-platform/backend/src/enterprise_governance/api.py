# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Versioned enterprise agent governance REST API."""

from __future__ import annotations

import importlib.metadata
import logging
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import yaml
from fastapi import Depends, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from .auth import Principal, admin_dependency, principal_dependency
from .config import Settings
from .database import (
    AgentRecord,
    ApprovalRecord,
    AuditRecord,
    Base,
    DecisionRecord,
    PolicyRecord,
    build_engine,
    build_session_factory,
    session_dependency,
)
from .errors import APIError, GovernanceUnavailable
from .governance import GovernanceService, _record_audit
from .policy_validation import (
    PolicyDocumentError,
    load_acs_manifest,
    parse_agt_policy,
    parse_restrictive_agt_policy,
    validate_acs_manifest,
)
from .schemas import (
    APIErrorResponse,
    AgentCreate,
    AgentData,
    ApprovalDecisionRequest,
    ApprovalData,
    ApprovalDecisionData,
    ActivityData,
    AuditData,
    DataResponse,
    DiagnosticsData,
    GovernanceDecisionData,
    HealthData,
    OverviewData,
    PageResponse,
    PolicyDetailData,
    GovernanceEvaluate,
    PolicyCreate,
    PolicySummaryData,
    PolicyValidate,
    PolicyValidationData,
    RiskResponse,
    ServiceEvaluate,
)
from .services import SERVICE_PROFILES

logger = logging.getLogger(__name__)

_SEED_AGENTS = (
    ("hr-agent", "Human Resources Agent", "hr"),
    ("finance-agent", "Finance Agent", "finance"),
    ("support-agent", "Customer Support Agent", "customer_support"),
)
_API_ERROR_RESPONSES = {
    status: {"model": APIErrorResponse}
    for status in (401, 403, 404, 409, 422, 503)
}


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _agent_payload(agent: AgentRecord) -> dict[str, Any]:
    return {
        "id": agent.id,
        "name": agent.name,
        "department": agent.department,
        "description": agent.description,
        "enabled": agent.enabled,
        "created_by": agent.created_by,
        "created_at": _iso(agent.created_at),
    }


def _policy_payload(policy: PolicyRecord, *, include_document: bool = False):
    payload = {
        "id": policy.id,
        "name": policy.name,
        "description": policy.description,
        "enabled": policy.enabled,
        "created_by": policy.created_by,
        "created_at": _iso(policy.created_at),
        "updated_at": _iso(policy.updated_at),
    }
    if include_document:
        payload["document"] = policy.document
    return payload


def _decision_payload(decision: DecisionRecord) -> dict[str, Any]:
    return {
        "decision_id": decision.id,
        "agent_id": decision.agent_id,
        "action_type": decision.action_type,
        "outcome": decision.outcome,
        "policy_name": decision.policy_name,
        "matched_rule": decision.matched_rule,
        "reason": decision.reason,
        "risk_level": decision.risk_level,
        "request_digest": decision.request_digest,
        "actor": decision.actor,
        "created_at": _iso(decision.created_at),
    }


def create_app(
    settings: Settings | None = None,
    *,
    database_engine=None,
) -> FastAPI:
    app_settings = settings or Settings.from_env()
    db_engine = database_engine or build_engine(app_settings.database_url)
    session_factory = build_session_factory(db_engine)
    current_principal = principal_dependency(app_settings)
    require_admin = admin_dependency(current_principal)
    governance = GovernanceService()

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        Base.metadata.create_all(db_engine)
        load_acs_manifest(
            app_settings.acs_manifest_path, app_settings.acs_schema_path
        )
        try:
            with app_settings.policy_file.open(encoding="utf-8") as file:
                policy_data = yaml.safe_load(file)
        except (OSError, yaml.YAMLError) as exc:
            raise RuntimeError("The AGT seed policy could not be loaded") from exc
        if not isinstance(policy_data, dict):
            raise RuntimeError("The AGT seed policy root must be an object")
        seed_policy = parse_agt_policy(policy_data)
        if seed_policy.name != "enterprise-governance":
            raise RuntimeError("The seed policy name must be enterprise-governance")

        with session_factory.begin() as session:
            for agent_id, name, department in _SEED_AGENTS:
                if session.get(AgentRecord, agent_id) is None:
                    session.add(
                        AgentRecord(
                            id=agent_id,
                            name=name,
                            department=department,
                            description=f"Governed {department.replace('_', ' ')} agent",
                            created_by="system:seed",
                        )
                    )

            existing_policy = session.scalar(
                select(PolicyRecord).where(
                    PolicyRecord.name == seed_policy.name
                )
            )
            if existing_policy is None:
                session.add(
                    PolicyRecord(
                        name=seed_policy.name,
                        description=seed_policy.description,
                        document=seed_policy.model_dump(
                            mode="json", exclude_none=True
                        ),
                        created_by="system:seed",
                    )
                )

        application.state.settings = app_settings
        application.state.db_engine = db_engine
        application.state.session_factory = session_factory
        application.state.runtime_ready = True
        yield

    app = FastAPI(
        title="Enterprise AI Agent Governance API",
        version="1.0.0",
        description=(
            "AGT-backed policy evaluation, approvals, audit, and risk analytics. "
            "Protected actions are never executed by this API."
        ),
        docs_url="/docs",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(app_settings.cors_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID"],
    )
    get_session = session_dependency(session_factory)

    @app.middleware("http")
    async def request_id_middleware(request: Request, call_next):
        supplied = request.headers.get("X-Request-ID", "")
        request_id = (
            supplied
            if re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", supplied)
            else str(uuid4())
        )
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response

    @app.exception_handler(APIError)
    async def api_error_handler(request: Request, exc: APIError):
        return JSONResponse(
            status_code=exc.status_code,
            headers={"WWW-Authenticate": "Bearer"} if exc.status_code == 401 else None,
            content={
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "details": exc.details,
                },
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    @app.exception_handler(GovernanceUnavailable)
    async def governance_unavailable_handler(
        request: Request, exc: GovernanceUnavailable
    ):
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "governance_unavailable",
                    "message": str(exc),
                    "details": {
                        "decision_id": exc.decision_id,
                        "outcome": "deny",
                    },
                },
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    @app.exception_handler(RequestValidationError)
    async def request_validation_handler(
        request: Request, exc: RequestValidationError
    ):
        details = [
            {
                "location": [str(part) for part in error.get("loc", ())],
                "message": error.get("msg", "Invalid value"),
                "type": error.get("type", "validation_error"),
            }
            for error in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "request_validation_failed",
                    "message": "One or more request fields are invalid",
                    "details": details,
                },
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException):
        messages = {
            404: "The requested resource was not found",
            405: "The HTTP method is not allowed for this resource",
        }
        return JSONResponse(
            status_code=exc.status_code,
            headers=exc.headers,
            content={
                "error": {
                    "code": f"http_error_{exc.status_code}",
                    "message": messages.get(
                        exc.status_code, "The request could not be completed"
                    ),
                    "details": {},
                },
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    @app.exception_handler(SQLAlchemyError)
    async def persistence_error_handler(request: Request, exc: SQLAlchemyError):
        logger.error("Persistence operation failed (%s)", type(exc).__name__)
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "persistence_unavailable",
                    "message": "The persistence service is unavailable",
                    "details": {},
                },
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    @app.exception_handler(IntegrityError)
    async def integrity_error_handler(request: Request, exc: IntegrityError):
        logger.error("Persistence constraint failed (%s)", type(exc).__name__)
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "resource_conflict",
                    "message": "The requested resource conflicts with an existing record",
                    "details": {},
                },
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    @app.get(
        "/api/v1/health",
        tags=["system"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": DataResponse[HealthData]},
        },
    )
    def health(session: Session = Depends(get_session)):
        session.execute(select(1))
        return {
            "data": {
                "status": "ok",
                "governance": "ready",
                "persistence": "ready",
                "agt_runtime": importlib.metadata.version(
                    "agent-governance-toolkit-core"
                ),
                "acs_manifest": "validated",
            }
        }

    @app.get(
        "/api/v1/system/diagnostics",
        tags=["system"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": DataResponse[DiagnosticsData]},
        },
    )
    def diagnostics(
        principal: Principal = Depends(require_admin),
        session: Session = Depends(get_session),
    ):
        return {
            "data": {
                "agt_runtime": importlib.metadata.version(
                    "agent-governance-toolkit-core"
                ),
                "database_dialect": db_engine.dialect.name,
                "acs_manifest": {
                    "status": "validated",
                    "file": app_settings.acs_manifest_path.name,
                    "schema": app_settings.acs_schema_path.name,
                },
                "agents": session.scalar(select(func.count()).select_from(AgentRecord)),
                "policies": session.scalar(
                    select(func.count()).select_from(PolicyRecord)
                ),
            }
        }

    @app.get(
        "/api/v1/agents",
        tags=["agents"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": DataResponse[list[AgentData]]},
        },
    )
    def list_agents(
        principal: Principal = Depends(current_principal),
        session: Session = Depends(get_session),
    ):
        records = session.scalars(
            select(AgentRecord).order_by(AgentRecord.department, AgentRecord.name)
        ).all()
        return {"data": [_agent_payload(agent) for agent in records]}

    @app.post(
        "/api/v1/agents",
        status_code=201,
        tags=["agents"],
        responses={
            **_API_ERROR_RESPONSES,
            201: {"model": DataResponse[AgentData]},
        },
    )
    def create_agent(
        request: AgentCreate,
        http_request: Request,
        principal: Principal = Depends(require_admin),
        session: Session = Depends(get_session),
    ):
        agent = AgentRecord(
            name=request.name,
            department=request.department,
            description=request.description,
            created_by=principal.subject,
        )
        session.add(agent)
        try:
            session.flush()
            _record_audit(
                session,
                event_type="agent.created",
                actor=principal.subject,
                resource_type="agent",
                resource_id=agent.id,
                request_id=http_request.state.request_id,
                metadata={"department": agent.department},
            )
            session.commit()
        except IntegrityError:
            session.rollback()
            raise APIError(
                409, "agent_name_conflict", "An agent with that name already exists"
            ) from None
        return {"data": _agent_payload(agent)}

    @app.get(
        "/api/v1/agents/{agent_id}",
        tags=["agents"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": DataResponse[AgentData]},
        },
    )
    def get_agent(
        agent_id: str,
        principal: Principal = Depends(current_principal),
        session: Session = Depends(get_session),
    ):
        agent = session.get(AgentRecord, agent_id)
        if agent is None:
            raise APIError(404, "agent_not_found", "Agent was not found")
        return {"data": _agent_payload(agent)}

    @app.post(
        "/api/v1/policies/validate",
        tags=["policies"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": DataResponse[PolicyValidationData]},
        },
    )
    def validate_policy(
        request: PolicyValidate,
        principal: Principal = Depends(require_admin),
    ):
        if request.format == "agt_policy":
            try:
                policy = parse_restrictive_agt_policy(request.document)
            except PolicyDocumentError as exc:
                return {
                    "data": {
                        "valid": False,
                        "format": request.format,
                        "errors": exc.errors,
                    }
                }
            return {
                "data": {
                    "valid": True,
                    "format": request.format,
                    "name": policy.name,
                    "rule_count": len(policy.rules),
                }
            }

        errors = validate_acs_manifest(
            request.document, app_settings.acs_schema_path
        )
        return {
            "data": {
                "valid": not errors,
                "format": request.format,
                "errors": errors,
            }
        }

    @app.get(
        "/api/v1/policies",
        tags=["policies"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": DataResponse[list[PolicySummaryData]]},
        },
    )
    def list_policies(
        principal: Principal = Depends(current_principal),
        session: Session = Depends(get_session),
    ):
        records = session.scalars(
            select(PolicyRecord).order_by(PolicyRecord.name)
        ).all()
        return {"data": [_policy_payload(record) for record in records]}

    @app.post(
        "/api/v1/policies",
        status_code=201,
        tags=["policies"],
        responses={
            **_API_ERROR_RESPONSES,
            201: {"model": DataResponse[PolicySummaryData]},
        },
    )
    def create_policy(
        request: PolicyCreate,
        http_request: Request,
        principal: Principal = Depends(require_admin),
        session: Session = Depends(get_session),
    ):
        try:
            policy = parse_restrictive_agt_policy(request.document)
        except PolicyDocumentError as exc:
            raise APIError(
                422,
                "invalid_agt_policy",
                "Policy document does not match the installed AGT policy model",
                {"errors": exc.errors},
            ) from exc
        if policy.name == "enterprise-governance":
            raise APIError(
                409,
                "baseline_policy_reserved",
                "The seeded deny-by-default policy name is reserved",
            )

        stored = PolicyRecord(
            name=policy.name,
            description=policy.description,
            document=policy.model_dump(mode="json", exclude_none=True),
            created_by=principal.subject,
        )
        session.add(stored)
        try:
            session.flush()
            _record_audit(
                session,
                event_type="policy.created",
                actor=principal.subject,
                resource_type="policy",
                resource_id=stored.id,
                request_id=http_request.state.request_id,
                metadata={"name": stored.name},
            )
            session.commit()
        except IntegrityError:
            session.rollback()
            raise APIError(
                409, "policy_name_conflict", "A policy with that name already exists"
            ) from None
        return {"data": _policy_payload(stored)}

    @app.get(
        "/api/v1/policies/{policy_id}",
        tags=["policies"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": DataResponse[PolicyDetailData]},
        },
    )
    def get_policy(
        policy_id: str,
        principal: Principal = Depends(current_principal),
        session: Session = Depends(get_session),
    ):
        policy = session.get(PolicyRecord, policy_id)
        if policy is None:
            raise APIError(404, "policy_not_found", "Policy was not found")
        return {"data": _policy_payload(policy, include_document=True)}

    def evaluate_request(
        request: GovernanceEvaluate,
        *,
        principal: Principal,
        request_id: str,
        session: Session,
    ):
        agent = session.get(AgentRecord, request.agent_id)
        if agent is None or not agent.enabled:
            raise APIError(404, "agent_not_found", "Enabled agent was not found")
        return governance.evaluate(
            session,
            agent=agent,
            action=request.action.model_dump(mode="json"),
            context=request.context,
            stage=request.stage,
            principal=principal,
            request_id=request_id,
        )

    @app.post(
        "/api/v1/governance/evaluate",
        tags=["governance"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": DataResponse[GovernanceDecisionData]},
        },
    )
    def evaluate_governance(
        request: GovernanceEvaluate,
        http_request: Request,
        principal: Principal = Depends(current_principal),
        session: Session = Depends(get_session),
    ):
        return {
            "data": evaluate_request(
                request,
                principal=principal,
                request_id=http_request.state.request_id,
                session=session,
            )
        }

    @app.post(
        "/api/v1/services/{service_name}/evaluate",
        tags=["agent services"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": DataResponse[GovernanceDecisionData]},
        },
    )
    def evaluate_service_action(
        service_name: str,
        request: ServiceEvaluate,
        http_request: Request,
        principal: Principal = Depends(current_principal),
        session: Session = Depends(get_session),
    ):
        profile = SERVICE_PROFILES.get(service_name)
        if profile is None:
            raise APIError(404, "service_not_found", "Agent service was not found")
        agent = session.get(AgentRecord, request.agent_id)
        if agent is None or not agent.enabled or agent.department != profile.department:
            raise APIError(
                404,
                "agent_service_mismatch",
                "Enabled agent was not found for the requested service",
            )
        try:
            action = profile.build_action(request.operation, request.attributes)
        except ValueError as exc:
            raise APIError(
                422, "invalid_service_operation", str(exc)
            ) from exc
        evaluation = GovernanceEvaluate(
            agent_id=agent.id,
            action=action,
            context={
                **request.context,
                "service": profile.service_name,
                "department": profile.department,
            },
        )
        return {
            "data": evaluate_request(
                evaluation,
                principal=principal,
                request_id=http_request.state.request_id,
                session=session,
            )
        }

    @app.get(
        "/api/v1/activity",
        tags=["activity"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": PageResponse[ActivityData]},
        },
    )
    def get_activity(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(require_admin),
        session: Session = Depends(get_session),
    ):
        records = session.scalars(
            select(DecisionRecord)
            .order_by(DecisionRecord.created_at.desc(), DecisionRecord.id)
            .offset(offset)
            .limit(limit)
        ).all()
        return {
            "data": [_decision_payload(record) for record in records],
            "meta": {"limit": limit, "offset": offset},
        }

    @app.get(
        "/api/v1/approvals",
        tags=["approvals"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": PageResponse[ApprovalData]},
        },
    )
    def list_approvals(
        status: str | None = Query(
            default=None, pattern="^(pending|approved|rejected)$"
        ),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(require_admin),
        session: Session = Depends(get_session),
    ):
        query = select(ApprovalRecord)
        if status:
            query = query.where(ApprovalRecord.status == status)
        records = session.scalars(
            query.order_by(ApprovalRecord.created_at.desc(), ApprovalRecord.id)
            .offset(offset)
            .limit(limit)
        ).all()
        return {
            "data": [
                {
                    "request_id": record.id,
                    "decision_id": record.decision_id,
                    "action_type": record.action_type,
                    "request_digest": record.request_digest,
                    "required_approvers": record.required_approvers,
                    "requested_by": record.requested_by,
                    "status": record.status,
                    "decided_by": record.decided_by,
                    "reason": record.decision_reason,
                    "created_at": _iso(record.created_at),
                    "decided_at": _iso(record.decided_at),
                }
                for record in records
            ],
            "meta": {"limit": limit, "offset": offset, "status": status},
        }

    def decide_approval(
        request_id: str,
        body: ApprovalDecisionRequest,
        http_request: Request,
        principal: Principal,
        session: Session,
        approve: bool,
    ):
        result = governance.decide_approval(
            session,
            request_id=request_id,
            approve=approve,
            reason=body.reason,
            principal=principal,
            correlation_id=http_request.state.request_id,
        )
        return {"data": result}

    @app.post(
        "/api/v1/approvals/{request_id}/approve",
        tags=["approvals"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": DataResponse[ApprovalDecisionData]},
        },
    )
    def approve_request(
        request_id: str,
        body: ApprovalDecisionRequest,
        http_request: Request,
        principal: Principal = Depends(require_admin),
        session: Session = Depends(get_session),
    ):
        return decide_approval(
            request_id, body, http_request, principal, session, approve=True
        )

    @app.post(
        "/api/v1/approvals/{request_id}/reject",
        tags=["approvals"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": DataResponse[ApprovalDecisionData]},
        },
    )
    def reject_request(
        request_id: str,
        body: ApprovalDecisionRequest,
        http_request: Request,
        principal: Principal = Depends(require_admin),
        session: Session = Depends(get_session),
    ):
        return decide_approval(
            request_id, body, http_request, principal, session, approve=False
        )

    @app.get(
        "/api/v1/audit",
        tags=["audit"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": PageResponse[AuditData]},
        },
    )
    def get_audit(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(require_admin),
        session: Session = Depends(get_session),
    ):
        records = session.scalars(
            select(AuditRecord)
            .order_by(AuditRecord.created_at.desc(), AuditRecord.id)
            .offset(offset)
            .limit(limit)
        ).all()
        return {
            "data": [
                {
                    "id": record.id,
                    "event_type": record.event_type,
                    "actor": record.actor,
                    "resource_type": record.resource_type,
                    "resource_id": record.resource_id,
                    "request_id": record.request_id,
                    "metadata": record.metadata_json,
                    "created_at": _iso(record.created_at),
                }
                for record in records
            ],
            "meta": {"limit": limit, "offset": offset},
        }

    @app.get(
        "/api/v1/analytics/overview",
        tags=["analytics"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": DataResponse[OverviewData]},
        },
    )
    def analytics_overview(
        principal: Principal = Depends(require_admin),
        session: Session = Depends(get_session),
    ):
        outcomes = dict(
            session.execute(
                select(DecisionRecord.outcome, func.count())
                .group_by(DecisionRecord.outcome)
            ).all()
        )
        return {
            "data": {
                "agents": session.scalar(
                    select(func.count()).select_from(AgentRecord)
                ),
                "policies": session.scalar(
                    select(func.count())
                    .select_from(PolicyRecord)
                    .where(PolicyRecord.enabled.is_(True))
                ),
                "decisions": {
                    "total": sum(outcomes.values()),
                    "allow": outcomes.get("allow", 0),
                    "deny": outcomes.get("deny", 0),
                    "approval_required": outcomes.get("approval_required", 0),
                },
                "pending_approvals": session.scalar(
                    select(func.count())
                    .select_from(ApprovalRecord)
                    .where(ApprovalRecord.status == "pending")
                ),
            }
        }

    @app.get(
        "/api/v1/analytics/risk",
        tags=["analytics"],
        responses={
            **_API_ERROR_RESPONSES,
            200: {"model": RiskResponse},
        },
    )
    def analytics_risk(
        window_days: int = Query(default=30, ge=1, le=365),
        principal: Principal = Depends(require_admin),
        session: Session = Depends(get_session),
    ):
        cutoff = datetime.now(timezone.utc) - timedelta(days=window_days)
        rows = session.execute(
            select(
                DecisionRecord.agent_id,
                DecisionRecord.outcome,
                func.count(),
            )
            .where(DecisionRecord.created_at >= cutoff)
            .group_by(DecisionRecord.agent_id, DecisionRecord.outcome)
        ).all()
        totals: dict[str, dict[str, int]] = {}
        for agent_id, outcome, count in rows:
            totals.setdefault(
                agent_id,
                {"allow": 0, "deny": 0, "approval_required": 0},
            )[outcome] = count
        risk = []
        for agent_id, counts in sorted(totals.items()):
            total = sum(counts.values())
            score = round(
                100
                * (counts["deny"] + 0.65 * counts["approval_required"])
                / total,
                2,
            )
            risk.append(
                {
                    "agent_id": agent_id,
                    "window_days": window_days,
                    "decision_count": total,
                    "score": score,
                    "level": (
                        "high" if score >= 70 else "medium" if score >= 30 else "low"
                    ),
                    "outcomes": counts,
                }
            )
        return {
            "data": risk,
            "meta": {
                "window_days": window_days,
                "generated_at": datetime.now(timezone.utc).isoformat(),
            },
        }

    return app


app = create_app()
