# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Integration and security tests for the governance API."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_mock_engine
from sqlalchemy.dialects import postgresql

from enterprise_governance.api import create_app
from enterprise_governance.config import Settings, TokenIdentity
from enterprise_governance.database import Base, build_engine
from enterprise_governance.policy_validation import validate_acs_manifest

ROOT = Path(__file__).resolve().parents[3]
ADMIN_TOKEN = "test-admin-token"
VIEWER_TOKEN = "test-viewer-token"


@pytest.fixture
def client():
    settings = Settings(
        database_url="sqlite:///:memory:",
        environment="test",
        api_tokens={
            ADMIN_TOKEN: TokenIdentity("admin-1", "admin"),
            VIEWER_TOKEN: TokenIdentity("viewer-1", "viewer"),
        },
        cors_origins=("https://frontend.example.test",),
        acs_manifest_path=ROOT / "policies/manifest.yaml",
        acs_schema_path=ROOT / "policy-engine/spec/schema/manifest.schema.json",
        policy_file=ROOT / "policies/enterprise-governance.yaml",
    )
    engine = build_engine(settings.database_url)
    application = create_app(settings, database_engine=engine)
    with TestClient(application) as test_client:
        yield test_client
    engine.dispose()


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_health_and_openapi_are_available(client):
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["data"]["governance"] == "ready"
    assert health.json()["data"]["acs_manifest"] == "validated"
    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    assert openapi.json()["openapi"] == "3.1.0"
    assert openapi.json()["components"]["securitySchemes"]["HTTPBearer"]["type"] == "http"
    assert openapi.json()["components"]["securitySchemes"]["HTTPBearer"]["scheme"] == "bearer"
    assert client.get("/docs").status_code == 200
    missing = client.get("/api/v1/not-a-route")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "http_error_404"


def test_openapi_contract_has_every_route_and_typed_success_schemas(client):
    spec = client.get("/openapi.json").json()
    expected = {
        ("get", "/api/v1/health"),
        ("get", "/api/v1/system/diagnostics"),
        ("get", "/api/v1/agents"),
        ("post", "/api/v1/agents"),
        ("get", "/api/v1/agents/{agent_id}"),
        ("get", "/api/v1/policies"),
        ("post", "/api/v1/policies"),
        ("post", "/api/v1/policies/validate"),
        ("get", "/api/v1/policies/{policy_id}"),
        ("post", "/api/v1/governance/evaluate"),
        ("post", "/api/v1/services/{service_name}/evaluate"),
        ("get", "/api/v1/activity"),
        ("get", "/api/v1/approvals"),
        ("post", "/api/v1/approvals/{request_id}/approve"),
        ("post", "/api/v1/approvals/{request_id}/reject"),
        ("get", "/api/v1/audit"),
        ("get", "/api/v1/analytics/overview"),
        ("get", "/api/v1/analytics/risk"),
    }
    actual = {
        (method, path)
        for path, operations in spec["paths"].items()
        for method in operations
        if method in {"get", "post"}
    }
    assert actual == expected

    for path, operations in spec["paths"].items():
        for method, operation in operations.items():
            if method not in {"get", "post"}:
                continue
            responses = operation["responses"]
            assert any(
                status in {"200", "201"}
                and "application/json" in response.get("content", {})
                and response["content"]["application/json"].get("schema")
                for status, response in responses.items()
            ), f"{method.upper()} {path} lacks a typed success response"
            if path != "/api/v1/health":
                assert operation.get("security") == [{"HTTPBearer": []}]


def test_response_contract_shapes_and_pagination(client):
    overview = client.get(
        "/api/v1/analytics/overview", headers=_headers(ADMIN_TOKEN)
    )
    assert overview.status_code == 200
    assert set(overview.json()) == {"data"}
    assert set(overview.json()["data"]) == {
        "agents",
        "policies",
        "decisions",
        "pending_approvals",
    }

    activity = client.get(
        "/api/v1/activity?limit=10&offset=0",
        headers=_headers(ADMIN_TOKEN),
    )
    assert activity.status_code == 200
    assert set(activity.json()) == {"data", "meta"}
    assert activity.json()["meta"] == {"limit": 10, "offset": 0}

    invalid_page = client.get(
        "/api/v1/activity?limit=201&offset=-1",
        headers=_headers(ADMIN_TOKEN),
    )
    assert invalid_page.status_code == 422
    error = invalid_page.json()["error"]
    assert error["code"] == "request_validation_failed"
    assert isinstance(error["details"], list)


def test_evaluation_persists_allow_deny_and_approval_required(client):
    headers = _headers(VIEWER_TOKEN)
    cases = (
        ("read_public_data", "allow"),
        ("delete", "deny"),
        ("finance.issue_payment", "approval_required"),
        ("unlisted.action", "deny"),
    )
    outcomes = []
    for action_type, expected in cases:
        response = client.post(
            "/api/v1/governance/evaluate",
            headers=headers,
            json={
                "agent_id": "finance-agent",
                "action": {"type": action_type},
                "context": {"case": "test"},
            },
        )
        assert response.status_code == 200
        data = response.json()["data"]
        assert data["outcome"] == expected
        outcomes.append(data)

    approval_id = outcomes[2]["approval_request_id"]
    assert approval_id
    approvals = client.get("/api/v1/approvals", headers=_headers(ADMIN_TOKEN))
    assert approvals.status_code == 200
    assert any(
        item["request_id"] == approval_id and item["status"] == "pending"
        for item in approvals.json()["data"]
    )
    activity = client.get("/api/v1/activity", headers=_headers(ADMIN_TOKEN))
    assert {item["outcome"] for item in activity.json()["data"]} >= {
        "allow",
        "deny",
        "approval_required",
    }


def test_approval_is_role_checked_single_use_and_audited(client):
    evaluation = client.post(
        "/api/v1/governance/evaluate",
        headers=_headers(VIEWER_TOKEN),
        json={
            "agent_id": "finance-agent",
            "action": {"type": "finance.issue_payment"},
        },
    ).json()["data"]
    request_id = evaluation["approval_request_id"]

    forbidden = client.post(
        f"/api/v1/approvals/{request_id}/approve",
        headers=_headers(VIEWER_TOKEN),
        json={"reason": "not an administrator"},
    )
    assert forbidden.status_code == 403
    approved = client.post(
        f"/api/v1/approvals/{request_id}/approve",
        headers=_headers(ADMIN_TOKEN),
        json={"reason": "Verified through the finance control process"},
    )
    assert approved.status_code == 200
    assert approved.json()["data"]["status"] == "approved"
    repeated = client.post(
        f"/api/v1/approvals/{request_id}/reject",
        headers=_headers(ADMIN_TOKEN),
        json={"reason": "second decision"},
    )
    assert repeated.status_code == 409
    audit = client.get("/api/v1/audit", headers=_headers(ADMIN_TOKEN))
    assert any(
        item["event_type"] == "approval.approved"
        and item["resource_id"] == request_id
        for item in audit.json()["data"]
    )


def test_requester_cannot_approve_own_request(client):
    evaluation = client.post(
        "/api/v1/governance/evaluate",
        headers=_headers(ADMIN_TOKEN),
        json={
            "agent_id": "finance-agent",
            "action": {"type": "finance.issue_payment"},
        },
    ).json()["data"]
    response = client.post(
        f"/api/v1/approvals/{evaluation['approval_request_id']}/approve",
        headers=_headers(ADMIN_TOKEN),
        json={"reason": "self approval attempt"},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "self_approval_forbidden"


def test_authentication_and_admin_authorization_are_enforced(client):
    assert client.get("/api/v1/agents").status_code == 401
    viewer_create = client.post(
        "/api/v1/agents",
        headers=_headers(VIEWER_TOKEN),
        json={"name": "Unauthorized", "department": "hr"},
    )
    assert viewer_create.status_code == 403
    assert client.get("/api/v1/audit", headers=_headers(VIEWER_TOKEN)).status_code == 403


def test_domain_service_checks_agent_department_and_governs_action(client):
    response = client.post(
        "/api/v1/services/hr/evaluate",
        headers=_headers(VIEWER_TOKEN),
        json={
            "agent_id": "hr-agent",
            "operation": "read_employee",
            "attributes": {"employee_id": "E-101"},
        },
    )
    assert response.status_code == 200
    assert response.json()["data"]["action_type"] == "hr.read_employee"
    assert response.json()["data"]["outcome"] == "allow"

    mismatch = client.post(
        "/api/v1/services/hr/evaluate",
        headers=_headers(VIEWER_TOKEN),
        json={"agent_id": "finance-agent", "operation": "read_employee"},
    )
    assert mismatch.status_code == 404


def test_agent_and_policy_registry_admin_operations(client):
    created_agent = client.post(
        "/api/v1/agents",
        headers=_headers(ADMIN_TOKEN),
        json={
            "name": "Risk Review Agent",
            "department": "finance",
            "description": "Reviews elevated-risk payment requests",
        },
    )
    assert created_agent.status_code == 201
    agent_id = created_agent.json()["data"]["id"]
    assert client.get(
        f"/api/v1/agents/{agent_id}", headers=_headers(VIEWER_TOKEN)
    ).status_code == 200

    created_policy = client.post(
        "/api/v1/policies",
        headers=_headers(ADMIN_TOKEN),
        json={
            "document": {
                "apiVersion": "governance.toolkit/v1",
                "name": "additional-read-restriction",
                "agents": ["*"],
                "default_action": "deny",
                "rules": [
                    {
                        "name": "deny-public-data-read",
                        "condition": "action.type == 'read_public_data'",
                        "action": "deny",
                        "stage": "pre_tool",
                    }
                ],
            }
        },
    )
    assert created_policy.status_code == 201
    evaluated = client.post(
        "/api/v1/governance/evaluate",
        headers=_headers(VIEWER_TOKEN),
        json={
            "agent_id": "finance-agent",
            "action": {"type": "read_public_data"},
        },
    )
    assert evaluated.status_code == 200
    assert evaluated.json()["data"]["outcome"] == "deny"


def test_invalid_policy_documents_are_rejected(client):
    response = client.post(
        "/api/v1/policies",
        headers=_headers(ADMIN_TOKEN),
        json={
            "document": {
                "apiVersion": "governance.toolkit/v1",
                "name": "unsafe-policy",
                "default_action": "allow",
                "rules": [],
            }
        },
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_agt_policy"

    allow_overlay = client.post(
        "/api/v1/policies",
        headers=_headers(ADMIN_TOKEN),
        json={
            "document": {
                "apiVersion": "governance.toolkit/v1",
                "name": "weaken-baseline",
                "agents": ["*"],
                "default_action": "deny",
                "rules": [
                    {
                        "name": "allow-sensitive-action",
                        "condition": "action.type == 'finance.issue_payment'",
                        "action": "allow",
                    }
                ],
            }
        },
    )
    assert allow_overlay.status_code == 422

    acs_validation = client.post(
        "/api/v1/policies/validate",
        headers=_headers(ADMIN_TOKEN),
        json={
            "format": "acs_manifest",
            "document": {
                "apiVersion": "governance.toolkit/v1",
                "name": "not-an-acs-manifest",
            },
        },
    )
    assert acs_validation.status_code == 200
    assert acs_validation.json()["data"]["valid"] is False


def test_canonical_acs_manifest_validates_against_repository_schema():
    import yaml

    with (ROOT / "policies/manifest.yaml").open(encoding="utf-8") as file:
        manifest = yaml.safe_load(file)
    errors = validate_acs_manifest(
        manifest, ROOT / "policy-engine/spec/schema/manifest.schema.json"
    )
    assert errors == []


def test_governance_failure_is_persisted_as_deny(client, monkeypatch):
    def failed_evaluation(*args, **kwargs):
        raise RuntimeError("runtime unavailable")

    monkeypatch.setattr(
        "enterprise_governance.governance.PolicyEngine.evaluate",
        failed_evaluation,
    )
    response = client.post(
        "/api/v1/governance/evaluate",
        headers=_headers(VIEWER_TOKEN),
        json={
            "agent_id": "hr-agent",
            "action": {"type": "hr.read_employee"},
        },
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "governance_unavailable"
    assert response.json()["error"]["details"]["outcome"] == "deny"
    activity = client.get("/api/v1/activity", headers=_headers(ADMIN_TOKEN))
    assert activity.json()["data"][0]["outcome"] == "deny"


def test_approval_rejection_and_analytics_endpoints(client):
    evaluation = client.post(
        "/api/v1/governance/evaluate",
        headers=_headers(VIEWER_TOKEN),
        json={
            "agent_id": "support-agent",
            "action": {"type": "support.send_external_email"},
        },
    ).json()["data"]
    rejection = client.post(
        f"/api/v1/approvals/{evaluation['approval_request_id']}/reject",
        headers=_headers(ADMIN_TOKEN),
        json={"reason": "Recipient authorization was not verified"},
    )
    assert rejection.status_code == 200
    assert rejection.json()["data"]["status"] == "rejected"

    overview = client.get(
        "/api/v1/analytics/overview", headers=_headers(ADMIN_TOKEN)
    )
    assert overview.status_code == 200
    assert overview.json()["data"]["decisions"]["approval_required"] == 1
    risk = client.get(
        "/api/v1/analytics/risk?window_days=7",
        headers=_headers(ADMIN_TOKEN),
    )
    assert risk.status_code == 200
    assert risk.json()["meta"]["window_days"] == 7


def test_audit_does_not_store_action_attributes(client):
    marker = "sensitive-value-must-not-be-audit-data"
    response = client.post(
        "/api/v1/governance/evaluate",
        headers=_headers(VIEWER_TOKEN),
        json={
            "agent_id": "finance-agent",
            "action": {
                "type": "finance.issue_payment",
                "attributes": {"account_reference": marker},
            },
            "context": {"case": marker},
        },
    )
    assert response.status_code == 200
    audit = client.get("/api/v1/audit", headers=_headers(ADMIN_TOKEN))
    assert marker not in audit.text


def test_cors_configuration_rejects_wildcard(monkeypatch):
    from enterprise_governance.config import Settings

    monkeypatch.setenv("AGT_CORS_ORIGINS", "*")
    with pytest.raises(ValueError, match="wildcard"):
        Settings.from_env()


def test_cors_allowlist_and_preflight(client):
    allowed = client.options(
        "/api/v1/agents",
        headers={
            "Origin": "https://frontend.example.test",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type,x-request-id",
        },
    )
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == (
        "https://frontend.example.test"
    )
    assert allowed.headers["access-control-allow-credentials"] == "true"
    assert "GET" in allowed.headers["access-control-allow-methods"]
    assert "POST" in allowed.headers["access-control-allow-methods"]

    untrusted = client.get(
        "/api/v1/health",
        headers={"Origin": "https://untrusted.example.test"},
    )
    assert "access-control-allow-origin" not in untrusted.headers


def test_persistence_schema_compiles_for_postgresql():
    statements = []
    engine = create_mock_engine(
        "postgresql+psycopg://",
        lambda statement, *args, **kwargs: statements.append(
            str(statement.compile(dialect=postgresql.dialect()))
        ),
    )
    Base.metadata.create_all(engine)
    schema = "\n".join(statements)
    assert "JSON" in schema
    assert "TIMESTAMP WITH TIME ZONE" in schema
