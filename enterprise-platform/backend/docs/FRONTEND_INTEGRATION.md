# Frontend Integration Contract

This document describes the currently implemented backend contract. It is not
an aspirational API design. Generated request/response metadata is available at
`/openapi.json`; interactive documentation is at `/docs`.

## Connection and authentication

- API base: deployment origin plus `/api/v1`
- Authentication: `Authorization: Bearer <token>` for every protected endpoint
- Health: no authentication
- Static token map: `AGT_API_TOKENS` JSON mapping each token to `{"sub":"subject","role":"admin|viewer"}`
- Roles:
  - `viewer`: read agents/policies, evaluate governance
  - `admin`: all viewer actions, create agents/policies, validate policies, read activity/audit/analytics, decide approvals
- Browser CORS: exact origins only in `AGT_CORS_ORIGINS`; wildcard origins are rejected
- Allowed methods: `GET`, `POST`
- Allowed request headers: `Authorization`, `Content-Type`, `X-Request-ID`
- Exposed response header: `X-Request-ID`
- Treat the configured token map as a development/static integration mechanism, not a production identity provider. Tokens must be issued, rotated, and revoked by the deployment identity system in production.

Send `X-Request-ID` with a value matching `[A-Za-z0-9._:-]{1,128}` for
end-to-end correlation. The server validates that format, supplies or generates
the correlation ID, and returns it in the response header and error body.

## Common response envelope

Successful non-paginated operations:

```json
{"data": {}}
```

Paginated operations:

```json
{"data": [], "meta": {"limit": 50, "offset": 0}}
```

Approval pagination adds `"status": "pending" | "approved" | "rejected" | null`.

Error:

```json
{
  "error": {
    "code": "error_code",
    "message": "Human-readable message",
    "details": {}
  },
  "request_id": "correlation-id"
}
```

`details` is an object for domain and runtime errors and an array of validation
objects for `request_validation_failed`. Validation detail objects contain
`location`, `message`, and `type`.

Conventions:

- `401`: missing or invalid bearer credential
- `403`: authenticated but lacking the required role or approver identity
- `404`: resource or route not found
- `409`: state conflict or duplicate
- `422`: malformed or unsupported request/policy
- `503`: governance or persistence unavailable
- Correlation header and body: `X-Request-ID`

## Endpoint inventory

### System

| Method | Path | Auth | Query | Body | Success |
|---|---|---|---|---|---|
| `GET` | `/api/v1/health` | Public | None | None | `data`: `{status:"ok", governance:"ready", persistence:"ready", agt_runtime:string, acs_manifest:"validated"}` |
| `GET` | `/api/v1/system/diagnostics` | Admin | None | None | `data`: `{agt_runtime:string, database_dialect:string, acs_manifest:{status:"validated",file:string,schema:string}, agents:int, policies:int}` |

### Agents

| Method | Path | Auth | Request | Success |
|---|---|---|---|---|
| `GET` | `/api/v1/agents` | Viewer/Admin | None | `data: AgentData[]` |
| `POST` | `/api/v1/agents` | Admin | `{name:string,department:"hr"\|"finance"\|"customer_support",description?:string}` | HTTP 201, `data: AgentData` |
| `GET` | `/api/v1/agents/{agent_id}` | Viewer/Admin | Path `agent_id` | `data: AgentData` |

`AgentData`:

```json
{
  "id": "uuid",
  "name": "string",
  "department": "hr",
  "description": "string",
  "enabled": true,
  "created_by": "subject",
  "created_at": "ISO-8601 timestamp"
}
```

Agent listings are currently unpaginated. They return the full current result set
ordered by department and name. No search or enabled-state filter is implemented.

### Policies

| Method | Path | Auth | Request | Success |
|---|---|---|---|---|
| `GET` | `/api/v1/policies` | Viewer/Admin | None | `data: PolicySummaryData[]` |
| `POST` | `/api/v1/policies` | Admin | `{document: AGTPolicyDocument}` | HTTP 201, `data: PolicySummaryData` |
| `POST` | `/api/v1/policies/validate` | Admin | `{format:"agt_policy"\|"acs_manifest",document:object}` | `data: PolicyValidationData` |
| `GET` | `/api/v1/policies/{policy_id}` | Viewer/Admin | Path `policy_id` | `data: PolicyDetailData` |

`PolicySummaryData`:

```json
{
  "id": "uuid",
  "name": "string",
  "description": "string",
  "enabled": true,
  "created_by": "subject",
  "created_at": "ISO-8601 timestamp",
  "updated_at": "ISO-8601 timestamp"
}
```

`PolicyDetailData` adds `"document": {}` containing the stored policy document.

`PolicyValidationData`:

```json
{
  "valid": true,
  "format": "agt_policy",
  "errors": null,
  "name": "string",
  "rule_count": 3
}
```

`errors` is an array of strings for an invalid ACS or AGT policy. The backend
does not execute an ACS manifest: it validates it against the repository
canonical JSON schema. AGT policy creation accepts only deny-only overlay rules
with `default_action: "deny"` and rejects the reserved seed policy name
`enterprise-governance`. Policy listings are unpaginated.

An AGT policy document is validated using the installed `Policy` and
`PolicyRule` models, not a separately invented syntax. Use `/openapi.json`,
the installed model diagnostics, and `POST /api/v1/policies/validate` to verify
fields before registration.

### Governance

| Method | Path | Auth | Request | Success |
|---|---|---|---|---|
| `POST` | `/api/v1/governance/evaluate` | Viewer/Admin | `GovernanceEvaluate` | `data: GovernanceDecisionData` |
| `POST` | `/api/v1/services/{service_name}/evaluate` | Viewer/Admin | `ServiceEvaluate`; path `hr`, `finance`, or `customer-support` | `data: GovernanceDecisionData` |

`GovernanceEvaluate`:

```json
{
  "agent_id": "string",
  "action": {
    "type": "finance.issue_payment",
    "attributes": {}
  },
  "context": {},
  "stage": "pre_input"
}
```

`stage` is one of `pre_input`, `pre_tool`, `post_tool`, `pre_output`; it defaults
to `pre_tool`. `action.type` is 1–128 characters and uses letters, digits,
periods, underscores, colons, or hyphens. Nested JSON is bounded.

`ServiceEvaluate`:

```json
{
  "agent_id": "hr-agent",
  "operation": "read_employee",
  "attributes": {},
  "context": {}
}
```

The service path shapes the action as `<department-prefix>.<operation>`.
Service names are `hr`, `finance`, and `customer-support`.

`GovernanceDecisionData`:

```json
{
  "decision_id": "uuid",
  "agent_id": "string",
  "action_type": "string",
  "outcome": "allow",
  "policy_name": "string",
  "matched_rule": "string",
  "reason": "string",
  "risk_level": "low",
  "request_digest": "sha256 hex",
  "approval_request_id": null,
  "created_at": "ISO-8601 timestamp"
}
```

`outcome` is exactly `allow`, `deny`, or `approval_required`.
`approval_required` creates an approval record but does not execute or replay
the action. The caller must treat the outcome as non-executable.

If AGT evaluation fails, the API persists a deny decision and returns HTTP 503:

```json
{
  "error": {
    "code": "governance_unavailable",
    "message": "AGT policy evaluation failed; the action was denied",
    "details": {"decision_id":"uuid","outcome":"deny"}
  },
  "request_id":"correlation-id"
}
```

### Activity

| Method | Path | Auth | Query | Success |
|---|---|---|---|---|
| `GET` | `/api/v1/activity` | Admin | `limit=50` (`1..200`), `offset=0` | Paginated `ActivityData[]` |

`ActivityData` contains `decision_id`, `agent_id`, `action_type`, `outcome`,
`policy_name`, `matched_rule`, `reason`, `risk_level`, `request_digest`,
`actor`, and `created_at`.

### Approvals

| Method | Path | Auth | Query/Body | Success |
|---|---|---|---|---|
| `GET` | `/api/v1/approvals` | Admin | `status=pending|approved|rejected`, `limit=50`, `offset=0` | Paginated `ApprovalData[]` |
| `POST` | `/api/v1/approvals/{request_id}/approve` | Admin | `{reason:"string"}` | `data: ApprovalDecisionData` |
| `POST` | `/api/v1/approvals/{request_id}/reject` | Admin | `{reason:"string"}` | `data: ApprovalDecisionData` |

`ApprovalData`:

```json
{
  "request_id": "uuid",
  "decision_id": "uuid",
  "action_type": "string",
  "request_digest": "sha256 hex",
  "required_approvers": ["admin"],
  "requested_by": "subject",
  "status": "pending",
  "decided_by": null,
  "reason": null,
  "created_at": "ISO-8601 timestamp",
  "decided_at": null
}
```

The requester cannot approve or reject their own request. The request must
match a required approver role or subject. A second decision returns HTTP 409.
Approving records the outcome only; it does not execute the original action.

`ApprovalDecisionData`:

```json
{
  "request_id": "uuid",
  "decision_id": "uuid",
  "status": "approved",
  "decided_by": "subject",
  "reason": "string",
  "decided_at": "ISO-8601 timestamp"
}
```

### Audit

| Method | Path | Auth | Query | Success |
|---|---|---|---|---|
| `GET` | `/api/v1/audit` | Admin | `limit=50` (`1..200`), `offset=0` | Paginated `AuditData[]` |

`AuditData`:

```json
{
  "id": "uuid",
  "event_type": "governance.evaluated",
  "actor": "subject",
  "resource_type": "governance_decision",
  "resource_id": "uuid",
  "request_id": "correlation-id",
  "metadata": {},
  "created_at": "ISO-8601 timestamp"
}
```

Audit data is append-only through API operations and does not expose the
request's action attributes or context values. No audit update/delete endpoint
exists.

### Analytics

| Method | Path | Auth | Query | Success |
|---|---|---|---|---|
| `GET` | `/api/v1/analytics/overview` | Admin | None | `data: OverviewData` |
| `GET` | `/api/v1/analytics/risk` | Admin | `window_days=30` (`1..365`) | `data: RiskAgentData[]`, `meta:{window_days,generated_at}` |

`OverviewData`:

```json
{
  "agents": 3,
  "policies": 1,
  "decisions": {
    "total": 12,
    "allow": 5,
    "deny": 4,
    "approval_required": 3
  },
  "pending_approvals": 2
}
```

`RiskAgentData`:

```json
{
  "agent_id": "finance-agent",
  "window_days": 30,
  "decision_count": 10,
  "score": 42.5,
  "level": "medium",
  "outcomes": {
    "allow": 5,
    "deny": 3,
    "approval_required": 2
  }
}
```

The risk score is an outcome-derived indicator:
`(100 * (deny_count + 0.65 * approval_required_count) / decision_count)`,
rounded to two decimals. Levels are `low` below 30, `medium` from 30 to below
70, and `high` from 70. It is analytics, not a governance verdict.

## Pagination and filtering

| Endpoint | Pagination | Filtering |
|---|---|---|
| `/api/v1/activity` | `limit`, `offset` | None |
| `/api/v1/approvals` | `limit`, `offset` | `status` |
| `/api/v1/audit` | `limit`, `offset` | None |
| `/api/v1/analytics/risk` | None | `window_days` |
| `/api/v1/agents` | None | None |
| `/api/v1/policies` | None | None |

Offset is applied after descending timestamp order. Empty later pages return
`data: []` with the requested `limit` and `offset`; the API does not return a
total count. Approval metadata includes the effective status filter.

## Missing endpoints

These capabilities are not implemented and must not be represented as available:

1. Agent update, enable/disable, delete
2. Policy update, enable/disable, delete
3. Approval detail/get-by-ID
4. Approval cancellation or execution/replay
5. Actor identity, login, token issuance, refresh, and logout
6. Agent/policy search and filtering
7. Pagination totals and cursor pagination
8. Activity outcome, agent, actor, or date filters
9. Audit event, actor, resource, request-ID, or date filters
10. Audit export
11. Risk analytics per-agent drilldown and time-series history
12. WebSocket/SSE live dashboard events
13. Policy rollback or policy-version history
14. Durable external PostgreSQL migration tooling and live production database health

## CORS configuration

Example:

```env
AGT_CORS_ORIGINS=https://control-tower.example.com,http://localhost:5173
```

Wildcard and credentialed wildcard behavior are rejected. Frontend origins must
use exact scheme and port.

## AGT and ACS runtime limitations

- The backend imports the legacy `agentmesh.governance.policy.PolicyEngine`
  compatibility surface from the deprecated `agentmesh-platform` distribution.
  Import warnings state that `agent-governance-toolkit-core` is the replacement.
- Runtime package metadata reads `agent-governance-toolkit-core`; the backend
  does not import or execute the upstream `agent_control_spec` package directly.
- The canonical `policies/manifest.yaml` is validated against
  `policy-engine/spec/schema/manifest.schema.json` and its approval schema.
  It is not the policy format used for active runtime decisions.
- Active enforcement uses `PolicyEngine(conflict_strategy="deny_overrides")`
  and the executable policy file
  `policies/enterprise-governance.yaml`. New persisted policies are monotonic
  deny-only overlays.
- The ACS native/Python runtime binding is not active in this backend. The
  ACS manifest is therefore a schema-valid control document, not proof that
  upstream ACS dispatchers, Rego, annotators, or direct ACS SDK verdicts are
  integrated.
- An AGT evaluation exception fails closed: the API persists and reports deny,
  records the failure, and returns HTTP 503.
- Approval endpoints record a one-time human decision only. The backend does
  not execute the action, replay it after approval, or turn approval into a
  runtime allow for an already-ended request.

## Frontend implementation requirements

1. Read `/openapi.json` as the source of truth and use exact success/error types.
2. Never assume `allow` merely because HTTP returned 200; branch on
   `data.outcome`.
3. Treat `deny` and `approval_required` as non-executable.
4. For approval-required decisions, open the pending approval by
   `approval_request_id` from the approval list.
5. Poll/refetch approval, activity, audit, and overview data on explicit refresh;
   no live push channel exists.
6. Preserve `X-Request-ID` and `error.request_id` for support correlation.
7. Never put production bearer tokens in frontend source or browser storage.
8. Hide admin-only controls and still handle HTTP 403 because UI permissions
   are not authorization.
9. Use exact CORS origins and permit credentials only for a trusted deployment.
10. Render risk values descriptively, not as enforcement outcomes.
