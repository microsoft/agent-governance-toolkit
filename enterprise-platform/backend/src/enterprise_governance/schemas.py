# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Validated API request and response models."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_ACTION_TYPE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
ResponseData = TypeVar("ResponseData")


class APIModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _validate_json_tree(value: Any, *, depth: int = 0) -> None:
    if depth > 12:
        raise ValueError("JSON payload nesting must not exceed 12 levels")
    if isinstance(value, str) and len(value) > 4096:
        raise ValueError("JSON string values must not exceed 4096 characters")
    if isinstance(value, dict):
        if len(value) > 256:
            raise ValueError("JSON objects must not contain more than 256 properties")
        for key, child in value.items():
            if not isinstance(key, str) or len(key) > 256:
                raise ValueError("JSON object keys must be strings up to 256 characters")
            _validate_json_tree(child, depth=depth + 1)
    elif isinstance(value, list):
        if len(value) > 256:
            raise ValueError("JSON arrays must not contain more than 256 entries")
        for child in value:
            _validate_json_tree(child, depth=depth + 1)


class AgentCreate(APIModel):
    name: str = Field(min_length=1, max_length=120)
    department: Literal["hr", "finance", "customer_support"]
    description: str = Field(default="", max_length=2000)


class AgentResponse(APIModel):
    id: str
    name: str
    department: str
    description: str
    enabled: bool
    created_by: str
    created_at: str


class PolicyCreate(APIModel):
    document: dict[str, Any]

    @field_validator("document")
    @classmethod
    def validate_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        _validate_json_tree(value)
        if len(json.dumps(value, separators=(",", ":")).encode("utf-8")) > 128_000:
            raise ValueError("Policy documents must not exceed 128 KiB")
        return value


class PolicyValidate(APIModel):
    format: Literal["agt_policy", "acs_manifest"]
    document: dict[str, Any]

    @field_validator("document")
    @classmethod
    def validate_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        _validate_json_tree(value)
        if len(json.dumps(value, separators=(",", ":")).encode("utf-8")) > 128_000:
            raise ValueError("Policy documents must not exceed 128 KiB")
        return value


class GovernanceAction(APIModel):
    type: str
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("type")
    @classmethod
    def validate_action_type(cls, value: str) -> str:
        if not _ACTION_TYPE.fullmatch(value):
            raise ValueError(
                "Action type must be 1-128 characters using letters, digits, "
                "periods, underscores, colons, or hyphens"
            )
        return value

    @field_validator("attributes")
    @classmethod
    def validate_attributes(cls, value: dict[str, Any]) -> dict[str, Any]:
        _validate_json_tree(value)
        return value


class GovernanceEvaluate(APIModel):
    agent_id: str = Field(min_length=1, max_length=36)
    action: GovernanceAction
    context: dict[str, Any] = Field(default_factory=dict)
    stage: Literal["pre_input", "pre_tool", "post_tool", "pre_output"] = "pre_tool"

    @model_validator(mode="after")
    def validate_payload_size(self) -> GovernanceEvaluate:
        _validate_json_tree(self.context)
        if len(self.model_dump_json().encode("utf-8")) > 64_000:
            raise ValueError("Governance evaluation payloads must not exceed 64 KiB")
        return self


class ServiceEvaluate(APIModel):
    agent_id: str = Field(min_length=1, max_length=36)
    operation: str = Field(min_length=1, max_length=100)
    attributes: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_payload_size(self) -> ServiceEvaluate:
        _validate_json_tree(self.attributes)
        _validate_json_tree(self.context)
        if len(self.model_dump_json().encode("utf-8")) > 64_000:
            raise ValueError("Service evaluation payloads must not exceed 64 KiB")
        return self


class ApprovalDecisionRequest(APIModel):
    reason: str = Field(min_length=1, max_length=1024)


class DataResponse(APIModel, Generic[ResponseData]):
    data: ResponseData


class PageMetadata(APIModel):
    limit: int
    offset: int
    status: Literal["pending", "approved", "rejected"] | None = None


class PageResponse(APIModel, Generic[ResponseData]):
    data: list[ResponseData]
    meta: PageMetadata


class HealthData(APIModel):
    status: Literal["ok"]
    governance: Literal["ready"]
    persistence: Literal["ready"]
    agt_runtime: str
    acs_manifest: Literal["validated"]


class ACSManifestDiagnostics(APIModel):
    status: Literal["validated"]
    file: str
    schema: str


class DiagnosticsData(APIModel):
    agt_runtime: str
    database_dialect: str
    acs_manifest: ACSManifestDiagnostics
    agents: int
    policies: int


class AgentData(APIModel):
    id: str
    name: str
    department: Literal["hr", "finance", "customer_support"]
    description: str
    enabled: bool
    created_by: str
    created_at: datetime


class PolicySummaryData(APIModel):
    id: str
    name: str
    description: str
    enabled: bool
    created_by: str
    created_at: datetime
    updated_at: datetime


class PolicyDetailData(PolicySummaryData):
    document: dict[str, Any]


class PolicyValidationData(APIModel):
    valid: bool
    format: Literal["agt_policy", "acs_manifest"]
    errors: list[str] | None = None
    name: str | None = None
    rule_count: int | None = None


class GovernanceDecisionData(APIModel):
    decision_id: str
    agent_id: str
    action_type: str
    outcome: Literal["allow", "deny", "approval_required"]
    policy_name: str | None
    matched_rule: str | None
    reason: str
    risk_level: Literal["low", "medium", "high"]
    request_digest: str
    approval_request_id: str | None
    created_at: datetime


class ActivityData(APIModel):
    decision_id: str
    agent_id: str
    action_type: str
    outcome: Literal["allow", "deny", "approval_required"]
    policy_name: str | None
    matched_rule: str | None
    reason: str
    risk_level: Literal["low", "medium", "high"]
    request_digest: str
    actor: str
    created_at: datetime


class ApprovalData(APIModel):
    request_id: str
    decision_id: str
    action_type: str
    request_digest: str
    required_approvers: list[str]
    requested_by: str
    status: Literal["pending", "approved", "rejected"]
    decided_by: str | None
    reason: str | None
    created_at: datetime
    decided_at: datetime | None


class ApprovalDecisionData(APIModel):
    request_id: str
    decision_id: str
    status: Literal["approved", "rejected"]
    decided_by: str
    reason: str
    decided_at: datetime


class AuditData(APIModel):
    id: str
    event_type: str
    actor: str
    resource_type: str
    resource_id: str
    request_id: str
    metadata: dict[str, Any]
    created_at: datetime


class OutcomeCounts(APIModel):
    allow: int
    deny: int
    approval_required: int


class DecisionCounts(OutcomeCounts):
    total: int


class OverviewData(APIModel):
    agents: int
    policies: int
    decisions: DecisionCounts
    pending_approvals: int


class RiskAgentData(APIModel):
    agent_id: str
    window_days: int
    decision_count: int
    score: float
    level: Literal["low", "medium", "high"]
    outcomes: OutcomeCounts


class RiskMetadata(APIModel):
    window_days: int
    generated_at: datetime


class RiskResponse(APIModel):
    data: list[RiskAgentData]
    meta: RiskMetadata


class APIErrorData(APIModel):
    code: str
    message: str
    details: dict[str, Any] | list[Any]


class APIErrorResponse(APIModel):
    error: APIErrorData
    request_id: str | None
