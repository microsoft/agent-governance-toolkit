# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Validation against the installed AGT policy model and canonical ACS schema."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from referencing import Registry, Resource

from agentmesh.governance.policy import Policy, PolicyRule

_POLICY_FIELDS = set(Policy.model_fields)
_RULE_FIELDS = set(PolicyRule.model_fields)


class PolicyDocumentError(ValueError):
    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("Policy document validation failed")


def parse_agt_policy(document: dict[str, Any]) -> Policy:
    if not isinstance(document, dict):
        raise PolicyDocumentError(["Policy document must be an object"])

    unknown = sorted(set(document) - _POLICY_FIELDS)
    errors = [f"Unsupported AGT policy field: {field}" for field in unknown]
    rules = document.get("rules", [])
    if not isinstance(rules, list):
        errors.append("Policy rules must be an array")
    else:
        for index, rule in enumerate(rules):
            if not isinstance(rule, dict):
                errors.append(f"Policy rule {index} must be an object")
                continue
            for field in sorted(set(rule) - _RULE_FIELDS):
                errors.append(f"Unsupported field in policy rule {index}: {field}")
        if len(rules) > 100:
            errors.append("Policy documents must not contain more than 100 rules")
    if errors:
        raise PolicyDocumentError(errors)

    try:
        policy = Policy.from_yaml(json.dumps(document, ensure_ascii=False))
    except (TypeError, ValueError, yaml.YAMLError) as exc:
        raise PolicyDocumentError([str(exc)]) from exc
    if policy.default_action != "deny":
        raise PolicyDocumentError(
            ["AGT policy default_action must be 'deny'"]
        )
    return policy


def parse_restrictive_agt_policy(document: dict[str, Any]) -> Policy:
    policy = parse_agt_policy(document)
    non_deny_rules = [
        rule.name for rule in policy.rules if rule.action != "deny"
    ]
    if non_deny_rules:
        raise PolicyDocumentError(
            [
                "Additional policies may only add deny rules; "
                f"non-deny rules found: {', '.join(non_deny_rules)}"
            ]
        )
    return policy


def validate_acs_manifest(
    document: dict[str, Any],
    schema_path: Path,
) -> list[str]:
    try:
        with schema_path.open(encoding="utf-8") as file:
            manifest_schema = json.load(file)
        approval_path = schema_path.with_name("approval.schema.json")
        with approval_path.open(encoding="utf-8") as file:
            approval_schema = json.load(file)
        Draft202012Validator.check_schema(manifest_schema)
        Draft202012Validator.check_schema(approval_schema)
        registry = Registry().with_resource(
            approval_schema["$id"],
            Resource.from_contents(approval_schema),
        )
        validator = Draft202012Validator(manifest_schema, registry=registry)
        return [
            f"{'/'.join(map(str, error.absolute_path)) or '$'}: {error.message}"
            for error in sorted(
                validator.iter_errors(document),
                key=lambda item: (list(map(str, item.absolute_path)), item.message),
            )
        ]
    except (OSError, json.JSONDecodeError, SchemaError, ValueError) as exc:
        raise RuntimeError("Canonical ACS manifest schema could not be loaded") from exc


def load_acs_manifest(manifest_path: Path, schema_path: Path) -> None:
    try:
        with manifest_path.open(encoding="utf-8") as file:
            manifest = yaml.safe_load(file)
    except (OSError, yaml.YAMLError) as exc:
        raise RuntimeError("ACS manifest could not be read") from exc
    if not isinstance(manifest, dict):
        raise RuntimeError("ACS manifest root must be an object")
    errors = validate_acs_manifest(manifest, schema_path)
    if errors:
        raise RuntimeError("ACS manifest validation failed: " + "; ".join(errors))
