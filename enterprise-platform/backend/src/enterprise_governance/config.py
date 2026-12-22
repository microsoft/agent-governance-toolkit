# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Environment-backed configuration for the governance API."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

REPOSITORY_ROOT = Path(__file__).resolve().parents[4]


@dataclass(frozen=True)
class TokenIdentity:
    subject: str
    role: str


@dataclass(frozen=True)
class Settings:
    database_url: str
    environment: str
    api_tokens: dict[str, TokenIdentity]
    cors_origins: tuple[str, ...]
    acs_manifest_path: Path
    acs_schema_path: Path
    policy_file: Path

    @classmethod
    def from_env(cls) -> Settings:
        load_dotenv()
        token_data: Any
        try:
            token_data = json.loads(os.getenv("AGT_API_TOKENS", "{}"))
        except json.JSONDecodeError as exc:
            raise ValueError("AGT_API_TOKENS must be a JSON object") from exc
        if not isinstance(token_data, dict):
            raise ValueError("AGT_API_TOKENS must be a JSON object")

        identities: dict[str, TokenIdentity] = {}
        for token, identity in token_data.items():
            if (
                not isinstance(token, str)
                or not token
                or not isinstance(identity, dict)
                or not isinstance(identity.get("sub"), str)
                or not identity["sub"]
                or identity.get("role") not in {"admin", "viewer"}
            ):
                raise ValueError(
                    "Each AGT_API_TOKENS entry must map a token to "
                    "{'sub': non-empty string, 'role': 'admin' or 'viewer'}"
                )
            identities[token] = TokenIdentity(
                subject=identity["sub"],
                role=identity["role"],
            )

        origins = tuple(
            origin.strip()
            for origin in os.getenv("AGT_CORS_ORIGINS", "").split(",")
            if origin.strip()
        )
        if "*" in origins:
            raise ValueError("AGT_CORS_ORIGINS must not contain a wildcard origin")

        def configured_path(name: str, default: str) -> Path:
            path = Path(os.getenv(name, default))
            return (REPOSITORY_ROOT / path).resolve() if not path.is_absolute() else path

        return cls(
            database_url=os.getenv(
                "DATABASE_URL", "sqlite:///./enterprise-governance.db"
            ),
            environment=os.getenv("AGT_ENV", "development").strip().lower(),
            api_tokens=identities,
            cors_origins=origins,
            acs_manifest_path=configured_path(
                "AGT_ACS_MANIFEST_PATH", "policies/manifest.yaml"
            ),
            acs_schema_path=REPOSITORY_ROOT
            / "policy-engine/spec/schema/manifest.schema.json",
            policy_file=configured_path(
                "AGT_POLICY_FILE", "policies/enterprise-governance.yaml"
            ),
        )
