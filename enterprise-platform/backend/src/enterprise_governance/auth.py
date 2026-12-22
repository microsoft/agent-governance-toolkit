# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Bearer-token authentication and administrative role checks."""

from __future__ import annotations

import hmac
from dataclasses import dataclass

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import Settings
from .errors import APIError

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Principal:
    subject: str
    role: str


def principal_dependency(settings: Settings):
    async def current_principal(
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> Principal:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise APIError(
                401,
                "authentication_required",
                "A valid bearer token is required",
            )

        supplied = credentials.credentials
        for configured, identity in settings.api_tokens.items():
            if hmac.compare_digest(supplied, configured):
                return Principal(subject=identity.subject, role=identity.role)

        raise APIError(401, "invalid_credentials", "Bearer token is invalid")

    return current_principal


def admin_dependency(current_principal):
    async def require_admin(
        principal: Principal = Depends(current_principal),
    ) -> Principal:
        if principal.role != "admin":
            raise APIError(403, "admin_required", "Administrator role is required")
        return principal

    return require_admin
