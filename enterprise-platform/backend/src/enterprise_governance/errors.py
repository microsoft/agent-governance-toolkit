# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Structured API and governance errors."""

from __future__ import annotations

from typing import Any


class APIError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details or {}
        super().__init__(message)


class GovernanceUnavailable(Exception):
    def __init__(self, decision_id: str) -> None:
        self.decision_id = decision_id
        super().__init__("AGT policy evaluation failed; the action was denied")
