# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Department-specific request shaping for governed agent services."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AgentServiceProfile:
    service_name: str
    department: str
    action_prefix: str

    def build_action(
        self,
        operation: str,
        attributes: dict[str, Any],
    ) -> dict[str, Any]:
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,79}", operation):
            raise ValueError(
                "Operation must begin with a lowercase letter and contain "
                "only lowercase letters, digits, or underscores"
            )
        return {
            "type": f"{self.action_prefix}.{operation}",
            "attributes": attributes,
        }


SERVICE_PROFILES = {
    "hr": AgentServiceProfile("hr", "hr", "hr"),
    "finance": AgentServiceProfile("finance", "finance", "finance"),
    "customer-support": AgentServiceProfile(
        "customer-support", "customer_support", "support"
    ),
}
