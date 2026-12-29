# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""RAGPolicy — declarative governance configuration for RAG pipelines."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from .content_scanner import validate_content_policies


def _validate_collection_names(
    field_name: str, collections: Optional[List[str]]
) -> Optional[List[str]]:
    """Return *collections* as a list, rejecting a bare string.

    ``collection in "public_docs"`` is a substring test, so a caller who
    passes ``allowed_collections="public_docs"`` instead of a list would
    silently allow every substring of that name (``"public"``, ``"docs"``,
    ...) through the access-control check.
    """
    if collections is None:
        return None
    if isinstance(collections, (str, bytes)) or not isinstance(
        collections, (list, tuple)
    ):
        raise TypeError(
            f"{field_name} must be a list of collection names; got "
            f"{type(collections).__name__}"
        )
    names = list(collections)
    non_strings = [name for name in names if not isinstance(name, str)]
    if non_strings:
        raise TypeError(
            f"{field_name} entries must be strings; got {non_strings!r}"
        )
    return names


@dataclass
class RAGPolicy:
    """Governance policy for a RAG retriever.

    Args:
        allowed_collections: Explicit allow list of collection names.
            ``None`` means all collections are permitted (unless denied).
        denied_collections: Collections that are always blocked, regardless
            of the allow list.
        max_retrievals_per_minute: Maximum retrieval calls per agent per
            sliding window. ``0`` disables rate limiting; a negative
            value raises ``ValueError``. The window
            length defaults to 60 seconds but can be overridden with
            ``rate_limit_window_seconds``.
        rate_limit_window_seconds: Length of the sliding rate-limit
            window in seconds. Defaults to ``60``. Setting this lets
            callers tune the limiter for shorter (burst-resistant) or
            longer (quota-style) policies without monkey-patching the
            governor.
        content_policies: Active content scan categories. Supported values:
            ``"block_pii"`` and ``"block_injections"``. Empty list disables
            content scanning.
        audit_enabled: Whether to emit a structured audit entry per call.
        audit_log_path: File path for audit log (JSON lines). ``None``
            writes to stdout.
    Example — simple allow/deny lists::

        policy = RAGPolicy(
            allowed_collections=["public_docs", "product_manuals"],
            denied_collections=["hr_records", "financial_data"],
            max_retrievals_per_minute=100,
            content_policies=["block_pii", "block_injections"],
            audit_enabled=True,
        )

    """

    allowed_collections: Optional[List[str]] = None
    denied_collections: List[str] = field(default_factory=list)
    max_retrievals_per_minute: int = 0
    rate_limit_window_seconds: int = 60
    content_policies: List[str] = field(default_factory=list)
    audit_enabled: bool = True
    audit_log_path: Optional[str] = None

    def __post_init__(self) -> None:
        """Validate policy configuration, failing closed on typos."""
        self.allowed_collections = _validate_collection_names(
            "allowed_collections", self.allowed_collections
        )
        self.denied_collections = (
            _validate_collection_names(
                "denied_collections", self.denied_collections
            )
            or []
        )
        self.content_policies = validate_content_policies(self.content_policies)
        if self.max_retrievals_per_minute < 0:
            # A negative limit is never met, so it would reject every
            # retrieval while looking like "no limit".
            raise ValueError(
                "max_retrievals_per_minute must be zero (no limit) or "
                f"positive; got {self.max_retrievals_per_minute!r}"
            )
        if self.rate_limit_window_seconds <= 0:
            raise ValueError(
                "rate_limit_window_seconds must be positive; got "
                f"{self.rate_limit_window_seconds!r}"
            )


    def is_collection_allowed(self, collection: str) -> tuple[bool, str]:
        """Check a collection against the explicit host allow and deny lists."""
        if collection in self.denied_collections:
            return False, "denied"
        if self.allowed_collections is not None and collection not in self.allowed_collections:
            return False, "not_allowed"
        return True, "ok"
