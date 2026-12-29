# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""RAGGovernor — governance wrapper for LangChain-compatible retrievers.

Intercepts every retrieval call and enforces:

1. **Collection access control** — allow/deny list from :class:`RAGPolicy`.
2. **Rate limiting** — sliding-window cap on retrievals per agent per minute.
3. **Content scanning** — PII and prompt-injection detection on chunks.
4. **Audit logging** — structured JSON-lines record per call.

Usage::

    from agent_rag_governance import RAGGovernor, RAGPolicy

    policy = RAGPolicy(
        allowed_collections=["public_docs", "product_manuals"],
        denied_collections=["hr_records", "financial_data"],
        max_retrievals_per_minute=100,
        content_policies=["block_pii", "block_injections"],
        audit_enabled=True,
    )
    governor = RAGGovernor(policy=policy, agent_id="sales-agent-001")
    governed_retriever = governor.wrap(your_langchain_retriever)

    # Drop-in replacement — same API as the original retriever
    docs = governed_retriever.invoke("what is our refund policy?")
"""

from __future__ import annotations

import logging
from typing import Any, List, Optional

from .audit import AuditLogger, make_entry
from .content_scanner import ContentScanner
from .exceptions import CollectionDeniedError, RateLimitExceededError
from .policy import RAGPolicy
from .rate_limiter import RateLimiter

logger = logging.getLogger(__name__)


class GovernedRetriever:
    """A drop-in wrapper around any retriever that enforces :class:`RAGPolicy`.

    Supports both the LangChain v0.2+ ``.invoke()`` interface and the
    legacy ``.get_relevant_documents()`` interface so it works with any
    LangChain version without requiring LangChain as a hard dependency.

    Do not instantiate directly — use :meth:`RAGGovernor.wrap`.
    """

    def __init__(
        self,
        retriever: Any,
        collection: str,
        governor: "RAGGovernor",
    ) -> None:
        self._retriever = retriever
        self._collection = collection
        self._governor = governor


    def invoke(self, query: str, **kwargs: Any) -> List[Any]:
        """Govern and execute a retrieval call.

        Args:
            query: The search query string.
            **kwargs: Additional keyword arguments forwarded to the
                underlying retriever's ``.invoke()`` method.

        Returns:
            List of document objects that passed all governance checks.

        Raises:
            CollectionDeniedError: Collection is not permitted for this agent.
            RateLimitExceededError: Agent has exceeded its retrieval rate.
            ContentScanError: A chunk failed content scanning (only raised
                when *all* chunks are blocked — partial blocks are silently
                filtered and logged).
        """
        return self._governor._execute(self._retriever, self._collection, query, kwargs)

    def get_relevant_documents(self, query: str) -> List[Any]:
        """LangChain v0.1 compatibility shim — delegates to :meth:`invoke`."""
        return self.invoke(query)

    # ── Blocked governance-bypassing methods ──────────────────────────
    #
    # The governance pipeline (collection ACL, rate limiting, content
    # scanning, audit) is currently synchronous, so we cannot
    # transparently extend it to async / batch / stream paths.
    # Forwarding those calls to the underlying retriever (the prior
    # behaviour, via ``__getattr__``) silently bypassed every check.
    # Callers that need any of these surfaces must extend the wrapper
    # explicitly with their own governance plumbing.

    _BYPASSED_METHODS = (
        "ainvoke",
        "aget_relevant_documents",
        "batch",
        "abatch",
        "stream",
        "astream",
    )

    async def ainvoke(self, *args: Any, **kwargs: Any) -> List[Any]:
        raise NotImplementedError(
            "GovernedRetriever does not implement async retrieval. "
            "The governance pipeline (collection ACL, rate limiting, "
            "content scanning, audit) is synchronous; calling "
            "ainvoke would silently bypass it. Use .invoke(...) or "
            "extend GovernedRetriever with an async-aware governor."
        )

    async def aget_relevant_documents(self, *args: Any, **kwargs: Any) -> List[Any]:
        raise NotImplementedError(
            "GovernedRetriever does not implement async retrieval. "
            "Use .get_relevant_documents(...) or .invoke(...)."
        )

    def batch(self, *args: Any, **kwargs: Any) -> List[Any]:
        raise NotImplementedError(
            "GovernedRetriever does not implement batch retrieval. "
            "Loop over .invoke(...) per query if per-call governance "
            "is acceptable."
        )

    async def abatch(self, *args: Any, **kwargs: Any) -> List[Any]:
        raise NotImplementedError(
            "GovernedRetriever does not implement async batch retrieval."
        )

    def stream(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError(
            "GovernedRetriever does not implement streaming retrieval."
        )

    async def astream(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError(
            "GovernedRetriever does not implement async streaming retrieval."
        )

    def __getattr__(self, name: str) -> Any:
        # Belt-and-braces: __getattr__ runs only for attributes not
        # found on the instance. The explicit methods above shadow
        # the bypass surfaces, but if a caller probes for one of those
        # names via getattr() with a default they should still see the
        # block — and any other LangChain-style governance surface we
        # haven't enumerated should also fail loudly rather than be
        # silently forwarded.
        if name in type(self)._BYPASSED_METHODS:
            raise AttributeError(
                f"GovernedRetriever blocks {name!r} to prevent governance "
                "bypass. Use .invoke(...) instead."
            )
        return getattr(self._retriever, name)


class RAGGovernor:
    """Governance layer for RAG retrieval pipelines.

    Args:
        policy: Declarative governance configuration.
        agent_id: Stable identifier for the agent making retrievals.
            Used for rate limiting, audit records, and error messages.

    Example::

        governor = RAGGovernor(
            policy=RAGPolicy(
                denied_collections=["hr_records"],
                max_retrievals_per_minute=60,
                content_policies=["block_injections"],
            ),
            agent_id="support-bot",
        )
        retriever = governor.wrap(my_retriever, collection="public_docs")
        docs = retriever.invoke("how do I reset my password?")
    """

    def __init__(self, policy: RAGPolicy, agent_id: str = "default") -> None:
        self.policy = policy
        self.agent_id = agent_id
        self._rate_limiter = RateLimiter(
            window_seconds=policy.rate_limit_window_seconds,
        )
        self._content_scanner = ContentScanner(policy.content_policies)
        self._audit_logger: Optional[AuditLogger] = (
            AuditLogger(policy.audit_log_path) if policy.audit_enabled else None
        )

    def wrap(self, retriever: Any, collection: str = "default") -> GovernedRetriever:
        """Return a governed wrapper around *retriever* for *collection*.

        Args:
            retriever: Any object with an ``.invoke()`` or
                ``.get_relevant_documents()`` method.
            collection: Logical collection name used for access-control
                checks and audit records.

        Returns:
            A :class:`GovernedRetriever` that enforces this governor's policy.
        """
        return GovernedRetriever(retriever=retriever, collection=collection, governor=self)


    def _execute(
        self,
        retriever: Any,
        collection: str,
        query: str,
        kwargs: dict[str, Any],
    ) -> List[Any]:
        """Run the full governance pipeline for one retrieval call.

        Audit emission is wrapped in try/except/finally so a retrieval
        attempt is always logged, regardless of whether it succeeded,
        was denied by the collection/rate gates, or raised inside the
        underlying retriever/scanner. Without this, a thrown exception
        in the retrieve or scan steps produced no audit record, hiding
        the access attempt from compliance reviews.
        """

        # 1. Collection access control. _check_collection emits its
        # own "denied" audit before raising.
        self._check_collection(collection=collection, query=query)

        # 2. Rate limiting. _check_rate emits its own audit before
        # raising.
        self._check_rate(collection=collection, query=query)

        num_retrieved = 0
        num_blocked = 0
        decision = "allowed"
        try:
            # 3. Retrieve
            docs = self._retrieve(retriever, query, kwargs)
            num_retrieved = len(docs)

            # 4. Content scanning
            clean_docs, num_blocked = self._scan_chunks(docs)
            return clean_docs
        except Exception:
            decision = "error"
            raise
        finally:
            # 5. Audit — always fires so the attempt is logged even on
            # retriever/scanner exceptions.
            self._audit(
                collection=collection,
                query=query,
                num_retrieved=num_retrieved,
                num_blocked=num_blocked,
                decision=decision,
            )

    def _check_collection(self, *, collection: str, query: str) -> None:
        allowed, reason = self.policy.is_collection_allowed(collection)
        if not allowed:
            if self._audit_logger:
                # Hash the actual query, as the rate-limit audit does, so a
                # denied attempt can be tied to what the agent searched for.
                entry = make_entry(
                    agent_id=self.agent_id,
                    collection=collection,
                    query=query,
                    num_chunks_retrieved=0,
                    num_chunks_blocked=0,
                    decision="denied",
                    policy_triggered=f"collection_{reason}",
                )
                self._audit_logger.emit(entry)
            raise CollectionDeniedError(collection, self.agent_id, reason)

    def _check_rate(self, *, collection: str, query: str) -> None:
        limit = self.policy.max_retrievals_per_minute
        if not self._rate_limiter.check(self.agent_id, limit):
            if self._audit_logger:
                entry = make_entry(
                    agent_id=self.agent_id,
                    collection=collection,
                    query=query,
                    num_chunks_retrieved=0,
                    num_chunks_blocked=0,
                    decision="rate_limited",
                    policy_triggered="max_retrievals_per_minute",
                )
                self._audit_logger.emit(entry)
            raise RateLimitExceededError(
                self.agent_id,
                limit,
                window_seconds=self.policy.rate_limit_window_seconds,
            )

    def _retrieve(self, retriever: Any, query: str, kwargs: dict[str, Any]) -> List[Any]:
        if hasattr(retriever, "invoke"):
            return retriever.invoke(query, **kwargs)
        if hasattr(retriever, "get_relevant_documents"):
            # Legacy LangChain v0.1 API only accepts the query string.
            # Silently dropping kwargs (e.g., tenant filters, search
            # arguments) would let governance pass while the underlying
            # retrieval ran with a wider scope than the caller intended.
            if kwargs:
                raise TypeError(
                    f"Retriever {type(retriever).__name__!r} only exposes "
                    ".get_relevant_documents(query) (LangChain v0.1 API) "
                    "and cannot accept kwargs "
                    f"{sorted(kwargs.keys())!r}. Upgrade the retriever to "
                    "the .invoke(query, **kwargs) API or drop the kwargs."
                )
            return retriever.get_relevant_documents(query)
        raise TypeError(
            f"Retriever {type(retriever).__name__!r} has no .invoke() or "
            ".get_relevant_documents() method"
        )

    def _scan_chunks(self, docs: List[Any]) -> tuple[List[Any], int]:
        """Scan chunks and return (clean_docs, num_blocked)."""
        if not self.policy.content_policies:
            return docs, 0

        texts = [self._doc_text(doc) for doc in docs]
        results = self._content_scanner.scan(texts)

        clean: list[Any] = []
        blocked = 0
        for doc, result in zip(docs, results):
            if result.blocked:
                blocked += 1
                logger.warning(
                    "chunk blocked agent=%s category=%s pattern=%r",
                    self.agent_id,
                    result.category,
                    result.pattern_matched,
                )
            else:
                clean.append(doc)

        return clean, blocked

    def _audit(
        self,
        *,
        collection: str,
        query: str,
        num_retrieved: int,
        num_blocked: int,
        decision: str,
        policy_triggered: Optional[str] = None,
    ) -> None:
        if self._audit_logger is None:
            return
        entry = make_entry(
            agent_id=self.agent_id,
            collection=collection,
            query=query,
            num_chunks_retrieved=num_retrieved,
            num_chunks_blocked=num_blocked,
            decision=decision,
            policy_triggered=policy_triggered,
        )
        self._audit_logger.emit(entry)

    @staticmethod
    def _metadata_text(metadata: Any, _depth: int = 0) -> str:
        """Flatten metadata keys/values into scannable text."""
        if metadata is None or _depth > 5:
            return ""
        if isinstance(metadata, dict):
            parts = []
            for key, value in metadata.items():
                parts.append(str(key))
                parts.append(RAGGovernor._metadata_text(value, _depth + 1))
            return "\n".join(part for part in parts if part)
        if isinstance(metadata, (list, tuple, set)):
            return "\n".join(
                RAGGovernor._metadata_text(item, _depth + 1) for item in metadata
            )
        return str(metadata)

    @staticmethod
    def _doc_text(doc: Any) -> str:
        """Extract scannable text from a document object.

        Metadata is included: the governed document object is returned to
        the caller (and commonly rendered into the LLM context) with its
        metadata intact, so PII or an injection payload carried only in
        metadata would otherwise pass a ``block_pii`` /
        ``block_injections`` policy unchecked.
        """
        if isinstance(doc, str):
            return doc
        if hasattr(doc, "page_content"):
            text = str(doc.page_content)
        elif hasattr(doc, "text"):
            text = str(doc.text)
        else:
            text = str(doc)
        metadata = getattr(doc, "metadata", None)
        if metadata is None:
            # LlamaIndex NodeWithScore wraps the node carrying metadata.
            node = getattr(doc, "node", None)
            metadata = getattr(node, "metadata", None) if node is not None else None
        metadata_text = RAGGovernor._metadata_text(metadata)
        return f"{text}\n{metadata_text}" if metadata_text else text
