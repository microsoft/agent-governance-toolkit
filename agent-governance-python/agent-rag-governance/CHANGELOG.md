# Changelog

## Unreleased

### Added
- `LlamaIndex` adapter — `GovernedQueryEngine` wraps any LlamaIndex
  `BaseQueryEngine` or `BaseRetriever` with the same four governance
  controls (collection ACL, rate limiting, content scanning, audit logging)

### Fixed
- `RateLimiter.check()` now reads the clock while holding the lock. A caller
  delayed before acquiring the lock could insert an older timestamp after a
  newer one, causing the limiter to expire entries early and admit extra calls.

## 0.1.0 (2026-05-05)

Initial release.
- `RAGGovernor` — governance wrapper for LangChain-compatible retrievers
- `RAGPolicy` — declarative allow/deny list, rate limiting, content policy config
- `RateLimiter` — pure-Python sliding-window per-agent rate limiter
- `ContentScanner` — PII and prompt-injection detection on retrieved chunks
- `AuditLogger` — structured JSON-lines audit logging (file or stdout)
- Custom exceptions: `CollectionDeniedError`, `RateLimitExceededError`, `ContentScanError`
