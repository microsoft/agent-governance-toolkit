---
title: "2026-12-22 - Delegation link and user context expiry instant"
last_reviewed: 2026-12-22
owner: agt-maintainers
---

# 2026-12-22 - Delegation link and user context expiry instant

PR: microsoft/agent-governance-toolkit#4737

Issue: microsoft/agent-governance-toolkit#4734

## What changed and why

`agent-governance-python/agent-mesh/src/agentmesh/identity/delegation.py`
holds two expiry checks, `UserContext.is_valid()` and
`DelegationLink.is_valid()`. Both compared the clock to `expires_at` with `>`:

```python
# before
if self.expires_at and datetime.now(timezone.utc) > self.expires_at:
    return False
```

A delegation link or an on-behalf-of user context was therefore still valid
at exactly `expires_at`. Both checks now use `>=`:

```python
# after
if self.expires_at and datetime.now(timezone.utc) >= self.expires_at:
    return False
```

The lifetime is now the half-open window that ends at `expires_at`. This
matches the other expiry checks in the same package:
`Credential.is_valid()` in `identity/credentials.py` returns
`now < self.expires_at`, and the SVID check in `identity/spiffe.py` returns
`self.issued_at <= now < self.expires_at`. It also matches the identity spec,
`docs/specs/AGENTMESH-IDENTITY-TRUST-1.0.md`, which says a user context is
valid if `expires_at` is null or in the future.

Nothing else in the file changed. An `expires_at` of `None` still means no
expiry. `DelegationLink.is_valid()` still checks capability narrowing after
the expiry check. `UserContext.create()` still sets `expires_at` to the
creation time plus `ttl_seconds`, so a context created with a TTL of N seconds
is now valid for N seconds and no longer for N seconds plus the expiry
instant.

The change is two operators. The pull request also adds tests and one
`CHANGELOG.md` entry.

## Threat model impact

The change tightens an expiry check. It removes one accepted instant and adds
none.

| Dimension | Direction |
|---|---|
| Delegation link lifetime | Tightened. A link is invalid at `expires_at`, not one clock tick after it. |
| On-behalf-of user context lifetime | Tightened. A context is invalid at `expires_at`. |
| Links and contexts with no expiry | Unchanged. `expires_at=None` still passes the expiry check. |
| Capability narrowing | Unchanged. `DelegationLink.is_valid()` still returns `False` when `verify_capability_narrowing()` fails. |
| New attack surface | None. No new input, field, signature, network call or trust decision. |
| Backward compatibility | A caller that checks `is_valid()` at exactly `expires_at` now gets `False` where it got `True`. |

The exposure before the fix was small: the extra window was the single
instant at which the clock equals `expires_at`. The fix matters for
consistency. A link, a context, a credential and an SVID that share one
expiry time now stop being valid at the same instant.

Two gaps are next to this change and are not closed by it:

- `ScopeChain.verify()` does not check link expiry and does not call
  `DelegationLink.is_valid()`. A caller has to scan the links for expiry
  itself. `tests/test_expired_certs.py` records this behavior.
- `trust/handshake.py` builds a `UserContext` from the peer response and does
  not call `is_valid()` on it.

No code under `agent-mesh/src/agentmesh` calls either changed method, so the
new boundary takes effect only where a caller of the package runs the check.

Other expiry checks in the repository still accept the expiry instant. The
pull request description lists them. They are left unchanged here because
each needs its own decision: some follow a spec that defines the inclusive
bound, and some span several SDKs.

## Test coverage

`agent-governance-python/agent-mesh/tests/test_expired_certs.py` gains 14
tests in two classes. A helper, `_clock_at`, patches the `datetime` name that
`agentmesh.identity.delegation` reads, so each test runs at a fixed time
relative to a fixed `expires_at`.

`TestDelegationLinkExpiryInstant`:

| Test | Purpose |
|---|---|
| `test_link_valid_before_expiry` (two cases) | A link is valid one second and one microsecond before `expires_at`. |
| `test_link_invalid_at_expiry_instant` | A link is invalid at exactly `expires_at`. |
| `test_link_invalid_after_expiry` (two cases) | A link is invalid one microsecond and one second after `expires_at`. |
| `test_link_without_expiry_stays_valid` | A link with `expires_at=None` stays valid. |
| `test_chain_link_scan_flags_link_at_expiry_instant` | A scan of `chain.links` with `is_valid()` flags no link one microsecond before expiry and flags the link at the expiry instant, while `chain.verify()` still returns `(True, None)`. |

`TestUserContextExpiryInstant`:

| Test | Purpose |
|---|---|
| `test_context_valid_before_expiry` (two cases) | A context is valid one second and one microsecond before `expires_at`. |
| `test_context_invalid_at_expiry_instant` | A context is invalid at exactly `expires_at`. |
| `test_context_invalid_after_expiry` (two cases) | A context is invalid one microsecond and one second after `expires_at`. |
| `test_context_without_expiry_stays_valid` | A context with `expires_at=None` stays valid. |
| `test_created_context_expires_at_end_of_ttl` | `UserContext.create(ttl_seconds=60)` sets `expires_at` 60 seconds after creation. The context is valid one microsecond before that and invalid at it. |

The four tests that check the expiry instant itself
(`test_link_invalid_at_expiry_instant`,
`test_chain_link_scan_flags_link_at_expiry_instant`,
`test_context_invalid_at_expiry_instant` and
`test_created_context_expires_at_end_of_ttl`) assert `False` at `expires_at`,
which the old `>` comparison did not return. The pull request description
records the results: those four fail against the source on `main`, and all
36 tests in the file pass on the branch.
