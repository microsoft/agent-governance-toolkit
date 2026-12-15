# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Tests for expired certificate handling in scope chains (#119).

Validates that credentials and delegation links with expired timestamps are
correctly rejected, including edge cases around clock skew and boundary times.
"""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from agentmesh.identity.agent_id import AgentIdentity
from agentmesh.identity.credentials import Credential, CredentialManager
from agentmesh.identity.delegation import ScopeChain, DelegationLink, UserContext


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_identity(name: str = "test") -> AgentIdentity:
    return AgentIdentity.create(
        name=name,
        sponsor=f"{name}@test.example.com",
        capabilities=["read", "write"],
    )


def _chain_with_expiring_link(
    expires_at: datetime | None,
) -> tuple[ScopeChain, DelegationLink]:
    """Build a 2-link chain where the second link has the given expiry."""
    agent_b_did = f"did:mesh:{uuid.uuid4().hex[:16]}"
    agent_c_did = f"did:mesh:{uuid.uuid4().hex[:16]}"

    chain, root_link = ScopeChain.create_root(
        sponsor_email="sponsor@example.com",
        root_agent_did=agent_b_did,
        capabilities=["read", "write"],
    )
    chain.add_link(root_link)

    child_link = DelegationLink(
        link_id=f"link_{uuid.uuid4().hex[:12]}",
        depth=1,
        parent_did=agent_b_did,
        child_did=agent_c_did,
        parent_capabilities=["read", "write"],
        delegated_capabilities=["read"],
        parent_signature="sig",
        link_hash="",
        previous_link_hash=root_link.link_hash,
        expires_at=expires_at,
    )
    child_link.link_hash = child_link.compute_hash()
    chain.add_link(child_link)
    return chain, child_link


# ---------------------------------------------------------------------------
# Credential expiry tests
# ---------------------------------------------------------------------------

class TestCredentialExpiry:
    """Credential.is_valid rejects expired credentials."""

    def test_just_expired_one_second_ago(self):
        """Credential that expired 1 second ago is invalid."""
        cred = Credential.issue(agent_did="did:mesh:test", ttl_seconds=-1)
        assert not cred.is_valid()

    def test_far_expired_one_year_ago(self):
        """Credential expired 1 year ago is invalid."""
        cred = Credential.issue(agent_did="did:mesh:test", ttl_seconds=1)
        cred.expires_at = datetime.now(timezone.utc) - timedelta(days=400)
        assert not cred.is_valid()

    def test_valid_credential(self):
        """Credential with future expiry is valid."""
        cred = Credential.issue(agent_did="did:mesh:test", ttl_seconds=3600)
        assert cred.is_valid()

    def test_credential_at_exact_boundary(self):
        """Credential whose expires_at == now is technically expired (< not <=)."""
        cred = Credential.issue(agent_did="did:mesh:test", ttl_seconds=0)
        # expires_at was set at issue time; by the time we check, utcnow >= expires_at
        assert not cred.is_valid()

    def test_not_yet_valid_future_issue(self):
        """Credential issued in the future but active status is considered valid
        by is_valid (which only checks status + expires_at). The issued_at field
        is informational; applications should check it separately if needed."""
        cred = Credential.issue(agent_did="did:mesh:test", ttl_seconds=7200)
        cred.issued_at = datetime.now(timezone.utc) + timedelta(hours=1)
        # is_valid only checks status + expires_at
        assert cred.is_valid()

    def test_revoked_credential_invalid(self):
        """Revoked credential is invalid regardless of expiry."""
        cred = Credential.issue(agent_did="did:mesh:test", ttl_seconds=3600)
        cred.revoke("test revocation")
        assert not cred.is_valid()


class TestCredentialManagerExpiry:
    """CredentialManager.validate rejects expired tokens."""

    def test_validate_returns_none_for_expired(self):
        """Expired credential token returns None from validate."""
        mgr = CredentialManager()
        cred = mgr.issue("did:mesh:test", ttl_seconds=1)
        # Force expiry
        cred.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
        assert mgr.validate(cred.token) is None

    def test_cleanup_removes_expired(self):
        """cleanup_expired removes non-active expired credentials."""
        mgr = CredentialManager()
        cred = mgr.issue("did:mesh:test", ttl_seconds=1)
        cred.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
        cred.status = "expired"
        removed = mgr.cleanup_expired()
        assert removed >= 1


# ---------------------------------------------------------------------------
# Delegation link expiry tests
# ---------------------------------------------------------------------------

class TestDelegationLinkExpiry:
    """DelegationLink.is_valid rejects expired links."""

    def test_expired_link_invalid(self):
        """Link with past expires_at is invalid."""
        _, link = _chain_with_expiring_link(
            expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        )
        assert not link.is_valid()

    def test_far_expired_link(self):
        """Link expired 1 year ago is invalid."""
        _, link = _chain_with_expiring_link(
            expires_at=datetime.now(timezone.utc) - timedelta(days=400),
        )
        assert not link.is_valid()

    def test_valid_link_future_expiry(self):
        """Link with future expiry is valid."""
        _, link = _chain_with_expiring_link(
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )
        assert link.is_valid()

    def test_link_no_expiry_valid(self):
        """Link with no expires_at is valid (no expiry set)."""
        _, link = _chain_with_expiring_link(expires_at=None)
        assert link.is_valid()

    def test_link_at_exact_expiry_boundary(self):
        """Link whose expires_at just passed is invalid."""
        # Set expiry to just barely in the past
        _, link = _chain_with_expiring_link(
            expires_at=datetime.now(timezone.utc) - timedelta(milliseconds=100),
        )
        assert not link.is_valid()


class TestScopeChainWithExpiredLinks:
    """Chain verification with expired links in the chain."""

    def test_chain_with_expired_link_verify_passes_structurally(self):
        """Chain.verify() checks structural integrity (hashes, narrowing,
        signatures) — link expiry is checked via link.is_valid() separately.
        This test documents current behaviour: verify() does NOT reject
        expired links automatically."""
        chain, link = _chain_with_expiring_link(
            expires_at=datetime.now(timezone.utc) - timedelta(days=1),
        )
        # Structural verification still passes
        is_valid, error = chain.verify()
        assert is_valid is True

        # But the individual link reports itself invalid
        assert not link.is_valid()

    def test_application_checks_link_validity(self):
        """Applications should iterate links and check is_valid for expiry."""
        chain, _ = _chain_with_expiring_link(
            expires_at=datetime.now(timezone.utc) - timedelta(seconds=30),
        )
        expired_links = [lnk for lnk in chain.links if not lnk.is_valid()]
        assert len(expired_links) >= 1


# ---------------------------------------------------------------------------
# Expiry instant tests (#4734)
# ---------------------------------------------------------------------------

_EXPIRY = datetime(2030, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def _clock_at(now: datetime):
    """Fix the clock that ``agentmesh.identity.delegation`` reads."""

    class _FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return now if tz is None else now.astimezone(tz)

    return patch("agentmesh.identity.delegation.datetime", _FixedDatetime)


class TestDelegationLinkExpiryInstant:
    """DelegationLink.is_valid treats expires_at as the first invalid instant."""

    @pytest.mark.parametrize(
        "before",
        [timedelta(seconds=1), timedelta(microseconds=1)],
        ids=["one-second-before", "one-microsecond-before"],
    )
    def test_link_valid_before_expiry(self, before):
        _, link = _chain_with_expiring_link(expires_at=_EXPIRY)
        with _clock_at(_EXPIRY - before):
            assert link.is_valid()

    def test_link_invalid_at_expiry_instant(self):
        _, link = _chain_with_expiring_link(expires_at=_EXPIRY)
        with _clock_at(_EXPIRY):
            assert not link.is_valid()

    @pytest.mark.parametrize(
        "after",
        [timedelta(microseconds=1), timedelta(seconds=1)],
        ids=["one-microsecond-after", "one-second-after"],
    )
    def test_link_invalid_after_expiry(self, after):
        _, link = _chain_with_expiring_link(expires_at=_EXPIRY)
        with _clock_at(_EXPIRY + after):
            assert not link.is_valid()

    def test_link_without_expiry_stays_valid(self):
        _, link = _chain_with_expiring_link(expires_at=None)
        with _clock_at(_EXPIRY):
            assert link.is_valid()

    def test_chain_link_scan_flags_link_at_expiry_instant(self):
        """ScopeChain.verify() does not check expiry, so callers scan the
        links with is_valid(). That scan must flag a link at its expiry
        instant and must not flag it just before."""
        chain, link = _chain_with_expiring_link(expires_at=_EXPIRY)

        with _clock_at(_EXPIRY - timedelta(microseconds=1)):
            assert [lnk for lnk in chain.links if not lnk.is_valid()] == []

        with _clock_at(_EXPIRY):
            assert chain.verify() == (True, None)
            assert [lnk for lnk in chain.links if not lnk.is_valid()] == [link]


class TestUserContextExpiryInstant:
    """UserContext.is_valid treats expires_at as the first invalid instant."""

    @staticmethod
    def _context(expires_at: datetime | None) -> UserContext:
        return UserContext(user_id="user-1", expires_at=expires_at)

    @pytest.mark.parametrize(
        "before",
        [timedelta(seconds=1), timedelta(microseconds=1)],
        ids=["one-second-before", "one-microsecond-before"],
    )
    def test_context_valid_before_expiry(self, before):
        ctx = self._context(_EXPIRY)
        with _clock_at(_EXPIRY - before):
            assert ctx.is_valid()

    def test_context_invalid_at_expiry_instant(self):
        ctx = self._context(_EXPIRY)
        with _clock_at(_EXPIRY):
            assert not ctx.is_valid()

    @pytest.mark.parametrize(
        "after",
        [timedelta(microseconds=1), timedelta(seconds=1)],
        ids=["one-microsecond-after", "one-second-after"],
    )
    def test_context_invalid_after_expiry(self, after):
        ctx = self._context(_EXPIRY)
        with _clock_at(_EXPIRY + after):
            assert not ctx.is_valid()

    def test_context_without_expiry_stays_valid(self):
        ctx = self._context(None)
        with _clock_at(_EXPIRY):
            assert ctx.is_valid()

    def test_created_context_expires_at_end_of_ttl(self):
        """UserContext.create(ttl_seconds=N) is valid for N seconds, not N
        seconds plus the expiry instant."""
        with _clock_at(_EXPIRY - timedelta(seconds=60)):
            ctx = UserContext.create(user_id="user-1", ttl_seconds=60)
        assert ctx.expires_at == _EXPIRY

        with _clock_at(_EXPIRY - timedelta(microseconds=1)):
            assert ctx.is_valid()
        with _clock_at(_EXPIRY):
            assert not ctx.is_valid()


# ---------------------------------------------------------------------------
# Clock skew tolerance tests
# ---------------------------------------------------------------------------

class TestClockSkewTolerance:
    """Edge cases around small time differences."""

    def test_credential_within_grace_period(self):
        """Credential expiring within a small grace window may still be valid."""
        cred = Credential.issue(agent_did="did:mesh:test", ttl_seconds=30)
        # Still has 30s left — should be valid
        assert cred.is_valid()

    def test_credential_is_expiring_soon(self):
        """is_expiring_soon detects credentials about to expire."""
        cred = Credential.issue(agent_did="did:mesh:test", ttl_seconds=30)
        # With default threshold of 60s, a 30s credential is expiring soon
        assert cred.is_expiring_soon(threshold_seconds=60)

    def test_credential_not_expiring_soon(self):
        """Credential with plenty of TTL remaining is not expiring soon."""
        cred = Credential.issue(agent_did="did:mesh:test", ttl_seconds=3600)
        assert not cred.is_expiring_soon(threshold_seconds=60)


# ---------------------------------------------------------------------------
# Agent identity expiry tests
# ---------------------------------------------------------------------------

class TestAgentIdentityExpiry:
    """AgentIdentity.is_active respects expires_at."""

    def test_expired_identity_not_active(self):
        """Identity with past expires_at is not active."""
        identity = _make_identity()
        identity.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        assert not identity.is_active()

    def test_identity_not_yet_expired(self):
        """Identity with future expires_at is active."""
        identity = _make_identity()
        identity.expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
        assert identity.is_active()

    def test_identity_no_expiry_active(self):
        """Identity with no expires_at is active."""
        identity = _make_identity()
        assert identity.expires_at is None
        assert identity.is_active()

    def test_revoked_identity_not_active(self):
        """Revoked identity is not active even if not expired."""
        identity = _make_identity()
        identity.expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
        identity.revoke("test")
        assert not identity.is_active()
