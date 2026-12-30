# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""ScopeChain.verify() checks the connectivity and depth-limit invariants.

AGENTMESH-IDENTITY-TRUST-1.0 section 15.5 says verify() MUST check every
invariant in section 15.4. These tests cover the two that only add_link()
used to enforce, so a chain that is deserialized or assembled without
add_link() is held to the same rules.
"""

import uuid

from agentmesh.identity.delegation import DelegationLink, ScopeChain

CAPS = ["read:data"]


def _link(depth: int, parent: str, child: str, previous_hash: str | None) -> DelegationLink:
    link = DelegationLink(
        link_id=f"link_{uuid.uuid4().hex[:12]}",
        depth=depth,
        parent_did=parent,
        child_did=child,
        parent_capabilities=CAPS,
        delegated_capabilities=CAPS,
        parent_signature="",
        link_hash="",
        previous_link_hash=previous_hash,
    )
    link.link_hash = link.compute_hash()
    return link


def _chain(max_depth: int = 5) -> ScopeChain:
    return ScopeChain(
        chain_id=f"chain_{uuid.uuid4().hex[:16]}",
        root_sponsor_email="sponsor@example.com",
        root_capabilities=CAPS,
        leaf_did="did:mesh:root",
        leaf_capabilities=CAPS,
        max_depth=max_depth,
    )


def _links(dids: list[str]) -> list[DelegationLink]:
    """Hash-chained links where link i delegates dids[i] -> dids[i + 1]."""
    links: list[DelegationLink] = []
    previous_hash = None
    for i in range(len(dids) - 1):
        link = _link(i, dids[i], dids[i + 1], previous_hash)
        links.append(link)
        previous_hash = link.link_hash
    return links


class TestConnectivity:
    def test_connected_chain_verifies(self):
        chain = _chain()
        for link in _links(["did:mesh:root", "did:mesh:a", "did:mesh:b"]):
            chain.add_link(link)
        assert chain.verify() == (True, None)

    def test_link_from_an_agent_outside_the_chain_is_rejected(self):
        # Link 1 is hash-chained and narrows correctly, but it is granted by
        # did:mesh:outsider, who never received any authority in this chain.
        root = _link(0, "did:mesh:root", "did:mesh:a", None)
        spliced = _link(1, "did:mesh:outsider", "did:mesh:b", root.link_hash)
        chain = _chain()
        chain.links = [root, spliced]

        valid, error = chain.verify()

        assert valid is False
        assert error == "Link 1 does not connect to chain"

    def test_deserialized_spliced_chain_is_rejected(self):
        root = _link(0, "did:mesh:root", "did:mesh:a", None)
        spliced = _link(1, "did:mesh:outsider", "did:mesh:b", root.link_hash)
        data = _chain().model_dump()
        data["links"] = [root.model_dump(), spliced.model_dump()]

        valid, error = ScopeChain.model_validate(data).verify()

        assert valid is False
        assert error == "Link 1 does not connect to chain"

    def test_first_link_has_no_parent_to_connect_to(self):
        chain = _chain()
        chain.links = [_link(0, "did:mesh:sponsor:any", "did:mesh:a", None)]
        assert chain.verify() == (True, None)


class TestDepthLimit:
    def test_chain_at_max_depth_verifies(self):
        chain = _chain(max_depth=2)
        chain.links = _links(["did:mesh:root", "did:mesh:a", "did:mesh:b"])
        assert chain.verify() == (True, None)

    def test_chain_over_max_depth_is_rejected(self):
        chain = _chain(max_depth=2)
        chain.links = _links(["did:mesh:root", "did:mesh:a", "did:mesh:b", "did:mesh:c"])

        valid, error = chain.verify()

        assert valid is False
        assert error == "Scope chain depth 3 exceeds maximum allowed depth of 2"

    def test_deserialized_chain_over_max_depth_is_rejected(self):
        data = _chain(max_depth=1).model_dump()
        data["links"] = [
            link.model_dump() for link in _links(["did:mesh:root", "did:mesh:a", "did:mesh:b"])
        ]

        valid, error = ScopeChain.model_validate(data).verify()

        assert valid is False
        assert error == "Scope chain depth 2 exceeds maximum allowed depth of 1"
