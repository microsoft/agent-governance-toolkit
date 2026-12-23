# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Regression tests for the bytes a plugin manifest signature covers (#4711).

``agentmesh.marketplace`` has two copies of ``PluginManifest``. Both used
``yaml.dump`` for ``signable_bytes`` while ``agent_marketplace`` used
canonical JSON, so a signature made through one package did not verify
through the other.
"""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from agentmesh.marketplace import _marketplace_impl as impl_mod
from agentmesh.marketplace import manifest as manifest_mod
from agentmesh.marketplace import signing as signing_mod

FIELDS = {
    "name": "test-plugin",
    "version": "1.2.3",
    "description": "Café plugin: a ☃ and a \"quote\"",
    "author": "tester@example.com",
    "plugin_type": "integration",
    "capabilities": ["read", "write"],
    "dependencies": ["base-plugin>=1.0.0"],
    "min_agentmesh_version": "3.0.0",
}

# The fields agent_marketplace signs. The agent-mesh schemas lack the last
# three and sign them as null.
SIGNED_KEYS = sorted(
    [*FIELDS, "artifact_sha256", "artifact_url", "organization"]
)

# (module with PluginManifest, module with PluginSigner and verify_signature)
MESH_COPIES = [
    pytest.param(manifest_mod, signing_mod, id="manifest"),
    pytest.param(impl_mod, impl_mod, id="marketplace_impl"),
]


@pytest.fixture(scope="module")
def agent_marketplace() -> ModuleType:
    """Import ``agent_marketplace``, from the sibling package if not installed."""
    added = None
    if importlib.util.find_spec("agent_marketplace") is None:
        src = Path(__file__).resolve().parents[2] / "agent-marketplace" / "src"
        if not (src / "agent_marketplace").is_dir():
            pytest.skip("agent_marketplace is not available")
        added = str(src)
        sys.path.insert(0, added)
    try:
        return pytest.importorskip("agent_marketplace")
    finally:
        if added is not None:
            sys.path.remove(added)


@pytest.mark.parametrize(("module", "_signing"), MESH_COPIES)
def test_signable_bytes_is_canonical_json(module, _signing) -> None:
    manifest = module.PluginManifest(**FIELDS, signature="not-signed-content")
    encoded = manifest.signable_bytes()

    text = encoded.decode("ascii")
    data = json.loads(text)
    assert sorted(data) == SIGNED_KEYS
    assert "signature" not in data
    assert data["plugin_type"] == "integration"
    assert data["description"] == FIELDS["description"]
    assert data["organization"] is None
    # One canonical form: sorted keys, no whitespace, ASCII escapes.
    assert text == json.dumps(data, sort_keys=True, separators=(",", ":"))
    assert "\n" not in text


def test_both_agentmesh_copies_produce_identical_bytes() -> None:
    a = manifest_mod.PluginManifest(**FIELDS)
    b = impl_mod.PluginManifest(**FIELDS)
    assert a.signable_bytes() == b.signable_bytes()


@pytest.mark.parametrize(("module", "_signing"), MESH_COPIES)
def test_signable_bytes_independent_of_field_order(module, _signing) -> None:
    forward = module.PluginManifest(**FIELDS)
    backward = module.PluginManifest(**dict(reversed(list(FIELDS.items()))))
    assert forward.signable_bytes() == backward.signable_bytes()


@pytest.mark.parametrize(("module", "_signing"), MESH_COPIES)
@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_float_is_not_signed(module, _signing, value: float) -> None:
    """No manifest field is a float today. A schema that adds one must not
    sign NaN or infinity, which have no JSON form."""

    class Weighted(module.PluginManifest):
        weight: float = 0.0

    assert json.loads(Weighted(**FIELDS).signable_bytes())["weight"] == 0.0
    with pytest.raises(ValueError):
        Weighted(**FIELDS, weight=value).signable_bytes()


@pytest.mark.parametrize(("module", "_signing"), MESH_COPIES)
def test_bytes_match_agent_marketplace(module, _signing, agent_marketplace) -> None:
    ours = module.PluginManifest(**FIELDS)
    theirs = agent_marketplace.PluginManifest(**FIELDS)
    assert ours.signable_bytes() == theirs.signable_bytes()


@pytest.mark.parametrize(("module", "signing"), MESH_COPIES)
def test_agentmesh_signature_verifies_in_agent_marketplace(
    module, signing, agent_marketplace
) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    signed = signing.PluginSigner(key).sign(module.PluginManifest(**FIELDS))

    received = agent_marketplace.PluginManifest(**signed.model_dump(mode="json"))
    assert agent_marketplace.verify_signature(received, key.public_key()) is True


@pytest.mark.parametrize(("module", "signing"), MESH_COPIES)
def test_agent_marketplace_signature_verifies_in_agentmesh(
    module, signing, agent_marketplace
) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    signed = agent_marketplace.PluginSigner(key).sign(
        agent_marketplace.PluginManifest(**FIELDS)
    )

    received = module.PluginManifest(**signed.model_dump(mode="json"))
    assert signing.verify_signature(received, key.public_key()) is True


@pytest.mark.parametrize(("module", "signing"), MESH_COPIES)
def test_manifest_with_agent_marketplace_only_field_fails_closed(
    module, signing, agent_marketplace
) -> None:
    """The agent-mesh schemas drop ``organization`` and the artifact fields,
    so a signature that covers a value for one of them must not verify."""
    key = ed25519.Ed25519PrivateKey.generate()
    signed = agent_marketplace.PluginSigner(key).sign(
        agent_marketplace.PluginManifest(**FIELDS, organization="contoso")
    )

    received = module.PluginManifest(**signed.model_dump(mode="json"))
    with pytest.raises(Exception, match="Signature verification failed"):
        signing.verify_signature(received, key.public_key())
