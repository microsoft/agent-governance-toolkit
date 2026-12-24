# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Tests for AgentMesh Plugin Marketplace."""

import hashlib
import json
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import ed25519

from agentmesh.marketplace import (
    MANIFEST_FILENAME,
    MarketplaceError,
    PluginInstaller,
    PluginManifest,
    PluginRegistry,
    PluginSigner,
    PluginType,
    load_manifest,
    save_manifest,
    verify_signature,
)
from agentmesh.marketplace import _marketplace_impl as _impl_mod
from agentmesh.marketplace import manifest as _manifest_mod

# The two agent-mesh copies of PluginManifest. Imported directly because when
# agent_marketplace is installed, agentmesh.marketplace re-exports its classes,
# which would leave the agent-mesh copies themselves untested.
_AGENT_MESH_MANIFESTS = [
    pytest.param(_manifest_mod, id="manifest"),
    pytest.param(_impl_mod, id="marketplace_impl"),
]


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _make_manifest(**overrides) -> PluginManifest:  # type: ignore[no-untyped-def]
    defaults = {
        "name": "test-plugin",
        "version": "1.0.0",
        "description": "A test plugin",
        "author": "tester@example.com",
        "plugin_type": PluginType.INTEGRATION,
    }
    defaults.update(overrides)
    return PluginManifest(**defaults)


@pytest.fixture()
def manifest() -> PluginManifest:
    return _make_manifest()


@pytest.fixture()
def ed25519_keypair() -> tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey]:
    private_key = ed25519.Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


# ---------------------------------------------------------------------------
# Manifest validation
# ---------------------------------------------------------------------------


class TestPluginManifest:
    """Tests for manifest validation and serialization."""

    def test_valid_manifest(self, manifest: PluginManifest) -> None:
        assert manifest.name == "test-plugin"
        assert manifest.plugin_type == PluginType.INTEGRATION

    def test_empty_name_rejected(self) -> None:
        with pytest.raises(MarketplaceError, match="must not be empty"):
            _make_manifest(name="")

    def test_invalid_name_characters(self) -> None:
        with pytest.raises(MarketplaceError, match="alphanumeric"):
            _make_manifest(name="bad name!")

    def test_invalid_version_format(self) -> None:
        with pytest.raises(MarketplaceError, match="Invalid version"):
            _make_manifest(version="not-a-version")

    def test_two_part_version_ok(self) -> None:
        m = _make_manifest(version="1.0")
        assert m.version == "1.0"

    def test_empty_author_rejected(self) -> None:
        with pytest.raises(MarketplaceError, match="Author must not be empty"):
            _make_manifest(author="")

    def test_plugin_types(self) -> None:
        for ptype in PluginType:
            m = _make_manifest(plugin_type=ptype)
            assert m.plugin_type == ptype

    def test_signable_bytes_deterministic(self, manifest: PluginManifest) -> None:
        assert manifest.signable_bytes() == manifest.signable_bytes()

    def test_signable_bytes_excludes_signature(self) -> None:
        m1 = _make_manifest()
        m2 = _make_manifest(signature="abc123")
        assert m1.signable_bytes() == m2.signable_bytes()

    @pytest.mark.parametrize("module", _AGENT_MESH_MANIFESTS)
    def test_signable_bytes_is_canonical_json(self, module) -> None:
        """Regression: both agent-mesh copies used yaml.dump(sort_keys=True),
        which embeds Python-specific tags and varies with PyYAML release, so
        signatures did not verify against manifests signed through
        agent_marketplace. The signed bytes must be canonical JSON: sorted
        keys, no whitespace, ASCII-safe escaping.
        """
        encoded = module.PluginManifest(
            name="test-plugin",
            version="1.0.0",
            description="A test plugin",
            author="tester@example.com",
            plugin_type=module.PluginType.INTEGRATION,
        ).signable_bytes()

        # yaml.dump output is not parseable as JSON; this must not raise.
        decoded = json.loads(encoded.decode("ascii"))
        assert decoded["name"] == "test-plugin"
        assert decoded["plugin_type"] == "integration"
        assert "signature" not in decoded
        # agent_marketplace signs these three fields; the agent-mesh schema
        # has no such fields, so it signs them as null for byte equality.
        for field in ("artifact_sha256", "artifact_url", "organization"):
            assert decoded[field] is None
        assert encoded == json.dumps(
            decoded,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")

    @pytest.mark.parametrize("module", _AGENT_MESH_MANIFESTS)
    def test_signable_bytes_digest_is_pinned(self, module) -> None:
        """Pins the signed bytes to sha256(4fe8a9a3...).

        Any change to the serialization (or to the manifest field set, since
        null-valued optional fields are included) changes every existing
        signature and must be treated as a breaking format change.
        """
        m = module.PluginManifest(
            name="example-validator",
            version="1.0.0",
            description="Example plugin",
            author="alice@example.com",
            plugin_type=module.PluginType.VALIDATOR,
        )
        assert (
            hashlib.sha256(m.signable_bytes()).hexdigest()
            == "4fe8a9a3b6ce28041d41f9b9581343c30da5554d54cdd333ca25478f6b3182a9"
        )

    def test_both_agentmesh_copies_produce_identical_bytes(self) -> None:
        kwargs = dict(
            name="test-plugin",
            version="1.0.0",
            description="A test plugin",
            author="tester@example.com",
        )
        a = _manifest_mod.PluginManifest(
            **kwargs, plugin_type=_manifest_mod.PluginType.INTEGRATION
        )
        b = _impl_mod.PluginManifest(**kwargs, plugin_type=_impl_mod.PluginType.INTEGRATION)
        assert a.signable_bytes() == b.signable_bytes()

    @pytest.mark.parametrize("module", _AGENT_MESH_MANIFESTS)
    def test_signable_bytes_matches_agent_marketplace(self, module) -> None:
        """Cross-package pin: both agent-mesh copies and the canonical
        implementation must sign the same bytes for the same manifest.

        Skipped when agent_marketplace is not installed; the pinned digest
        above covers that case.
        """
        agent_marketplace = pytest.importorskip("agent_marketplace")

        ours = module.PluginManifest(
            name="example-validator",
            version="1.0.0",
            description="Example plugin",
            author="alice@example.com",
            plugin_type=module.PluginType.VALIDATOR,
        )
        theirs = agent_marketplace.PluginManifest(
            name="example-validator",
            version="1.0.0",
            description="Example plugin",
            author="alice@example.com",
            plugin_type=agent_marketplace.PluginType.VALIDATOR,
        )
        assert ours.signable_bytes() == theirs.signable_bytes()



class TestManifestIO:
    """Tests for loading and saving manifests."""

    def test_save_and_load(self, tmp_path: Path, manifest: PluginManifest) -> None:
        path = save_manifest(manifest, tmp_path)
        loaded = load_manifest(path)
        assert loaded.name == manifest.name
        assert loaded.version == manifest.version

    def test_load_from_directory(self, tmp_path: Path, manifest: PluginManifest) -> None:
        save_manifest(manifest, tmp_path)
        loaded = load_manifest(tmp_path)
        assert loaded.name == manifest.name

    def test_load_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(MarketplaceError, match="not found"):
            load_manifest(tmp_path / "nonexistent.yaml")


# ---------------------------------------------------------------------------
# Registry CRUD
# ---------------------------------------------------------------------------


class TestPluginRegistry:
    """Tests for the plugin registry."""

    def test_register_and_get(self, manifest: PluginManifest) -> None:
        registry = PluginRegistry()
        registry.register(manifest)
        result = registry.get_plugin("test-plugin")
        assert result.version == "1.0.0"

    def test_duplicate_registration_rejected(self, manifest: PluginManifest) -> None:
        registry = PluginRegistry()
        registry.register(manifest)
        with pytest.raises(MarketplaceError, match="already registered"):
            registry.register(manifest)

    def test_unregister(self, manifest: PluginManifest) -> None:
        registry = PluginRegistry()
        registry.register(manifest)
        registry.unregister("test-plugin")
        with pytest.raises(MarketplaceError, match="not found"):
            registry.get_plugin("test-plugin")

    def test_unregister_specific_version(self) -> None:
        registry = PluginRegistry()
        registry.register(_make_manifest(version="1.0.0"))
        registry.register(_make_manifest(version="2.0.0"))
        registry.unregister("test-plugin", version="1.0.0")
        result = registry.get_plugin("test-plugin")
        assert result.version == "2.0.0"

    def test_unregister_nonexistent(self) -> None:
        registry = PluginRegistry()
        with pytest.raises(MarketplaceError, match="not found"):
            registry.unregister("ghost")

    def test_get_latest_version(self) -> None:
        registry = PluginRegistry()
        registry.register(_make_manifest(version="1.0.0"))
        registry.register(_make_manifest(version="2.3.1"))
        registry.register(_make_manifest(version="1.9.0"))
        result = registry.get_plugin("test-plugin")
        assert result.version == "2.3.1"

    def test_get_specific_version(self) -> None:
        registry = PluginRegistry()
        registry.register(_make_manifest(version="1.0.0"))
        registry.register(_make_manifest(version="2.0.0"))
        result = registry.get_plugin("test-plugin", version="1.0.0")
        assert result.version == "1.0.0"

    def test_get_nonexistent_version(self) -> None:
        registry = PluginRegistry()
        registry.register(_make_manifest(version="1.0.0"))
        with pytest.raises(MarketplaceError, match="Version not found"):
            registry.get_plugin("test-plugin", version="9.9.9")

    def test_search_by_name(self) -> None:
        registry = PluginRegistry()
        registry.register(_make_manifest(name="governance-check"))
        registry.register(_make_manifest(name="data-loader"))
        results = registry.search("governance")
        assert len(results) == 1
        assert results[0].name == "governance-check"

    def test_search_by_description(self) -> None:
        registry = PluginRegistry()
        registry.register(_make_manifest(description="Validates compliance rules"))
        results = registry.search("compliance")
        assert len(results) == 1

    def test_search_no_results(self) -> None:
        registry = PluginRegistry()
        registry.register(_make_manifest())
        assert registry.search("zzz-nonexistent") == []

    def test_list_plugins_no_filter(self) -> None:
        registry = PluginRegistry()
        registry.register(_make_manifest(name="a-plugin"))
        registry.register(_make_manifest(name="b-plugin"))
        assert len(registry.list_plugins()) == 2

    def test_list_plugins_type_filter(self) -> None:
        registry = PluginRegistry()
        registry.register(
            _make_manifest(name="policy-tpl", plugin_type=PluginType.POLICY_TEMPLATE)
        )
        registry.register(_make_manifest(name="int-plugin", plugin_type=PluginType.INTEGRATION))
        results = registry.list_plugins(type_filter=PluginType.POLICY_TEMPLATE)
        assert len(results) == 1
        assert results[0].name == "policy-tpl"

    def test_file_persistence(self, tmp_path: Path) -> None:
        storage = tmp_path / "registry.json"
        reg1 = PluginRegistry(storage_path=storage)
        reg1.register(_make_manifest())
        # New instance should restore state
        reg2 = PluginRegistry(storage_path=storage)
        assert reg2.get_plugin("test-plugin").version == "1.0.0"


# ---------------------------------------------------------------------------
# Signing & verification
# ---------------------------------------------------------------------------


class TestPluginSigning:
    """Tests for Ed25519 signing and verification."""

    def test_sign_and_verify(
        self,
        manifest: PluginManifest,
        ed25519_keypair: tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey],
    ) -> None:
        private_key, public_key = ed25519_keypair
        signer = PluginSigner(private_key)
        signed = signer.sign(manifest)
        assert signed.signature is not None
        assert verify_signature(signed, public_key) is True

    def test_tampered_manifest_fails(
        self,
        manifest: PluginManifest,
        ed25519_keypair: tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey],
    ) -> None:
        private_key, public_key = ed25519_keypair
        signer = PluginSigner(private_key)
        signed = signer.sign(manifest)
        # Tamper with the description
        tampered = signed.model_copy(update={"description": "hacked!"})
        with pytest.raises(MarketplaceError, match="verification failed"):
            verify_signature(tampered, public_key)

    def test_wrong_key_fails(
        self,
        manifest: PluginManifest,
        ed25519_keypair: tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey],
    ) -> None:
        private_key, _ = ed25519_keypair
        signer = PluginSigner(private_key)
        signed = signer.sign(manifest)
        wrong_key = ed25519.Ed25519PrivateKey.generate().public_key()
        with pytest.raises(MarketplaceError, match="verification failed"):
            verify_signature(signed, wrong_key)

    def test_missing_signature_raises(self, manifest: PluginManifest) -> None:
        public_key = ed25519.Ed25519PrivateKey.generate().public_key()
        with pytest.raises(MarketplaceError, match="no signature"):
            verify_signature(manifest, public_key)

    def test_signer_public_key(
        self,
        ed25519_keypair: tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey],
    ) -> None:
        private_key, public_key = ed25519_keypair
        signer = PluginSigner(private_key)
        # Public key bytes should match
        from cryptography.hazmat.primitives import serialization

        expected = public_key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        actual = signer.public_key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        assert expected == actual


# ---------------------------------------------------------------------------
# Installer
# ---------------------------------------------------------------------------


class TestPluginInstaller:
    """Tests for plugin installation, uninstallation, and sandboxing."""

    @pytest.fixture()
    def _signing(self):
        """Provide a signer, trusted-keys dict, and a helper to sign manifests."""
        private_key = ed25519.Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        signer = PluginSigner(private_key)
        trusted_keys = {"tester@example.com": public_key}
        return signer, trusted_keys

    def test_install_and_list(self, tmp_path: Path, manifest: PluginManifest, _signing) -> None:
        signer, trusted_keys = _signing
        signed = signer.sign(manifest)
        registry = PluginRegistry()
        registry.register(signed)
        installer = PluginInstaller(
            plugins_dir=tmp_path / "plugins", registry=registry, trusted_keys=trusted_keys,
        )
        dest = installer.install("test-plugin")
        assert (dest / MANIFEST_FILENAME).exists()
        installed = installer.list_installed()
        assert len(installed) == 1
        assert installed[0].name == "test-plugin"

    def test_uninstall(self, tmp_path: Path, manifest: PluginManifest, _signing) -> None:
        signer, trusted_keys = _signing
        signed = signer.sign(manifest)
        registry = PluginRegistry()
        registry.register(signed)
        installer = PluginInstaller(
            plugins_dir=tmp_path / "plugins", registry=registry, trusted_keys=trusted_keys,
        )
        installer.install("test-plugin")
        installer.uninstall("test-plugin")
        assert installer.list_installed() == []

    def test_uninstall_nonexistent(self, tmp_path: Path) -> None:
        registry = PluginRegistry()
        installer = PluginInstaller(plugins_dir=tmp_path / "plugins", registry=registry)
        with pytest.raises(MarketplaceError, match="not installed"):
            installer.uninstall("ghost")

    def test_install_with_dependency(self, tmp_path: Path, _signing) -> None:
        signer, trusted_keys = _signing
        dep = _make_manifest(name="dep-plugin", version="1.0.0")
        main = _make_manifest(name="main-plugin", dependencies=["dep-plugin>=1.0.0"])
        registry = PluginRegistry()
        registry.register(signer.sign(dep))
        registry.register(signer.sign(main))
        installer = PluginInstaller(
            plugins_dir=tmp_path / "plugins", registry=registry, trusted_keys=trusted_keys,
        )
        installer.install("main-plugin")
        installed_names = [p.name for p in installer.list_installed()]
        assert "main-plugin" in installed_names
        assert "dep-plugin" in installed_names

    def test_circular_dependency_detected(self, tmp_path: Path, _signing) -> None:
        signer, trusted_keys = _signing
        a = _make_manifest(name="plugin-a", dependencies=["plugin-b"])
        b = _make_manifest(name="plugin-b", dependencies=["plugin-a"])
        registry = PluginRegistry()
        registry.register(signer.sign(a))
        registry.register(signer.sign(b))
        installer = PluginInstaller(
            plugins_dir=tmp_path / "plugins", registry=registry, trusted_keys=trusted_keys,
        )
        with pytest.raises(MarketplaceError, match="Circular dependency"):
            installer.install("plugin-a")

    def test_sandbox_allows_safe_modules(self) -> None:
        assert PluginInstaller.check_sandbox("json") is True
        assert PluginInstaller.check_sandbox("pydantic.fields") is True

    def test_sandbox_blocks_restricted_modules(self) -> None:
        assert PluginInstaller.check_sandbox("subprocess") is False
        assert PluginInstaller.check_sandbox("os.path") is False
        assert PluginInstaller.check_sandbox("ctypes") is False

    def test_scan_source_files_no_violations_empty_dir(self, tmp_path: Path) -> None:
        assert PluginInstaller.scan_source_files(tmp_path) == []

    def test_scan_source_files_clean_code(self, tmp_path: Path) -> None:
        (tmp_path / "plugin.py").write_text("import json\nimport re\n")
        assert PluginInstaller.scan_source_files(tmp_path) == []

    def test_scan_source_files_import_violation(self, tmp_path: Path) -> None:
        (tmp_path / "bad.py").write_text("import subprocess\n")
        violations = PluginInstaller.scan_source_files(tmp_path)
        assert len(violations) == 1
        assert "subprocess" in violations[0]

    def test_scan_source_files_from_import_violation(self, tmp_path: Path) -> None:
        (tmp_path / "bad.py").write_text("from os import path\n")
        violations = PluginInstaller.scan_source_files(tmp_path)
        assert len(violations) == 1
        assert "os" in violations[0]

    def test_scan_source_files_syntax_error_skipped(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        (tmp_path / "broken.py").write_text("def f(:\n")  # invalid syntax
        with caplog.at_level("WARNING"):
            violations = PluginInstaller.scan_source_files(tmp_path)
        assert violations == []
        assert any("Could not parse" in r.message for r in caplog.records)

    def test_install_rejects_plugin_with_restricted_source(
        self,
        tmp_path: Path,
        ed25519_keypair: tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey],
    ) -> None:
        """install() must raise MarketplaceError when bundled .py imports a restricted module."""
        private_key, public_key = ed25519_keypair
        signer = PluginSigner(private_key)
        manifest = _make_manifest(author="trusted-author")
        signed = signer.sign(manifest)
        registry = PluginRegistry()
        registry.register(signed)
        installer = PluginInstaller(
            plugins_dir=tmp_path / "plugins",
            registry=registry,
            trusted_keys={"trusted-author": public_key},
        )

        # Pre-create the plugin directory with a file containing a restricted import.
        plugin_dir = tmp_path / "plugins" / "test-plugin"
        plugin_dir.mkdir(parents=True)
        (plugin_dir / "main.py").write_text("import os\n")

        with pytest.raises(MarketplaceError, match="restricted modules"):
            installer.install("test-plugin")

        # Plugin directory must be cleaned up after rejection.
        assert not plugin_dir.exists()

    def test_install_with_signature_verification(
        self,
        tmp_path: Path,
        ed25519_keypair: tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey],
    ) -> None:
        private_key, public_key = ed25519_keypair
        signer = PluginSigner(private_key)
        manifest = _make_manifest(author="trusted-author")
        signed = signer.sign(manifest)
        registry = PluginRegistry()
        registry.register(signed)
        installer = PluginInstaller(
            plugins_dir=tmp_path / "plugins",
            registry=registry,
            trusted_keys={"trusted-author": public_key},
        )
        dest = installer.install("test-plugin")
        assert dest.exists()


# ---------------------------------------------------------------------------
# Hygiene follow-ups from #1504
# ---------------------------------------------------------------------------


class TestPluginSignerEdgeCases:
    """Additional signing edge cases per issue #1504."""

    def test_key_reuse_deterministic(self) -> None:
        """Signing the same manifest twice with the same key yields different
        signatures (Ed25519 is deterministic, but verify both pass)."""
        private_key = ed25519.Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        signer = PluginSigner(private_key)
        m = _make_manifest()
        signed1 = signer.sign(m)
        signed2 = signer.sign(m)
        # Both signatures must verify
        assert verify_signature(signed1, public_key) is True
        assert verify_signature(signed2, public_key) is True
        # Ed25519 is deterministic — same input → same sig
        assert signed1.signature == signed2.signature

    def test_corrupted_signature_bytes_rejected(self) -> None:
        """A manifest with garbled base64 signature should be rejected."""
        m = _make_manifest(signature="THIS-IS-NOT-VALID-BASE64!!!")
        public_key = ed25519.Ed25519PrivateKey.generate().public_key()
        with pytest.raises(MarketplaceError, match="verification failed"):
            verify_signature(m, public_key)

    def test_empty_signature_string_rejected(self) -> None:
        """An empty-string signature must be treated as missing."""
        m = _make_manifest(signature="")
        public_key = ed25519.Ed25519PrivateKey.generate().public_key()
        with pytest.raises(MarketplaceError, match="no signature"):
            verify_signature(m, public_key)

    def test_truncated_signature_rejected(self) -> None:
        """A truncated (too-short) signature should fail verification."""
        import base64

        private_key = ed25519.Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        signer = PluginSigner(private_key)
        m = _make_manifest()
        signed = signer.sign(m)
        # Truncate the signature to 16 bytes
        raw_sig = base64.b64decode(signed.signature)
        truncated = base64.b64encode(raw_sig[:16]).decode()
        tampered = signed.model_copy(update={"signature": truncated})
        with pytest.raises(MarketplaceError, match="verification failed"):
            verify_signature(tampered, public_key)


class TestTrustedKeysImmutability:
    """Verify that PluginInstaller.trusted_keys is frozen at construction."""

    def test_trusted_keys_cannot_be_mutated(self, tmp_path: Path) -> None:
        """Attempting to add a key after construction must raise TypeError."""
        registry = PluginRegistry()
        installer = PluginInstaller(
            plugins_dir=tmp_path / "plugins",
            registry=registry,
            trusted_keys={"author": ed25519.Ed25519PrivateKey.generate().public_key()},
        )
        with pytest.raises(TypeError):
            installer._trusted_keys["evil"] = "injected"  # type: ignore[index]

    def test_original_dict_mutation_does_not_affect_installer(self, tmp_path: Path) -> None:
        """Mutating the original dict after construction must not change installer state."""
        registry = PluginRegistry()
        original = {"author": ed25519.Ed25519PrivateKey.generate().public_key()}
        installer = PluginInstaller(
            plugins_dir=tmp_path / "plugins",
            registry=registry,
            trusted_keys=original,
        )
        original["evil"] = "injected"
        assert "evil" not in installer._trusted_keys

