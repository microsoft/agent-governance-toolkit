# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Tests for bootstrap integrity verification and governance attestation."""

from __future__ import annotations

import argparse
import json
import os
import re
import warnings
from pathlib import Path
from types import FunctionType
from urllib.parse import urlparse

from agent_compliance.integrity import (
    CRITICAL_FUNCTIONS,
    GOVERNANCE_MODULES,
    IntegrityReport,
    IntegrityVerifier,
    _hash_file,
    _hash_function_bytecode,
)
from agent_compliance.verify import (
    OWASP_ASI_CONTROLS,
    GovernanceAttestation,
    GovernanceVerifier,
)


_CUSTOM_VERIFY_CONTROLS = {
    "CUSTOM-01": {
        "name": "Custom Control",
        "module": "agent_compliance.verify",
        "check": "GovernanceVerifier",
    }
}


def _write_runtime_evidence(
    tmp_path: Path,
    *,
    policy_body: str | None = None,
    include_policy: bool = True,
    include_tools: bool = True,
    audit_enabled: bool = True,
    identity_enabled: bool = True,
    include_packages: bool = True,
) -> Path:
    policy_rel_path = "policies/default.yaml"

    if policy_body is None:
        policy_body = """
defaults:
  action: deny
rules:
  - name: allow-crm
    action: allow
    tool: crm_lookup
""".strip()

    if include_policy:
        policy_path = tmp_path / policy_rel_path
        policy_path.parent.mkdir(parents=True, exist_ok=True)
        policy_path.write_text(policy_body, encoding="utf-8")
        policy_files_loaded = [policy_rel_path]
    else:
        policy_files_loaded = []

    evidence = {
        "schema": "agt-runtime-evidence/v1",
        "generated_at": "2026-04-13T12:00:00Z",
        "toolkit_version": "3.0.0",
        "deployment": {
            "policy_files_loaded": policy_files_loaded,
            "registered_tools": ["crm_lookup", "slack_send"] if include_tools else [],
            "audit_sink": {
                "enabled": audit_enabled,
                "type": "file",
                "target": "audit.jsonl",
            },
            "identity": {
                "enabled": identity_enabled,
                "provider": "did:web",
            },
            "packages": (
                [{"package": "agent_governance_toolkit", "version": "3.0.0"}]
                if include_packages
                else []
            ),
        },
    }

    evidence_path = tmp_path / "agt-evidence.json"
    evidence_path.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    return evidence_path


# ── Integrity Tests ─────────────────────────────────────────


class TestHashHelpers:
    def test_hash_file_deterministic(self, tmp_path: Path):
        f = tmp_path / "test.txt"
        f.write_text("hello world", encoding="utf-8")

        h1 = _hash_file(str(f))
        h2 = _hash_file(str(f))

        assert h1 == h2
        assert len(h1) == 64

    def test_hash_file_changes_on_modification(self, tmp_path: Path):
        f = tmp_path / "test.txt"
        f.write_text("version 1", encoding="utf-8")
        h1 = _hash_file(str(f))

        f.write_text("version 2", encoding="utf-8")
        h2 = _hash_file(str(f))

        assert h1 != h2

    def test_hash_function_bytecode_deterministic(self):
        def sample_func():
            return 42

        h1 = _hash_function_bytecode(sample_func)
        h2 = _hash_function_bytecode(sample_func)

        assert h1 == h2
        assert len(h1) == 64

    def test_hash_different_functions(self):
        def func_a():
            return 1

        def func_b():
            return 2

        assert _hash_function_bytecode(func_a) != _hash_function_bytecode(func_b)

    def test_hash_distinguishes_renamed_global_lookup(self):
        """Regression: previously the hash used only co_code +
        str(co_consts), so a function whose only difference was a
        renamed name reference (co_names) hashed identically to the
        original — letting an attacker swap a benign call for a
        dangerous one without tripping the integrity check.
        """
        # Both compile to identical opcode sequences (LOAD_GLOBAL,
        # CALL, RETURN_VALUE), differing only in co_names.
        ns: dict = {}
        exec("def f():\n    return safe_helper()", ns)
        func_safe = ns["f"]
        ns2: dict = {}
        exec("def f():\n    return os_system()", ns2)
        func_evil = ns2["f"]

        # Same opcode bytes — confirm we're testing the real failure mode
        assert func_safe.__code__.co_code == func_evil.__code__.co_code

        assert _hash_function_bytecode(func_safe) != _hash_function_bytecode(func_evil)

    def test_hash_distinguishes_nested_code_objects(self):
        """A function whose nested function (e.g. a closure or inner
        helper) was swapped should produce a different hash. The
        previous implementation never descended into co_consts that
        held nested code objects.
        """
        ns: dict = {}
        exec(
            "def outer():\n"
            "    def inner():\n"
            "        return 1\n"
            "    return inner()\n",
            ns,
        )
        func_orig = ns["outer"]
        ns2: dict = {}
        exec(
            "def outer():\n"
            "    def inner():\n"
            "        return 999\n"
            "    return inner()\n",
            ns2,
        )
        func_tampered = ns2["outer"]

        assert _hash_function_bytecode(func_orig) != _hash_function_bytecode(func_tampered)

    def test_hash_distinguishes_argument_signatures(self):
        """A function with a different argument list (different
        co_varnames / co_argcount) but same body should hash
        differently — a renamed parameter changes meaning at call
        sites.
        """
        ns: dict = {}
        exec("def f(a, b):\n    return a", ns)
        f_ab = ns["f"]
        ns2: dict = {}
        exec("def f(a, c):\n    return a", ns2)
        f_ac = ns2["f"]

        assert _hash_function_bytecode(f_ab) != _hash_function_bytecode(f_ac)

    def test_hash_function_bytecode_is_path_independent(self):
        """Regression: marshal.dumps embeds co_filename, so the same
        function hashed differently depending on the install path. The
        canonical serialization must exclude co_filename.
        """

        def sample_func(a, b=1):
            return a + b

        original = sample_func
        relocated_code = original.__code__.replace(
            co_filename="/a/different/install/root/src/agent_compliance/security/scanner.py"
        )
        relocated = FunctionType(relocated_code, original.__globals__, original.__name__)

        assert original.__code__.co_filename != relocated.__code__.co_filename
        assert _hash_function_bytecode(original) == _hash_function_bytecode(relocated)

    def test_hash_function_bytecode_is_not_marshal_interning_sensitive(self):
        """Regression: marshal.dumps emits interned-string FLAG_REF
        references whose residency depends on import order / the shared
        intern table. The canonical serialization must not use marshal
        and must produce identical output for byte-identical code
        objects built in separate processes-like namespaces.
        """
        source = "def f(name):\n    return name + 'stable'\n"
        ns1: dict = {}
        exec(source, ns1)
        ns2: dict = {}
        exec(source, ns2)

        f1 = ns1["f"]
        f2 = ns2["f"]

        assert f1.__code__.co_code == f2.__code__.co_code
        assert _hash_function_bytecode(f1) == _hash_function_bytecode(f2)


class TestIntegrityVerifier:
    def test_verify_without_manifest_passes(self):
        verifier = IntegrityVerifier(modules=["agent_compliance.integrity"])

        report = verifier.verify()

        assert report.passed is True
        assert report.modules_checked >= 1
        assert len(report.file_results) >= 1

    def test_verify_with_valid_manifest(self, tmp_path: Path):
        manifest_path = str(tmp_path / "integrity.json")
        verifier = IntegrityVerifier(modules=["agent_compliance.integrity"])
        verifier.generate_manifest(manifest_path)

        verifier2 = IntegrityVerifier(
            manifest_path=manifest_path,
            modules=["agent_compliance.integrity"],
        )
        report = verifier2.verify()

        assert report.passed is True

    def test_verify_detects_tampered_hash(self, tmp_path: Path):
        manifest_path = str(tmp_path / "integrity.json")
        verifier = IntegrityVerifier(modules=["agent_compliance.integrity"])
        manifest = verifier.generate_manifest(manifest_path)

        for key in manifest["files"]:
            manifest["files"][key]["sha256"] = "0" * 64

        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f)

        verifier2 = IntegrityVerifier(
            manifest_path=manifest_path,
            modules=["agent_compliance.integrity"],
        )
        report = verifier2.verify()

        assert report.passed is False
        failed = [r for r in report.file_results if not r.passed]
        assert len(failed) >= 1

    def test_verify_handles_missing_modules(self):
        verifier = IntegrityVerifier(modules=["nonexistent.module.xyz"])

        report = verifier.verify()

        assert "nonexistent.module.xyz" in report.modules_missing

    def test_corrupt_manifest_raises_on_construction(self, tmp_path: Path):
        """Regression: a corrupt manifest used to be caught silently and
        the verifier proceeded with self._manifest = None, which made
        every "missing entry" check pass — so a deliberately-broken
        manifest unlocked the same default-pass path as having no
        manifest at all. Now construction raises ValueError.
        """
        import pytest

        manifest_path = tmp_path / "integrity.json"
        manifest_path.write_text("{not valid json", encoding="utf-8")

        with pytest.raises(ValueError, match="corrupt"):
            IntegrityVerifier(
                manifest_path=str(manifest_path),
                modules=["agent_compliance.integrity"],
            )

    def test_missing_manifest_entry_fails_closed(self, tmp_path: Path):
        """Regression: when a manifest is configured, modules whose
        entry was deleted from the manifest used to pass (``expected
        is None`` short-circuited the comparison to True). An attacker
        who could write to the manifest could simply delete the entry
        for the module they had tampered with. Now: missing entry =
        failure when a manifest is in use.
        """
        manifest_path = str(tmp_path / "integrity.json")
        IntegrityVerifier(
            modules=["agent_compliance.integrity"],
        ).generate_manifest(manifest_path)

        # Delete the entry an attacker would have tampered with.
        with open(manifest_path, encoding="utf-8") as f:
            manifest = json.load(f)
        manifest["files"] = {}
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f)

        verifier = IntegrityVerifier(
            manifest_path=manifest_path,
            modules=["agent_compliance.integrity"],
        )
        report = verifier.verify()

        assert report.passed is False
        failures = [r for r in report.file_results if not r.passed]
        assert any(r.error == "missing manifest entry" for r in failures)

    def test_missing_function_entry_fails_closed(self, tmp_path: Path):
        """Same fail-closed rule for the critical-function bytecode
        check: a manifest that omits a covered function's entry
        must fail rather than default-pass.
        """
        manifest_path = str(tmp_path / "integrity.json")
        # Pick a real function from the integrity module itself so we
        # can resolve and hash it without dragging in extra modules.
        critical = [("agent_compliance.integrity", "_hash_function_bytecode")]

        IntegrityVerifier(
            modules=["agent_compliance.integrity"],
            critical_functions=critical,
        ).generate_manifest(manifest_path)

        with open(manifest_path, encoding="utf-8") as f:
            manifest = json.load(f)
        manifest["functions"] = {}
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f)

        verifier = IntegrityVerifier(
            manifest_path=manifest_path,
            modules=["agent_compliance.integrity"],
            critical_functions=critical,
        )
        report = verifier.verify()

        assert report.passed is False
        function_failures = [r for r in report.function_results if not r.passed]
        assert any(r.error == "missing manifest entry" for r in function_failures)

    def test_no_manifest_keeps_baseline_mode(self):
        """Without any manifest configured, verification should still
        produce a passing baseline report (no expected hashes to
        compare against). The fail-closed change applies only when a
        manifest IS supplied.
        """
        verifier = IntegrityVerifier(modules=["agent_compliance.integrity"])
        report = verifier.verify()
        assert report.passed is True

    def test_generate_manifest(self, tmp_path: Path):
        manifest_path = str(tmp_path / "integrity.json")
        verifier = IntegrityVerifier(
            modules=["agent_compliance.integrity"],
            critical_functions=[],
        )

        manifest = verifier.generate_manifest(manifest_path)

        assert os.path.exists(manifest_path)
        assert "agent_compliance.integrity" in manifest["files"]
        assert "sha256" in manifest["files"]["agent_compliance.integrity"]

    def test_report_summary(self):
        report = IntegrityReport(passed=True, modules_checked=5)

        summary = report.summary()

        assert "PASSED" in summary
        assert "5" in summary

    def test_report_to_dict(self):
        report = IntegrityReport(passed=True, modules_checked=3)

        data = report.to_dict()

        assert data["passed"] is True
        assert data["modules_checked"] == 3


# ── Governance Verification Tests ────────────────────────────


class TestGovernanceVerifier:
    def test_verify_produces_attestation(self):
        verifier = GovernanceVerifier()

        attestation = verifier.verify()

        assert isinstance(attestation, GovernanceAttestation)
        assert attestation.controls_total == len(OWASP_ASI_CONTROLS)
        assert attestation.verified_at is not None
        assert len(attestation.attestation_hash) == 64

    def test_controls_are_checked(self):
        verifier = GovernanceVerifier()

        attestation = verifier.verify()

        control_ids = {c.control_id for c in attestation.controls}
        for asi_id in OWASP_ASI_CONTROLS:
            assert asi_id in control_ids

    def test_coverage_percentage(self):
        attestation = GovernanceAttestation(controls_passed=8, controls_total=10)

        assert attestation.coverage_pct() == 80

    def test_coverage_zero_total(self):
        attestation = GovernanceAttestation(controls_passed=0, controls_total=0)

        assert attestation.coverage_pct() == 0

    def test_badge_url_full_coverage(self):
        attestation = GovernanceAttestation(controls_passed=10, controls_total=10)

        url = attestation.badge_url()

        assert "brightgreen" in url
        assert "passed" in url

    def test_badge_url_partial_coverage(self):
        attestation = GovernanceAttestation(controls_passed=8, controls_total=10)

        url = attestation.badge_url()

        assert "yellow" in url

    def test_badge_url_low_coverage(self):
        attestation = GovernanceAttestation(controls_passed=3, controls_total=10)

        url = attestation.badge_url()

        assert "red" in url

    def test_badge_markdown(self):
        attestation = GovernanceAttestation(controls_passed=10, controls_total=10)

        md = attestation.badge_markdown()

        assert md.startswith("[![")
        urls = re.findall(r"https?://[^\s\)]+", md)
        assert any(urlparse(u).hostname == "img.shields.io" for u in urls)
        assert "microsoft/agent-governance-toolkit" in md

    def test_summary_format(self):
        verifier = GovernanceVerifier()

        attestation = verifier.verify()
        summary = attestation.summary()

        assert "OWASP ASI 2026" in summary
        assert "ASI-01" in summary

    def test_to_json_valid(self):
        verifier = GovernanceVerifier()

        attestation = verifier.verify()
        parsed = json.loads(attestation.to_json())

        assert parsed["schema"] == "governance-attestation/v1"
        assert "controls" in parsed
        assert len(parsed["controls"]) == len(OWASP_ASI_CONTROLS)

    def test_attestation_hash_deterministic(self):
        verifier = GovernanceVerifier()

        attestation = verifier.verify()

        assert len(attestation.attestation_hash) == 64
        assert attestation.attestation_hash == attestation.attestation_hash

    def test_attestation_hash_changes_when_passed_flipped(self):
        """Regression: recalculate_hash previously omitted ``passed``,
        ``controls_passed``, ``controls_total``, and control detail
        fields. An attacker could flip passed=False to True in the JSON
        without invalidating the hash.
        """
        verifier = GovernanceVerifier()
        attestation = verifier.verify()
        hash_original = attestation.attestation_hash

        # Flip passed and recalculate
        attestation.passed = not attestation.passed
        attestation.recalculate_hash()
        assert attestation.attestation_hash != hash_original

    def test_attestation_hash_changes_when_controls_total_changed(self):
        """controls_total was not hashed, so forging the count was free."""
        verifier = GovernanceVerifier()
        attestation = verifier.verify()
        hash_original = attestation.attestation_hash

        attestation.controls_total += 100
        attestation.recalculate_hash()
        assert attestation.attestation_hash != hash_original

    def test_attestation_hash_changes_when_platform_changed(self):
        """python_version and platform_info were not hashed."""
        verifier = GovernanceVerifier()
        attestation = verifier.verify()
        hash_original = attestation.attestation_hash

        attestation.python_version = "fake-3.99"
        attestation.recalculate_hash()
        assert attestation.attestation_hash != hash_original

    def test_custom_controls(self):
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)

        attestation = verifier.verify()

        assert attestation.controls_total == 1
        assert attestation.controls[0].control_id == "CUSTOM-01"
        assert attestation.controls[0].present is True

    def test_verify_evidence_strict_passes_with_runtime_manifest(self, tmp_path: Path):
        evidence_path = _write_runtime_evidence(tmp_path)
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)

        attestation = verifier.verify_evidence(evidence_path, strict=True)

        assert attestation.passed is True
        assert attestation.mode == "evidence"
        assert attestation.strict is True
        assert len(attestation.evidence_checks) == 6
        assert attestation.failures == []

    def test_verify_evidence_strict_fails_without_policy_files(self, tmp_path: Path):
        evidence_path = _write_runtime_evidence(tmp_path, include_policy=False)
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)

        attestation = verifier.verify_evidence(evidence_path, strict=True)

        assert attestation.passed is False
        assert any(
            check.check_id == "policy-files" and check.status == "fail"
            for check in attestation.evidence_checks
        )

    def test_verify_evidence_strict_fails_without_deny_semantics(self, tmp_path: Path):
        evidence_path = _write_runtime_evidence(
            tmp_path,
            policy_body="""
rules:
  - name: allow-crm
    action: allow
    tool: crm_lookup
""".strip(),
        )
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)

        attestation = verifier.verify_evidence(evidence_path, strict=True)

        assert attestation.passed is False
        assert any(
            check.check_id == "deny-semantics" and check.status == "fail"
            for check in attestation.evidence_checks
        )

    def test_verify_evidence_strict_fails_without_audit_sink(self, tmp_path: Path):
        evidence_path = _write_runtime_evidence(tmp_path, audit_enabled=False)
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)

        attestation = verifier.verify_evidence(evidence_path, strict=True)

        assert attestation.passed is False
        assert any(
            check.check_id == "audit-sink" and check.status == "fail"
            for check in attestation.evidence_checks
        )

    def test_verify_evidence_allow_default_with_deny_rule_is_not_deny_semantics(
        self, tmp_path: Path,
    ):
        """Regression: previously _policy_has_deny_semantics returned
        True for any policy that contained a single rule whose action
        token was "deny", regardless of the default. An allow-default
        policy with one targeted ``deny`` exception is NOT
        deny-default — it allows everything except the one exception.
        """
        evidence_path = _write_runtime_evidence(
            tmp_path,
            policy_body="""
defaults:
  action: allow
rules:
  - name: block-shell
    action: deny
    tool: shell_exec
  - name: allow-crm
    action: allow
    tool: crm_lookup
""".strip(),
        )
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)
        attestation = verifier.verify_evidence(evidence_path, strict=True)

        assert any(
            check.check_id == "deny-semantics" and check.status == "fail"
            for check in attestation.evidence_checks
        ), (
            "allow-default policy with a single deny rule should NOT be "
            "classified as having deny semantics"
        )

    def test_verify_evidence_default_action_deny_passes(self, tmp_path: Path):
        """A real default-deny policy still passes the deny-semantics
        check after the fix.
        """
        evidence_path = _write_runtime_evidence(
            tmp_path,
            policy_body="""
default_action: deny
rules:
  - name: allow-crm
    action: allow
    tool: crm_lookup
""".strip(),
        )
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)
        attestation = verifier.verify_evidence(evidence_path, strict=True)

        assert any(
            check.check_id == "deny-semantics" and check.status == "pass"
            for check in attestation.evidence_checks
        )

    def test_verify_evidence_deny_substring_in_default_action_value_does_not_match(
        self, tmp_path: Path,
    ):
        """``default_action: "deny-list-loaded"`` is a non-standard
        value that contains the substring "deny" but is not an actual
        deny verdict. Equality (``==``) is the correct comparator;
        substring (``in``) would over-match. Confirms the comparator
        stays exact even if a future refactor reaches for str.lower().
        """
        evidence_path = _write_runtime_evidence(
            tmp_path,
            policy_body="""
default_action: deny-list-loaded
rules:
  - name: allow-crm
    action: allow
    tool: crm_lookup
""".strip(),
        )
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)
        attestation = verifier.verify_evidence(evidence_path, strict=True)

        assert any(
            check.check_id == "deny-semantics" and check.status == "fail"
            for check in attestation.evidence_checks
        )

    def test_verify_evidence_strict_fails_without_identity(self, tmp_path: Path):
        evidence_path = _write_runtime_evidence(tmp_path, identity_enabled=False)
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)

        attestation = verifier.verify_evidence(evidence_path, strict=True)

        assert attestation.passed is False
        assert any(
            check.check_id == "identity" and check.status == "fail"
            for check in attestation.evidence_checks
        )

    def test_verify_evidence_to_json_contains_runtime_fields(self, tmp_path: Path):
        evidence_path = _write_runtime_evidence(tmp_path)
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)

        attestation = verifier.verify_evidence(evidence_path)
        payload = json.loads(attestation.to_json())

        assert payload["schema"] == "governance-attestation/v1"
        assert payload["mode"] == "evidence"
        assert payload["strict"] is True
        assert payload["evidence_source"].endswith("agt-evidence.json")
        assert len(payload["evidence_checks"]) == 6
        assert payload["failures"] == []

    def test_verify_evidence_rejects_policy_path_escape(self, tmp_path: Path):
        outside_policy = tmp_path.parent / "outside-policy.yaml"
        outside_policy.write_text("defaults:\n  action: deny\n", encoding="utf-8")

        evidence_path = tmp_path / "agt-evidence.json"
        evidence_path.write_text(
            json.dumps(
                {
                    "schema": "agt-runtime-evidence/v1",
                    "generated_at": "2026-04-13T12:00:00Z",
                    "toolkit_version": "3.0.0",
                    "deployment": {
                        "policy_files_loaded": [str(Path("..") / outside_policy.name)],
                        "registered_tools": ["crm_lookup"],
                        "audit_sink": {
                            "enabled": True,
                            "type": "file",
                            "target": "audit.jsonl",
                        },
                        "identity": {
                            "enabled": True,
                            "provider": "did:web",
                        },
                        "packages": [
                            {"package": "agent_governance_toolkit", "version": "3.0.0"}
                        ],
                    },
                }
            ),
            encoding="utf-8",
        )

        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)

        try:
            verifier.verify_evidence(evidence_path, strict=True)
            assert False, "Expected ValueError"
        except ValueError as exc:
            assert "escapes evidence directory" in str(exc)

    def test_verify_evidence_rejects_oversized_policy_file(self, tmp_path: Path):
        policy_rel_path = "policies/default.yaml"
        policy_path = tmp_path / policy_rel_path
        policy_path.parent.mkdir(parents=True, exist_ok=True)
        policy_path.write_text("a" * (10 * 1024 * 1024 + 1), encoding="utf-8")

        evidence_path = tmp_path / "agt-evidence.json"
        evidence_path.write_text(
            json.dumps(
                {
                    "schema": "agt-runtime-evidence/v1",
                    "generated_at": "2026-04-13T12:00:00Z",
                    "toolkit_version": "3.0.0",
                    "deployment": {
                        "policy_files_loaded": [policy_rel_path],
                        "registered_tools": ["crm_lookup"],
                        "audit_sink": {
                            "enabled": True,
                            "type": "file",
                            "target": "audit.jsonl",
                        },
                        "identity": {
                            "enabled": True,
                            "provider": "did:web",
                        },
                        "packages": [
                            {"package": "agent_governance_toolkit", "version": "3.0.0"}
                        ],
                    },
                }
            ),
            encoding="utf-8",
        )

        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)

        try:
            verifier.verify_evidence(evidence_path, strict=True)
            assert False, "Expected ValueError"
        except ValueError as exc:
            assert "exceeds size limit" in str(exc)


# ── Legacy CLI Tests ─────────────────────────────────────────


class TestCLI:
    def test_verify_command(self):
        from agent_compliance.cli.main import cmd_verify

        args = argparse.Namespace(json=False, badge=False)

        result = cmd_verify(args)

        assert result in (0, 1)

    def test_verify_json_output(self, capsys):
        from agent_compliance.cli.main import cmd_verify

        args = argparse.Namespace(json=True, badge=False)

        cmd_verify(args)
        captured = capsys.readouterr()
        parsed = json.loads(captured.out)

        assert "schema" in parsed

    def test_verify_badge_output(self, capsys):
        from agent_compliance.cli.main import cmd_verify

        args = argparse.Namespace(json=False, badge=True)

        cmd_verify(args)
        captured = capsys.readouterr()
        urls = re.findall(r"https?://[^\s\)]+", captured.out)

        assert any(urlparse(u).hostname == "img.shields.io" for u in urls)

    def test_integrity_generate(self, tmp_path: Path):
        from agent_compliance.cli.main import cmd_integrity

        output = str(tmp_path / "integrity.json")
        args = argparse.Namespace(generate=output, manifest=None, json=False)

        result = cmd_integrity(args)

        assert result == 0
        assert os.path.exists(output)

    def test_integrity_verify_no_manifest(self):
        from agent_compliance.cli.main import cmd_integrity

        args = argparse.Namespace(generate=None, manifest=None, json=False)

        result = cmd_integrity(args)

        assert result == 0


# ── Security Regression: strict-default attestation (jb/sec-attestation-strict) ─


class TestJbSecAttestationStrict:
    """Regression tests for CVSS 8.1 / GPT F-003.

    verify_evidence must default to strict=True and force passed=False whenever
    any evidence check fails, unless the caller explicitly opts in to the
    development-only allow_failures escape hatch.
    """

    def test_jb_sec_attestation_strict_default_forces_failed_with_evidence_failures(
        self, tmp_path: Path
    ):
        """Default call (no kwargs) with evidence failures → passed=False."""
        evidence_path = _write_runtime_evidence(tmp_path, identity_enabled=False)
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)

        attestation = verifier.verify_evidence(evidence_path)

        assert attestation.passed is False
        assert any(f for f in attestation.failures)
        payload = json.loads(attestation.to_json())
        assert payload["allow_failures_used"] is False, (
            "allow_failures_used must be False on a normal (non-overridden) call"
        )

    def test_jb_sec_attestation_strict_default_is_true_in_serialized_output(
        self, tmp_path: Path
    ):
        """Default call records strict=True in JSON output."""
        evidence_path = _write_runtime_evidence(tmp_path)
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)

        attestation = verifier.verify_evidence(evidence_path)
        payload = json.loads(attestation.to_json())

        assert payload["strict"] is True

    def test_jb_sec_attestation_strict_allow_failures_preserves_passed_and_warns(
        self, tmp_path: Path
    ):
        """allow_failures=True: passed is NOT forced False and a UserWarning is emitted."""
        evidence_path = _write_runtime_evidence(tmp_path, identity_enabled=False)
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            attestation = verifier.verify_evidence(evidence_path, allow_failures=True)

        assert any(issubclass(w.category, UserWarning) for w in caught), (
            "Expected a UserWarning when allow_failures=True"
        )
        # Failures are present but passed is NOT forced to False
        assert attestation.failures, "Expected evidence failures to be present"
        assert attestation.passed is True, (
            "With allow_failures=True, evidence failures must NOT force passed=False"
        )
        # allow_failures_used must be serialized so downstream systems can detect the override
        payload = json.loads(attestation.to_json())
        assert payload["allow_failures_used"] is True, (
            "allow_failures_used must be True in serialized JSON when override was applied"
        )

    def test_jb_sec_attestation_strict_false_explicit_still_forces_failed(
        self, tmp_path: Path
    ):
        """strict=False (explicit) with failures still forces passed=False.

        The strict parameter no longer gates failure enforcement.  Only
        allow_failures=True can suppress the forced-False outcome.
        """
        evidence_path = _write_runtime_evidence(tmp_path, identity_enabled=False)
        verifier = GovernanceVerifier(controls=_CUSTOM_VERIFY_CONTROLS)

        attestation = verifier.verify_evidence(evidence_path, strict=False)

        assert attestation.passed is False
        assert any(f for f in attestation.failures)
