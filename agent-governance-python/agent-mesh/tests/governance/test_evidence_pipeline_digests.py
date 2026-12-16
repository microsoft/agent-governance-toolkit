# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Tests for SHA-256 digests of file sources in the Annex IV evidence pipeline."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from agentmesh.governance.audit import AuditEntry
from agentmesh.governance.compliance import ComplianceFramework, ComplianceReport
from agentmesh.governance.evidence_pipeline import EvidencePipeline


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _source(report, source_type: str):  # type: ignore[no-untyped-def]
    return next(s for s in report.sources if s.source_type == source_type)


def _audit_line() -> bytes:
    entry = AuditEntry(
        event_type="tool_call",
        agent_did="did:mesh:agent-1",
        action="read",
        outcome="success",
    )
    return entry.model_dump_json().encode("utf-8") + b"\n"


def _write_policy(directory: Path) -> Path:
    directory.mkdir()
    path = directory / "p.yaml"
    path.write_text(
        "name: p\nversion: '1.0'\nrules:\n  - name: r\n    condition: 'x == 1'\n"
        "    action: deny\n",
        encoding="utf-8",
    )
    return path


def _write_report(directory: Path) -> Path:
    directory.mkdir()
    path = directory / "eu.json"
    report = ComplianceReport(
        report_id="report_test001",
        framework=ComplianceFramework.EU_AI_ACT,
        period_start=datetime(2026, 1, 1, tzinfo=UTC),
        period_end=datetime(2026, 3, 31, tzinfo=UTC),
        total_controls=10,
        controls_met=8,
        controls_failed=2,
        compliance_score=80.0,
    )
    path.write_text(report.model_dump_json(), encoding="utf-8")
    return path


class TestFileSourceDigests:
    def test_all_file_sources_carry_digest(self, tmp_path: Path) -> None:
        policy = _write_policy(tmp_path / "policies")
        compliance = _write_report(tmp_path / "reports")
        audit = tmp_path / "audit.jsonl"
        audit.write_bytes(_audit_line())
        slo = tmp_path / "slo.json"
        slo.write_text(json.dumps({"accuracy": 0.97}), encoding="utf-8")

        report = EvidencePipeline(
            system_name="Acme",
            provider="Acme",
            policies_dir=policy.parent,
            audit_log_path=audit,
            compliance_reports_dir=compliance.parent,
            slo_data_path=slo,
        ).run()

        assert _source(report, "policy").sha256 == _digest(policy)
        assert _source(report, "audit_log").sha256 == _digest(audit)
        assert _source(report, "compliance_report").sha256 == _digest(compliance)
        assert _source(report, "slo_metrics").sha256 == _digest(slo)

    def test_manifest_serializes_sha256_and_tracks_content(self, tmp_path: Path) -> None:
        slo = tmp_path / "slo.json"

        def manifest_source() -> dict[str, object]:
            report = EvidencePipeline(
                system_name="Acme", provider="Acme", slo_data_path=slo
            ).run()
            out = tmp_path / "manifest.json"
            report.save_manifest(out)
            return json.loads(out.read_text(encoding="utf-8"))["sources"][0]

        slo.write_text(json.dumps({"accuracy": 0.97}), encoding="utf-8")
        first = manifest_source()
        slo.write_text(json.dumps({"accuracy": 0.5}), encoding="utf-8")
        second = manifest_source()

        assert first["sha256"] == hashlib.sha256(b'{"accuracy": 0.97}').hexdigest()
        assert first["sha256"] != second["sha256"]

    def test_audit_digest_covers_blank_and_invalid_lines(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        audit.write_bytes(_audit_line() + b"\n  \nnot json\n" + _audit_line())

        report = EvidencePipeline(
            system_name="Acme", provider="Acme", audit_log_path=audit
        ).run()

        assert _source(report, "audit_log").record_count == 2
        assert _source(report, "audit_log").sha256 == _digest(audit)

    def test_mid_file_decode_error_discards_audit_source(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        audit.write_bytes(_audit_line() + b"\xff\n")

        report = EvidencePipeline(
            system_name="Acme", provider="Acme", audit_log_path=audit
        ).run()

        assert report.document.metadata["audit_entries_count"] == 0
        assert not any(s.source_type == "audit_log" for s in report.sources)
        assert any("No audit log entries found" in w for w in report.warnings)
