# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Tests for risk classification, accuracy declaration and SHA-256 digests in Annex IV evidence."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import BaseModel

from agentmesh.governance.annex_iv import TechnicalDocumentationExporter
from agentmesh.governance.compliance import ComplianceFramework, ComplianceReport
from agentmesh.governance.eu_ai_act import AgentRiskProfile, EUAIActRiskClassifier
from agentmesh.governance.evidence_pipeline import EvidencePipeline

_DECLARATION = {
    "system_name": "Acme Agent",
    "risk_tier": "high",
    "declared_thresholds": [
        {
            "metric_name": "task_success_rate",
            "minimum_value": 0.95,
            "recommended_value": 0.99,
            "unit": "ratio",
        }
    ],
    "justification": "Derived from pilot evaluation.",
}


def _profile() -> AgentRiskProfile:
    return AgentRiskProfile(
        name="Acme Agent",
        domain="employment_recruitment",
        capabilities=["resume_screening"],
        involves_profiling=True,
    )


def _exporter() -> TechnicalDocumentationExporter:
    return TechnicalDocumentationExporter(system_name="Acme Agent", provider="Acme")


class TestExporterRiskClassification:
    def test_section_1_and_metadata(self) -> None:
        result = EUAIActRiskClassifier().classify(_profile())
        exporter = _exporter()
        exporter.add_risk_classification(result)
        doc = exporter.export()

        section = doc.sections[0]
        assert "### Risk Classification (EU AI Act Art. 6)" in section.content
        assert f"**Risk level:** {result.risk_level.value}" in section.content
        assert result.risk_level.value == "high"
        assert "EUAIActRiskClassifier" in section.source_artifacts
        assert doc.metadata["risk_level"] == "high"

    def test_exemptions_applied(self) -> None:
        profile = AgentRiskProfile(
            name="Acme Agent",
            domain="employment_recruitment",
            exemption_tags=["narrow_procedural_task"],
        )
        result = EUAIActRiskClassifier().classify(profile)
        assert result.exemptions_applied
        exporter = _exporter()
        exporter.add_risk_classification(result)
        content = exporter.export().sections[0].content
        assert "**Art. 6(3) exemptions applied:** narrow_procedural_task" in content

    def test_profiling_override(self) -> None:
        profile = AgentRiskProfile(
            name="Acme Agent",
            domain="employment_recruitment",
            exemption_tags=["narrow_procedural_task"],
            involves_profiling=True,
        )
        result = EUAIActRiskClassifier().classify(profile)
        assert result.profiling_override
        exporter = _exporter()
        exporter.add_risk_classification(result)
        content = exporter.export().sections[0].content
        assert "**Profiling override:**" in content
        # Blank line keeps the bold line out of the preceding list item.
        assert "\n\n**Profiling override:**" in content

    def test_absent_by_default(self) -> None:
        doc = _exporter().export()
        assert "risk_level" not in doc.metadata
        assert "accuracy_thresholds_count" not in doc.metadata
        assert "Risk Classification" not in doc.sections[0].content


class TestExporterAccuracyDeclaration:
    def test_mapping(self) -> None:
        exporter = _exporter()
        exporter.add_accuracy_declaration(_DECLARATION)
        doc = exporter.export()

        section = doc.sections[4]
        assert "### Declared Accuracy Levels (Art. 15(1))" in section.content
        assert "**task_success_rate:** >= 0.95 (recommended >= 0.99) [ratio]" in section.content
        assert "Derived from pilot evaluation." in section.content
        assert "AccuracyDeclaration" in section.source_artifacts
        assert doc.metadata["accuracy_thresholds_count"] == 1

    def test_pydantic_model(self) -> None:
        class Declaration(BaseModel):
            risk_tier: str
            declared_thresholds: list[dict[str, object]]
            justification: str = ""

        exporter = _exporter()
        exporter.add_accuracy_declaration(
            Declaration(
                risk_tier="high",
                declared_thresholds=_DECLARATION["declared_thresholds"],  # type: ignore[arg-type]
            )
        )
        doc = exporter.export()
        assert doc.metadata["accuracy_thresholds_count"] == 1

    def test_placeholder_drops_accuracy_bullet_but_stays_non_empty(self) -> None:
        plain = _exporter().export().sections[4].placeholder
        assert "Accuracy metrics and levels declared per Article 15" in plain

        exporter = _exporter()
        exporter.add_accuracy_declaration(_DECLARATION)
        declared = exporter.export().sections[4].placeholder
        assert "Accuracy metrics and levels declared per Article 15" not in declared
        assert "Robustness testing results" in declared

    @pytest.mark.parametrize("thresholds", ["x", [1], {"a": 1}, [], None])
    def test_invalid_thresholds(self, thresholds: object) -> None:
        with pytest.raises(ValueError, match="declared_thresholds"):
            _exporter().add_accuracy_declaration({"declared_thresholds": thresholds})

    def test_empty_declaration_rejected(self) -> None:
        with pytest.raises(ValueError):
            _exporter().add_accuracy_declaration({})

    def test_missing_required_threshold_fields(self) -> None:
        with pytest.raises(ValueError, match="metric name and a minimum"):
            _exporter().add_accuracy_declaration({"declared_thresholds": [{"unit": "ratio"}]})

    def test_non_mapping_rejected(self) -> None:
        with pytest.raises(TypeError):
            _exporter().add_accuracy_declaration("nope")  # type: ignore[arg-type]

    def test_compliance_section_keys_accepted(self) -> None:
        exporter = _exporter()
        exporter.add_accuracy_declaration(
            {
                "risk_tier": "high",
                "declared_thresholds": [
                    {"metric": "tool_call_accuracy", "minimum": 0.95, "recommended": 0.99}
                ],
            }
        )
        content = exporter.export().sections[4].content
        assert "**tool_call_accuracy:** >= 0.95 (recommended >= 0.99)" in content
        assert "None" not in content

    def test_inverse_metric_rendered_as_upper_bound(self) -> None:
        exporter = _exporter()
        exporter.add_accuracy_declaration(
            {
                "declared_thresholds": [
                    {
                        "metric_name": "hallucination_rate",
                        "minimum_value": 0.05,
                        "recommended_value": 0.02,
                        "unit": "rate",
                    }
                ]
            }
        )
        content = exporter.export().sections[4].content
        assert "**hallucination_rate:** <= 0.05 (recommended <= 0.02) [rate]" in content

    def test_enum_risk_tier_rendered_as_value(self) -> None:
        from enum import Enum

        class Tier(str, Enum):
            HIGH = "high"

        exporter = _exporter()
        exporter.add_accuracy_declaration({**_DECLARATION, "risk_tier": Tier.HIGH})
        assert "**Risk tier:** high" in exporter.export().sections[4].content

    def test_caller_mutation_does_not_leak(self) -> None:
        declaration = json.loads(json.dumps(_DECLARATION))
        exporter = _exporter()
        exporter.add_accuracy_declaration(declaration)
        declaration["declared_thresholds"][0]["metric_name"] = "changed"
        assert "changed" not in exporter.export().sections[4].content


class TestPipelineDigests:
    def _artifacts(self, tmp_path: Path) -> dict[str, Path]:
        policies = tmp_path / "policies"
        policies.mkdir()
        (policies / "p.yaml").write_text(
            "name: p\nversion: '1.0'\nrules:\n  - name: r\n    condition: 'x == 1'\n"
            "    action: deny\n",
            encoding="utf-8",
        )
        audit = tmp_path / "audit.jsonl"
        audit.write_text("", encoding="utf-8")
        slo = tmp_path / "slo.json"
        slo.write_text(json.dumps({"accuracy": 0.97}), encoding="utf-8")
        return {"policies": policies, "audit": audit, "slo": slo}

    def test_file_sources_carry_digest_of_bytes(self, tmp_path: Path) -> None:
        a = self._artifacts(tmp_path)
        report = EvidencePipeline(
            system_name="Acme",
            provider="Acme",
            policies_dir=a["policies"],
            audit_log_path=a["audit"],
            slo_data_path=a["slo"],
        ).run()

        by_type = {s.source_type: s for s in report.sources}
        assert by_type["policy"].sha256 == hashlib.sha256(
            (a["policies"] / "p.yaml").read_bytes()
        ).hexdigest()
        assert by_type["audit_log"].sha256 == hashlib.sha256(b"").hexdigest()
        assert by_type["slo_metrics"].sha256 == hashlib.sha256(a["slo"].read_bytes()).hexdigest()

    def test_manifest_contains_sha256_and_changes_with_content(self, tmp_path: Path) -> None:
        a = self._artifacts(tmp_path)

        def run() -> dict[str, object]:
            report = EvidencePipeline(
                system_name="Acme", provider="Acme", slo_data_path=a["slo"]
            ).run()
            out = tmp_path / "manifest.json"
            report.save_manifest(out)
            return json.loads(out.read_text(encoding="utf-8"))["sources"][0]

        first = run()
        a["slo"].write_text(json.dumps({"accuracy": 0.5}), encoding="utf-8")
        second = run()
        assert len(first["sha256"]) == 64
        assert first["sha256"] != second["sha256"]

    def test_compliance_report_digest(self, tmp_path: Path) -> None:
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
        reports = tmp_path / "reports"
        reports.mkdir()
        path = reports / "eu.json"
        path.write_text(report.model_dump_json(), encoding="utf-8")

        result = EvidencePipeline(
            system_name="Acme", provider="Acme", compliance_reports_dir=reports
        ).run()
        source = next(s for s in result.sources if s.source_type == "compliance_report")
        assert source.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()

    def test_audit_log_digest_covers_whole_file(self, tmp_path: Path) -> None:
        path = tmp_path / "audit.jsonl"
        path.write_bytes(b'{"not": "an entry"}\n\n  \n')
        result = EvidencePipeline(system_name="Acme", provider="Acme", audit_log_path=path).run()
        source = next(s for s in result.sources if s.source_type == "audit_log")
        assert source.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()


class TestPipelineRiskAndAccuracy:
    def test_wired_into_document_and_sources(self) -> None:
        report = EvidencePipeline(
            system_name="Acme",
            provider="Acme",
            risk_profile=_profile(),
            accuracy_declaration=_DECLARATION,
        ).run()

        types = {s.source_type: s for s in report.sources}
        assert len(types["risk_classification"].sha256) == 64
        assert len(types["accuracy_declaration"].sha256) == 64
        assert types["accuracy_declaration"].record_count == 1
        assert "risk_level" in report.document.metadata
        assert not any("risk classification" in w.lower() for w in report.warnings)
        assert not any("accuracy declaration" in w.lower() for w in report.warnings)

    def test_in_memory_digest_is_deterministic(self) -> None:
        def digest() -> str:
            report = EvidencePipeline(
                system_name="Acme", provider="Acme", accuracy_declaration=_DECLARATION
            ).run()
            return next(s for s in report.sources if s.source_type == "accuracy_declaration").sha256

        assert digest() == digest()

    def test_warnings_when_not_supplied(self) -> None:
        report = EvidencePipeline(system_name="Acme", provider="Acme").run()
        assert any("risk classification" in w.lower() for w in report.warnings)
        assert any("accuracy declaration" in w.lower() for w in report.warnings)
        assert "risk_level" not in report.document.metadata
