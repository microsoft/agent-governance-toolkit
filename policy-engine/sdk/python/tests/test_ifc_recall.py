# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Reusable host contract for recalling labeled artifacts across sessions."""

import asyncio
import json
import os
import shutil
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path

import pytest
from agent_control_specification import AgentControl, Decision, InterventionPoint

MANIFEST = Path(__file__).resolve().parents[3] / "examples/ifc_agent/manifest.yaml"
PUBLIC = b"Weekly weather summary"
PRIVATE = b"Confidential customer report"


@dataclass(frozen=True)
class Artifact:
    content: bytes
    digest: bytes
    labels: tuple[str, ...] | None


def evaluate(destination, content, labels):
    control = AgentControl.from_path(str(MANIFEST))
    snapshot = {
        "ifc": {"source_labels": list(labels)},
        "tool_call": {"name": destination, "args": {"body": content.decode("utf-8")}},
    }
    return asyncio.run(
        control.evaluate_intervention_point(InterventionPoint.PRE_TOOL_CALL, snapshot)
    ).verdict


def evidence_digest(key, content, labels):
    # Frame the metadata separately so label and content boundaries are unambiguous.
    metadata = json.dumps([key, labels], separators=(",", ":")).encode()
    return sha256(metadata + b"\x00" + content).digest()


class MemorySession:
    def __init__(self, store):
        self.store = store

    def save(self, key, content, labels):
        self.store[key] = Artifact(
            content, evidence_digest(key, content, labels), labels
        )

    def release(self, key, destination, policy, invoke):
        # Bind the check and the tool call to the same immutable read.
        artifact = self.store[key]
        if not artifact.labels:
            return "missing_labels"
        if evidence_digest(key, artifact.content, artifact.labels) != artifact.digest:
            return "digest_mismatch"
        verdict = policy(destination, artifact.content, artifact.labels)
        if verdict.decision == Decision.ALLOW:
            invoke(destination, artifact.content)
        return verdict.reason or verdict.decision.value


class MemoryHost:
    def __init__(self):
        self.store = {}

    def session(self):
        return MemorySession(self.store)

    def corrupt(self, key, **changes):
        self.store[key] = replace(self.store[key], **changes)


def require_opa():
    if not (
        os.getenv("ACS_OPA_PATH")
        or shutil.which("opa")
        or os.getenv("AGENT_CONTROL_REQUIRE_OPA") == "1"
    ):
        pytest.skip("IFC recall requires OPA")


class RecallContract:
    """Subclass and supply a fresh host fixture to exercise another implementation."""

    @pytest.mark.parametrize(
        "key, destination, expected",
        [
            ("private", "public_egress", "ifc_clearance_violation"),
            ("private", "trusted_archive", "allow"),
            ("public", "public_egress", "allow"),
        ],
    )
    def test_recall(self, host, key, destination, expected):
        require_opa()
        reports = {"private": (PRIVATE, "confidential"), "public": (PUBLIC, "public")}
        writer = host.session()
        for name, (body, label) in reports.items():
            verdict = evaluate("trusted_archive", body, (label,))
            assert verdict.decision == Decision.ALLOW
            assert tuple(verdict.result_labels) == (label,)
            writer.save(name, body, tuple(verdict.result_labels))
        del writer

        evaluations = []
        calls = []

        def policy(tool, content, labels):
            verdict = evaluate(tool, content, labels)
            evaluations.append((tool, content, tuple(labels), verdict.decision))
            return verdict

        def invoke(tool, content):
            assert evaluations and evaluations[-1][-1] == Decision.ALLOW
            calls.append((tool, content))

        outcome = host.session().release(key, destination, policy, invoke)
        body, label = reports[key]
        decision = Decision.ALLOW if expected == "allow" else Decision.DENY
        assert evaluations == [(destination, body, (label,), decision)]
        assert outcome == expected
        assert calls == ([(destination, body)] if expected == "allow" else [])

    @pytest.mark.parametrize(
        "content, label, changes, expected",
        [
            pytest.param(
                PRIVATE,
                "confidential",
                {"labels": ("public",)},
                "digest_mismatch",
                id="weaker-label",
            ),
            pytest.param(
                PUBLIC, "public", {"labels": None}, "missing_labels", id="missing"
            ),
            pytest.param(
                PUBLIC, "public", {"labels": ()}, "missing_labels", id="empty"
            ),
            pytest.param(
                PUBLIC,
                "public",
                {"content": PRIVATE},
                "digest_mismatch",
                id="replaced-public-report",
            ),
        ],
    )
    def test_invalid_evidence(self, host, content, label, changes, expected):
        host.session().save("report", content, (label,))
        host.corrupt("report", **changes)

        def forbidden(*args):
            pytest.fail("Invalid evidence reached policy evaluation or tool invocation")

        assert (
            host.session().release("report", "public_egress", forbidden, forbidden)
            == expected
        )


class TestMemoryHost(RecallContract):
    @pytest.fixture
    def host(self):
        return MemoryHost()
