# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Reusable host contract for recalling labeled artifacts across sessions."""

import asyncio
import os
import shutil
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass, replace
from functools import partial
from hashlib import sha256
from pathlib import Path
from threading import Barrier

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


def evaluate(destination, content, labels, *, manifest=MANIFEST):
    control = AgentControl.from_path(str(manifest))
    snapshot = {
        "ifc": {"source_labels": list(labels)},
        "tool_call": {"name": destination, "args": {"body": content.decode("utf-8")}},
    }
    return asyncio.run(
        control.evaluate_intervention_point(InterventionPoint.PRE_TOOL_CALL, snapshot)
    ).verdict


class MemorySession:
    def __init__(self, store):
        self.store = store

    def save(self, key, content, labels):
        self.store[key] = Artifact(content, sha256(content).digest(), labels)

    def release(self, key, destination, policy, invoke):
        # Bind the check and the tool call to the same immutable read.
        artifact = self.store[key]
        if not artifact.labels:
            return "missing_labels"
        if sha256(artifact.content).digest() != artifact.digest:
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
        "changes, expected",
        [
            pytest.param({"labels": None}, "missing_labels", id="missing"),
            pytest.param({"labels": ()}, "missing_labels", id="empty"),
            pytest.param(
                {"content": PRIVATE}, "digest_mismatch", id="replaced-public-report"
            ),
        ],
    )
    def test_invalid_evidence(self, host, changes, expected):
        host.session().save("report", PUBLIC, ("public",))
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


class SQLiteHost:
    def __init__(self, path, session_type):
        self.path = path
        self.session_type = session_type

    def session(self, workspace="team", *, categories=(), actor=None):
        return self.session_type(
            self.path, workspace, categories=categories, actor=actor
        )

    def corrupt(self, key, **changes):
        # Inject storage faults outside the append-only host API.
        if "content" in changes:
            statement = "UPDATE artifacts SET content = ?"
            value = changes["content"]
        else:
            statement = "UPDATE artifacts SET labels = ?"
            value = None if changes["labels"] is None else "[]"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                statement
                + " WHERE workspace = 'team' AND artifact_id = ? AND version = 1",
                (value, key),
            )


class TestSQLiteHost(RecallContract):
    @pytest.fixture
    def host(self, tmp_path, monkeypatch):
        monkeypatch.syspath_prepend(str(MANIFEST.parent))
        from sqlite_host import SQLiteSession

        return SQLiteHost(tmp_path / "reports.db", SQLiteSession)

    def test_workspace_isolation(self, host):
        host.session().save("report", PRIVATE, ("confidential",))
        other = host.session("other")
        assert (
            other.release("report", "public_egress", pytest.fail, pytest.fail)
            == "missing_artifact"
        )
        assert other.save("report", PUBLIC, ("public",)) == 1
        assert (
            host.session().save("report", PRIVATE, ("secret",), expected_version=1) == 2
        )
        assert other.save("report", PUBLIC, ("public",), expected_version=1) == 2

    def test_concurrent_writers(self, host):
        host.session().save("report", PUBLIC, ("public",))
        ready = Barrier(2, timeout=10)

        def append(body):
            session = host.session()
            ready.wait()
            try:
                return session.save(
                    "report", body, ("confidential",), expected_version=1
                )
            except ValueError as error:
                return str(error)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(append, [b"first", b"second"]))
        assert set(results) == {2, "stale_version"}
        with pytest.raises(ValueError, match="sensitivity_downgrade"):
            host.session().save("report", PUBLIC, ("internal",), expected_version=2)
        with closing(sqlite3.connect(host.path)) as db:
            assert db.execute(
                "SELECT version, content FROM artifacts ORDER BY version"
            ).fetchall() == [(1, PUBLIC), (2, [b"first", b"second"][results.index(2)])]

    def test_missing_digest(self, host):
        host.session().save("report", PUBLIC, ("public",))
        with closing(sqlite3.connect(host.path)) as db, db:
            db.execute("UPDATE artifacts SET digest = NULL")
        assert (
            host.session().release("report", "public_egress", pytest.fail, pytest.fail)
            == "digest_mismatch"
        )

    def test_rewrite_during_evaluation(self, host):
        require_opa()
        host.session().save("report", PUBLIC, ("public",))
        calls = []

        def policy(tool, content, labels):
            assert (content, labels) == (PUBLIC, ("public",))
            host.session().save(
                "report", PRIVATE, ("confidential",), expected_version=1
            )
            return evaluate(tool, content, labels)

        def invoke(tool, content):
            calls.append((tool, content))

        assert (
            host.session().release("report", "public_egress", policy, invoke) == "allow"
        )
        assert calls == [("public_egress", PUBLIC)]
        assert (
            host.session().release("report", "public_egress", evaluate, invoke)
            == "ifc_clearance_violation"
        )
        assert calls == [("public_egress", PUBLIC)]

    @pytest.mark.parametrize("encoded", ['["unknown"]', '["public", 1]', "malformed"])
    def test_invalid_labels(self, host, encoded):
        with pytest.raises(ValueError, match="invalid_labels"):
            host.session().save("report", PUBLIC, ("unknown",))
        host.session().save("report", PUBLIC, ("public",))
        with closing(sqlite3.connect(host.path)) as db, db:
            db.execute("UPDATE artifacts SET labels = ?", (encoded,))
        assert (
            host.session().release("report", "public_egress", pytest.fail, pytest.fail)
            == "invalid_labels"
        )
        with pytest.raises(ValueError, match="invalid_labels"):
            host.session().save("report", PUBLIC, ("public",), expected_version=1)

    def test_summary_handoff(self, host):
        require_opa()
        writer = host.session()
        writer.save("report", PRIVATE, ("confidential",))
        writer.save("template", b"Summary: ", ("public",))
        refs = [("report", 1), ("template", 1)]

        def summarize(report, template):
            assert report == PRIVATE
            return template + report.split()[-1]

        assert writer.derive("summary", refs, summarize, evaluate) == 1
        writer.save("restricted", PRIVATE, ("secret",))
        with pytest.raises(ValueError, match="ifc_clearance_violation"):
            writer.derive(
                "summary", [("restricted", 1)], bytes, evaluate, expected_version=1
            )
        with pytest.raises(ValueError, match="missing_parent"):
            writer.trace("summary", 2)
        writer.save("report", b"Updated", ("secret",), expected_version=1)
        del writer

        exporter = host.session()
        assert exporter.trace("summary", 1) == {
            ("summary", 1): refs,
            ("report", 1): [],
            ("template", 1): [],
        }

        def check(tool, content, labels):
            assert (content, labels) == (b"Summary: report", ("confidential",))
            return evaluate(tool, content, labels)

        assert (
            exporter.release("summary", "public_egress", check, pytest.fail)
            == "ifc_clearance_violation"
        )
        host.corrupt("report", labels=None)
        assert (
            host.session().release(
                "summary", "trusted_archive", pytest.fail, pytest.fail
            )
            == "missing_labels"
        )

    def test_invalid_lineage(self, host):
        session = host.session()
        host.session("other").save("report", PRIVATE, ("confidential",))
        for refs in ([], [("report", 1)]):
            with pytest.raises(ValueError, match="missing_parent"):
                session.derive("summary", refs, pytest.fail, pytest.fail)
        with pytest.raises(ValueError, match="invalid_reference"):
            session.derive("summary", [("report", True)], pytest.fail, pytest.fail)
        with pytest.raises(ValueError, match="cycle"):
            session.derive("summary", [("summary", 1)], pytest.fail, pytest.fail)
        session.save("a", PUBLIC, ("public",))
        session.save("b", PUBLIC, ("public",))
        with closing(sqlite3.connect(host.path)) as db, db:
            db.executemany(
                "INSERT INTO parents VALUES ('team', ?, 1, ?, 1)",
                [("a", "b"), ("b", "a")],
            )
        with pytest.raises(ValueError, match="cycle"):
            session.trace("a", 1)
        assert (
            session.release("b", "public_egress", pytest.fail, pytest.fail) == "cycle"
        )

    @pytest.mark.parametrize(
        "result,reason",
        [
            (None, "missing_labels"),
            ([], "missing_labels"),
            (["unknown"], "invalid_labels"),
            (["public"], "sensitivity_downgrade"),
            (["pii"], "sensitivity_downgrade"),
        ],
    )
    def test_invalid_join(self, host, result, reason):
        from types import SimpleNamespace

        session = host.session(categories=("pii", "pci"))
        session.save("first", PRIVATE, ("pii",))
        session.save("second", PRIVATE, ("pci",))

        def policy(*args):
            return SimpleNamespace(decision=Decision.ALLOW, result_labels=result)

        with pytest.raises(ValueError, match=reason):
            session.derive(
                "summary", [("first", 1), ("second", 1)], bytes.__add__, policy
            )
        assert (
            session.release("summary", "public_egress", pytest.fail, pytest.fail)
            == "missing_artifact"
        )

    def test_category_join(self, host, tmp_path):
        require_opa()
        # A compartment policy returns each independent label via the native SDK.
        example = tmp_path / "examples/ifc_agent"
        example.mkdir(parents=True)
        shutil.copy(MANIFEST, example)
        library = tmp_path / "policy/lib"
        library.mkdir(parents=True)
        shutil.copy(MANIFEST.parents[2] / "policy/lib/ifc.rego", library)
        (example / "policy").mkdir()
        (example / "policy/categories.rego").write_text("""
package agent_control_specification.ifc_agent
import rego.v1
default pre_tool_call_verdict := {"decision": "deny", "reason": "restricted"}
pre_tool_call_verdict := {"decision": "allow", "result_labels": sort(labels)} if {
    input.tool.clearance == "confidential"
    labels := {label | some label in input.snapshot.ifc.source_labels}
    count(labels) > 0
    every label in labels { label in {"pii", "pci"} }
}
verdict := pre_tool_call_verdict
""")
        policy = partial(evaluate, manifest=example / "manifest.yaml")
        categories = ("pii", "pci")
        session = host.session(categories=categories)
        session.save("person", PRIVATE, ("pii",))
        session.save("card", PRIVATE, ("pci",))
        session.derive("summary", [("person", 1), ("card", 1)], bytes.__add__, policy)

        def check(tool, content, labels):
            assert labels == ("pci", "pii")
            return policy(tool, content, labels)

        reader = host.session(categories=categories)
        assert (
            reader.release("summary", "public_egress", check, pytest.fail)
            == "restricted"
        )
        with pytest.raises(ValueError, match="sensitivity_downgrade"):
            reader.save("summary", PRIVATE, ("pci",), expected_version=1)

    def test_edit_handoff(self, host):
        from sqlite_host import Actor

        require_opa()
        writer = host.session(actor=Actor("agent", "drafter", "alice"))
        writer.save("report", PRIVATE, ("confidential",))
        editor = host.session(actor=Actor("human", "bob"))
        revised = b"Revised details"
        editor.save("report", revised, ("confidential",), expected_version=1)
        reader = host.session(actor=Actor("agent", "exporter"))
        assert (
            reader.release("report", "public_egress", evaluate, pytest.fail)
            == "ifc_clearance_violation"
        )
        sent = []
        assert (
            reader.release(
                "report", "trusted_archive", evaluate, lambda _, data: sent.append(data)
            )
            == "allow"
        )
        assert sent == [revised]
        events = reader.history("report")
        assert len(events) == 2
        assert all(event.pop("recorded_at") for event in events)
        assert events == [
            {
                "previous_version": None,
                "version": 1,
                "operation": "create",
                "actor_kind": "agent",
                "actor_id": "drafter",
                "delegated_user": "alice",
            },
            {
                "previous_version": 1,
                "version": 2,
                "operation": "edit",
                "actor_kind": "human",
                "actor_id": "bob",
                "delegated_user": None,
            },
        ]
        assert host.session("other").history("report") == []

    def test_external_edit(self, host):
        from sqlite_host import Actor

        require_opa()
        session = host.session(actor=Actor("human", "reviewer"))
        session.save("report", PRIVATE, ("confidential",))
        changed = b"Outside revision"
        with pytest.raises(ValueError, match="unverified_edit"):
            session.import_external(
                "report", changed, expected_version=1, verify=lambda *args: False
            )
        assert len(session.history("report")) == 1

        def verify(workspace, key, version, data, labels):
            return (workspace, key, version, data, labels) == (
                "team",
                "report",
                1,
                changed,
                ("confidential",),
            )

        assert (
            session.import_external(
                "report", changed, expected_version=1, verify=verify
            )
            == 2
        )
        event = session.history("report")[-1]
        assert (
            event["operation"],
            event["actor_kind"],
            event["actor_id"],
            event["delegated_user"],
        ) == ("import", "unknown", None, None)
        assert (
            host.session().release("report", "public_egress", evaluate, pytest.fail)
            == "ifc_clearance_violation"
        )

    def test_tampering_does_not_attribute_edit(self, host):
        from sqlite_host import Actor

        host.session().save("report", PUBLIC, ("public",))
        host.corrupt("report", content=PRIVATE)
        reader = host.session(actor=Actor("human", "reader"))
        assert (
            reader.release("report", "public_egress", pytest.fail, pytest.fail)
            == "digest_mismatch"
        )
        with pytest.raises(ValueError, match="digest_mismatch"):
            reader.import_external(
                "report", PRIVATE, expected_version=1, verify=pytest.fail
            )
        assert [event["actor_kind"] for event in reader.history("report")] == [
            "unknown"
        ]

    def test_event_rollback_and_retry(self, host):
        session = host.session()
        session.save("report", PRIVATE, ("confidential",))
        with closing(sqlite3.connect(host.path)) as db:
            db.execute("""CREATE TRIGGER fail_event BEFORE INSERT ON edits
                          BEGIN SELECT RAISE(ABORT, 'event failed'); END""")
            with pytest.raises(sqlite3.IntegrityError, match="event failed"):
                session.save("report", PRIVATE, ("secret",), expected_version=1)
            assert db.execute("SELECT count(*) FROM artifacts").fetchone() == (1,)
            assert len(session.history("report")) == 1
            db.execute("DROP TRIGGER fail_event")
        assert session.save("report", PRIVATE, ("secret",), expected_version=1) == 2
        with pytest.raises(ValueError, match="stale_version"):
            session.save("report", PRIVATE, ("secret",), expected_version=1)
        events = host.session().history("report")
        assert [event["version"] for event in events] == [1, 2]
        assert all(event["actor_kind"] == "unknown" for event in events)
        assert PRIVATE.decode() not in str(events)
