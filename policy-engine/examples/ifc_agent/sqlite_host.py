# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Versioned host storage for the IFC example's default sensitivity lattice."""

import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from hashlib import sha256

from agent_control_specification import Decision

LEVELS = ("public", "internal", "confidential", "secret")


def restrictions(labels, categories):
    if not isinstance(labels, (list, tuple)) or not labels:
        raise ValueError("missing_labels")
    if any(
        not isinstance(label, str) or label not in LEVELS and label not in categories
        for label in labels
    ):
        raise ValueError("invalid_labels")
    level = max(
        (LEVELS.index(label) for label in labels if label in LEVELS), default=-1
    )
    return level, categories.intersection(labels)


def require_coverage(labels, sources, categories):
    level, tags = restrictions(labels, categories)
    minimum, required = restrictions(sources, categories)
    if level < minimum or not required <= tags:
        raise ValueError("sensitivity_downgrade")


def verified_labels(row, categories):
    _, content, digest, encoded = row
    if not isinstance(content, bytes) or sha256(content).digest() != digest:
        raise ValueError("digest_mismatch")
    if encoded is None:
        raise ValueError("missing_labels")
    try:
        labels = json.loads(encoded)
    except (ValueError, TypeError, RecursionError):
        raise ValueError("invalid_labels") from None
    restrictions(labels, categories)
    return tuple(labels)


@dataclass(frozen=True)
class Actor:
    """Identity supplied by trusted host authentication, never document metadata."""

    kind: str
    identity: str
    delegated_user: str | None = None

    def __post_init__(self):
        if self.kind not in ("human", "agent") or not self.identity.strip():
            raise ValueError("invalid_actor")
        if self.delegated_user is not None and (
            self.kind != "agent" or not self.delegated_user.strip()
        ):
            raise ValueError("invalid_delegation")


class SQLiteSession:
    def __init__(self, path, workspace, *, categories=(), actor=None):
        self.actor = actor
        self.categories = frozenset(categories)
        if self.categories.intersection(LEVELS):
            raise ValueError("ambiguous_category")
        self.path = path
        self.workspace = workspace
        with closing(sqlite3.connect(path)) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS artifacts (
                    workspace TEXT NOT NULL, artifact_id TEXT NOT NULL,
                    version INTEGER NOT NULL CHECK (version > 0),
                    content BLOB NOT NULL, digest BLOB, labels TEXT,
                    PRIMARY KEY (workspace, artifact_id, version)
                ) WITHOUT ROWID
            """)

            db.execute("""
                CREATE TABLE IF NOT EXISTS parents (
                    workspace TEXT NOT NULL, child TEXT NOT NULL, version INTEGER NOT NULL,
                    parent TEXT NOT NULL, parent_version INTEGER NOT NULL,
                    PRIMARY KEY (workspace, child, version, parent, parent_version),
                    FOREIGN KEY (workspace, child, version)
                        REFERENCES artifacts(workspace, artifact_id, version),
                    FOREIGN KEY (workspace, parent, parent_version)
                        REFERENCES artifacts(workspace, artifact_id, version)
                ) WITHOUT ROWID
            """)

            db.execute("""
                CREATE TABLE IF NOT EXISTS edits (
                    workspace TEXT NOT NULL, artifact_id TEXT NOT NULL,
                    previous_version INTEGER, version INTEGER NOT NULL,
                    recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    operation TEXT NOT NULL, actor_kind TEXT NOT NULL,
                    actor_id TEXT, delegated_user TEXT,
                    PRIMARY KEY (workspace, artifact_id, version),
                    FOREIGN KEY (workspace, artifact_id, version)
                        REFERENCES artifacts(workspace, artifact_id, version)
                ) WITHOUT ROWID
            """)

    def history(self, key):
        with closing(sqlite3.connect(self.path)) as db:
            db.row_factory = sqlite3.Row
            return [
                dict(row)
                for row in db.execute(
                    """SELECT previous_version, version, recorded_at, operation,
                          actor_kind, actor_id, delegated_user FROM edits
                   WHERE workspace = ? AND artifact_id = ? ORDER BY version""",
                    (self.workspace, key),
                )
            ]

    def _inputs(self, db, refs):
        """Verify the reachable graph once, including shared ancestors."""
        graph = {}
        evidence = {}
        inputs = {}
        pending = list(refs)
        while pending:
            ref = pending.pop()
            name, version = ref
            if not isinstance(name, str) or type(version) is not int or version <= 0:
                raise ValueError("invalid_reference")
            if ref in graph:
                continue
            row = db.execute(
                """SELECT version, content, digest, labels FROM artifacts
                   WHERE workspace = ? AND artifact_id = ? AND version = ?""",
                (self.workspace, *ref),
            ).fetchone()
            if row is None:
                raise ValueError("missing_parent")
            evidence[ref] = verified_labels(row, self.categories)
            if ref in refs:
                inputs[ref] = row[1]
            graph[ref] = db.execute(
                """SELECT parent, parent_version FROM parents
                   WHERE workspace = ? AND child = ? AND version = ? ORDER BY parent, parent_version""",
                (self.workspace, *ref),
            ).fetchall()
            pending.extend(graph[ref])
        try:
            TopologicalSorter(graph).prepare()
        except CycleError:
            raise ValueError("cycle") from None
        for child, parents in graph.items():
            for parent in parents:
                require_coverage(evidence[child], evidence[parent], self.categories)
        return graph, inputs, evidence

    def trace(self, key, version):
        """Return version references only, scoped to this workspace."""
        with closing(sqlite3.connect(self.path)) as db:
            graph, _, _ = self._inputs(db, [(key, version)])
        return graph

    def derive(self, key, parents, transform, policy, *, expected_version=0):
        """Run a local transformation on verified, version-pinned inputs."""
        refs = tuple((name, version) for name, version in parents)
        if not refs:
            raise ValueError("missing_parent")
        if (key, expected_version + 1) in refs:
            raise ValueError("cycle")
        with closing(sqlite3.connect(self.path)) as db:
            _, inputs, evidence = self._inputs(db, refs)
        sources = tuple(label for ref in refs for label in evidence[ref])
        content = transform(*(inputs[ref] for ref in refs))
        verdict = policy("trusted_archive", content, sources)
        if verdict.decision != Decision.ALLOW:
            raise ValueError(verdict.reason or verdict.decision.value)
        labels = getattr(verdict, "result_labels", None)
        require_coverage(labels, sources, self.categories)
        return self._append(key, content, labels, expected_version, set(refs), "derive")

    def _latest(self, db, key):
        return db.execute(
            """SELECT version, content, digest, labels FROM artifacts
               WHERE workspace = ? AND artifact_id = ?
               ORDER BY version DESC LIMIT 1""",
            (self.workspace, key),
        ).fetchone()

    def save(self, key, content, labels, *, expected_version=0):
        """Expect zero for creation or the current version for an append."""
        operation = "edit" if expected_version else "create"
        return self._append(key, content, labels, expected_version, (), operation)

    def import_external(self, key, content, *, expected_version, verify):
        """Admit only reviewed bytes, without attributing authorship to the reviewer."""
        if not isinstance(content, bytes):
            raise TypeError("content must be bytes")
        with closing(sqlite3.connect(self.path)) as db:
            previous = self._latest(db, key)
        if not previous or previous[0] != expected_version:
            raise ValueError("stale_version")
        labels = verified_labels(previous, self.categories)
        if verify(self.workspace, key, expected_version, content, labels) is not True:
            raise ValueError("unverified_edit")
        return self._append(key, content, labels, expected_version, (), "import")

    def _append(self, key, content, labels, expected_version, parents, operation):
        if not isinstance(content, bytes):
            raise TypeError("content must be bytes")
        if isinstance(labels, list):
            labels = tuple(labels)
        restrictions(labels, self.categories)
        with closing(sqlite3.connect(self.path)) as db, db:
            # Serialize the head check, sensitivity check and append across writers.
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("BEGIN IMMEDIATE")
            previous = self._latest(db, key)
            version = previous[0] if previous else 0
            if expected_version != version:
                raise ValueError("stale_version")
            if previous:
                require_coverage(
                    labels, verified_labels(previous, self.categories), self.categories
                )
            db.execute(
                """INSERT INTO artifacts
                   (workspace, artifact_id, version, content, digest, labels)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    self.workspace,
                    key,
                    version + 1,
                    content,
                    sha256(content).digest(),
                    json.dumps(labels),
                ),
            )
            db.executemany(
                "INSERT INTO parents VALUES (?, ?, ?, ?, ?)",
                [(self.workspace, key, version + 1, *ref) for ref in parents],
            )
            actor = self.actor if operation != "import" else None
            db.execute(
                """INSERT INTO edits
                   (workspace, artifact_id, previous_version, version, operation,
                    actor_kind, actor_id, delegated_user)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    self.workspace,
                    key,
                    version or None,
                    version + 1,
                    operation,
                    actor.kind if actor else "unknown",
                    actor.identity if actor else None,
                    actor.delegated_user if actor else None,
                ),
            )
            return version + 1

    def release(self, key, destination, policy, invoke):
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                """SELECT version FROM artifacts WHERE workspace = ? AND artifact_id = ?
                   ORDER BY version DESC LIMIT 1""",
                (self.workspace, key),
            ).fetchone()
            if row is None:
                return "missing_artifact"
            ref = (key, row[0])
            try:
                _, inputs, evidence = self._inputs(db, [ref])
            except ValueError as error:
                return str(error)
            labels = evidence[ref]
        # A concurrent append cannot change this snapshot during evaluation.
        content = inputs[ref]
        verdict = policy(destination, content, labels)
        if verdict.decision == Decision.ALLOW:
            invoke(destination, content)
        return verdict.reason or verdict.decision.value
