# Copyright (c) Microsoft Corporation. Licensed under the MIT License.
"""Private, single-controller state for the optional Docker deployment."""

# cspell:ignore RDONLY RDWR geteuid executescript

import json
import os
import sqlite3
import stat
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path


def write_private_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex)
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        if os.name == "posix":
            descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
    finally:
        temporary.unlink(missing_ok=True)


def private_open(path, flags):
    descriptor = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or (
        os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077)
    ):
        os.close(descriptor)
        raise PermissionError("private file must be owner-only and owned by this user")
    return descriptor


def read_private_json(path):
    with os.fdopen(private_open(path, os.O_RDONLY), encoding="utf-8") as stream:
        return json.load(stream)


class ControllerState:
    def __init__(self, path, binding, max_calls=10000):
        import fcntl

        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.path.parent.is_symlink():
            raise PermissionError("state directory must not be a symbolic link")
        self._lock = threading.RLock()
        self.failed = False
        self.max_calls = max_calls
        self._owner = private_open(str(self.path) + ".lock", os.O_RDWR | os.O_CREAT)
        try:
            fcntl.flock(self._owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.close(private_open(self.path, os.O_RDWR | os.O_CREAT))
            with self.database() as db:
                db.executescript(
                    "CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
                    "CREATE TABLE IF NOT EXISTS calls (id TEXT PRIMARY KEY);"
                    "CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, payload TEXT NOT NULL);"
                )
            previous = self.get("binding")
            if previous is not None and previous != binding:
                raise ValueError(
                    "controller state belongs to a different identity/session"
                )
            self.set("binding", binding)
        except BaseException:
            os.close(self._owner)
            self._owner = None
            raise

    @contextmanager
    def database(self):
        with self._lock:
            db = sqlite3.connect(self.path, timeout=5)
            try:
                db.execute("PRAGMA synchronous=FULL")
                with db:
                    yield db
            finally:
                db.close()

    def get(self, key, default=None):
        with self.database() as db:
            row = db.execute(
                "SELECT value FROM metadata WHERE key=?", (key,)
            ).fetchone()
        return json.loads(row[0]) if row else default

    def set(self, key, value):
        with self.database() as db:
            db.execute(
                "INSERT OR REPLACE INTO metadata VALUES (?,?)", (key, json.dumps(value))
            )

    def claim(self, call_id):
        if self.failed:
            raise RuntimeError("controller storage is unavailable")
        with self.database() as db:
            if db.execute("SELECT 1 FROM calls WHERE id=?", (call_id,)).fetchone():
                return False
            if db.execute("SELECT COUNT(*) FROM calls").fetchone()[0] >= self.max_calls:
                raise RuntimeError("session call capacity reached")
            db.execute("INSERT INTO calls VALUES (?)", (call_id,))
        return True

    def write(self, entry):
        try:
            with self.database() as db:
                db.execute(
                    "INSERT INTO audit(payload) VALUES (?)", (entry.model_dump_json(),)
                )
        except BaseException:
            self.failed = True
            raise

    def audit_log(self):
        from agentmesh.governance.audit import AuditEntry, AuditLog

        audit = AuditLog(sink=self)
        with self.database() as db:
            rows = db.execute("SELECT payload FROM audit ORDER BY seq").fetchall()
        previous = ""
        for (payload,) in rows:
            entry = AuditEntry.model_validate_json(payload)
            original = json.loads(payload)
            for field in ("sandbox_id", "environment", "compute_driver"):
                setattr(entry, field, original.get(field))
            if not entry.verify_hash() or entry.previous_hash != previous:
                raise RuntimeError("stored AGT audit chain is invalid")
            # Restore SDK entries unchanged, including their original IDs and timestamps.
            audit._chain.add_entry(entry)
            audit._by_agent.setdefault(entry.agent_did, []).append(entry.entry_id)
            audit._by_type.setdefault(entry.event_type, []).append(entry.entry_id)
            previous = entry.entry_hash
        return audit

    def check(self):
        if self.failed:
            raise RuntimeError("controller audit persistence failed")
        with self.database() as db:
            if db.execute("SELECT COUNT(*) FROM calls").fetchone()[0] >= self.max_calls:
                raise RuntimeError("session call capacity reached")

    def close(self):
        if self._owner is not None:
            os.close(self._owner)
            self._owner = None
