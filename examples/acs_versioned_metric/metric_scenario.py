"""Shared ACS host, synthetic SQLite tool and separate read-only observer."""

import hashlib
import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple

TOOL = "get_sales_total"
APPROVED_TOTAL = 100
RETURN_AMOUNT = 25
LEGACY_VIEW = "CREATE VIEW sales_total AS SELECT SUM(amount) AS total FROM entries"
APPROVED_VIEW = LEGACY_VIEW + " WHERE kind = 'sale'"


class Case(NamedTuple):
    name: str
    agent_id: str
    view: str
    observer_available: bool


CASES = (
    Case("denied", "guest", APPROVED_VIEW, True),
    Case("observer-unavailable", "analyst", APPROVED_VIEW, False),
    Case("stale-definition", "analyst", LEGACY_VIEW, True),
    Case("approved-definition", "analyst", APPROVED_VIEW, True),
    Case("observer-outage-after-verification", "analyst", APPROVED_VIEW, False),
)


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def utcnow():
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def seed(database):
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE entries (amount INTEGER NOT NULL, kind TEXT NOT NULL)")
        db.executemany(
            "INSERT INTO entries VALUES (?, ?)", [(APPROVED_TOTAL, "sale"), (RETURN_AMOUNT, "return")],
        )


def install(database, view):
    # Only the two fixture definitions above enter this installer.
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN")
        db.execute("DROP VIEW IF EXISTS sales_total")
        db.execute(view)


def read_only(database):
    return sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)


def get_sales_total(database):
    with closing(read_only(database)) as db:
        total, = db.execute("SELECT total FROM sales_total").fetchone()
        return total


def read_installed_definition(database):
    try:
        db = read_only(database)
    except sqlite3.OperationalError as error:
        if error.sqlite_errorcode != sqlite3.SQLITE_CANTOPEN:
            raise
        return {"status": "unavailable", "reason": "source_open_failed", "captured_at": utcnow()}
    with closing(db):
        db.execute("BEGIN")
        definition, = db.execute(
            "SELECT sql FROM sqlite_schema WHERE name = 'sales_total' AND type = 'view'"
        ).fetchone()
        total, = db.execute("SELECT total FROM sales_total").fetchone()
        return {
            "status": "observed",
            "definition_sha256": sha256(definition),
            "total": total,
            "captured_at": utcnow(),
        }


def observe(database):
    # Only the fixture path crosses the process boundary. The result is a fresh read.
    output = subprocess.check_output(
        [sys.executable, str(Path(__file__).resolve()), str(database)], text=True, timeout=10,
    )
    return json.loads(output)


if __name__ == "__main__":
    print(json.dumps(read_installed_definition(Path(sys.argv[1]))))
