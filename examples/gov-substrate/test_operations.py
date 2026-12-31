# Copyright (c) Microsoft Corporation. Licensed under the MIT License.
"""Regression tests for the single-host Linux deployment's failure paths."""

import asyncio
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

if os.name != "posix":
    raise unittest.SkipTest("run deployment regressions in the Linux controller image")

import httpx
from agentmesh.identity.agent_id import AgentIdentity
from bridge import Prepared, TrustedBridge
from fastapi import FastAPI, Request
from state import ControllerState, read_private_json, write_private_json
from transport import RequestLimits, RoleSocket


class Client:
    def __init__(self, identity):
        self.identity = identity
        self.workers = {}
        self.confirmed = {}
        self.executions = 0
        self.offline = False
        self.lock = threading.Lock()

    def request(self, method, path, body=None, session=None):
        if self.offline:
            raise httpx.ConnectError("synthetic outage")
        if path.startswith("/integration/health"):
            return {
                "ready": True,
                "agent_did": str(self.identity.did),
                "session_id": "operations",
                "workers": dict(self.workers),
                "stopped_workers": dict(self.confirmed),
            }
        if path == "/authorizations":
            return {
                "decision": "allow",
                "execution_token": "synthetic-grant",
                "event_id": 1,
            }
        with self.lock:
            self.executions += 1
        return {"decision": "allow", "outcome": "succeeded", "event_id": 2}


class Operations(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)
        self.identity = AgentIdentity.create("operations", "operator@example.test")
        self.client = Client(self.identity)

    def store(self, **kwargs):
        state = ControllerState(
            self.path / "state.db", [str(self.identity.did), "operations"], **kwargs
        )
        self.addCleanup(state.close)
        return state

    def bridge(self, state=None, **kwargs):
        return TrustedBridge(
            self.identity,
            "operations",
            self.client,
            self.client,
            "synthetic-session",
            "agent",
            state=state,
            **kwargs,
        )

    def test_acknowledged_audit_and_call_ids_survive_recreation(self):
        state = self.store()
        bridge = self.bridge(state)
        result = asyncio.run(bridge.run("send_email", {}, "once"))
        self.assertEqual(result["outcome"], "succeeded")
        exported = bridge.export_audit()
        state.close()
        restored = self.bridge(self.store())
        restored_export = restored.export_audit()
        for key in ("entries", "merkle_root", "chain_root", "entry_count"):
            self.assertEqual(restored_export[key], exported[key])
        repeated = asyncio.run(restored.run("send_email", {}, "once"))
        self.assertEqual(repeated["reason"], "call_replayed")
        self.assertEqual(self.client.executions, 1)
        self.assertTrue(restored.audit.verify_integrity()[0])
        self.assertEqual(
            restored.export_audit()["entries"][1]["previous_hash"],
            exported["entries"][0]["entry_hash"],
        )

    def test_second_controller_cannot_open_the_same_state(self):
        state = self.store()
        with self.assertRaises(BlockingIOError):
            self.store()
        state.close()
        self.store().check()

    def test_different_binding_is_rejected(self):
        self.store().close()
        with self.assertRaises(ValueError):
            ControllerState(self.path / "state.db", ["different", "session"])

    def test_corrupt_stored_audit_fails_closed(self):
        state = self.store()
        asyncio.run(self.bridge(state).run("blocked_email", {}, "denied"))
        with state.database() as db:
            entry = json.loads(db.execute("SELECT payload FROM audit").fetchone()[0])
            entry["action"] = "modified"
            db.execute("UPDATE audit SET payload=?", (json.dumps(entry),))
        state.close()
        with self.assertRaisesRegex(RuntimeError, "invalid"):
            self.bridge(self.store())

    def test_audit_write_failure_is_not_acknowledged_or_executed_again(self):
        state = self.store()
        bridge = self.bridge(state)
        with state.database() as db:
            db.execute(
                "CREATE TRIGGER fail_write BEFORE INSERT ON audit BEGIN "
                "SELECT RAISE(FAIL, 'synthetic disk failure'); END"
            )
        with self.assertRaises(sqlite3.Error):
            asyncio.run(bridge.run("send_email", {}, "uncertain"))
        self.assertTrue(state.failed)
        self.assertFalse(bridge.readiness()["ready"])
        with self.assertRaisesRegex(RuntimeError, "persistence failed"):
            bridge.export_audit()
        self.assertEqual(self.client.executions, 1)
        with state.database() as db:
            db.execute("DROP TRIGGER fail_write")
        state.close()
        repeated = asyncio.run(
            self.bridge(self.store()).run("send_email", {}, "uncertain")
        )
        self.assertEqual(repeated["reason"], "call_replayed")
        self.assertEqual(self.client.executions, 1)

    def test_unavailable_storage_prevents_execution(self):
        state = self.store()
        state.failed = True
        with self.assertRaises(RuntimeError):
            asyncio.run(self.bridge(state).run("send_email", {}, "blocked"))
        self.assertEqual(self.client.executions, 0)

    def test_session_capacity_does_not_forget_old_call_ids(self):
        state = self.store(max_calls=1)
        self.assertTrue(state.claim("first"))
        with self.assertRaises(RuntimeError):
            state.claim("second")
        self.assertFalse(state.claim("first"))

    def test_worker_bindings_survive_and_require_matching_recovery_evidence(self):
        state = self.store()
        state.set("workers", {"generation": "immutable-id"})
        bridge = self.bridge(state)
        with self.assertRaises(RuntimeError):
            bridge.recover()
        self.client.workers = {"generation": "immutable-id"}
        bridge.recover()
        state.close()
        restored = self.bridge(self.store())
        self.assertEqual(restored.workers, self.client.workers)
        self.client.workers = {}
        self.client.confirmed = {"generation": "wrong-id"}
        with self.assertRaises(RuntimeError):
            restored.recover()
        self.client.confirmed = {"generation": "immutable-id"}
        restored.recover()
        self.assertEqual(restored.workers, {})
        self.assertEqual(
            restored.export_audit()["entries"][-1]["event_type"], "recovery"
        )

    def test_health_tracks_backend_availability_and_recovers(self):
        bridge = self.bridge(self.store())
        self.assertTrue(bridge.readiness()["ready"])
        self.client.offline = True
        self.assertFalse(bridge.readiness()["ready"])
        self.client.offline = False
        self.assertTrue(bridge.readiness()["ready"])

    def test_shutdown_latch_survives_controller_restart(self):
        state = self.store()
        state.set("stopped", True)
        bridge = self.bridge(state)
        self.assertFalse(bridge.readiness()["ready"])
        result = asyncio.run(bridge.run("send_email", {}, "after-stop"))
        self.assertEqual(result["reason"], "controller_stopped")
        self.assertEqual(self.client.executions, 0)

    def test_storage_failure_does_not_skip_emergency_stop(self):
        state = self.store()
        bridge = self.bridge(state)
        bridge.workers = {"generation": "immutable-id"}
        calls = []

        def stop(method, path, body=None, session=None):
            calls.append(path)
            return {
                "agent_did": str(self.identity.did),
                "session_id": "operations",
                "shutdown_confirmed": True,
                "workers": [
                    {
                        "generation_id": "generation",
                        "runtime_id": "immutable-id",
                        "confirmed": True,
                    }
                ],
            }

        def failed_write(key, value):
            raise sqlite3.OperationalError("synthetic disk failure")

        self.client.request = stop
        state.set = failed_write
        with self.assertRaisesRegex(sqlite3.OperationalError, "disk failure"):
            bridge.shutdown()
        self.assertEqual(calls, ["/stop"])
        self.assertTrue(bridge.stopped)
        self.assertTrue(bridge.last_shutdown["shutdown_confirmed"])

    def test_concurrent_duplicate_calls_execute_at_most_once(self):
        bridge = self.bridge(self.store())

        async def run():
            return await asyncio.gather(
                *(bridge.run("send_email", {}, "same-id") for _ in range(20))
            )

        results = asyncio.run(run())
        self.assertEqual(sum(item.get("outcome") == "succeeded" for item in results), 1)
        self.assertEqual(self.client.executions, 1)
        self.assertTrue(bridge.audit.verify_integrity()[0])

    def test_bridge_capacity_is_bounded_and_released(self):
        bridge = self.bridge(max_inflight=1)
        entered, release = threading.Event(), threading.Event()
        original = self.client.request

        def request(method, path, body=None, session=None):
            if path == "/executions":
                entered.set()
                if not release.wait(5):
                    raise AssertionError("execution was not released")
            return original(method, path, body, session)

        self.client.request = request

        async def run():
            first = asyncio.create_task(bridge.run("send_email", {}, "one"))
            try:
                self.assertTrue(await asyncio.to_thread(entered.wait, 3))
                busy = await bridge.run("send_email", {}, "two")
                self.assertEqual(busy["reason"], "capacity_reached")
            finally:
                release.set()
            await first
            self.assertEqual(
                (await bridge.run("send_email", {}, "three"))["outcome"], "succeeded"
            )

        asyncio.run(run())

    def test_prepared_handles_are_bounded_and_expire_closed(self):
        bridge = self.bridge()
        bridge.prepared = {
            str(i): Prepared(
                "send_email", {}, {}, "synthetic", str(i), {"agt": {}}, time.monotonic()
            )
            for i in range(64)
        }
        result = asyncio.run(bridge.run("send_email", {}, "new", prepare_only=True))
        self.assertEqual(result["reason"], "capacity_reached")
        bridge.prepared["0"].created_at -= 301
        self.assertEqual(
            asyncio.run(bridge.dispatch("0", {}))["reason"], "prepared_expired"
        )
        self.assertEqual(self.client.executions, 0)

    def test_private_json_is_owner_only_and_atomically_replaces(self):
        path = self.path / "config.json"
        mask = os.umask(0o022)
        try:
            write_private_json(path, {"synthetic": "first"})
            write_private_json(path, {"synthetic": "second"})
        finally:
            os.umask(mask)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(read_private_json(path), {"synthetic": "second"})
        path.chmod(0o644)
        with self.assertRaises(PermissionError):
            read_private_json(path)

    def test_pending_approvals_and_prepared_handles_are_not_restored(self):
        state = self.store()
        bridge = self.bridge(state)
        prepared = asyncio.run(
            bridge.run("send_email", {}, "prepared", prepare_only=True)
        )
        self.assertIn(prepared["handle"], bridge.prepared)
        bridge.pending["waiting"] = {"identity": "synthetic-pending-action"}
        state.close()
        restored = self.bridge(self.store())
        self.assertEqual(restored.pending, {})
        self.assertEqual(restored.prepared, {})
        repeated = asyncio.run(restored.run("send_email", {}, "prepared"))
        self.assertEqual(repeated["reason"], "call_replayed")
        self.assertEqual(self.client.executions, 0)

    def test_failed_authorization_releases_preparation_reservation(self):
        bridge = self.bridge()
        self.client.offline = True
        result = asyncio.run(bridge.run("send_email", {}, "failed", prepare_only=True))
        self.assertEqual(result["outcome"], "unconfirmed")
        self.assertEqual(bridge._preparing, 0)
        self.assertEqual(bridge.prepared, {})
        self.client.offline = False
        self.assertEqual(
            asyncio.run(bridge.run("send_email", {}, "retry-new", prepare_only=True))[
                "outcome"
            ],
            "prepared",
        )

    def test_preparation_reserves_capacity_before_authorization(self):
        bridge = self.bridge()
        bridge.prepared = {
            str(i): Prepared(
                "send_email", {}, {}, "synthetic", str(i), {"agt": {}}, time.monotonic()
            )
            for i in range(63)
        }
        entered, release = threading.Event(), threading.Event()
        original = self.client.request

        def request(method, path, body=None, session=None):
            if path == "/authorizations":
                entered.set()
                if not release.wait(5):
                    raise AssertionError("authorization was not released")
            return original(method, path, body, session)

        self.client.request = request

        async def run():
            first = asyncio.create_task(
                bridge.run("send_email", {}, "one", prepare_only=True)
            )
            try:
                self.assertTrue(await asyncio.to_thread(entered.wait, 3))
                busy = await bridge.run("send_email", {}, "two", prepare_only=True)
                self.assertEqual(busy["reason"], "capacity_reached")
            finally:
                release.set()
            self.assertEqual((await first)["outcome"], "prepared")

        asyncio.run(run())
        self.assertEqual(len(bridge.prepared), 64)
        self.assertEqual(bridge._preparing, 0)

    def test_private_reader_rejects_symlinks(self):
        write_private_json(self.path / "target", {})
        (self.path / "link").symlink_to(self.path / "target")
        with self.assertRaises(OSError):
            read_private_json(self.path / "link")

    def test_socket_can_rebind_after_close(self):
        path = str(self.path / "role.sock")
        RoleSocket(path, os.getuid(), 0o600).close()
        RoleSocket(path, os.getuid(), 0o600).close()

    def test_socket_does_not_replace_a_live_listener(self):
        path = str(self.path / "role.sock")
        listener = RoleSocket(path, os.getuid(), 0o600)
        try:
            with self.assertRaises(OSError):
                RoleSocket(path, os.getuid(), 0o600)
            self.assertTrue(Path(path).is_socket())
        finally:
            listener.close()

    def test_socket_does_not_replace_a_regular_file_or_symlink(self):
        path = self.path / "role.sock"
        path.write_text("preserve", encoding="utf-8")
        with self.assertRaises(PermissionError):
            RoleSocket(str(path), os.getuid(), 0o600)
        self.assertEqual(path.read_text(), "preserve")
        path.unlink()
        path.symlink_to(self.path / "missing")
        with self.assertRaises(PermissionError):
            RoleSocket(str(path), os.getuid(), 0o600)


class Admission(unittest.IsolatedAsyncioTestCase):
    async def test_body_limit_cannot_be_bypassed_by_content_length(self):
        app = FastAPI()

        @app.post("/")
        async def body(request: Request):
            return {"size": len(await request.body())}

        limited = RequestLimits(app, max_body=16)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=limited), base_url="http://local"
        ) as client:
            self.assertEqual(
                (
                    await client.post(
                        "/", content=b"x" * 17, headers={"Content-Length": "1"}
                    )
                ).status_code,
                413,
            )
            self.assertEqual(
                (await client.post("/", content=b"x" * 16)).json(), {"size": 16}
            )

    async def test_admission_is_bounded_and_recovers(self):
        entered, release = asyncio.Event(), asyncio.Event()
        app = FastAPI()

        @app.get("/")
        async def blocked():
            entered.set()
            await release.wait()
            return {"ok": True}

        limited = RequestLimits(app, max_inflight=1)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=limited), base_url="http://local"
        ) as client:
            first = asyncio.create_task(client.get("/"))
            try:
                await asyncio.wait_for(entered.wait(), 3)
                self.assertEqual((await client.get("/")).status_code, 503)
            finally:
                release.set()
            self.assertEqual((await first).status_code, 200)
            self.assertEqual((await client.get("/")).status_code, 200)

    async def test_slow_body_times_out_without_entering_application(self):
        called, messages = [], []

        async def app(scope, receive, send):
            called.append(True)

        async def receive():
            await asyncio.Event().wait()

        async def send(message):
            messages.append(message)

        await RequestLimits(app, body_timeout=0.01)({"type": "http"}, receive, send)
        self.assertFalse(called)
        self.assertEqual(messages[0]["status"], 408)


if __name__ == "__main__":
    unittest.main()
