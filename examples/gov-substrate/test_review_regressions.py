# Copyright (c) Microsoft Corporation. Licensed under the MIT License.
"""Failure outcomes and shutdown retries retain the actual operation state."""

import asyncio
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from agentmesh.identity.agent_id import AgentIdentity
from bridge import TrustedBridge


class Client:
    def __init__(self):
        self.effects = 0
        self.stops = 0
        self.offline = True
        self.entered = None
        self.release = None

    def request(self, method, path, body=None, session=None):
        if path == "/authorizations":
            return {"decision": "allow", "execution_token": "synthetic", "event_id": 1}
        if path == "/stop":
            self.stops += 1
            if self.entered:
                self.entered.set()
                if not self.release.wait(5):
                    raise AssertionError("test did not release shutdown")
            if self.offline:
                raise httpx.ConnectError("temporary local endpoint outage")
            return {"agent_did": body["agent_did"], "session_id": body["session_id"],
                    "shutdown_confirmed": True,
                    "workers": [{"generation_id": "generation", "runtime_id": "worker",
                                 "confirmed": True}]}
        self.effects += 1
        response = httpx.Response(503, request=httpx.Request(method, "http://local/executions"))
        raise httpx.HTTPStatusError("response lost after effect", request=response.request,
                                    response=response)


class ReviewContracts(unittest.TestCase):
    def setUp(self):
        self.identity = AgentIdentity.create("review", "operator@example.test")
        self.client = Client()
        self.bridge = TrustedBridge(self.identity, "review-session", self.client, self.client,
                                     "synthetic-session", "agent")
        self.bridge.workers = {"generation": "worker"}

    def test_execution_http_error_preserves_uncertainty(self):
        result = asyncio.run(self.bridge.run("send_email", {}, "failure"))
        self.assertEqual(self.client.effects, 1)
        self.assertEqual(result.get("outcome"), "unconfirmed")
        self.assertEqual(self.bridge.export_audit()["entries"][-1]["outcome"], "unconfirmed")

    def test_prepared_execution_http_error_preserves_uncertainty(self):
        prepared = asyncio.run(self.bridge.run("send_email", {}, "prepare", prepare_only=True))
        result = asyncio.run(self.bridge.dispatch(prepared["handle"], {}))
        self.assertEqual(self.client.effects, 1)
        self.assertEqual(result.get("outcome"), "unconfirmed")
        self.assertEqual(self.bridge.export_audit()["entries"][-1]["outcome"], "unconfirmed")

    def test_shutdown_retry_after_transport_recovery_invokes_operator(self):
        self.assertFalse(self.bridge.shutdown()["terminated"])
        self.client.offline = False
        self.assertTrue(self.bridge.shutdown()["terminated"])
        self.assertEqual(self.client.stops, 2)
        self.assertTrue(self.bridge.shutdown()["terminated"])
        self.assertEqual(self.client.stops, 2)

    def test_pending_timeout_is_not_duplicated_or_reported_successful(self):
        self.client.offline = False
        self.client.entered, self.client.release = threading.Event(), threading.Event()
        self.bridge.kill_switch._callback_timeout = 0.01
        try:
            self.assertFalse(self.bridge.shutdown()["terminated"])
            self.assertTrue(self.client.entered.wait(3))
            self.assertFalse(self.bridge.shutdown()["terminated"])
            self.assertEqual(self.client.stops, 1)
            callbacks = [thread for thread in threading.enumerate()
                         if thread.name == "kill-callback:" + str(self.identity.did)]
            self.assertEqual(len(callbacks), 1)
        finally:
            self.client.release.set()
        callbacks[0].join(3)
        self.assertFalse(callbacks[0].is_alive())
        self.assertTrue(self.bridge.shutdown()["terminated"])
        self.assertEqual(self.client.stops, 1)


class OperatorReceiptContracts(unittest.TestCase):
    def test_repeated_stop_returns_matching_verified_receipt(self):
        try:
            import substrate_service
            from fastapi.testclient import TestClient
            from governance_substrate.runtime_supervisor import StopResult
            from governance_substrate.substrate import Substrate
        except ImportError as error:
            self.skipTest("requires the separately supplied Gov-Substrate source: " + str(error))

        class Runtime:
            def __init__(self, *args):
                self.calls = 0

            def reconcile(self):
                return ()

            def stop(self, generations):
                self.calls += 1
                return tuple(StopResult(item, "test", "worker", True, "stopped")
                             for item in generations)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workspace = root / "workspace"
            workspace.mkdir()
            captured = []

            def factory(path, registry, **kwargs):
                kwargs["workspace_root"] = workspace
                substrate = Substrate(root / "state.db", registry, **kwargs)
                captured.append(substrate)
                return substrate

            config = {"project": "test", "actor": "agent", "agent_did": "did:mesh:test",
                      "session_id": "test-session", "agent_token": "agent-token",
                      "operator_token": "operator", "circuit_token": "circuit",
                      "control_token": "control",
                      "capabilities": {"network": {"allowed": False},
                                       "filesystem": {"read": False, "write": False},
                                       "tools": {},
                                       "persistence": {"session": True, "cross_session": False}}}
            with patch.object(substrate_service, "DockerRuntimeSupervisor", Runtime), \
                    patch.object(substrate_service, "Substrate", factory):
                app, operator = substrate_service.applications(config)
            substrate = captured[0]
            with TestClient(app) as api:
                headers = {"Authorization": "Bearer agent-token"}
                session = api.post("/sessions", headers=headers, json={}).json()
                source = api.get("/integration/input", headers=headers).json()
                prepared = substrate.propose("agent", session["session_token"],
                    {"kind": "generation.prepare", "input_ids": [source["object_id"]]})
                self.assertEqual(prepared["decision"], "allow")
            with TestClient(operator, raise_server_exceptions=False) as admin:
                body = {key: config[key] for key in ("agent_did", "session_id", "actor")}
                headers = {"Authorization": "Bearer control"}
                first = admin.post("/stop", headers=headers, json=body)
                second = admin.post("/stop", headers=headers, json=body)
                self.assertEqual(first.status_code, 200)
                self.assertEqual(second.status_code, 200)
                self.assertTrue(second.json()["shutdown_confirmed"])
                self.assertEqual(second.json()["receipt"], first.json()["receipt"])
                self.assertEqual(substrate.runtime_supervisor.calls, 1)


if __name__ == "__main__":
    unittest.main()
