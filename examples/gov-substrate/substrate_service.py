# Copyright (c) Microsoft Corporation. Licensed under the MIT License.
"""Separate substrate service and restricted, authenticated operator stop bridge."""

# cspell:ignore ungranted

import base64
import hashlib
import hmac
import json
import smtplib
import threading
import time

from fastapi import FastAPI, Header, HTTPException
from governance_substrate.docker_runtime_supervisor import DockerRuntimeSupervisor
from governance_substrate.substrate import Substrate, create_app, digest
from governance_substrate.tool_adapter import SMTPSendEmailAdapter
from pydantic import BaseModel, ConfigDict
from state import read_private_json
from transport import RequestLimits, serve_roles


class WorkerStart(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_did: str
    session_id: str
    generation_id: str
    execution_token: str


class StopRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_did: str
    session_id: str
    actor: str


class MaintenanceRequest(StopRequest):
    registry_hash: str
    rotation_event_id: int | None = None


def applications(config):
    runtime = DockerRuntimeSupervisor(
        "/config/worker-compose.json", None, config["project"]
    )
    registry = {
        "actors": {config["actor"]: config["capabilities"]},
        "tokens": {config["agent_token"]: config["actor"]},
        "operator_token": config["operator_token"],
        "circuit_operator_token": config["circuit_token"],
    }
    smtp = SMTPSendEmailAdapter("127.0.0.1", 8025, "operator@example.test")
    substrate = Substrate(
        "/state/substrate.db",
        registry,
        workspace_root="/workspace",
        runtime_supervisor=runtime,
        tool_adapters={"send_email": smtp, "ungranted_email": smtp},
    )
    source = substrate.import_object(
        "public",
        "text/plain",
        base64.b64encode(b"sealed test input").decode(),
        [config["actor"]],
        "agt-integration",
    )
    app, operator = create_app(substrate), FastAPI()
    app.add_middleware(RequestLimits, max_inflight=8)
    operator.add_middleware(RequestLimits, max_inflight=2)
    workers = {}
    worker_slots = threading.BoundedSemaphore(4)

    def require(token, expected):
        if not hmac.compare_digest((token or "").removeprefix("Bearer "), expected):
            raise HTTPException(403, "unauthorized controller")

    @app.get("/integration/input")
    def input_object(authorization: str | None = Header(default=None)):
        require(authorization, config["agent_token"])
        return {"object_id": source["object_id"]}

    @app.get("/integration/health")
    def health(
        authorization: str | None = Header(default=None),
        x_session_token: str | None = Header(default=None),
        recovery: bool = False,
    ):
        require(authorization, config["agent_token"])
        token_hash = hashlib.sha256((x_session_token or "").encode()).hexdigest()
        with substrate._db() as db:
            session = db.execute(
                "SELECT id FROM sessions WHERE actor=? AND token_hash=? AND active=1",
                (config["actor"], token_hash),
            ).fetchone()
            stopped = db.execute(
                "SELECT 1 FROM circuit_stops WHERE active=1 AND "
                "(scope='global' OR (scope='actor' AND target=?))",
                (config["actor"],),
            ).fetchone()
            generations = (
                []
                if session is None
                else db.execute(
                    "SELECT g.id FROM generations g JOIN generation_sessions s ON s.generation_id=g.id "
                    "WHERE g.actor=? AND g.status='claimed' AND s.session_id=?",
                    (config["actor"], session["id"]),
                ).fetchall()
            )
            history = (
                db.execute("SELECT action FROM events WHERE actor='system'").fetchall()
                if recovery
                else []
            )
        runtime._docker("version", "--format", "{{.Server.Version}}", timeout=5)
        with smtplib.SMTP("127.0.0.1", 8025, timeout=1) as connection:
            connection.noop()
        observed = {}
        for generation in generations:
            info = runtime._inspect("gov-substrate-" + generation[0])
            if info and info["State"]["Running"]:
                observed[generation[0]] = info["Id"]
        confirmed = {}
        for row in history:
            action = json.loads(row[0])
            if action.get("kind") == "runtime.reconcile":
                for item in action.get("results", []):
                    if item.get("confirmed") and item.get("runtime_id"):
                        confirmed[item["generation_id"]] = item["runtime_id"]
        return {
            "ready": session is not None and stopped is None,
            "agent_did": config["agent_did"],
            "session_id": config["session_id"],
            "workers": observed,
            "stopped_workers": confirmed,
        }

    @app.post("/workers/start")
    def start(
        body: WorkerStart,
        authorization: str | None = Header(default=None),
        x_session_token: str | None = Header(default=None),
    ):
        require(authorization, config["agent_token"])
        if (
            body.agent_did != config["agent_did"]
            or body.session_id != config["session_id"]
        ):
            raise HTTPException(403, "worker binding mismatch")
        # Only a previously admitted generation belonging to this session can start.
        with substrate._db() as db:
            row = db.execute(
                "SELECT actor,status FROM generations WHERE id=?", (body.generation_id,)
            ).fetchone()
            session = db.execute(
                "SELECT id FROM sessions WHERE actor=? AND token_hash=? AND active=1",
                (
                    config["actor"],
                    hashlib.sha256((x_session_token or "").encode()).hexdigest(),
                ),
            ).fetchone()
            attached = db.execute(
                "SELECT session_id FROM generation_sessions WHERE generation_id=?",
                (body.generation_id,),
            ).fetchone()
        if (
            row is None
            or row["actor"] != config["actor"]
            or row["status"] != "prepared"
            or session is None
            or attached[0] != session["id"]
            or body.generation_id in workers
        ):
            raise HTTPException(403, "generation binding mismatch")
        if not worker_slots.acquire(blocking=False):
            raise HTTPException(503, "worker capacity reached")
        try:
            claimed = substrate.claim_generation(
                body.generation_id, body.execution_token
            )
        except BaseException:
            worker_slots.release()
            raise
        if claimed["decision"] != "allow":
            worker_slots.release()
            raise HTTPException(403, "worker claim denied")
        sealed = json.dumps(claimed["inputs"])
        errors = []

        def execute_worker():
            try:
                runtime.run(body.generation_id, sealed)
            except RuntimeError as exc:
                errors.append(str(exc))
            finally:
                worker_slots.release()

        thread = threading.Thread(target=execute_worker, daemon=True)
        workers[body.generation_id] = thread
        thread.start()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not errors:
            info = runtime._inspect("gov-substrate-" + body.generation_id)
            if info and info["State"]["Running"]:
                import subprocess

                ready = subprocess.run(
                    ["docker", "exec", info["Id"], "cat", "/tmp/ready"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if (
                    ready.returncode == 0
                    and ready.stdout.strip()
                    == hashlib.sha256(sealed.encode()).hexdigest()
                ):
                    return {
                        "generation_id": body.generation_id,
                        "runtime_id": info["Id"],
                        "sealed_input_sha256": ready.stdout.strip(),
                        "ready": True,
                    }
            time.sleep(0.05)
        runtime.stop((body.generation_id,))
        raise HTTPException(503, "worker startup unconfirmed")

    @operator.post("/stop")
    def stop(body: StopRequest, authorization: str | None = Header(default=None)):
        require(authorization, config["control_token"])
        if (
            body.agent_did != config["agent_did"]
            or body.session_id != config["session_id"]
            or body.actor != config["actor"]
        ):
            raise HTTPException(403, "stop target mismatch")
        with substrate._execution_lock:
            with substrate._db() as db:
                db.execute("BEGIN")
                active = db.execute(
                    "SELECT active FROM circuit_stops WHERE scope='actor' AND target=?",
                    (config["actor"],),
                ).fetchone()
            if active is None or not active["active"]:
                substrate.set_circuit(config["circuit_token"], "actor", config["actor"],
                                      True, "AGT emergency shutdown")
            events = substrate.audit()
            receipt = next(
                (item for item in reversed(events)
                 if item["action"].get("kind") == "circuit.shutdown" and
                 item["action"].get("receipt", {}).get("where", {}).get("scope") == "actor" and
                 item["action"]["receipt"]["where"].get("target") == config["actor"]),
                None,
            )
            if receipt is None:
                raise HTTPException(503, "shutdown receipt unavailable")
        return {
            "agent_did": body.agent_did,
            "session_id": body.session_id,
            "shutdown_confirmed": receipt["action"]["receipt"]["what"]["shutdown_confirmed"],
            "workers": receipt["action"]["results"],
            "receipt": receipt,
        }

    def maintenance_target(body, authorization):
        require(authorization, config["circuit_token"])
        if (
            body.agent_did != config["agent_did"]
            or body.session_id != config["session_id"]
            or body.actor != config["actor"]
            or body.registry_hash != substrate.registry_hash
        ):
            raise HTTPException(409, "maintenance target or registry mismatch")
        return authorization.removeprefix("Bearer ")

    @operator.post("/maintenance/stop")
    def maintenance_stop(
        body: MaintenanceRequest, authorization: str | None = Header(default=None)
    ):
        token = maintenance_target(body, authorization)
        return substrate.set_circuit(
            token, "global", "*", True, "credential rotation maintenance"
        )

    @operator.post("/maintenance/resume")
    def maintenance_resume(
        body: MaintenanceRequest, authorization: str | None = Header(default=None)
    ):
        nonlocal source
        token = maintenance_target(body, authorization)
        event = next(
            (
                item
                for item in substrate.audit()
                if item["id"] == body.rotation_event_id
            ),
            None,
        )
        if (
            event is None
            or event["action"].get("kind") != "registry.credentials.rotate"
            or digest(event["action"]["next_registry"]) != substrate.registry_hash
        ):
            raise HTTPException(409, "verified rotation receipt required")
        with substrate._db() as db:
            stops = {
                (row["scope"], row["target"]): row["active"]
                for row in db.execute("SELECT * FROM circuit_stops")
            }
        for scope, target in (("actor", config["actor"]), ("global", "*")):
            if stops.get((scope, target)):
                substrate.set_circuit(
                    token, scope, target, False, "explicit post-rotation resume"
                )
        source = substrate.import_object(
            "public",
            "text/plain",
            base64.b64encode(b"sealed test input").decode(),
            [config["actor"]],
            "agt-integration",
        )
        if source["decision"] != "allow":
            raise HTTPException(503, "post-maintenance input unavailable")
        return {
            "resumed": True,
            "registry_hash": substrate.registry_hash,
            "rotation_event_id": event["id"],
        }

    return app, operator


if __name__ == "__main__":
    configuration = read_private_json("/config/substrate.json")
    api, stop_api = applications(configuration)
    serve_roles(
        [
            (api, "/substrate/api.sock", 0, 0o600),
            (stop_api, "/operator/stop.sock", 0, 0o600),
        ]
    )
