# Copyright (c) Microsoft Corporation. Licensed under the MIT License.
"""Trusted AGT controller. Worker and operator applications use different sockets."""

import sqlite3

from agentmesh.identity.agent_id import AgentIdentity
from bridge import TrustedBridge
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from state import ControllerState, read_private_json
from transport import RequestLimits, UnixClient, serve_roles


class ToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool: str = Field(min_length=1, max_length=64)
    args: dict
    call_id: str = Field(min_length=1, max_length=128)


class Resolution(BaseModel):
    model_config = ConfigDict(extra="forbid")
    call_id: str
    action_identity: str
    outcome: str


class DispatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    handle: str
    args: dict


def applications(config):
    identity = AgentIdentity.model_validate(config["identity"])
    state = ControllerState(
        config.get("state_path", "/controller-state/controller.db"),
        [str(identity.did), config["session_id"], config["actor"]],
    )
    substrate = UnixClient("/substrate/api.sock", config["agent_token"])
    try:
        session = state.get("session")
        if session is None:
            session = substrate.request("POST", "/sessions", {})
            state.set("session", session)
    except BaseException:
        state.close()
        raise
    try:
        bridge = TrustedBridge(
            identity,
            config["session_id"],
            substrate,
            UnixClient("/operator/stop.sock", config["control_token"], timeout=40),
            session["session_token"],
            config["actor"],
            state=state,
        )
        bridge.recover()
    except BaseException:
        state.close()
        raise
    worker, admin = FastAPI(), FastAPI()
    worker.add_middleware(RequestLimits, max_inflight=8)
    admin.add_middleware(RequestLimits, max_inflight=4)
    worker.state.bridge = admin.state.bridge = bridge

    async def unavailable(request, exc):
        return JSONResponse(
            {"detail": "controller state unavailable", "outcome": "unconfirmed"}, 503
        )

    for app in (worker, admin):
        app.add_exception_handler(sqlite3.Error, unavailable)
        app.add_exception_handler(RuntimeError, unavailable)

    @worker.post("/tools")
    async def tool(body: ToolRequest):
        return await bridge.run(body.tool, body.args, body.call_id)

    @admin.get("/health")
    def health():
        status = bridge.readiness()
        return JSONResponse(status, 200 if status["ready"] else 503)

    @admin.get("/approvals")
    def approvals():
        return [
            {"call_id": key, "action_identity": value["identity"]}
            for key, value in list(bridge.pending.items())
        ]

    @admin.post("/approvals")
    def resolve(body: Resolution):
        try:
            bridge.resolve(body.call_id, body.action_identity, body.outcome)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"resolved": True}

    @admin.post("/prepare")
    async def prepare(body: ToolRequest):
        return await bridge.run(body.tool, body.args, body.call_id, prepare_only=True)

    @admin.post("/invoke")
    async def invoke(body: ToolRequest):
        return await bridge.run(body.tool, body.args, body.call_id)

    @admin.post("/dispatch")
    async def dispatch(body: DispatchRequest):
        try:
            return await bridge.dispatch(body.handle, body.args)
        except (KeyError, ValueError) as exc:
            raise HTTPException(409, "invalid prepared action") from exc

    @admin.post("/shutdown")
    def shutdown():
        result = bridge.shutdown()
        bridge.record_shutdown(result)
        return result

    @admin.get("/audit")
    def audit():
        return bridge.export_audit()

    return worker, admin


if __name__ == "__main__":
    configuration = read_private_json("/config/controller.json")
    worker_app, admin_app = applications(configuration)
    serve_roles(
        [
            (worker_app, "/bridge/tools.sock", 65534, 0o666),
            (admin_app, "/admin/controller.sock", 0, 0o600),
        ]
    )
