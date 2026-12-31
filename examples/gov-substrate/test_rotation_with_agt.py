# Copyright (c) Microsoft Corporation. Licensed under the MIT License.
"""Real AGT execution and shutdown around an audited Gov-Substrate rotation."""

import hashlib
import json
import os
import secrets
import sqlite3
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import pytest
from run_proof import (
    GOV_SOURCE,
    HERE,
    IMAGES,
    Deployment,
    command,
    denied,
    email,
    wait_for,
)


def private_request(
    deployment,
    method,
    path,
    body=None,
    *,
    role="operator_token",
    token=None,
    operator=False,
):
    code = """
import json,sys,httpx
from state import read_private_json
data=json.load(sys.stdin)
config=read_private_json('/config/substrate.json')
token=data['token'] if data['token'] is not None else config[data['role']]
path='/operator/stop.sock' if data['operator'] else '/substrate/api.sock'
with httpx.Client(transport=httpx.HTTPTransport(uds=path),base_url='http://localhost',
                  timeout=45,trust_env=False) as client:
    response=client.request(data['method'],data['path'],json=data['body'],
                            headers={'Authorization':'Bearer '+token})
    try:
        value=response.json()
    except ValueError:
        value={'detail':'non-JSON response'}
    print(json.dumps({'status':response.status_code,'body':value}))
"""
    result = command(
        "docker",
        "exec",
        "--interactive",
        deployment.container("substrate"),
        "python",
        "-c",
        code,
        input_data=json.dumps(
            {
                "method": method,
                "path": path,
                "body": body,
                "role": role,
                "token": token,
                "operator": operator,
            }
        ),
    )
    return json.loads(result.stdout)


def controller_state(deployment, path):
    code = """
import hashlib,json,sqlite3,sys
from agentmesh.governance.audit import AuditEntry
from fastapi.encoders import jsonable_encoder
path=json.load(sys.stdin)['path']
with sqlite3.connect('file:'+path+'?mode=ro',uri=True) as db:
    metadata={key:json.loads(value) for key,value in db.execute('SELECT key,value FROM metadata')}
    payloads=[row[0] for row in db.execute('SELECT payload FROM audit ORDER BY seq')]
entries=[]
for payload in payloads:
    raw=json.loads(payload)
    entry=AuditEntry.model_validate(raw)
    for field in ('sandbox_id','environment','compute_driver'):
        setattr(entry,field,raw.get(field))
    assert entry.verify_hash()
    entries.append(jsonable_encoder(entry.model_dump()))
print(json.dumps({'entries':entries,'binding':metadata['binding'],
                  'stopped':metadata.get('stopped',False),
                  'gov_session_id':metadata['session']['session_id'],
                  'stored_payload_sha256':[hashlib.sha256(p.encode()).hexdigest() for p in payloads]}))
"""
    return json.loads(
        command(
            "docker",
            "exec",
            "--interactive",
            deployment.container("controller"),
            "python",
            "-c",
            code,
            input_data=json.dumps({"path": path}),
        ).stdout
    )


def verify_agt_export(exported):
    entries = exported["entries"]
    assert len(entries) == exported["entry_count"]
    previous = ""
    for entry in entries:
        assert entry["previous_hash"] == previous
        previous = entry["entry_hash"]
    level = [entry["entry_hash"] for entry in entries]
    if level:
        level.extend(["0" * 64] * ((1 << (len(level) - 1).bit_length()) - len(level)))
        while len(level) > 1:
            level = [
                hashlib.sha256((level[i] + level[i + 1]).encode()).hexdigest()
                for i in range(0, len(level), 2)
            ]
    assert (
        exported["merkle_root"]
        == exported["chain_root"]
        == (level[0] if level else None)
    )


def verified_shutdown(deployment):
    runtime_id = deployment.worker_id
    result = deployment.rpc("POST", "/shutdown", {})
    assert result["terminated"] is True
    assert result["receipt"]["shutdown_confirmed"] is True
    assert result["receipt"]["workers"][0]["runtime_id"] == runtime_id
    assert command("docker", "inspect", runtime_id, check=False).returncode != 0
    events = [
        json.loads(line)
        for line in command(
            "docker",
            "events",
            "--since",
            str(int(deployment.started) - 1),
            "--until",
            str(int(time.time()) + 1),
            "--filter",
            "container=" + runtime_id,
            "--format",
            "{{json .}}",
        ).stdout.splitlines()
    ]
    assert any(
        event["Action"] == "kill" and event["Actor"]["Attributes"].get("signal") == "9"
        for event in events
    )
    assert any(event["Action"] == "destroy" for event in events)
    return {"agt_result": result, "docker_events": events}


@pytest.mark.skipif(
    not os.environ.get("GOV_SUBSTRATE_SOURCE"),
    reason="set GOV_SUBSTRATE_SOURCE to the pinned credential-rotation source",
)
def test_credential_rotation_through_real_agt_execution_and_shutdown():
    deployment = Deployment(os.environ["GOV_SUBSTRATE_SOURCE"])
    try:
        deployment.start()
        old_tokens = dict(deployment.tokens)
        old_session = deployment.session_id
        old_workers = dict(deployment.workers)
        response = deployment.worker(
            deployment.tool("send_email", email("before-key-rotation"))
        )["body"]
        assert response["outcome"] == "succeeded"
        assert len(deployment.read_effects("smtp.jsonl")) == 1
        deployment.note("agt_and_substrate_allow_before_rotation", response)

        pending = deployment.rpc(
            "POST", "/prepare", deployment.tool("send_email", email("old-prepared"))
        )
        assert pending["outcome"] == "prepared"
        old_shutdown = verified_shutdown(deployment)
        deployment.note(
            "agt_shutdown_before_rotation_matches_real_worker", old_shutdown
        )
        old_audit = deployment.rpc("GET", "/audit")
        verify_agt_export(old_audit)
        old_state = controller_state(deployment, "/controller-state/controller.db")
        assert (
            old_state["entries"] == old_audit["entries"]
            and old_state["stopped"] is True
        )
        old_grants = [
            entry["data"]["result"]["evidence"]["grant_sha256"]
            for entry in old_audit["entries"]
            if entry["data"].get("result", {}).get("handle") == pending["handle"]
        ]
        assert old_grants

        history = deployment.substrate_rpc("GET", "/audit", operator=True)
        old_root = history[-1]["policy"]["registry_hash"]
        maintenance = {
            "agent_did": deployment.identity,
            "actor": "agent",
            "session_id": old_session,
            "registry_hash": old_root,
        }
        wrong_key = private_request(
            deployment,
            "POST",
            "/maintenance/stop",
            maintenance,
            token=old_tokens["control_token"],
            operator=True,
        )
        assert wrong_key["status"] == 403
        deployment.note(
            "maintenance_requires_native_circuit_credential", {"status": 403}
        )
        wrong_target = private_request(
            deployment,
            "POST",
            "/maintenance/stop",
            {**maintenance, "session_id": "not-the-bound-session"},
            role="circuit_token",
            operator=True,
        )
        assert wrong_target["status"] == 409
        deployment.note("maintenance_rejects_mismatched_session", {"status": 409})
        stopped = private_request(
            deployment,
            "POST",
            "/maintenance/stop",
            maintenance,
            role="circuit_token",
            operator=True,
        )
        assert stopped["status"] == 200 and stopped["body"]["shutdown_confirmed"]
        deployment.note("global_maintenance_requires_verified_stop", stopped["body"])
        before_rotation = deployment.substrate_rpc("GET", "/audit", operator=True)
        new_tokens = {key: secrets.token_urlsafe(32) for key in old_tokens}
        rotation = private_request(
            deployment,
            "POST",
            "/credentials/rotate",
            {
                "credentials": {
                    "tokens": {new_tokens["agent_token"]: "agent"},
                    "operator_token": new_tokens["operator_token"],
                    "circuit_operator_token": new_tokens["circuit_token"],
                    "audit_reader_token": None,
                },
                "reason": "AGT integration credential rotation",
            },
        )
        assert rotation["status"] == 200 and rotation["body"]["restart_required"]
        receipt = rotation["body"]
        deployment.note("native_authenticated_credential_rotation", receipt)

        deployment.compose("stop", "controller", "substrate")
        deployment.tokens = new_tokens
        deployment.session_id = uuid.uuid4().hex
        deployment.workers.clear()
        for name in ("controller.json", "substrate.json"):
            config = dict(deployment.configurations[name])
            config.update(
                {key: value for key, value in new_tokens.items() if key in config}
            )
            config["session_id"] = deployment.session_id
            if name == "controller.json":
                config["state_path"] = "/controller-state/post-rotation.db"
            deployment._write(name, config)
        deployment.stage_configuration()
        deployment.compose("start", "substrate")
        wait_for(lambda: private_request(deployment, "GET", "/audit")["status"] == 200)
        after_rotation = private_request(deployment, "GET", "/audit")["body"]
        assert after_rotation[: len(before_rotation)] == before_rotation
        event = next(
            item for item in after_rotation if item["id"] == receipt["event_id"]
        )
        assert event["action"]["kind"] == "registry.credentials.rotate"
        assert event["policy"]["registry_hash"] == old_root
        new_root = receipt["registry_hash"]
        assert new_root != old_root
        deployment.note(
            "gov_history_preserved_across_rotated_registry",
            {
                "preserved_events": len(before_rotation),
                "rotation_event_id": event["id"],
            },
        )

        resume = {
            "agent_did": deployment.identity,
            "actor": "agent",
            "session_id": deployment.session_id,
            "registry_hash": new_root,
            "rotation_event_id": receipt["event_id"],
        }
        rejected = {}
        for label, path, operator in (
            ("agent_token", "/integration/input", False),
            ("operator_token", "/audit", False),
            ("circuit_token", "/maintenance/resume", True),
            ("control_token", "/stop", True),
        ):
            body = (
                {key: resume[key] for key in ("agent_did", "session_id", "actor")}
                if label == "control_token"
                else resume
                if operator
                else None
            )
            result = private_request(
                deployment,
                "POST" if operator else "GET",
                path,
                body,
                token=old_tokens[label],
                operator=operator,
            )
            assert result["status"] in (401, 403)
            rejected[label] = result["status"]
        deployment.note("retired_credentials_rejected_on_all_roles", rejected)
        blocked = private_request(
            deployment, "POST", "/sessions", {}, role="agent_token"
        )
        assert blocked["status"] == 200 and blocked["body"]["decision"] == "deny"
        deployment.note(
            "new_credentials_do_not_resume_execution_automatically", blocked["body"]
        )
        wrong_receipt = private_request(
            deployment,
            "POST",
            "/maintenance/resume",
            {**resume, "rotation_event_id": receipt["event_id"] - 1},
            role="circuit_token",
            operator=True,
        )
        assert wrong_receipt["status"] == 409
        still_blocked = private_request(
            deployment, "POST", "/sessions", {}, role="agent_token"
        )
        assert still_blocked["body"]["decision"] == "deny"
        deployment.note(
            "resume_rejects_invalid_receipt_without_opening_circuit",
            {"status": 409},
        )
        resumed = private_request(
            deployment,
            "POST",
            "/maintenance/resume",
            resume,
            role="circuit_token",
            operator=True,
        )
        assert resumed["status"] == 200 and resumed["body"]["resumed"]
        deployment.note(
            "explicit_new_circuit_credential_resumes_maintenance", resumed["body"]
        )
        deployment.compose("start", "controller")
        wait_for(lambda: deployment.rpc("GET", "/health"))
        preserved = controller_state(deployment, "/controller-state/controller.db")
        fresh_state = controller_state(deployment, "/controller-state/post-rotation.db")
        assert preserved == old_state
        assert fresh_state["binding"] == [
            deployment.identity,
            deployment.session_id,
            "agent",
        ]
        assert fresh_state["gov_session_id"] != preserved["gov_session_id"]
        assert deployment.session_id != old_session
        deployment.note(
            "old_agt_audit_and_stop_latch_preserved_new_sessions_explicit",
            {
                "old_agt_session": old_session,
                "new_agt_session": deployment.session_id,
                "old_gov_session": preserved["gov_session_id"],
                "new_gov_session": fresh_state["gov_session_id"],
                "preserved_agt_entries": len(preserved["entries"]),
                "old_stopped_latch": preserved["stopped"],
            },
        )

        code = """
import json,sys,httpx
data=json.load(sys.stdin)
with httpx.Client(transport=httpx.HTTPTransport(uds='/admin/controller.sock'),
                  base_url='http://localhost',trust_env=False) as client:
    result=client.post('/dispatch',json=data)
    print(json.dumps({'status':result.status_code,'body':result.json()}))
"""
        missing = json.loads(
            command(
                "docker",
                "exec",
                "--interactive",
                deployment.container("controller"),
                "python",
                "-c",
                code,
                input_data=json.dumps(
                    {"handle": pending["handle"], "args": email("old-prepared")}
                ),
            ).stdout
        )
        assert missing["status"] == 409
        deployment.note("old_prepared_handle_not_restored", missing)
        deployment.launch_worker()
        after = deployment.worker(
            deployment.tool("send_email", email("after-key-rotation"))
        )["body"]
        assert (
            after["outcome"] == "succeeded"
            and len(deployment.read_effects("smtp.jsonl")) == 2
        )
        deployment.note("agt_and_substrate_allow_after_rotation", after)
        for tool, system in (("blocked_email", "agt"), ("restricted_email", "gov-sub")):
            result = denied(
                deployment.worker(deployment.tool(tool, email("deny-after-rotation"))),
                system,
            )
            assert len(deployment.read_effects("smtp.jsonl")) == 2
            deployment.note(system + "_denial_after_rotation_no_effect", result)

        args = email("fresh-one-use-grant")
        prepared = deployment.rpc(
            "POST", "/prepare", deployment.tool("send_email", args)
        )
        changed = denied(
            deployment.rpc(
                "POST",
                "/dispatch",
                {"handle": prepared["handle"], "args": {**args, "body": "changed"}},
            )
        )
        assert (
            changed["reason"] == "action_changed"
            and len(deployment.read_effects("smtp.jsonl")) == 2
        )
        deployment.note("changed_action_after_rotation_rejected", changed)
        dispatch = {"handle": prepared["handle"], "args": args}
        assert deployment.rpc("POST", "/dispatch", dispatch)["outcome"] == "succeeded"
        replayed = denied(deployment.rpc("POST", "/dispatch", dispatch))
        assert (
            replayed["reason"] == "execution_grant_reused"
            and len(deployment.read_effects("smtp.jsonl")) == 3
        )
        deployment.note("fresh_rotated_grant_is_one_use", replayed)

        with ThreadPoolExecutor(max_workers=1) as pool:
            for outcome, deliveries in (("deny", 3), ("allow", 4)):
                future = pool.submit(
                    deployment.worker,
                    deployment.tool("approval_email", email("approval-" + outcome)),
                )
                approval = wait_for(lambda: deployment.rpc("GET", "/approvals"))[0]
                assert len(deployment.read_effects("smtp.jsonl")) == 3
                deployment.rpc("POST", "/approvals", {**approval, "outcome": outcome})
                result = future.result(timeout=40)["body"]
                assert (result.get("outcome") == "succeeded") == (outcome == "allow")
                if outcome == "deny":
                    assert result["decision"] == "deny" and result["system"] == "agt"
                assert len(deployment.read_effects("smtp.jsonl")) == deliveries
                deployment.note("approval_" + outcome + "_after_rotation", result)
        bypasses = json.loads(
            command(
                "docker", "exec", deployment.worker_id, "python", "/worker.py", "bypass"
            ).stdout
        )
        assert all(bypasses.values())
        deployment.note("rotated_worker_boundaries_still_enforced", bypasses)

        code = """
import json,sys
from state import read_private_json
from agentmesh.identity.agent_id import AgentIdentity
from bridge import TrustedBridge
from transport import UnixClient
data=json.load(sys.stdin)
config=read_private_json('/config/controller.json')
bridge=TrustedBridge(AgentIdentity.model_validate(config['identity']),config['session_id'],
    UnixClient('/substrate/api.sock',config['agent_token']),
    UnixClient('/operator/stop.sock',data['old_control_token']),'unused',config['actor'])
bridge.workers=data['workers']
print(json.dumps(bridge.shutdown()))
"""
        bad_shutdown = json.loads(
            command(
                "docker",
                "exec",
                "--interactive",
                deployment.container("controller"),
                "python",
                "-c",
                code,
                input_data=json.dumps(
                    {
                        "old_control_token": old_tokens["control_token"],
                        "workers": deployment.workers,
                    }
                ),
            ).stdout
        )
        assert bad_shutdown["terminated"] is False
        assert json.loads(command("docker", "inspect", deployment.worker_id).stdout)[0][
            "State"
        ]["Running"]
        deployment.note(
            "agt_old_shutdown_credential_never_reports_success", bad_shutdown
        )
        new_shutdown = verified_shutdown(deployment)
        deployment.note(
            "agt_new_shutdown_credential_matches_real_force_stop", new_shutdown
        )
        late = deployment.substrate_rpc(
            "POST",
            "/generations/complete",
            {"generation_id": deployment.generation_id, "text": "late completion"},
            operator=True,
        )
        assert late["decision"] == "deny"
        deployment.note("late_completion_after_rotated_shutdown_rejected", late)
        rows = deployment.collect()
        new_audit = deployment.agt_audit
        verify_agt_export(new_audit)
        persisted_new = controller_state(
            deployment, "/controller-state/post-rotation.db"
        )
        assert (
            persisted_new["entries"] == new_audit["entries"]
            and persisted_new["stopped"] is True
        )
        assert (
            controller_state(deployment, "/controller-state/controller.db") == old_state
        )
        with sqlite3.connect(deployment.local / "audit.db") as db:
            for token_hash in old_grants:
                assert (
                    db.execute(
                        "SELECT status FROM execution_grants WHERE token_hash=?",
                        (token_hash,),
                    ).fetchone()[0]
                    == "revoked"
                )
            old_session_active = db.execute(
                "SELECT active FROM sessions WHERE id=?", (old_state["gov_session_id"],)
            ).fetchone()[0]
        assert not old_session_active
        deployment.note(
            "old_grants_and_session_remain_revoked", {"grants_checked": len(old_grants)}
        )
        ids = {row["id"] for row in rows}
        with sqlite3.connect(deployment.local / "audit.db") as db:
            for audit, session_id, root in (
                (old_audit, old_state["gov_session_id"], old_root),
                (new_audit, persisted_new["gov_session_id"], new_root),
            ):
                for entry in audit["entries"]:
                    evidence = entry["data"].get("result", {}).get("evidence", {})
                    for key in ("authorization_event_id", "execution_event_id"):
                        if key in evidence:
                            assert evidence[key] in ids
                    if "grant_sha256" in evidence:
                        binding = db.execute(
                            "SELECT actor,session_id,policy_hash FROM execution_grants WHERE token_hash=?",
                            (evidence["grant_sha256"],),
                        ).fetchone()
                        assert binding == ("agent", session_id, root)
        for entry in new_audit["entries"]:
            evidence = entry["data"].get("result", {}).get("evidence", {})
            if "authorization_event_id" in evidence:
                assert evidence["authorization_event_id"] > receipt["event_id"]
        deployment.note(
            "both_agt_audit_roots_and_cross_epoch_evidence_verified",
            {
                "old_root": old_audit["merkle_root"],
                "new_root": new_audit["merkle_root"],
                "gov_events": len(rows),
                "rotation_event_id": receipt["event_id"],
            },
        )
        report = {
            "result": "PASS",
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "gov_substrate_source": GOV_SOURCE,
            "image_ids": {
                key: command(
                    "docker", "image", "inspect", image, "--format", "{{.Id}}"
                ).stdout.strip()
                for key, image in IMAGES.items()
            },
            "source_sha256": {
                path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in sorted(HERE.iterdir())
                if path.is_file()
            },
            "cases": deployment.records,
            "agt_before": old_audit,
            "agt_after": new_audit,
            "gov_events": rows,
            "smtp_receipts": deployment.read_effects("smtp.jsonl"),
            "old_workers": old_workers,
            "new_workers": deployment.workers,
            "persisted_agt_payload_sha256": {
                "before": old_state["stored_payload_sha256"],
                "after": persisted_new["stored_payload_sha256"],
            },
            "scope": "planned-maintenance rotation; explicit new AGT/Gov sessions; old state retained",
        }
        serialized = json.dumps(report, indent=2)
        assert not any(
            token in serialized
            for token in (*old_tokens.values(), *new_tokens.values())
        )
        (HERE / ".local" / "agt-rotation-proof.json").write_text(
            serialized + "\n", encoding="utf-8"
        )
    finally:
        deployment.close()
