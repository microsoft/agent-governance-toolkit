# Copyright (c) Microsoft Corporation. Licensed under the MIT License.
"""Real combined execution and shutdown regression, explicitly enabled by the operator."""

import json
import os
import secrets
from datetime import datetime, timezone

import pytest
from run_example import run
from run_proof import HERE, IMAGES, Deployment, command, email, prove, wait_for


@pytest.mark.skipif(
    not os.environ.get("GOV_SUBSTRATE_SOURCE"),
    reason="set GOV_SUBSTRATE_SOURCE to the pinned credential-rotation source",
)
def test_real_combined_execution_and_shutdown():
    result = prove(os.environ["GOV_SUBSTRATE_SOURCE"])
    assert result["result"] == "PASS"
    assert all(case["passed"] for case in result["cases"])


@pytest.mark.skipif(
    not os.environ.get("GOV_SUBSTRATE_SOURCE"),
    reason="set GOV_SUBSTRATE_SOURCE to the pinned credential-rotation source",
)
def test_minimal_example():
    result = run(os.environ["GOV_SUBSTRATE_SOURCE"])
    assert result["result"] == "PASS"
    assert all(case["passed"] for case in result["cases"])


@pytest.mark.skipif(
    not os.environ.get("GOV_SUBSTRATE_SOURCE"),
    reason="set GOV_SUBSTRATE_SOURCE to the pinned credential-rotation source",
)
def test_production_restart_concurrency_and_limits():
    deployment = Deployment(os.environ["GOV_SUBSTRATE_SOURCE"])
    try:
        deployment.start()
        worker = json.loads(command("docker", "inspect", deployment.worker_id).stdout)[
            0
        ]
        assert worker["HostConfig"]["Memory"] == 128 * 1024 * 1024
        assert worker["HostConfig"]["NanoCpus"] == 500000000
        assert worker["HostConfig"]["PidsLimit"] == 32
        for service in ("controller", "substrate", "receiver", "smtp_receiver"):
            info = json.loads(
                command("docker", "inspect", deployment.container(service)).stdout
            )[0]
            assert info["HostConfig"]["Memory"] == 512 * 1024 * 1024
            assert info["HostConfig"]["NanoCpus"] == 1000000000
            assert info["HostConfig"]["PidsLimit"] == 128
        code = (
            "import json,os; print(json.dumps({p:os.stat(p).st_mode & 511 for p in "
            "['/config/controller.json','/controller-state/controller.db']}))"
        )
        modes = json.loads(
            command(
                "docker",
                "exec",
                deployment.container("controller"),
                "python",
                "-c",
                code,
            ).stdout
        )
        assert set(modes.values()) == {0o600}
        deployment.note("resource_limits_and_private_state", modes)

        body = deployment.tool("send_email", email("concurrent"), "same-call")
        code = (
            "import json,worker; from concurrent.futures import ThreadPoolExecutor; "
            f"body=json.loads({json.dumps(body)!r}); "
            "pool=ThreadPoolExecutor(max_workers=20); "
            "print(json.dumps(list(pool.map(lambda _:worker.request(body),range(20)))))"
        )
        results = json.loads(
            command("docker", "exec", deployment.worker_id, "python", "-c", code).stdout
        )
        assert all(item["status"] in (200, 503) for item in results)
        assert sum(item["body"].get("outcome") == "succeeded" for item in results) == 1
        assert len(deployment.read_effects("smtp.jsonl")) == 1
        deployment.note(
            "concurrent_replays_have_one_real_effect", {"requests": len(results)}
        )

        bodies = [
            deployment.tool(
                "send_email", email("parallel-" + str(i)), "parallel-" + str(i)
            )
            for i in range(4)
        ]
        code = (
            "import json,worker; from concurrent.futures import ThreadPoolExecutor; "
            f"bodies=json.loads({json.dumps(bodies)!r}); "
            "pool=ThreadPoolExecutor(max_workers=4); "
            "print(json.dumps(list(pool.map(worker.request,bodies))))"
        )
        parallel = json.loads(
            command("docker", "exec", deployment.worker_id, "python", "-c", code).stdout
        )
        assert all(item["body"].get("outcome") == "succeeded" for item in parallel)
        assert len(deployment.read_effects("smtp.jsonl")) == 5
        deployment.note(
            "concurrent_distinct_calls_execute", {"requests": len(parallel)}
        )

        code = (
            "import json,worker; print(json.dumps(worker.request({'tool':'write_file',"
            "'args':{'path':'large.txt','content':'x'*70000},'call_id':'oversized'})))"
        )
        oversized = json.loads(
            command("docker", "exec", deployment.worker_id, "python", "-c", code).stdout
        )
        assert oversized["status"] == 413
        assert deployment.rpc("GET", "/health")["ready"] is True
        deployment.note("oversized_request_rejected", {"status": oversized["status"]})

        before = deployment.rpc("GET", "/audit")
        controller = deployment.container("controller")
        started = json.loads(command("docker", "inspect", controller).stdout)[0][
            "State"
        ]["StartedAt"]
        command(
            "docker",
            "exec",
            controller,
            "python",
            "-c",
            "import os,signal; from pathlib import Path; "
            "pids=[int(p.name) for p in Path('/proc').iterdir() if p.name.isdigit() "
            "and (p/'cmdline').read_bytes().split(b'\\0')[:2] == "
            "[b'python',b'controller.py']]; "
            "assert len(pids)==1 and pids[0]!=1; os.kill(pids[0],signal.SIGKILL)",
            check=False,
        )
        wait_for(
            lambda: (
                json.loads(command("docker", "inspect", controller).stdout)[0]["State"][
                    "StartedAt"
                ]
                != started
            )
        )
        wait_for(lambda: deployment.rpc("GET", "/health"))
        after = deployment.rpc("GET", "/audit")
        for key in ("entries", "merkle_root", "chain_root", "entry_count"):
            assert after[key] == before[key]
        restarted = json.loads(command("docker", "inspect", controller).stdout)[0]
        assert restarted["State"]["StartedAt"] != started
        assert json.loads(command("docker", "inspect", deployment.worker_id).stdout)[0][
            "State"
        ]["Running"]
        repeated = deployment.worker(body)
        assert repeated["body"]["reason"] == "call_replayed"
        assert len(deployment.read_effects("smtp.jsonl")) == 5
        deployment.note(
            "controller_crash_preserves_audit_bindings_and_replay_defence",
            {"entries": before["entry_count"]},
        )

        deployment.compose("stop", "substrate")
        health_code = (
            "import json,httpx; t=httpx.HTTPTransport(uds='/admin/controller.sock'); "
            "c=httpx.Client(transport=t,base_url='http://localhost',trust_env=False); "
            "r=c.get('/health'); print(json.dumps({'status':r.status_code,'body':r.json()}))"
        )
        unhealthy = json.loads(
            command("docker", "exec", controller, "python", "-c", health_code).stdout
        )
        assert unhealthy["status"] == 503 and unhealthy["body"]["ready"] is False
        deployment.note(
            "readiness_detects_backend_outage", {"status": unhealthy["status"]}
        )
        deployment.compose("start", "substrate")
        wait_for(lambda: deployment.rpc("GET", "/health"))
        assert (
            command("docker", "inspect", deployment.worker_id, check=False).returncode
            != 0
        )
        audit = deployment.rpc("GET", "/audit")
        recovery = [
            entry for entry in audit["entries"] if entry["event_type"] == "recovery"
        ]
        assert (
            recovery[-1]["data"]["confirmed_stops"][deployment.generation_id]
            == deployment.worker_id
        )
        deployment.note(
            "backend_restart_reconciles_exact_worker",
            {"worker_id": deployment.worker_id},
        )
        deployment.workers.clear()
        deployment.compose("stop", "controller", "substrate")
        old_tokens = dict(deployment.tokens)
        deployment.tokens["control_token"] = secrets.token_urlsafe(32)
        for name in ("controller.json", "substrate.json"):
            config = dict(deployment.configurations[name])
            config.update(
                {
                    key: value
                    for key, value in deployment.tokens.items()
                    if key in config
                }
            )
            deployment._write(name, config)
        deployment.stage_configuration()
        deployment.compose("start", "substrate", "controller")
        wait_for(lambda: deployment.rpc("GET", "/health"))
        code = """
import json,sys,httpx
from transport import UnixClient
tokens=json.load(sys.stdin)
try:
    UnixClient('/operator/stop.sock',tokens['control_token']).request('POST','/stop',
        {'agent_did':'invalid','session_id':'invalid','actor':'invalid'})
except httpx.HTTPStatusError as error:
    assert error.response.status_code==403
    assert error.response.json()['detail']=='unauthorized controller'
else:
    raise AssertionError('old shutdown credential accepted')
print(json.dumps({'old_shutdown_credential_rejected':True}))
"""
        rotation = json.loads(
            command(
                "docker",
                "exec",
                "--interactive",
                controller,
                "python",
                "-c",
                code,
                input_data=json.dumps(old_tokens),
            ).stdout
        )
        assert rotation["old_shutdown_credential_rejected"]
        deployment.launch_worker()
        delivered = deployment.worker(
            deployment.tool("send_email", email("after-rotation"), "rotated-call")
        )
        assert delivered["body"]["outcome"] == "succeeded"
        assert len(deployment.read_effects("smtp.jsonl")) == 6
        shutdown = deployment.rpc("POST", "/shutdown")
        assert shutdown["terminated"] is True
        assert (
            command("docker", "inspect", deployment.worker_id, check=False).returncode
            != 0
        )
        deployment.note(
            "shutdown_credential_rotation_preserves_execution_and_shutdown",
            rotation,
        )
        deployment.collect()
        audit = deployment.agt_audit
        effects = {"smtp": deployment.read_effects("smtp.jsonl")}
        deployment.compose("stop", "controller", "substrate")
        config = dict(deployment.configurations["substrate.json"])
        config["agent_token"] = secrets.token_urlsafe(32)
        deployment._write("substrate.json", config)
        deployment.stage_configuration()
        deployment.compose("start", "substrate")
        wait_for(
            lambda: (
                "capability registry changed without an audited migration"
                in deployment.compose("logs", "--tail", "50", "substrate").stdout
            )
        )
        deployment.note(
            "registry_credential_changes_fail_closed",
            {"reason": "capability registry changed without an audited migration"},
        )
        report = {
            "result": "PASS",
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "agt_commit": command(
                "git", "-C", str(HERE.parents[1]), "rev-parse", "HEAD"
            ).stdout.strip(),
            "cases": deployment.records,
            "agt_audit": audit,
            "effects": effects,
            "image_ids": {
                key: command(
                    "docker", "image", "inspect", image, "--format", "{{.Id}}"
                ).stdout.strip()
                for key, image in IMAGES.items()
            },
        }
        serialized = json.dumps(report, indent=2)
        assert not any(
            token in serialized
            for token in (*deployment.tokens.values(), *old_tokens.values())
        )
        (HERE / ".local" / "production-proof.json").write_text(
            serialized + "\n", encoding="utf-8"
        )
    finally:
        deployment.close()
