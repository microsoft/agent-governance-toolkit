# Copyright (c) Microsoft Corporation. Licensed under the MIT License.
"""A real pending HTTP effect cannot be certified as settled by worker removal."""

import json
import os
from concurrent.futures import ThreadPoolExecutor

import pytest
from run_proof import HERE, Deployment, command, wait_for


@pytest.mark.skipif(not os.environ.get("GOV_SUBSTRATE_SOURCE"),
                    reason="set GOV_SUBSTRATE_SOURCE to the pinned runtime source")
def test_shutdown_tracks_pending_network_and_confirms_only_after_settlement():
    deployment = Deployment(os.environ["GOV_SUBSTRATE_SOURCE"])
    config = deployment.configurations["substrate.json"]
    network = config["capabilities"]["network"]
    network["destinations"].append("http://receiver:8081")
    network["private_ip_origins"].append("http://receiver:8081")
    deployment._write("substrate.json", config)
    server = """
import json,threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        Path('/proof/network-entered').write_text('entered')
        for _ in range(200):
            if Path('/proof/network-release').exists():
                break
            threading.Event().wait(0.05)
        else:
            raise RuntimeError('test receiver was not released')
        with Path('/proof/network-effects.jsonl').open('a') as stream:
            stream.write(json.dumps({'path':self.path})+'\\n')
        self.send_response(200)
        self.send_header('Content-Length','2')
        self.end_headers()
        self.wfile.write(b'ok')
    def log_message(self,*args):
        pass
httpd=ThreadingHTTPServer(('0.0.0.0',8081),Handler)
Path('/proof/network-ready').write_text('ready')
httpd.serve_forever()
"""
    try:
        deployment.start()
        receiver = deployment.container("receiver")
        command("docker", "exec", "--detach", receiver, "python", "-c", server)

        def present(name):
            return command("docker", "exec", receiver, "test", "-e", "/proof/" + name,
                           check=False).returncode == 0

        wait_for(lambda: present("network-ready"))
        with ThreadPoolExecutor(max_workers=1) as pool:
            running = pool.submit(deployment.rpc, "POST", "/invoke",
                deployment.tool("fetch_url", {"url": "http://receiver:8081/held"}, "held-network"))
            try:
                wait_for(lambda: present("network-entered"))
                first = deployment.rpc("POST", "/shutdown", {})
                assert first["terminated"] is False
                assert first["receipt"]["shutdown_confirmed"] is False
                assert not deployment.read_effects("network-effects.jsonl")
                assert command("docker", "inspect", deployment.worker_id,
                               check=False).returncode != 0
                deployment.note("real_worker_removed_but_network_unsettled", first)
            finally:
                command("docker", "exec", receiver, "touch", "/proof/network-release")
            result = running.result(timeout=30)
        assert result["outcome"] == "unconfirmed"
        assert result["error"] == "execution_revoked"
        assert result["observed_outcome"] == "succeeded"
        assert "response" not in result
        effects = deployment.read_effects("network-effects.jsonl")
        assert effects == [{"path": "/held"}]
        deployment.note("late_http_effect_observed_not_acknowledged_as_success", result)
        second = deployment.rpc("POST", "/shutdown", {})
        assert second["terminated"] is True
        assert second["receipt"]["shutdown_confirmed"] is True
        assert second["receipt"]["workers"][0]["runtime_id"] == deployment.worker_id
        deployment.note("retry_confirms_matching_settled_shutdown", second)
        events = deployment.collect()
        proof = {"result": "PASS", "cases": deployment.records,
                 "agt_audit": deployment.agt_audit, "substrate_events": events,
                 "observed_http_effects": effects}
        serialized = json.dumps(proof, indent=2, default=str)
        assert not any(token in serialized for token in deployment.tokens.values())
        (HERE / ".local" / "network-stop-proof.json").write_text(serialized + "\n")
    finally:
        deployment.close()
