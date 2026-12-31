---
title: "AGT and Governance Substrate"
last_reviewed: 2026-10-30
owner: community
---

# AGT and Governance Substrate

<!-- cspell:ignore autocrlf basetemp longpaths noexec nosuid -->

> Status: experimental, community-maintained example for RFC #4298.

This optional example puts AGT's native policy enforcement before independent
Governance Substrate authorization and execution. Both must permit an action.
It changes no AGT core package, replaces no policy logic, and requires no model,
API key, paid service, or internet connection at runtime.

## Architecture

```text
Untrusted Docker worker (no network; non-root; read-only root)
    -> permitted Unix tool socket
    -> trusted AGT controller: run_tool(..., mode=ENFORCE)
    -> Governance Substrate /authorizations: independent permission check
    -> one-use grant -> /executions -> local SMTP/HTTP/file effect

Trusted operator -> AGT KillSwitch callback -> authenticated stop handler
    -> Substrate.set_circuit() -> Docker supervisor
    -> confirmed exit/removal of the bound immutable worker ID
```

The controller passes only AGT's approved effective arguments. An AGT denial
never reaches substrate authorization; a substrate denial never reaches
execution. Human approval is bound to the exact action, not a general override.

Evidence ties the call ID, DID and session to the native AGT decision, substrate
authorization event, grant hash, execution event, generation/container IDs, and
shutdown receipt. Raw grants and credentials are never returned to the worker.

## Prerequisites and Build

- Docker Engine with Compose and Linux containers (tested on Docker Desktop).
- Python 3.12 and Git on the trusted host; pytest for the deployment regressions.
- Governance Substrate source matching [gov-substrate-source.json](gov-substrate-source.json):
  published commit `a2c884b56e7a0159676c6b0fb9de0e516b10d778`.
  Unmodified v0.7.0 is not sufficient.

Supply the external checkout explicitly; the scripts never clone or download it.
Read [NOTICE.md](NOTICE.md) for ownership and the external AGPL license boundary.
The external source is mounted read-only, not copied into AGT or its core packages.
The manifest records the published commit and all runtime
source-file hashes. Validation rejects missing, extra, or modified runtime files
before launching Docker. The pinned commit is not a new tagged release.

Prepare a separate external checkout in a new directory on the trusted host. Do
not replace the pinned hashes to accept a different source tree. From the AGT root:

```powershell
$pin = Get-Content -Raw examples/gov-substrate/gov-substrate-source.json | ConvertFrom-Json
$gov = 'E:\gov-substrate-rotation'
git clone --config core.autocrlf=false --config core.longpaths=true --no-checkout $pin.repository $gov
if ($LASTEXITCODE -ne 0) { throw 'External checkout failed' }
git -C $gov checkout --detach $pin.commit
if ($LASTEXITCODE -ne 0) { throw 'Pinned checkout failed' }
```

The AGPL source stays in the external checkout. This example's scripts neither
download nor vendor it; reviewers can reproduce the pinned public source.

From the AGT repository root:

```powershell
docker build -f examples/gov-substrate/Dockerfile.controller -t agt-gov-example-controller:local .
docker build -f examples/gov-substrate/Dockerfile.substrate -t agt-gov-example-substrate:rotation-candidate examples/gov-substrate
docker build -f examples/gov-substrate/Dockerfile.worker -t agt-gov-example-worker:local examples/gov-substrate
```

Builds need registry/package access to obtain the base images, Python packages,
and Rust crates. The controller compiles the real native AGT SDK from the current
checkout with its Cargo lockfile. After building, runtime uses only these local
images (`pull_policy: never`), the supplied checkout, and local receivers.
Dependencies are confined to this example's images; AGT core gains none.

## Run the Minimal Example

```powershell
cd examples/gov-substrate
python -B run_example.py --gov-source E:\gov-substrate-rotation
```

The example starts a real isolated scripted worker, delivers an allowed message
to a local SMTP receiver, proves denial by each system with no extra delivery,
rejects grant reuse, checks an unavailable substrate, and verifies worker removal
through AGT's shutdown callback. It then recomputes the substrate audit chain and
checks event/grant/shutdown correlation. Expected: nine `PASS` checks and an
evidence path at `.local/example-proof.json`.

Only the trusted host invokes administrator and Docker inspection commands.
The worker receives only its tool socket and private temporary storage: no
substrate socket, workspace, operator credentials, grant, or Docker socket.

## Failure Behavior

If substrate authorization is unreachable, the bridge returns `decision: deny`,
`reason: substrate_unavailable`, and `outcome: unconfirmed`. It does not invoke
execution, retry automatically, or fall back to an ungoverned executor.

If transport fails during execution, the response is also unconfirmed: an effect
could already have occurred, so callers must not treat it as successful or retry
blindly. An absent substrate during startup fails the bounded readiness check
and cleans up the test deployment. Missing or incorrect shutdown credentials or
worker-ID confirmation produce `terminated: false`, never a success claim.

## Tests

The native contract suite uses the actual native AGT runtime with recording
clients; it is distinct from real execution evidence. From the repository root:

```powershell
$example = (Resolve-Path examples/gov-substrate).Path
$gov = (Resolve-Path 'E:\gov-substrate-rotation').Path
docker run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,size=64m -e PYTHONPATH=/agt:/integration:/gov/src -v "${example}:/integration:ro" -v "${gov}:/gov:ro" agt-gov-example-controller:local python -B -m unittest -v test_bridge test_operations test_review_regressions
```

The eleven native contract tests cover effective-argument transformation,
approval binding, both denial paths, evidence correlation, transport failure at
authorization/execution/dispatch, and exact shutdown receipts.
The operational regressions also cover audit recovery, durable call IDs, storage
failure, bounded admission, private files, and stale-socket recovery. These use
controlled clients, not real execution receivers.
The five review regressions cover ambiguous execution errors and authenticated
shutdown retries, including callbacks that have timed out but are still draining.

For the minimal example and full real Docker regression:

```powershell
cd examples/gov-substrate
$env:GOV_SUBSTRATE_SOURCE = 'E:\gov-substrate-rotation'
python -B -m pytest -c pytest.ini test_source_pin.py
New-Item -ItemType Directory -Force .local | Out-Null
python -B -m pytest -c pytest.ini test_integration.py test_rotation_with_agt.py test_shutdown_with_network.py -v -s --basetemp .local/pytest
```

Expected: five source-pin tests and five passing Docker tests. The full regression
also checks real 120-second
grant expiry, approval pending/rejection, altered requests, revocation, actual
HTTP/file effects, bypass attempts, forced termination, late completion, and
unconfirmed shutdown. It waits for expiry before launching the worker to respect
the real supervisor's separate 120-second lifetime. Generated full evidence is
`.local/proof.json`; credentials, databases and runtime files remain ignored.
The third test checks real concurrent execution and duplicate requests,
controller crash/restart, backend outage/recovery, resource limits, and private
state-file permissions. Its evidence is `.local/production-proof.json`.
It also rotates the bridge's shutdown credential and checks that a registry
credential change against the existing database fails closed.
The fourth test proves audited credential rotation with actual AGT execution
and shutdown before and after the change. It checks retired credentials,
maintenance authentication and target binding, the rotation receipt, denied
and approved actions, one-use grants, audit preservation, and worker removal.
Its evidence is `.local/agt-rotation-proof.json`.
The fifth test holds an actual HTTP request open while AGT shuts down the worker.
It requires unconfirmed shutdown until the request settles, rejects the late
completion, and then verifies the matching shutdown receipt. Its evidence is
`.local/network-stop-proof.json`.

## Single-Host Operations

The generated deployment uses one trusted Linux/Docker host and one controller
for the configured identity and session. Docker's init process and
`unless-stopped` restart policy apply to services, not workers. A service restart
does not automatically re-execute an interrupted action or resume human approval.

The controller stores claimed call IDs, worker bindings, the shutdown latch, and
acknowledged AGT audit entries in the private `controller_state` volume. Audit
writes use SQLite transactions with full synchronization before returning a
result. On restart, the controller verifies the stored chain and restores its
original entries and root. A second controller cannot use the same state file.
Storage failure blocks execution or returns an unconfirmed error, not success.
An action may have taken effect before an audit-write failure; reconcile its
substrate evidence rather than submitting it with a new call ID.

Previously claimed call IDs remain rejected after restart, even if their prior
result is unknown. Pending approvals and prepared handles are not restored.
The controller requires exact live-worker IDs or verified substrate reconciliation
receipts before accepting changed worker bindings. A substrate restart uses its
existing orphan-worker reconciliation; it does not silently resume old workers.
The persisted shutdown latch requires deliberate operator recovery, not restart.

Configuration is staged into separate, owner-only volumes for the controller
and substrate; JSON files and the controller database have mode `0600`. The
worker sees none of these volumes. Credentials are loaded at startup. To rotate
the bridge's `control_token`, stop admission and workers, replace that token in
both private configurations, and restart the services together. Old shutdown
credentials are then rejected. The pinned Gov-Substrate source supports audited
agent, operator, and circuit-credential rotation against the existing database.
Changing credentials without that migration still fails closed. The procedure
below requires planned maintenance, restart, and new sessions, not uninterrupted
hot rotation. Do not edit the database or discard audit history to bypass a check.
Preserve the identity/session and state volumes; deleting them is a new
deployment, not crash recovery.

### Planned Credential Rotation

Only the trusted operator may perform this procedure. Stop admitting work first;
never expose the substrate or operator sockets to the worker. The Docker test
`test_rotation_with_agt.py` is the executable example with disposable credentials.

1. Use AGT's shutdown path to terminate the bound worker. Confirm the substrate
   shutdown receipt and Docker removal. Retain the controller audit and stopped
   latch; do not clear them to reuse the old session.
2. On the root-only `/operator/stop.sock`, call `POST /maintenance/stop` with the
   native circuit credential. Supply the bound `agent_did`, `session_id`, `actor`,
   and current `registry_hash`. Require `shutdown_confirmed: true` for the global
   stop. The bridge's `control_token` cannot authorize maintenance.
3. On the private substrate API socket, call `POST /credentials/rotate` with the
   current operator credential, the complete replacement `credentials` mapping
   (`tokens`, `operator_token`, `circuit_operator_token`, `audit_reader_token`),
   and a reason. This changes credentials only, not capabilities. Retain the
   returned event ID and new registry hash. Old sessions and grants are revoked,
   and the old process retires; no execution resumes automatically.
4. Stop controller and substrate services. Stage the replacement credentials in
   their separate private configurations, including a new bridge `control_token`.
   Keep the same substrate database. Explicitly configure a new AGT session ID
   and a new controller state filename in the existing state volume. Retain the
   old controller database and its stopped latch unchanged.
5. Start only the substrate. Verify the preserved audit history and rotation
   event. On `/operator/stop.sock`, call `POST /maintenance/resume` with the new
   circuit credential, the new bound identity/session, the new `registry_hash`,
   and `rotation_event_id`. A missing or mismatched rotation receipt is rejected.
   The handler clears the actor stop and then the global stop through the native
   circuit API and prepares fresh sealed input.
6. Start the controller. It creates a new substrate session; it does not restore
   old approvals or prepared handles. Verify health, one permitted action,
   independent denial by each system, and shutdown of the new exact worker.

No raw credential belongs in retained evidence. The regression recomputes both
AGT audit roots and the substrate chain, checks grant/session/registry bindings
across the rotation event, and compares the retained old database contents.

Requests have a 64 KiB body limit, a five-second total body-read deadline, and
bounded admission: eight tool/API requests, four controller-admin requests, and
two operator-stop requests. The bridge allows eight in-flight actions and up to
64 prepared handles retained for five minutes (substrate grant expiry still
applies). A session retains at most 10,000 claimed call IDs and fails closed at
capacity; it never evicts IDs to admit new work. The substrate admits at most
four concurrent workers. Saturation returns a denial or HTTP `503` without
automatic retries. Denied/replayed attempts still create audit data: disk usage
needs operator monitoring and retention outside this example.

Workers have 128 MiB memory, half a CPU, and 32 processes; services have 512 MiB,
one CPU, and 128 processes. The controller's Docker health check tests state,
session, circuit, Docker, SMTP availability, and worker reconciliation through
the backend. It
returns HTTP `503` when readiness cannot be confirmed. Docker marks an unhealthy
container but does not restart it solely because it is unhealthy; the operator
must monitor health, disk capacity, and unconfirmed outcomes. These finite
regressions are not a long-duration load test or host-failure durability test.

## Evidence, Cleanup and Limits

The [historical proof](https://github.com/electricwolfemarshmallowhypertext/ms-agt/blob/390404b254170765705985a3263fd02ee97dcd29/examples/gov-substrate/evidence/proof.json)
records the original 25-check deployment on AGT `ae8c1aed`. It is retained on the
original fork commit, not presented as a run against current main. Reproduce the
current example with the commands above; generated proof records the actual AGT
revision, source hashes, image identities, receiver observations and audit data.

Every run creates unique Compose projects, volumes, synthetic data and random
test-only credentials. `finally` cleanup removes only that deployment and its
tracked worker IDs; no Docker prune or global cleanup is used. If interrupted,
use the exact project and Compose file from `.local/<project>/` with
`docker compose -p <project> -f .local/<project>/compose.json down --volumes --remove-orphans`,
then remove only worker IDs belonging to that project.
These commands intentionally destroy disposable test state. Do not use
`down --volumes` to restart a deployment whose audit history must be retained.
Back up the controller and substrate state together with writers stopped; this
example does not supply automated backup/restore or external audit witnessing.

The Docker host, controller and substrate/operator service are trusted. Docker
control is available only to the substrate service. Separate credential-free
SMTP and HTTP receivers observe effects. The substrate joins the SMTP receiver's
network namespace because the pinned SMTP adapter requires loopback; restarting
the
substrate does not discard that receiver's namespace. If the SMTP receiver is
recreated, restart the substrate after it to join its new namespace. No host
ports are published.

This demonstrates one local Docker configuration, not universal confinement,
an independent external witness, or resistance to a compromised host/kernel.
SMTP receipt is not final mailbox delivery; HTTP arrival is not a remote
business outcome. No hosted AI model is used. Maintainer acceptance, including
review of external dependency licensing, remains separate from local validation.
