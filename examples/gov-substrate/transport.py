# Copyright (c) Microsoft Corporation. Licensed under the MIT License.
"""Local role-separated JSON transport for the integration example."""

# cspell:ignore PEERCRED getsockopt RDWR geteuid ECONNREFUSED EADDRINUSE

import asyncio
import errno
import fcntl
import json
import os
import socket
import stat
import struct
import threading
from pathlib import Path

import httpx
import uvicorn
from starlette.responses import JSONResponse
from state import private_open


class UnixClient:
    def __init__(self, path, token=None, timeout=30):
        self.path, self.token, self.timeout = str(path), token, timeout

    def request(self, method, path, body=None, session=None):
        headers = {}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        if session:
            headers["X-Session-Token"] = session
        with httpx.Client(
            transport=httpx.HTTPTransport(uds=self.path),
            base_url="http://localhost",
            timeout=self.timeout,
            trust_env=False,
        ) as client:
            response = client.request(method, path, json=body, headers=headers)
            response.raise_for_status()
            return response.json()


class RoleSocket(socket.socket):
    def __init__(self, path, uid, mode):
        super().__init__(socket.AF_UNIX, socket.SOCK_STREAM)
        self.uid = uid
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._owner = private_open(path + ".lock", os.O_CREAT | os.O_RDWR)
        try:
            fcntl.flock(self._owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if os.path.lexists(path):
                info = os.lstat(path)
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
                    raise PermissionError(
                        "refusing to replace an unowned or non-socket path"
                    )
                probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    probe.connect(path)
                except OSError as exc:
                    if exc.errno != errno.ECONNREFUSED:
                        raise
                    os.unlink(path)
                else:
                    raise OSError(errno.EADDRINUSE, "socket is still active")
                finally:
                    probe.close()
            self.bind(path)
            Path(path).chmod(mode)
            self.listen(128)
        except BaseException:
            self.close()
            raise

    def close(self):
        super().close()
        owner = getattr(self, "_owner", None)
        if owner is not None:
            os.close(owner)
            self._owner = None

    def accept(self):
        connection, address = super().accept()
        try:
            credentials = connection.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, 12
            )
            allowed = struct.unpack("3i", credentials)[1] == self.uid
        except (OSError, struct.error):
            allowed = False
        if not allowed:
            connection.close()
            raise ConnectionAbortedError("unauthorized local peer")
        return connection, address


def serve_roles(roles):
    """Each socket has its own application and permitted Linux peer UID."""
    servers, threads = [], []
    for application, path, uid, mode in roles:
        listener = RoleSocket(path, uid, mode)
        server = uvicorn.Server(
            uvicorn.Config(application, log_level="error", timeout_keep_alive=5)
        )
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]})
        thread.start()
        servers.append(server)
        threads.append(thread)
    try:
        for thread in threads:
            thread.join()
    finally:
        for server in servers:
            server.should_exit = True
        for thread in threads:
            thread.join(30)


class RequestLimits:
    def __init__(self, app, max_inflight=8, max_body=65536, body_timeout=5):
        if max_inflight < 1 or max_body < 1 or body_timeout <= 0:
            raise ValueError("request limits must be positive")
        self.app, self.max_body = app, max_body
        self.body_timeout = body_timeout
        self.slots = threading.BoundedSemaphore(max_inflight)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        if not self.slots.acquire(blocking=False):
            return await JSONResponse({"detail": "request capacity reached"}, 503)(
                scope, receive, send
            )
        try:
            chunks, size = [], 0
            try:
                async with asyncio.timeout(self.body_timeout):
                    while True:
                        message = await receive()
                        if message["type"] == "http.disconnect":
                            return
                        size += len(message.get("body", b""))
                        if size > self.max_body:
                            return await JSONResponse(
                                {"detail": "request body too large"}, 413
                            )(scope, receive, send)
                        chunks.append(message.get("body", b""))
                        if not message.get("more_body"):
                            break
            except TimeoutError:
                return await JSONResponse({"detail": "request body timed out"}, 408)(
                    scope, receive, send
                )
            body = b"".join(chunks)
            delivered = False

            async def bounded_receive():
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            await self.app(scope, bounded_receive, send)
        finally:
            self.slots.release()


if __name__ == "__main__":
    import sys

    body = json.loads(sys.argv[4]) if len(sys.argv) > 4 else None
    print(json.dumps(UnixClient(sys.argv[1]).request(sys.argv[2], sys.argv[3], body)))
