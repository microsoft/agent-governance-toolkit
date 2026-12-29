// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { installPackage } from "../lib/cli.mjs";

const PACKAGE_ROOT = dirname(fileURLToPath(new URL("../package.json", import.meta.url)));
const REQUEST_TIMEOUT_MS = 5000;
const STATELESS_META = {
  clientInfo: {
    name: "agt-parity-test",
    version: "1.0.0",
  },
  capabilities: {},
};

test("bundled MCP server handles initialize, tools/list, and tools/call over stdio", async () => {
  const root = await mkdtemp(join(tmpdir(), "agt-antigravity-mcp-server-"));
  const antigravityHome = join(root, ".antigravity");

  await installPackage({ antigravityHome, packageRoot: PACKAGE_ROOT });
  const serverPath = join(antigravityHome, "extensions", "agt-global-policy", "mcp", "server.mjs");
  const child = spawn(process.execPath, [serverPath], {
    stdio: ["pipe", "pipe", "pipe"],
  });

  try {
    const initialize = await request(child, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: {
          name: "agt-test",
          version: "1.0.0",
        },
      },
    });
    assert.equal(initialize.result.protocolVersion, "2024-11-05");
    assert.equal(initialize.result.serverInfo.name, "agt-global-policy");

    child.stdin.write(encodeMessage({
      jsonrpc: "2.0",
      method: "notifications/initialized",
      params: {},
    }));

    const listTools = await request(child, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
      params: {},
    });
    assert.deepEqual(
      listTools.result.tools.map(({ name }) => name),
      ["agt_policy_status", "agt_policy_check_text"],
    );

    const policyStatus = await request(child, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "agt_policy_status",
        arguments: {},
      },
    });
    const parsedStatus = JSON.parse(policyStatus.result.content[0].text);
    assert.equal(typeof parsedStatus.summary, "string");
    assert.equal(typeof parsedStatus.status.mode, "string");

    const missingText = await request(child, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "agt_policy_check_text",
        arguments: {},
      },
    });
    assert.equal(missingText.result.isError, true);
    assert.match(missingText.result.content[0].text, /text.*required/i);
  } finally {
    child.kill();
    await rm(root, { recursive: true, force: true });
  }
});

test("server/discover matches legacy capability and tool declarations over stdio", async () => {
  await withServer("agt-antigravity-mcp-discover-", async (child) => {
    const initialize = await request(child, {
      jsonrpc: "2.0",
      id: 10,
      method: "initialize",
      params: { protocolVersion: "2024-11-05" },
    });
    const listTools = await request(child, {
      jsonrpc: "2.0",
      id: 11,
      method: "tools/list",
      params: {},
    });
    const discover = await request(child, {
      jsonrpc: "2.0",
      id: 12,
      method: "server/discover",
      params: {},
      _meta: STATELESS_META,
    });

    assert.equal(initialize.result.protocolVersion, "2024-11-05");
    assert.equal(discover.result.protocolVersion, "2026-07-28");
    assert.deepEqual(discover.result.capabilities, initialize.result.capabilities);
    assert.deepEqual(discover.result.serverInfo, initialize.result.serverInfo);
    assert.deepEqual(discover.result.tools, listTools.result.tools);
    assert.equal("sessionId" in discover.result, false);
  });
});

test("stateless tools/list validates per-request _meta over stdio", async () => {
  await withServer("agt-antigravity-mcp-meta-list-", async (child) => {
    const accepted = await request(child, {
      jsonrpc: "2.0",
      id: 13,
      method: "tools/list",
      params: {},
      _meta: STATELESS_META,
    });
    const rejected = await request(child, {
      jsonrpc: "2.0",
      id: 14,
      method: "tools/list",
      params: {},
      _meta: { capabilities: {} },
    });

    assert.deepEqual(accepted.result.tools.map(({ name }) => name), [
      "agt_policy_status",
      "agt_policy_check_text",
    ]);
    assert.equal(rejected.error.code, -32001);
  });
});

test("stateless tools/call rejects missing caller identity after discovery over stdio", async () => {
  await withServer("agt-antigravity-mcp-meta-deny-", async (child) => {
    const discover = await request(child, {
      jsonrpc: "2.0",
      id: 15,
      method: "server/discover",
      params: {},
      _meta: STATELESS_META,
    });
    const rejected = await request(child, {
      jsonrpc: "2.0",
      id: 16,
      method: "tools/call",
      params: {
        name: "agt_policy_status",
        arguments: {},
      },
      _meta: { capabilities: {} },
    });

    assert.equal(discover.result.protocolVersion, "2026-07-28");
    assert.equal(rejected.error.code, -32001);
    assert.equal("result" in rejected, false);
  });
});

test("stateless tools/call preserves caller context over stdio", async () => {
  await withServer("agt-antigravity-mcp-meta-call-", async (child) => {
    const response = await request(child, {
      jsonrpc: "2.0",
      id: 17,
      method: "tools/call",
      params: {
        name: "agt_policy_status",
        arguments: {},
      },
      _meta: STATELESS_META,
    });

    assert.deepEqual(response.result._meta, STATELESS_META);
    assert.equal(response.result.isError, undefined);
  });
});

test("legacy lifecycle remains compatible and terminal outcomes stay distinct over stdio", async () => {
  await withServer("agt-antigravity-mcp-compat-", async (child) => {
    const initialize = await request(child, {
      jsonrpc: "2.0",
      id: 18,
      method: "initialize",
      params: { protocolVersion: "2024-11-05" },
    });
    child.stdin.write(encodeMessage({
      jsonrpc: "2.0",
      method: "notifications/initialized",
      params: {},
    }));
    const compatibilityFallback = await request(child, {
      jsonrpc: "2.0",
      id: 19,
      method: "tools/call",
      params: {
        name: "agt_policy_status",
        arguments: {},
      },
    });
    const allow = await request(child, {
      jsonrpc: "2.0",
      id: 20,
      method: "tools/call",
      params: {
        name: "agt_policy_status",
        arguments: {},
      },
      _meta: STATELESS_META,
    });
    const deny = await request(child, {
      jsonrpc: "2.0",
      id: 21,
      method: "tools/call",
      params: {
        name: "agt_policy_status",
        arguments: {},
      },
      _meta: { capabilities: {} },
    });

    assert.equal(initialize.result.protocolVersion, "2024-11-05");
    assert.equal(compatibilityFallback.result.isError, undefined);
    assert.notDeepEqual(allow.result, deny.error ?? deny.result);
    assert.notDeepEqual(allow.result, compatibilityFallback.result);
    assert.notDeepEqual(deny.error ?? deny.result, compatibilityFallback.result);
  });
});

test("bundled MCP server completes a newline-delimited JSON handshake over stdio", async () => {
  await withServer("agt-antigravity-mcp-ndjson-handshake-", async (child) => {
    const initialize = await request(child, {
      jsonrpc: "2.0",
      id: 30,
      method: "initialize",
      params: { protocolVersion: "2024-11-05" },
    });
    child.stdin.write(encodeMessage({
      jsonrpc: "2.0",
      method: "notifications/initialized",
      params: {},
    }));
    const listTools = await request(child, {
      jsonrpc: "2.0",
      id: 31,
      method: "tools/list",
      params: {},
      _meta: STATELESS_META,
    });
    const discover = await request(child, {
      jsonrpc: "2.0",
      id: 32,
      method: "server/discover",
      params: {},
      _meta: STATELESS_META,
    });

    assert.equal(initialize.result.serverInfo.name, "agt-global-policy");
    assert.deepEqual(listTools.result.tools.map(({ name }) => name), [
      "agt_policy_status",
      "agt_policy_check_text",
    ]);
    assert.equal(discover.result.protocolVersion, "2026-07-28");
  });
});

test("bundled MCP server frames responses as newline-delimited JSON", async () => {
  await withServer("agt-antigravity-mcp-ndjson-frame-", async (child) => {
    const raw = await rawResponse(child, { jsonrpc: "2.0", id: 33, method: "ping", params: {} });

    assert.ok(raw.endsWith("\n"));
    assert.equal(raw.indexOf("\n"), raw.length - 1);
    assert.deepEqual(JSON.parse(raw), { jsonrpc: "2.0", id: 33, result: {} });
  });
});

test("bundled MCP server handles a newline-delimited frame split across writes", async () => {
  await withServer("agt-antigravity-mcp-ndjson-split-", async (child) => {
    const frame = Buffer.from(
      encodeMessage({ jsonrpc: "2.0", id: 34, method: "ping", params: { note: "Привет" } }),
      "utf8",
    );
    const characterStart = frame.indexOf(Buffer.from("Привет", "utf8"));
    assert.notEqual(characterStart, -1);

    const response = await requestFrame(child, [
      frame.subarray(0, characterStart + 1),
      frame.subarray(characterStart + 1),
    ]);

    assert.deepEqual(response, { jsonrpc: "2.0", id: 34, result: {} });
  });
});

test("bundled MCP server still reads legacy Content-Length requests", async () => {
  await withServer("agt-antigravity-mcp-legacy-read-", async (child) => {
    const response = await requestFrame(
      child,
      encodeLegacyContentLengthFrame({ jsonrpc: "2.0", id: 35, method: "ping", params: {} }),
    );

    assert.deepEqual(response, { jsonrpc: "2.0", id: 35, result: {} });
  });
});

test("bundled MCP server rejects a legacy frame without Content-Length", async () => {
  await withServer("agt-antigravity-mcp-legacy-bad-header-", async (child) => {
    const response = await requestFrame(
      child,
      'Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n{"jsonrpc":"2.0","id":36,"method":"ping"}',
    );

    assert.equal(response.error.code, -32700);
    assert.equal(response.error.message, "Missing or invalid Content-Length header.");
  });
});

test("bundled MCP server rejects a malformed newline-delimited line", async () => {
  await withServer("agt-antigravity-mcp-bad-json-", async (child) => {
    const response = await requestFrame(child, "{not json}\n");

    assert.equal(response.error.code, -32700);
    assert.equal(response.error.message, "Invalid JSON payload.");
  });
});

test("bundled MCP server answers a request after a stray header-like line", async () => {
  await withServer("agt-antigravity-mcp-stray-header-", async (child) => {
    const response = await requestFrame(child, "hello: world\n");

    assert.equal(response.error.code, -32700);
    assert.equal(response.error.message, "Invalid JSON payload.");
    assert.deepEqual(
      await request(child, { jsonrpc: "2.0", id: 37, method: "ping", params: {} }),
      { jsonrpc: "2.0", id: 37, result: {} },
    );
  });
});

test("bundled MCP server reads an LF-only Content-Length line as JSON", async () => {
  await withServer("agt-antigravity-mcp-lf-header-", async (child) => {
    const response = await requestFrame(child, "Content-Length: 12\n");

    assert.equal(response.error.code, -32700);
    assert.equal(response.error.message, "Invalid JSON payload.");
    assert.deepEqual(
      await request(child, { jsonrpc: "2.0", id: 38, method: "ping", params: {} }),
      { jsonrpc: "2.0", id: 38, result: {} },
    );
  });
});

for (const value of ["-5", "-999999", "+5", "12abc", "1e2", "5.0", "0x10", "5 5", "9007199254740992", "5\n", "\u00a05"]) {
  test(`bundled MCP server rejects Content-Length ${JSON.stringify(value).replace("\u00a0", "\\u00a0")}`, async () => {
    await withServer("agt-antigravity-mcp-invalid-length-", async (child) => {
      const body = value === "-999999" ? "" : JSON.stringify({ jsonrpc: "2.0", id: 40, method: "ping" });
      const prefix = value.includes("\n") ? "Content-Type: application/vscode-jsonrpc\r\n" : "";
      await assertRejectedFrame(child, `${prefix}Content-Length: ${value}\r\n\r\n${body}`, "Missing or invalid Content-Length header.");
    });
  });
}

test("bundled MCP server rejects an empty Content-Length value", async () => {
  await withServer("agt-antigravity-mcp-empty-length-", async (child) => {
    await assertRejectedFrame(child, "Content-Length: \t\r\n\r\n", "Missing or invalid Content-Length header.");
  });
});

test("bundled MCP server rejects an oversized declared length before its body arrives", async () => {
  await withServer("agt-antigravity-mcp-large-length-", async (child) => {
    await assertRejectedFrame(child, "Content-Length: 5242881\r\n\r\n", "JSON-RPC message exceeds maximum size.");
  });
});

test("bundled MCP server rejects an oversized declared length and drops the request behind it", async () => {
  await withServer("agt-antigravity-mcp-large-length-buffered-", async (child) => {
    const next = { jsonrpc: "2.0", id: 42, method: "ping" };
    await assertRejectedFrame(
      child,
      `Content-Length: 5242881\r\n\r\n${encodeMessage(next)}`,
      "JSON-RPC message exceeds maximum size.",
    );
  });
});

for (const [title, header] of [
  ["8209-byte header with 8193 digits", `Content-Length: ${"1".repeat(8193)}`],
  ["8212-byte header with 8193 filler bytes after its first line", `Content-Length: 1\r\n${"x".repeat(8193)}`],
  ["8193-byte header with two-byte characters after its first line", `Content-Length: 1\r\n${"é".repeat(4087)}`],
]) {
  test(`bundled MCP server rejects an unterminated ${title}`, async () => {
    await withServer("agt-antigravity-mcp-large-header-", async (child) => {
      await assertRejectedFrame(child, header, "MCP header exceeds maximum size.");
    });
  });
}

test("bundled MCP server rejects a complete 8193-byte header", async () => {
  await withServer("agt-antigravity-mcp-complete-header-", async (child) => {
    const header = "Content-Length: 1\r\nX-Note: ";
    await assertRejectedFrame(child, `${header}${"é".repeat(4083)}\r\n\r\n0`, "MCP header exceeds maximum size.");
  });
});

for (const [title, value] of [
  ["a tab before", "\t"],
  ["a space after", " "],
  ["a tab after", "\t"],
]) {
  test(`bundled MCP server accepts a legacy frame with ${title} the Content-Length value`, async () => {
    await withServer("agt-antigravity-mcp-length-whitespace-", async (child) => {
      const body = JSON.stringify({ jsonrpc: "2.0", id: 40, method: "ping" });
      const length = title === "a tab before" ? `${value}${Buffer.byteLength(body)}` : `${Buffer.byteLength(body)}${value}`;
      assert.deepEqual(await requestFrame(child, `Content-Length: ${length}\r\n\r\n${body}`), { jsonrpc: "2.0", id: 40, result: {} });
    });
  });
}

for (const split of [null, 0, 1, 2, 3]) {
  const title = split === null ? "sent in one write with its body" : `with ${split} separator bytes in the first write`;
  test(`bundled MCP server accepts an 8192-byte header ${title}`, async () => {
    await withServer("agt-antigravity-mcp-header-boundary-", async (child) => {
      const body = JSON.stringify({ jsonrpc: "2.0", id: 40, method: "ping" });
      const prefix = `Content-Length: ${Buffer.byteLength(body)}\r\nX-Note: `;
      const frame = Buffer.from(`${prefix}${"x".repeat(8192 - Buffer.byteLength(prefix))}\r\n\r\n${body}`);
      const chunks = split === null ? frame : [frame.subarray(0, 8192 + split), frame.subarray(8192 + split)];
      await request(child, { jsonrpc: "2.0", id: 39, method: "ping" });
      assert.deepEqual(await requestFrame(child, chunks), { jsonrpc: "2.0", id: 40, result: {} });
    });
  });
}

test("bundled MCP server accepts a legacy body of exactly 5242880 bytes", async () => {
  await withServer("agt-antigravity-mcp-body-boundary-", async (child) => {
    const payload = sizedPing(5 * 1024 * 1024);
    assert.deepEqual(await requestFrame(child, encodeLegacyContentLengthFrame(payload)), { jsonrpc: "2.0", id: 40, result: {} });
  });
});

for (const size of [128 * 1024, 5 * 1024 * 1024]) {
  test(`bundled MCP server accepts a ${size}-byte JSON line`, async () => {
    await withServer("agt-antigravity-mcp-line-boundary-", async (child) => {
      assert.deepEqual(await request(child, sizedPing(size)), { jsonrpc: "2.0", id: 40, result: {} });
    });
  });
}

test("bundled MCP server rejects a 5242880-byte JSON line ended by CR LF and accepts a 5242879-byte one", async () => {
  await withServer("agt-antigravity-mcp-crlf-boundary-", async (child) => {
    // The limit counts the bytes before the LF, so the CR of a CR LF ending counts too.
    const lineOf = (size) => `${JSON.stringify(sizedPing(size))}\r\n`;
    assert.deepEqual(await requestFrame(child, lineOf(5 * 1024 * 1024 - 1)), { jsonrpc: "2.0", id: 40, result: {} });
    await assertRejectedFrame(child, lineOf(5 * 1024 * 1024), "JSON-RPC message exceeds maximum size.");
  });
});

test("bundled MCP server rejects an oversized JSON line completed by a later write and serves the next buffered request", async () => {
  await withServer("agt-antigravity-mcp-large-line-", async (child) => {
    const line = Buffer.from(encodeMessage(sizedPing(5 * 1024 * 1024 + 1)));
    const next = { jsonrpc: "2.0", id: 42, method: "ping" };
    await assertRejectedFrame(
      child,
      [line.subarray(0, line.length - 2), Buffer.concat([line.subarray(line.length - 2), Buffer.from(encodeMessage(next))])],
      "JSON-RPC message exceeds maximum size.",
      [{ jsonrpc: "2.0", id: 42, result: {} }],
    );
  });
});

for (const prefix of ["{", "["]) {
  test(`bundled MCP server rejects an unterminated 5242881-byte JSON buffer starting with ${prefix}`, async () => {
    await withServer("agt-antigravity-mcp-unterminated-", async (child) => {
      await assertRejectedFrame(
        child,
        prefix + (prefix === "{" ? "é".repeat(2621440) : " ".repeat(5 * 1024 * 1024)),
        "JSON-RPC message exceeds maximum size.",
      );
    });
  });
}

for (const legacy of [false, true]) {
  test(`bundled MCP server accepts a large ${legacy ? "legacy" : "newline-delimited"} message split across writes`, async () => {
    await withServer("agt-antigravity-mcp-large-split-", async (child) => {
      const payload = sizedPing(16 * 1024);
      const frame = Buffer.from(legacy ? encodeLegacyContentLengthFrame(payload) : encodeMessage(payload));
      assert.deepEqual(await requestFrame(child, [frame.subarray(0, 8193), frame.subarray(8193)]), { jsonrpc: "2.0", id: 40, result: {} });
    });
  });
}

test("bundled MCP server rejects trailing characters in Content-Length", async () => {
  await withServer("mcp-invalid-length-suffix-", async (server) => {
    await assertRejectedFrame(server, 'Content-Length: 40:3\r\n\r\n{"jsonrpc":"2.0","id":9,"method":"ping"}', "Missing or invalid Content-Length header.");
  });
});

function sizedPing(size) {
  const payload = { jsonrpc: "2.0", id: 40, method: "ping", params: { note: "é" } };
  payload.params.note += "x".repeat(size - Buffer.byteLength(JSON.stringify(payload)));
  return payload;
}

async function assertRejectedFrame(child, frame, message, bufferedReplies = []) {
  await request(child, { jsonrpc: "2.0", id: 39, method: "ping" });
  let output = "";
  const onData = (chunk) => { output += chunk.toString("utf8"); };
  child.stdout.on("data", onData);
  try {
    const error = { jsonrpc: "2.0", id: null, error: { code: -32700, message } };
    assert.deepEqual(await requestFrame(child, frame), error);
    await new Promise((resolve) => setTimeout(resolve, 20));
    const ping = { jsonrpc: "2.0", id: 41, result: {} };
    assert.deepEqual(await request(child, { jsonrpc: "2.0", id: 41, method: "ping" }), ping);
    assert.deepEqual(output.trim().split("\n").map((line) => JSON.parse(line)), [error, ...bufferedReplies, ping]);
  } finally {
    child.stdout.off("data", onData);
  }
}

async function withServer(prefix, callback) {
  const root = await mkdtemp(join(tmpdir(), prefix));
  const antigravityHome = join(root, ".antigravity");

  await installPackage({ antigravityHome, packageRoot: PACKAGE_ROOT });
  const serverPath = join(antigravityHome, "extensions", "agt-global-policy", "mcp", "server.mjs");
  const child = spawn(process.execPath, [serverPath], {
    stdio: ["pipe", "pipe", "pipe"],
  });

  try {
    await callback(child);
  } finally {
    child.kill();
    await rm(root, { recursive: true, force: true });
  }
}

function request(child, payload) {
  return requestFrame(child, encodeMessage(payload));
}

function requestFrame(child, frame, returnRaw = false) {
  const chunks = Array.isArray(frame) ? frame : [frame];
  const requestLabel = JSON.stringify(Buffer.concat(chunks.map((chunk) => Buffer.from(chunk))).toString("utf8").slice(0, 80));
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0);
    let settled = false;

    const cleanup = () => {
      clearTimeout(timer);
      child.stdout.off("data", onData);
      child.off("error", onError);
      child.off("exit", onExit);
    };
    const onError = (error) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      reject(error);
    };
    const onExit = (code, signal) => {
      onError(new Error(`MCP server exited before answering ${requestLabel} (code=${code}, signal=${signal ?? "none"}).`));
    };
    const onData = (chunk) => {
      if (settled) {
        return;
      }
      buffer = Buffer.concat([buffer, chunk]);
      let response;
      try {
        response = tryDecodeMessage(buffer);
      } catch (error) {
        const line = JSON.stringify(buffer.toString("utf8").split("\n")[0].slice(0, 80));
        onError(new Error(`Could not decode the response to ${requestLabel}: ${line}`, { cause: error }));
        return;
      }
      if (!response) {
        return;
      }
      settled = true;
      cleanup();
      resolve(returnRaw ? buffer.subarray(0, buffer.indexOf(0x0a) + 1).toString("utf8") : response);
    };
    const timer = setTimeout(() => {
      onError(new Error(`MCP server did not answer ${requestLabel} within ${REQUEST_TIMEOUT_MS} ms.`));
    }, REQUEST_TIMEOUT_MS);

    child.stdout.on("data", onData);
    child.on("error", onError);
    child.on("exit", onExit);
    void writeChunks(child, chunks).catch(onError);
  });
}

async function writeChunks(child, chunks) {
  for (const [index, chunk] of chunks.entries()) {
    child.stdin.write(chunk);
    if (index < chunks.length - 1) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
  }
}

function encodeMessage(payload) {
  return `${JSON.stringify(payload)}\n`;
}

// The read side still accepts legacy LSP frames, so the legacy tests drive the
// server with Content-Length input while it answers with NDJSON.
function encodeLegacyContentLengthFrame(payload) {
  const body = JSON.stringify(payload);
  return `Content-Length: ${Buffer.byteLength(body, "utf8")}\r\n\r\n${body}`;
}

function tryDecodeMessage(buffer) {
  const newlineIndex = buffer.indexOf(0x0a);
  if (newlineIndex === -1) {
    return null;
  }

  const line = buffer.subarray(0, newlineIndex).toString("utf8");
  assert.doesNotMatch(line, /^Content-Length:/i, "MCP server framed a response with an LSP header");

  return JSON.parse(line);
}

function rawResponse(child, payload) {
  return requestFrame(child, encodeMessage(payload), true);
}
