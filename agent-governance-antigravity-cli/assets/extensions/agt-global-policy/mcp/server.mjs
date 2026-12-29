// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import { fileURLToPath } from "node:url";

import { checkArbitraryText, formatPolicySummary, getPolicyStatus, loadPolicy } from "../lib/policy.mjs";

const SERVER_INFO = {
  name: "agt-global-policy",
  version: "3.3.0",
};
const PROTOCOL_VERSION = "2024-11-05";
const STATELESS_PROTOCOL_VERSION = "2026-07-28";
const JSONRPC_VERSION = "2.0";
const HEADER_SEPARATOR = Buffer.from("\r\n\r\n", "utf8");
// Other header-like lines must not stall later JSON messages waiting for a header separator.
const HEADER_LINE_PATTERN = /^[ \t]*(?:Content-Length|Content-Type):/i;
// Only the start of the buffer is inspected, so a large JSON line is never
// decoded just to decide which framing it uses.
const HEADER_PROBE_BYTES = 256;
const NEWLINE = 0x0a;
const MAX_HEADER_BYTES = 8 * 1024;
const MAX_FRAME_BYTES = 5 * 1024 * 1024;
const extensionRoot = fileURLToPath(new URL("..", import.meta.url));

const tools = [
  {
    name: "agt_policy_status",
    description: "Return the active AGT Antigravity policy runtime status and summary.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "agt_policy_check_text",
    description: "Run AGT poisoning, MCP, and prompt-defense checks against arbitrary text.",
    inputSchema: {
      type: "object",
      properties: {
        text: {
          type: "string",
          description: "The text to inspect.",
        },
      },
      required: ["text"],
      additionalProperties: false,
    },
  },
];

let inputBuffer = Buffer.alloc(0);

process.stdin.on("data", (chunk) => {
  inputBuffer = Buffer.concat([inputBuffer, chunk]);
  void drainInputBuffer();
});

// The MCP stdio transport is newline-delimited JSON. Legacy callers may still
// send LSP Content-Length frames, so both are accepted on the read side.
async function drainInputBuffer() {
  while (inputBuffer.length > 0) {
    if (startsWithHeaderLine(inputBuffer)) {
      const headerEnd = inputBuffer.indexOf(HEADER_SEPARATOR);
      if (headerEnd === -1) {
        // A separator prefix may already follow a header exactly at the limit.
        const separatorPrefix = [3, 2, 1].find((size) => inputBuffer.subarray(-size).equals(HEADER_SEPARATOR.subarray(0, size))) ?? 0;
        if (inputBuffer.length - separatorPrefix > MAX_HEADER_BYTES) {
          inputBuffer = Buffer.alloc(0);
          writeError(null, -32700, "MCP header exceeds maximum size.");
        }
        return;
      }
      if (headerEnd > MAX_HEADER_BYTES) {
        inputBuffer = Buffer.alloc(0);
        writeError(null, -32700, "MCP header exceeds maximum size.");
        return;
      }

      const headerText = inputBuffer.subarray(0, headerEnd).toString("utf8");
      const contentLength = getContentLength(headerText);
      if (contentLength === null) {
        inputBuffer = Buffer.alloc(0);
        writeError(null, -32700, "Missing or invalid Content-Length header.");
        return;
      }

      if (contentLength > MAX_FRAME_BYTES) {
        inputBuffer = Buffer.alloc(0);
        writeError(null, -32700, "JSON-RPC message exceeds maximum size.");
        return;
      }

      const messageStart = headerEnd + HEADER_SEPARATOR.length;
      const messageEnd = messageStart + contentLength;
      if (inputBuffer.length < messageEnd) {
        return;
      }

      const payload = inputBuffer.subarray(messageStart, messageEnd).toString("utf8");
      inputBuffer = inputBuffer.subarray(messageEnd);
      await handlePayload(payload);
      continue;
    }

    const newlineIndex = inputBuffer.indexOf(NEWLINE);
    if (newlineIndex === -1) {
      if (inputBuffer.length > MAX_FRAME_BYTES) {
        inputBuffer = Buffer.alloc(0);
        writeError(null, -32700, "JSON-RPC message exceeds maximum size.");
      }
      return;
    }
    if (newlineIndex > MAX_FRAME_BYTES) {
      inputBuffer = inputBuffer.subarray(newlineIndex + 1);
      writeError(null, -32700, "JSON-RPC message exceeds maximum size.");
      continue;
    }

    const line = inputBuffer.subarray(0, newlineIndex).toString("utf8").trim();
    inputBuffer = inputBuffer.subarray(newlineIndex + 1);
    if (line.length === 0) {
      continue;
    }

    await handlePayload(line);
  }
}

function startsWithHeaderLine(buffer) {
  const newlineIndex = buffer.indexOf(NEWLINE);
  if (newlineIndex !== -1 && (newlineIndex === 0 || buffer[newlineIndex - 1] !== 0x0d)) {
    return false;
  }

  return HEADER_LINE_PATTERN.test(buffer.subarray(0, HEADER_PROBE_BYTES).toString("utf8"));
}

async function handlePayload(payload) {
  let message;
  try {
    message = JSON.parse(payload);
  } catch {
    writeError(null, -32700, "Invalid JSON payload.");
    return;
  }

  await handleMessage(message);
}

function getContentLength(headerText) {
  for (const line of headerText.split("\r\n")) {
    const [name, ...valueParts] = line.split(":");
    if (name?.toLowerCase() !== "content-length") {
      continue;
    }
    const digits = /^[ \t]*([0-9]+)[ \t]*$/.exec(valueParts.join(":"));
    if (digits === null) {
      return null;
    }
    const parsed = Number(digits[1]);
    return Number.isSafeInteger(parsed) ? parsed : null;
  }
  return null;
}

async function handleMessage(message) {
  if (message?.jsonrpc !== JSONRPC_VERSION || typeof message?.method !== "string") {
    writeError(message?.id ?? null, -32600, "Invalid JSON-RPC request.");
    return;
  }

  if (message.method === "notifications/initialized") {
    return;
  }

  try {
    if (message.method === "server/discover") {
      writeResult(message.id, {
        protocolVersion: STATELESS_PROTOCOL_VERSION,
        capabilities: {
          tools: {},
        },
        serverInfo: SERVER_INFO,
        tools,
      });
      return;
    }

    if (message.method === "initialize") {
      writeResult(message.id, {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {
          tools: {},
        },
        serverInfo: SERVER_INFO,
      });
      return;
    }

    if (message.method === "ping") {
      writeResult(message.id, {});
      return;
    }

    const requestMeta =
      message.method === "tools/list" || message.method === "tools/call"
        ? validateStatelessRequestMeta(message)
        : undefined;
    if (requestMeta === null) {
      writeError(
        message.id ?? null,
        -32001,
        "Invalid stateless request metadata: _meta.clientInfo requires non-empty name and version, and _meta.capabilities must be an object.",
      );
      return;
    }

    if (message.method === "tools/list") {
      writeResult(message.id, { tools });
      return;
    }

    if (message.method === "tools/call") {
      writeResult(
        message.id,
        withRequestMeta(await callTool(message.params ?? {}), requestMeta),
      );
      return;
    }

    writeError(message.id ?? null, -32601, `Unknown method: ${message.method}`);
  } catch (error) {
    writeError(message.id ?? null, -32603, error instanceof Error ? error.message : String(error));
  }
}

async function callTool(params) {
  const state = await loadPolicy({ extensionRoot });
  const args = params.arguments ?? {};

  if (params.name === "agt_policy_status") {
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              summary: formatPolicySummary(state),
              status: getPolicyStatus(state),
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  if (params.name === "agt_policy_check_text") {
    const text = String(args.text ?? "").trim();
    if (!text) {
      return {
        content: [
          {
            type: "text",
            text: "The `text` argument is required.",
          },
        ],
        isError: true,
      };
    }

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(checkArbitraryText(state, text), null, 2),
        },
      ],
    };
  }

  return {
    content: [
      {
        type: "text",
        text: `Unknown tool: ${params.name}`,
      },
    ],
    isError: true,
  };
}

function validateStatelessRequestMeta(request) {
  if (!Object.prototype.hasOwnProperty.call(request, "_meta")) {
    return undefined;
  }

  const meta = request._meta;
  if (
    !isObject(meta) ||
    !isObject(meta.clientInfo) ||
    !isNonEmptyString(meta.clientInfo.name) ||
    !isNonEmptyString(meta.clientInfo.version) ||
    !isObject(meta.capabilities)
  ) {
    return null;
  }

  return {
    clientInfo: {
      name: meta.clientInfo.name,
      version: meta.clientInfo.version,
    },
    capabilities: meta.capabilities,
  };
}

function withRequestMeta(result, requestMeta) {
  if (requestMeta === undefined) {
    return result;
  }
  return {
    ...result,
    _meta: requestMeta,
  };
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function writeResult(id, result) {
  if (id === undefined || id === null) {
    return;
  }
  writeMessage({
    jsonrpc: JSONRPC_VERSION,
    id,
    result,
  });
}

function writeError(id, code, message) {
  writeMessage({
    jsonrpc: JSONRPC_VERSION,
    id,
    error: {
      code,
      message,
    },
  });
}

function writeMessage(payload) {
  // MCP stdio transport: newline-delimited JSON, not LSP Content-Length framing.
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}
