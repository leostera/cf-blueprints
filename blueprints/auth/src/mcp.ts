/**
 * Streamable HTTP `/mcp` JSON-RPC 2.0 handler for Auth operator tools.
 *
 * Always mounted behind Cloudflare Access JWT verification (`src/access.ts`).
 */

import {
  isPlainRecord,
  parseHandle,
  parseNormalizedEmail,
  parseTimestampMs,
  parseUserId,
  type AuthServiceApi,
} from "./types.js";

const MCP_PROTOCOL_VERSION = "2025-03-26";
const SERVER_INFO = {
  name: "auth",
  version: "0.1.0",
} as const;

interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

const TOOLS: readonly McpToolDefinition[] = [
  {
    name: "auth_get_user",
    description:
      "Look up an Auth user and active session count by userId, email, or handle.",
    inputSchema: {
      type: "object",
      properties: {
        userId: { type: "string", description: "User ID (e.g. usr_...)" },
        email: { type: "string", description: "User email address" },
        handle: { type: "string", description: "User handle" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "auth_revoke_sessions",
    description:
      "Revoke all active sessions for a user immediately (monotonic revocation).",
    inputSchema: {
      type: "object",
      required: ["userId"],
      properties: {
        userId: { type: "string" },
        nowMs: { type: "number" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "auth_delete_user",
    description:
      "Permanently erase a user, handles, email/provider indexes, OTPs, sessions, and pairings (GDPR Art. 17).",
    inputSchema: {
      type: "object",
      required: ["userId"],
      properties: {
        userId: { type: "string" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "auth_stats",
    description:
      "Read Auth totals (users, active sessions, pending OTPs, pending pairings) and live KeystoneDB shard metrics.",
    inputSchema: {
      type: "object",
      properties: {
        nowMs: { type: "number" },
      },
      additionalProperties: false,
    },
  },
];

type JsonRpcId = string | number | null;

function jsonRpcResult(id: JsonRpcId, result: unknown): Response {
  return Response.json(
    { jsonrpc: "2.0", id, result },
    { status: 200, headers: { "cache-control": "no-store" } },
  );
}

function jsonRpcError(
  id: JsonRpcId,
  code: number,
  message: string,
  status = 200,
): Response {
  return Response.json(
    { jsonrpc: "2.0", id, error: { code, message } },
    { status, headers: { "cache-control": "no-store" } },
  );
}

function toolOk(data: unknown): Record<string, unknown> {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
    structuredContent: data,
    isError: false,
  };
}

function toolError(message: string): Record<string, unknown> {
  return {
    content: [{ type: "text", text: message }],
    isError: true,
  };
}

async function dispatchToolCall(
  auth: AuthServiceApi,
  name: string,
  rawArgs: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  switch (name) {
    case "auth_get_user": {
      const userId =
        rawArgs["userId"] === undefined ? undefined : parseUserId(rawArgs["userId"]);
      const email =
        rawArgs["email"] === undefined ? undefined : parseNormalizedEmail(rawArgs["email"]);
      const handle =
        rawArgs["handle"] === undefined ? undefined : parseHandle(rawArgs["handle"]);
      if (userId === undefined && email === undefined && handle === undefined) {
        throw new RangeError("auth_get_user requires one of userId, email, or handle");
      }
      const summary = await auth.getUser({
        ...(userId === undefined ? {} : { userId }),
        ...(email === undefined ? {} : { email }),
        ...(handle === undefined ? {} : { handle }),
      });
      return toolOk({ found: summary !== null, ...(summary ?? {}) });
    }
    case "auth_revoke_sessions": {
      const userId = parseUserId(rawArgs["userId"]);
      const nowMs =
        rawArgs["nowMs"] === undefined ? undefined : parseTimestampMs(rawArgs["nowMs"]);
      const result = await auth.revokeAllSessions({
        userId,
        ...(nowMs === undefined ? {} : { nowMs }),
      });
      return toolOk(result);
    }
    case "auth_delete_user": {
      const userId = parseUserId(rawArgs["userId"]);
      const result = await auth.deleteUser({ userId });
      return toolOk(result);
    }
    case "auth_stats": {
      const nowMs =
        rawArgs["nowMs"] === undefined ? undefined : parseTimestampMs(rawArgs["nowMs"]);
      const stats = await auth.getStats(nowMs);
      return toolOk(stats);
    }
    default:
      return toolError(`Unknown tool: ${name}`);
  }
}

export async function handleMcpRequest(
  request: Request,
  auth: AuthServiceApi,
): Promise<Response> {
  if (request.method !== "POST") {
    return Response.json(
      { error: "method_not_allowed" },
      { status: 405, headers: { allow: "POST", "cache-control": "no-store" } },
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return jsonRpcError(null, -32700, "Parse error: invalid JSON", 400);
  }

  if (!isPlainRecord(body) || body["jsonrpc"] !== "2.0" || typeof body["method"] !== "string") {
    return jsonRpcError(null, -32600, "Invalid Request", 400);
  }

  const idRaw = body["id"];
  const id: JsonRpcId =
    typeof idRaw === "string" || typeof idRaw === "number" || idRaw === null ? idRaw : null;
  const method = body["method"];
  const params = isPlainRecord(body["params"]) ? body["params"] : {};

  if (method === "notifications/initialized") {
    return new Response(null, { status: 202, headers: { "cache-control": "no-store" } });
  }

  switch (method) {
    case "initialize":
      return jsonRpcResult(id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      });
    case "ping":
      return jsonRpcResult(id, {});
    case "tools/list":
      return jsonRpcResult(id, { tools: TOOLS });
    case "tools/call": {
      const toolName = params["name"];
      if (typeof toolName !== "string" || toolName.length === 0) {
        return jsonRpcError(id, -32602, "tools/call requires a string tool name");
      }
      const rawArgs = params["arguments"] === undefined ? {} : params["arguments"];
      if (!isPlainRecord(rawArgs)) {
        return jsonRpcError(id, -32602, "tools/call arguments must be an object");
      }
      try {
        const result = await dispatchToolCall(auth, toolName, rawArgs);
        return jsonRpcResult(id, result);
      } catch (error) {
        const message = error instanceof Error ? error.message : "Tool execution failed";
        return jsonRpcResult(id, toolError(message));
      }
    }
    default:
      return jsonRpcError(id, -32601, `Method not found: ${method}`);
  }
}
