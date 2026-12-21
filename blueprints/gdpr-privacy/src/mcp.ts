/**
 * Streamable HTTP `/mcp` JSON-RPC 2.0 handler for GDPR Privacy operator tools.
 *
 * Always mounted behind Cloudflare Access JWT verification (`src/access.ts`).
 */

import {
  isPlainRecord,
  parseDsarStatus,
  parseLimit,
  parseListOrder,
  parseReceiptId,
  parseRequestId,
  type GdprServiceApi,
} from "./types.js";

const MCP_PROTOCOL_VERSION = "2025-03-26";
const SERVER_INFO = {
  name: "gdpr-privacy",
  version: "0.1.0",
} as const;

interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

const TOOLS: readonly McpToolDefinition[] = [
  {
    name: "gdpr_stats",
    description:
      "Read GDPR DSAR request totals (pending, in_progress, completed), erasure receipt count, active consent count, and live KeystoneDB shard metrics.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "gdpr_list_requests",
    description:
      "List DSAR export and erasure requests (non-PII metadata keyed by SHA-256 subject hash).",
    inputSchema: {
      type: "object",
      properties: {
        status: { type: "string", enum: ["pending", "in_progress", "completed"] },
        limit: { type: "integer", minimum: 1, maximum: 1000 },
        order: { type: "string", enum: ["asc", "desc"] },
      },
      additionalProperties: false,
    },
  },
  {
    name: "gdpr_get_request",
    description:
      "Inspect a single DSAR request including per-target erasure progress and completion receipt.",
    inputSchema: {
      type: "object",
      required: ["requestId"],
      properties: {
        requestId: { type: "string" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "gdpr_verify_receipt",
    description:
      "Verify a non-PII GDPR Art. 17 erasure receipt against the stored DSAR completion record.",
    inputSchema: {
      type: "object",
      required: ["receiptId"],
      properties: {
        receiptId: { type: "string" },
      },
      additionalProperties: false,
    },
  },
];

function jsonRpcResult(id: string | number | null, result: unknown): Response {
  return Response.json(
    { jsonrpc: "2.0", id, result },
    { headers: { "cache-control": "no-store" } },
  );
}

function jsonRpcError(
  id: string | number | null,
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

function toolErr(message: string): Record<string, unknown> {
  return {
    content: [{ type: "text", text: message }],
    isError: true,
  };
}

async function callTool(
  gdpr: GdprServiceApi,
  name: string,
  args: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  switch (name) {
    case "gdpr_stats": {
      const stats = await gdpr.getStats();
      return toolOk(stats);
    }

    case "gdpr_list_requests": {
      const status =
        args["status"] === undefined ? undefined : parseDsarStatus(args["status"]);
      const limit = args["limit"] === undefined ? undefined : parseLimit(args["limit"]);
      const order = args["order"] === undefined ? undefined : parseListOrder(args["order"]);
      const requests = await gdpr.listRequests({
        ...(status === undefined ? {} : { status }),
        ...(limit === undefined ? {} : { limit }),
        ...(order === undefined ? {} : { order }),
      });
      return toolOk({ count: requests.length, requests });
    }

    case "gdpr_get_request": {
      const requestId = parseRequestId(args["requestId"]);
      const detail = await gdpr.getRequest({ requestId });
      if (detail === null) {
        return toolErr(`DSAR request not found: ${requestId}`);
      }
      return toolOk(detail);
    }

    case "gdpr_verify_receipt": {
      const receiptId = parseReceiptId(args["receiptId"]);
      const verified = await gdpr.verifyReceipt({ receiptId });
      return toolOk(verified);
    }

    default:
      return toolErr(`Unknown tool: ${name}`);
  }
}

export async function handleMcpRequest(
  request: Request,
  gdpr: GdprServiceApi,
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
    return jsonRpcError(null, -32600, "Invalid Request: expected JSON-RPC 2.0 object", 400);
  }

  const rawId = body["id"];
  const id = typeof rawId === "string" || typeof rawId === "number" ? rawId : null;
  const method = body["method"];

  if (method === "notifications/initialized") {
    return new Response(null, { status: 202, headers: { "cache-control": "no-store" } });
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      serverInfo: SERVER_INFO,
      capabilities: {
        tools: { listChanged: false },
      },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOLS });
  }

  if (method === "tools/call") {
    const params = body["params"];
    if (!isPlainRecord(params) || typeof params["name"] !== "string") {
      return jsonRpcError(id, -32602, "Invalid params: expected { name, arguments? }");
    }
    const rawArgs = params["arguments"];
    const args = rawArgs === undefined ? {} : isPlainRecord(rawArgs) ? rawArgs : null;
    if (args === null) {
      return jsonRpcError(id, -32602, "Invalid params: arguments must be an object");
    }
    try {
      const result = await callTool(gdpr, params["name"], args);
      return jsonRpcResult(id, result);
    } catch (error) {
      if (error instanceof RangeError) {
        return jsonRpcResult(id, toolErr(error.message));
      }
      throw error;
    }
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
