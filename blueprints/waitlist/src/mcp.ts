/**
 * Streamable HTTP `/mcp` JSON-RPC 2.0 handler for Waitlist operator tools.
 *
 * Always mounted behind Cloudflare Access JWT verification (`src/access.ts`).
 */

import { parsePolicyPatch } from "./policy.js";
import {
  isPlainRecord,
  parseLeadStatus,
  parseLimit,
  parseListOrder,
  parseNormalizedEmail,
  parsePromoteCount,
  parseTimestampMs,
  type WaitlistServiceApi,
} from "./types.js";

const MCP_PROTOCOL_VERSION = "2025-03-26";
const SERVER_INFO = {
  name: "waitlist",
  version: "0.1.0",
} as const;

interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

const TOOLS: readonly McpToolDefinition[] = [
  {
    name: "waitlist_stats",
    description:
      "Read waitlist totals (admitted, waitlisted, current hour bucket), active policy, and live KeystoneDB shard metrics.",
    inputSchema: {
      type: "object",
      properties: {
        nowMs: { type: "number", description: "Optional epoch ms timestamp for hour bucket stats." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "waitlist_list",
    description:
      "List waitlist leads. Defaults to FIFO oldest-first when status is specified, or newest-first when omitted.",
    inputSchema: {
      type: "object",
      properties: {
        status: { type: "string", enum: ["admitted", "waitlisted"] },
        limit: { type: "integer", minimum: 1, maximum: 1000 },
        order: { type: "string", enum: ["asc", "desc"] },
      },
      additionalProperties: false,
    },
  },
  {
    name: "waitlist_promote_next",
    description:
      "Promote the oldest N waitlisted leads in strict FIFO order.",
    inputSchema: {
      type: "object",
      required: ["count"],
      properties: {
        count: { type: "integer", minimum: 0, maximum: 1000 },
        respectCaps: {
          type: "boolean",
          description: "If true, stop promoting once totalCap or hourlyCap is reached.",
        },
        nowMs: { type: "number" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "waitlist_admit",
    description: "Explicitly admit one or more email addresses (existing waitlisted or new).",
    inputSchema: {
      type: "object",
      required: ["emails"],
      properties: {
        emails: {
          type: "array",
          items: { type: "string" },
          minItems: 1,
        },
        nowMs: { type: "number" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "waitlist_delete",
    description: "Permanently erase a lead and all secondary index rows (GDPR Art. 17 erasure).",
    inputSchema: {
      type: "object",
      required: ["email"],
      properties: {
        email: { type: "string" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "waitlist_set_policy",
    description:
      "Update runtime waitlist policy stored in KeystoneDB (signupsEnabled, totalCap, hourlyCap; use -1 for unlimited).",
    inputSchema: {
      type: "object",
      properties: {
        signupsEnabled: { type: "boolean" },
        totalCap: { type: "integer", minimum: -1 },
        hourlyCap: { type: "integer", minimum: -1 },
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

function parseEmailArray(raw: unknown): readonly string[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new RangeError("emails must be a non-empty array of strings");
  }
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") {
      throw new RangeError("every entry in emails must be a string");
    }
    out.push(item);
  }
  return out;
}

async function dispatchToolCall(
  waitlist: WaitlistServiceApi,
  name: string,
  rawArgs: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  switch (name) {
    case "waitlist_stats": {
      const nowMs =
        rawArgs["nowMs"] === undefined ? undefined : parseTimestampMs(rawArgs["nowMs"]);
      const stats = await waitlist.getStats(nowMs);
      return toolOk(stats);
    }
    case "waitlist_list": {
      const status =
        rawArgs["status"] === undefined ? undefined : parseLeadStatus(rawArgs["status"]);
      const limit = rawArgs["limit"] === undefined ? undefined : parseLimit(rawArgs["limit"]);
      const order = rawArgs["order"] === undefined ? undefined : parseListOrder(rawArgs["order"]);
      const leads = await waitlist.listLeads({
        ...(status === undefined ? {} : { status }),
        ...(limit === undefined ? {} : { limit }),
        ...(order === undefined ? {} : { order }),
      });
      return toolOk({ count: leads.length, leads });
    }
    case "waitlist_promote_next": {
      const count = parsePromoteCount(rawArgs["count"]);
      const respectCapsRaw = rawArgs["respectCaps"];
      if (respectCapsRaw !== undefined && typeof respectCapsRaw !== "boolean") {
        throw new RangeError("respectCaps must be a boolean");
      }
      const nowMs =
        rawArgs["nowMs"] === undefined ? undefined : parseTimestampMs(rawArgs["nowMs"]);
      const result = await waitlist.promoteNext({
        count,
        ...(respectCapsRaw === undefined ? {} : { respectCaps: respectCapsRaw }),
        ...(nowMs === undefined ? {} : { nowMs }),
      });
      return toolOk(result);
    }
    case "waitlist_admit": {
      const emails = parseEmailArray(rawArgs["emails"]);
      const nowMs =
        rawArgs["nowMs"] === undefined ? undefined : parseTimestampMs(rawArgs["nowMs"]);
      const result = await waitlist.admitEmails(emails, nowMs);
      return toolOk(result);
    }
    case "waitlist_delete": {
      const email = parseNormalizedEmail(rawArgs["email"]);
      const result = await waitlist.deleteLead(email);
      return toolOk(result);
    }
    case "waitlist_set_policy": {
      const patch = parsePolicyPatch(rawArgs);
      const updated = await waitlist.setPolicy(patch);
      return toolOk(updated);
    }
    default:
      return toolError(`Unknown tool: ${name}`);
  }
}

export async function handleMcpRequest(
  request: Request,
  waitlist: WaitlistServiceApi,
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
        const result = await dispatchToolCall(waitlist, toolName, rawArgs);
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
