/**
 * Streamable HTTP `/mcp` JSON-RPC 2.0 handler for Usage Billing operator tools.
 *
 * Always mounted behind Cloudflare Access JWT verification (`src/access.ts`).
 */

import {
  isPlainRecord,
  parseAccountId,
  parseAutoTopUpConfig,
  parseIdentifier,
  parseLimit,
  parseListOrder,
  parseMonthlyCapCredits,
  parsePositiveCredits,
  parseReason,
  parseTimestampMs,
  type UsageBillingServiceApi,
} from "./types.js";

const MCP_PROTOCOL_VERSION = "2025-03-26";
const SERVER_INFO = {
  name: "usage-billing",
  version: "0.1.0",
} as const;

interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

const TOOLS: readonly McpToolDefinition[] = [
  {
    name: "billing_summary",
    description:
      "Read an account's credit balance (credits & micro-USD), reserved holds, monthly spend/cap, plan, subscription status, and KeystoneDB shard metrics.",
    inputSchema: {
      type: "object",
      required: ["accountId"],
      properties: {
        accountId: { type: "string", description: "Account identifier." },
        nowMs: { type: "integer", description: "Optional epoch ms timestamp for month bucket stats." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "billing_ledger",
    description: "List immutable append-only credit ledger entries for an account.",
    inputSchema: {
      type: "object",
      required: ["accountId"],
      properties: {
        accountId: { type: "string" },
        limit: { type: "integer", minimum: 1, maximum: 1000 },
        order: { type: "string", enum: ["asc", "desc"] },
      },
      additionalProperties: false,
    },
  },
  {
    name: "billing_grant_credits",
    description:
      "Idempotently grant integer credits to an account using a caller-supplied idempotencyKey.",
    inputSchema: {
      type: "object",
      required: ["accountId", "credits", "reason", "idempotencyKey"],
      properties: {
        accountId: { type: "string" },
        credits: { type: "integer", minimum: 1 },
        reason: { type: "string" },
        idempotencyKey: { type: "string" },
        nowMs: { type: "integer" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "billing_set_limits",
    description:
      "Configure an account's monthly spending cap (null for unlimited) and/or autoTopUp policy.",
    inputSchema: {
      type: "object",
      required: ["accountId"],
      properties: {
        accountId: { type: "string" },
        monthlyCapCredits: {
          anyOf: [{ type: "integer", minimum: 0 }, { type: "null" }],
        },
        autoTopUp: {
          anyOf: [
            {
              type: "object",
              required: ["enabled", "thresholdCredits", "topUpCredits"],
              properties: {
                enabled: { type: "boolean" },
                thresholdCredits: { type: "integer", minimum: 0 },
                topUpCredits: { type: "integer", minimum: 1 },
              },
              additionalProperties: false,
            },
            { type: "null" },
          ],
        },
        nowMs: { type: "integer" },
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
  billing: UsageBillingServiceApi,
  name: string,
  rawArgs: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  switch (name) {
    case "billing_summary": {
      const accountId = parseAccountId(rawArgs["accountId"]);
      const nowMs =
        rawArgs["nowMs"] === undefined ? undefined : parseTimestampMs(rawArgs["nowMs"]);
      const summary = await billing.getSummary({
        accountId,
        ...(nowMs === undefined ? {} : { nowMs }),
      });
      return toolOk(summary);
    }
    case "billing_ledger": {
      const accountId = parseAccountId(rawArgs["accountId"]);
      const limit = rawArgs["limit"] === undefined ? undefined : parseLimit(rawArgs["limit"]);
      const order = rawArgs["order"] === undefined ? undefined : parseListOrder(rawArgs["order"]);
      const entries = await billing.listLedger({
        accountId,
        ...(limit === undefined ? {} : { limit }),
        ...(order === undefined ? {} : { order }),
      });
      return toolOk({ count: entries.length, entries });
    }
    case "billing_grant_credits": {
      const accountId = parseAccountId(rawArgs["accountId"]);
      const credits = parsePositiveCredits(rawArgs["credits"], "credits");
      const reason = parseReason(rawArgs["reason"]);
      const idempotencyKey = parseIdentifier(rawArgs["idempotencyKey"], "idempotencyKey");
      const nowMs =
        rawArgs["nowMs"] === undefined ? undefined : parseTimestampMs(rawArgs["nowMs"]);
      const res = await billing.grantCredits({
        accountId,
        credits,
        reason,
        idempotencyKey,
        ...(nowMs === undefined ? {} : { nowMs }),
      });
      return toolOk(res);
    }
    case "billing_set_limits": {
      const accountId = parseAccountId(rawArgs["accountId"]);
      const hasCap = Object.hasOwn(rawArgs, "monthlyCapCredits") && rawArgs["monthlyCapCredits"] !== undefined;
      const hasAuto = Object.hasOwn(rawArgs, "autoTopUp") && rawArgs["autoTopUp"] !== undefined;
      const nowMs =
        rawArgs["nowMs"] === undefined ? undefined : parseTimestampMs(rawArgs["nowMs"]);
      const updated = await billing.setLimits({
        accountId,
        ...(hasCap ? { monthlyCapCredits: parseMonthlyCapCredits(rawArgs["monthlyCapCredits"]) } : {}),
        ...(hasAuto ? { autoTopUp: parseAutoTopUpConfig(rawArgs["autoTopUp"]) } : {}),
        ...(nowMs === undefined ? {} : { nowMs }),
      });
      return toolOk(updated);
    }
    default:
      return toolError(`Unknown tool: ${name}`);
  }
}

export async function handleMcpRequest(
  request: Request,
  billing: UsageBillingServiceApi,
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
        const result = await dispatchToolCall(billing, toolName, rawArgs);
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
