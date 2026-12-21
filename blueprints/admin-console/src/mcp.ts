/**
 * Unified Admin Streamable HTTP `/mcp` JSON-RPC 2.0 endpoint.
 *
 * Always mounted behind fail-closed Cloudflare Access JWT verification (`src/access.ts`).
 *
 * Core tools (always exposed):
 * - `admin_overview`
 * - `admin_audit_log`
 * - `admin_list_saved_queries`
 * - `admin_save_query`          (audited)
 * - `admin_delete_saved_query`  (audited)
 * - `admin_run_readonly_sql`
 *
 * Auto-exposed when `WAITLIST` RPC binding is present:
 * - `waitlist_stats`
 * - `waitlist_list`
 * - `waitlist_promote_next`     (audited)
 * - `waitlist_admit`            (audited)
 * - `waitlist_delete`           (audited)
 * - `waitlist_set_policy`       (audited)
 */

import { recordAuditEventReliable } from "./console.js";
import { runReadOnlySql } from "./sql.js";
import {
  isPlainRecord,
  parseEntityId,
  parseLeadStatus,
  parseLimit,
  parseListOrder,
  parseName,
  parseNormalizedEmail,
  parsePromoteCount,
  parseTimestampMs,
  parseWaitlistPolicyPatch,
  type AdminConsoleServiceApi,
  type AnalyticsSqlBindingLike,
  type WaitlistRpcBinding,
} from "./types.js";

export const MCP_PROTOCOL_VERSION = "2025-03-26";
export const MCP_SERVER_INFO = {
  name: "admin-console",
  version: "0.1.0",
} as const;

export interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

const CORE_ADMIN_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "admin_overview",
    description:
      "Read admin console overview: audit log count, saved SQL query count, registered units, live KeystoneDB shard metrics, and bound capabilities.",
    inputSchema: {
      type: "object",
      properties: {
        nowMs: { type: "number", description: "Optional epoch ms timestamp." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "admin_audit_log",
    description: "Read the append-only operator audit log (newest-first by default).",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 1000 },
        order: { type: "string", enum: ["asc", "desc"] },
      },
      additionalProperties: false,
    },
  },
  {
    name: "admin_list_saved_queries",
    description: "List all saved read-only Analytics SQL queries.",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 1000 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "admin_save_query",
    description:
      "Save or update a validated read-only Analytics SQL SELECT query. Automatically records an audit event.",
    inputSchema: {
      type: "object",
      required: ["name", "sql"],
      properties: {
        id: { type: "string", description: "Optional stable ID to update an existing saved query." },
        name: { type: "string", minLength: 1, maxLength: 80 },
        sql: { type: "string", minLength: 1, maxLength: 4000 },
        nowMs: { type: "number" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "admin_delete_saved_query",
    description: "Delete a saved read-only SQL query by ID. Automatically records an audit event.",
    inputSchema: {
      type: "object",
      required: ["id"],
      properties: {
        id: { type: "string" },
        nowMs: { type: "number" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "admin_run_readonly_sql",
    description:
      "Run a strictly validated read-only SELECT query against the bound ANALYTICS_SQL dataset (blocks INSERT/UPDATE/DELETE/DROP/ALTER/ATTACH/PRAGMA).",
    inputSchema: {
      type: "object",
      required: ["sql"],
      properties: {
        sql: { type: "string", minLength: 1, maxLength: 4000 },
      },
      additionalProperties: false,
    },
  },
];

const WAITLIST_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "waitlist_stats",
    description:
      "Read waitlist totals (admitted, waitlisted, current hour bucket), active policy, and live KeystoneDB metrics.",
    inputSchema: {
      type: "object",
      properties: {
        nowMs: { type: "number" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "waitlist_list",
    description:
      "List waitlist leads (FIFO oldest-first when status is set, newest-first otherwise).",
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
      "Promote the oldest N waitlisted leads in strict FIFO order. Automatically records an audit event.",
    inputSchema: {
      type: "object",
      required: ["count"],
      properties: {
        count: { type: "integer", minimum: 0, maximum: 1000 },
        respectCaps: { type: "boolean" },
        nowMs: { type: "number" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "waitlist_admit",
    description:
      "Explicitly admit one or more email addresses. Automatically records an audit event.",
    inputSchema: {
      type: "object",
      required: ["emails"],
      properties: {
        emails: { type: "array", items: { type: "string" }, minItems: 1 },
        nowMs: { type: "number" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "waitlist_delete",
    description:
      "Permanently erase a waitlist lead (GDPR Art. 17). Automatically records an audit event.",
    inputSchema: {
      type: "object",
      required: ["email"],
      properties: {
        email: { type: "string" },
        nowMs: { type: "number" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "waitlist_set_policy",
    description:
      "Update waitlist runtime policy (signupsEnabled, totalCap, hourlyCap). Automatically records an audit event.",
    inputSchema: {
      type: "object",
      properties: {
        signupsEnabled: { type: "boolean" },
        totalCap: { type: "integer", minimum: -1 },
        hourlyCap: { type: "integer", minimum: -1 },
        nowMs: { type: "number" },
      },
      additionalProperties: false,
    },
  },
];

export function listExposedMcpTools(options: {
  readonly waitlistBound: boolean;
}): readonly McpToolDefinition[] {
  return options.waitlistBound ? [...CORE_ADMIN_TOOLS, ...WAITLIST_TOOLS] : CORE_ADMIN_TOOLS;
}

export interface McpRuntimeContext {
  readonly actorEmail: string;
  readonly admin: AdminConsoleServiceApi;
  readonly waitlist?: WaitlistRpcBinding | null;
  readonly analyticsSql?: AnalyticsSqlBindingLike | null;
}

function rpcOk(id: string | number | null, result: unknown): Response {
  return Response.json(
    { jsonrpc: "2.0", id, result },
    { status: 200, headers: { "cache-control": "no-store" } },
  );
}

function rpcError(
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
  name: string,
  rawArgs: unknown,
  ctx: McpRuntimeContext,
): Promise<Record<string, unknown>> {
  const args = rawArgs === undefined ? {} : isPlainRecord(rawArgs) ? rawArgs : null;
  if (args === null) {
    return toolErr("Tool arguments must be a JSON object");
  }

  try {
    switch (name) {
      case "admin_overview": {
        const nowMs = args["nowMs"] === undefined ? undefined : parseTimestampMs(args["nowMs"]);
        const overview = await ctx.admin.getOverview(nowMs);
        const waitlistStats =
          ctx.waitlist !== undefined && ctx.waitlist !== null
            ? await ctx.waitlist.getStats(nowMs)
            : null;
        return toolOk({ overview, waitlist: waitlistStats });
      }

      case "admin_audit_log": {
        const limit = args["limit"] === undefined ? undefined : parseLimit(args["limit"], 100);
        const order = args["order"] === undefined ? undefined : parseListOrder(args["order"]);
        const events = await ctx.admin.listAuditEvents({
          ...(limit === undefined ? {} : { limit }),
          ...(order === undefined ? {} : { order }),
        });
        return toolOk({ count: events.length, events });
      }

      case "admin_list_saved_queries": {
        const limit = args["limit"] === undefined ? undefined : parseLimit(args["limit"], 200);
        const queries = await ctx.admin.listSavedQueries(
          limit === undefined ? undefined : { limit },
        );
        return toolOk({ count: queries.length, queries });
      }

      case "admin_save_query": {
        const id = args["id"] === undefined ? undefined : parseEntityId(args["id"], "id");
        const queryName = parseName(args["name"], "name");
        const sql = typeof args["sql"] === "string" ? args["sql"] : "";
        const nowMs = args["nowMs"] === undefined ? undefined : parseTimestampMs(args["nowMs"]);
        const saved = await ctx.admin.saveQuery({
          ...(id === undefined ? {} : { id }),
          name: queryName,
          sql,
          actorEmail: ctx.actorEmail,
          ...(nowMs === undefined ? {} : { nowMs }),
        });
        return toolOk({ query: saved });
      }

      case "admin_delete_saved_query": {
        const id = parseEntityId(args["id"], "id");
        const nowMs = args["nowMs"] === undefined ? undefined : parseTimestampMs(args["nowMs"]);
        const deleted = await ctx.admin.deleteSavedQuery({
          id,
          actorEmail: ctx.actorEmail,
          ...(nowMs === undefined ? {} : { nowMs }),
        });
        return toolOk(deleted);
      }

      case "admin_run_readonly_sql": {
        if (ctx.analyticsSql === undefined || ctx.analyticsSql === null) {
          return toolErr("ANALYTICS_SQL binding is not configured");
        }
        const result = await runReadOnlySql(ctx.analyticsSql, args["sql"]);
        return toolOk(result);
      }

      case "waitlist_stats": {
        if (ctx.waitlist === undefined || ctx.waitlist === null) {
          return toolErr("WAITLIST binding is not configured");
        }
        const nowMs = args["nowMs"] === undefined ? undefined : parseTimestampMs(args["nowMs"]);
        return toolOk(await ctx.waitlist.getStats(nowMs));
      }

      case "waitlist_list": {
        if (ctx.waitlist === undefined || ctx.waitlist === null) {
          return toolErr("WAITLIST binding is not configured");
        }
        const status = args["status"] === undefined ? undefined : parseLeadStatus(args["status"]);
        const limit = args["limit"] === undefined ? undefined : parseLimit(args["limit"], 200);
        const order = args["order"] === undefined ? undefined : parseListOrder(args["order"]);
        const leads = await ctx.waitlist.listLeads({
          ...(status === undefined ? {} : { status }),
          ...(limit === undefined ? {} : { limit }),
          ...(order === undefined ? {} : { order }),
        });
        return toolOk({ count: leads.length, leads });
      }

      case "waitlist_promote_next": {
        if (ctx.waitlist === undefined || ctx.waitlist === null) {
          return toolErr("WAITLIST binding is not configured");
        }
        const count = parsePromoteCount(args["count"]);
        const respectCapsRaw = args["respectCaps"];
        if (respectCapsRaw !== undefined && typeof respectCapsRaw !== "boolean") {
          throw new RangeError("respectCaps must be a boolean");
        }
        const nowMs = args["nowMs"] === undefined ? undefined : parseTimestampMs(args["nowMs"]);
        const res = await ctx.waitlist.promoteNext({
          count,
          ...(respectCapsRaw === undefined ? {} : { respectCaps: respectCapsRaw }),
          ...(nowMs === undefined ? {} : { nowMs }),
        });
        await recordAuditEventReliable(ctx.admin, {
          actorEmail: ctx.actorEmail,
          action: "waitlist.promote",
          target: "waitlist",
          result: "ok",
          detail: {
            requestedCount: count,
            promotedCount: res.promotedCount,
            remainingWaitlisted: res.remainingWaitlisted,
          },
          ...(nowMs === undefined ? {} : { nowMs }),
        });
        return toolOk(res);
      }

      case "waitlist_admit": {
        if (ctx.waitlist === undefined || ctx.waitlist === null) {
          return toolErr("WAITLIST binding is not configured");
        }
        const rawEmails = args["emails"];
        if (!Array.isArray(rawEmails) || rawEmails.length === 0) {
          throw new RangeError("emails must be a non-empty array of strings");
        }
        const emails: string[] = [];
        for (const item of rawEmails) {
          if (typeof item !== "string") {
            throw new RangeError("every entry in emails must be a string");
          }
          emails.push(item);
        }
        const nowMs = args["nowMs"] === undefined ? undefined : parseTimestampMs(args["nowMs"]);
        const res = await ctx.waitlist.admitEmails(emails, nowMs);
        await recordAuditEventReliable(ctx.admin, {
          actorEmail: ctx.actorEmail,
          action: "waitlist.admit",
          target: "waitlist",
          result: "ok",
          detail: {
            admittedCount: res.admittedCount,
            alreadyAdmittedCount: res.alreadyAdmitted.length,
            invalidCount: res.invalidEmails.length,
          },
          ...(nowMs === undefined ? {} : { nowMs }),
        });
        return toolOk(res);
      }

      case "waitlist_delete": {
        if (ctx.waitlist === undefined || ctx.waitlist === null) {
          return toolErr("WAITLIST binding is not configured");
        }
        const email = parseNormalizedEmail(args["email"]);
        const nowMs = args["nowMs"] === undefined ? undefined : parseTimestampMs(args["nowMs"]);
        const res = await ctx.waitlist.deleteLead(email);
        if (res.deleted) {
          await recordAuditEventReliable(ctx.admin, {
            actorEmail: ctx.actorEmail,
            action: "waitlist.delete",
            target: email,
            result: "ok",
            detail: null,
            ...(nowMs === undefined ? {} : { nowMs }),
          });
        }
        return toolOk(res);
      }

      case "waitlist_set_policy": {
        if (ctx.waitlist === undefined || ctx.waitlist === null) {
          return toolErr("WAITLIST binding is not configured");
        }
        const patch = parseWaitlistPolicyPatch(args);
        const nowMs = args["nowMs"] === undefined ? undefined : parseTimestampMs(args["nowMs"]);
        const updated = await ctx.waitlist.setPolicy(patch);
        await recordAuditEventReliable(ctx.admin, {
          actorEmail: ctx.actorEmail,
          action: "waitlist.set_policy",
          target: "waitlist:policy",
          result: "ok",
          detail: {
            signupsEnabled: updated.signupsEnabled,
            totalCap: updated.totalCap,
            hourlyCap: updated.hourlyCap,
          },
          ...(nowMs === undefined ? {} : { nowMs }),
        });
        return toolOk(updated);
      }

      default:
        return toolErr(`Unknown tool: ${name}`);
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return toolErr(message);
  }
}

export async function handleAdminMcpRequest(
  request: Request,
  ctx: McpRuntimeContext,
): Promise<Response> {
  if (request.method === "DELETE") {
    return new Response(null, { status: 204 });
  }
  if (request.method !== "POST") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: { allow: "POST, DELETE" },
    });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return rpcError(null, -32700, "Parse error", 400);
  }

  if (!isPlainRecord(body)) {
    return rpcError(null, -32600, "Invalid Request", 400);
  }

  const rawId = body["id"];
  const id =
    typeof rawId === "string" || typeof rawId === "number" || rawId === null ? rawId : null;
  const method = typeof body["method"] === "string" ? body["method"] : "";
  if (method.length === 0) {
    return rpcError(id, -32600, "Missing method", 400);
  }

  if (method === "notifications/initialized" || method.startsWith("notifications/")) {
    return new Response(null, { status: 202 });
  }

  const params = isPlainRecord(body["params"]) ? body["params"] : {};
  const waitlistBound = ctx.waitlist !== undefined && ctx.waitlist !== null;

  switch (method) {
    case "initialize":
      return rpcOk(id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: MCP_SERVER_INFO,
      });

    case "ping":
      return rpcOk(id, {});

    case "tools/list":
      return rpcOk(id, { tools: listExposedMcpTools({ waitlistBound }) });

    case "tools/call": {
      const toolName = typeof params["name"] === "string" ? params["name"] : "";
      if (toolName.length === 0) {
        return rpcError(id, -32602, "Missing tool name");
      }
      const result = await callTool(toolName, params["arguments"], ctx);
      return rpcOk(id, result);
    }

    default:
      return rpcError(id, -32601, `Method not found: ${method}`);
  }
}
