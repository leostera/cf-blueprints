/**
 * Fail-closed Admin Console HTTP router (`/`, `/admin/api/*`, and `/mcp`).
 *
 * Every request passes through `checkAdminAccess` BEFORE route dispatch:
 * - No Access config -> 404 (never boots open).
 * - Malformed Access config / JWKS outage -> 503.
 * - Missing or invalid Access JWT -> 401.
 * - Non-allowlisted operator or cross-site write -> 403.
 */

import {
  accessRefusalResponse,
  checkAdminAccess,
  type AccessEnv,
  type CheckAdminAccessOptions,
} from "./access.js";
import { recordAuditEventReliable } from "./console.js";
import {
  handleAdminMcpRequest,
  listExposedMcpTools,
  MCP_PROTOCOL_VERSION,
} from "./mcp.js";
import { runReadOnlySql } from "./sql.js";
import {
  isPlainRecord,
  parseAction,
  parseAuditResult,
  parseBindingName,
  parseDetail,
  parseEntityId,
  parseLeadStatus,
  parseLimit,
  parseListOrder,
  parseName,
  parseNormalizedEmail,
  parsePromoteCount,
  parseSummary,
  parseTarget,
  parseTimestampMs,
  parseUnitSlug,
  parseWaitlistPolicyPatch,
  type AdminConsoleServiceApi,
  type AnalyticsSqlBindingLike,
  type WaitlistRpcBinding,
} from "./types.js";
import { CONSOLE_CSS, CONSOLE_JS, renderAdminDashboardHtml } from "./view.js";

const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "cache-control": "no-store",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "content-security-policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
};

function withSecurityHeaders(
  body: BodyInit | null,
  status: number,
  contentType?: string,
): Response {
  const headers = new Headers(SECURITY_HEADERS);
  if (contentType !== undefined) {
    headers.set("content-type", contentType);
  }
  return new Response(body, { status, headers });
}

function jsonOk(data: unknown, status = 200): Response {
  const headers = new Headers(SECURITY_HEADERS);
  return Response.json(data, { status, headers });
}

function jsonError(error: string, status: number): Response {
  const headers = new Headers(SECURITY_HEADERS);
  return Response.json({ error }, { status, headers });
}

async function readJsonObject(request: Request): Promise<Record<string, unknown>> {
  let raw: unknown;
  try {
    raw = await request.json();
  } catch {
    throw new RangeError("Request body must be valid JSON");
  }
  if (!isPlainRecord(raw)) {
    throw new RangeError("Request body must be a JSON object");
  }
  return raw;
}

export interface HandleAdminHttpOptions extends CheckAdminAccessOptions {
  readonly waitlist?: WaitlistRpcBinding | null;
  readonly analyticsSql?: AnalyticsSqlBindingLike | null;
}

export async function handleAdminHttpRequest(
  request: Request,
  env: AccessEnv,
  admin: AdminConsoleServiceApi,
  options: HandleAdminHttpOptions = {},
): Promise<Response> {
  const decision = await checkAdminAccess(request, env, options);
  if (!decision.allowed) {
    return accessRefusalResponse(decision.refusal);
  }

  const actorEmail = decision.email;
  const waitlist = options.waitlist ?? null;
  const analyticsSql = options.analyticsSql ?? null;
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/mcp") {
    const res = await handleAdminMcpRequest(request, {
      actorEmail,
      admin,
      waitlist,
      analyticsSql,
    });
    const headers = new Headers(res.headers);
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
      headers.set(k, v);
    }
    return new Response(res.body, { status: res.status, headers });
  }

  if (path === "/console.css" && request.method === "GET") {
    return withSecurityHeaders(CONSOLE_CSS, 200, "text/css; charset=utf-8");
  }

  if (path === "/console.js" && request.method === "GET") {
    return withSecurityHeaders(CONSOLE_JS, 200, "application/javascript; charset=utf-8");
  }

  if (path === "/" && request.method === "GET") {
    const [overview, auditEvents, savedQueries, waitlistStats, waitlistLeads] = await Promise.all([
      admin.getOverview(),
      admin.listAuditEvents({ limit: 50, order: "desc" }),
      admin.listSavedQueries({ limit: 100 }),
      waitlist !== null ? waitlist.getStats().catch(() => null) : Promise.resolve(null),
      waitlist !== null
        ? waitlist.listLeads({ limit: 50 }).catch(() => [])
        : Promise.resolve([]),
    ]);
    const html = renderAdminDashboardHtml({
      origin: url.origin,
      operatorEmail: actorEmail,
      overview,
      auditEvents,
      savedQueries,
      waitlistStats,
      waitlistLeads,
      mcpTools: listExposedMcpTools({ waitlistBound: waitlist !== null }),
    });
    return withSecurityHeaders(html, 200, "text/html; charset=utf-8");
  }

  try {
    if (path === "/admin/api/overview" && request.method === "GET") {
      const nowParam = url.searchParams.get("nowMs");
      const nowMs =
        nowParam === null
          ? undefined
          : nowParam.trim() === ""
            ? parseTimestampMs(Number.NaN)
            : parseTimestampMs(Number(nowParam));
      const [overview, waitlistStats] = await Promise.all([
        admin.getOverview(nowMs),
        waitlist !== null ? waitlist.getStats(nowMs) : Promise.resolve(null),
      ]);
      return jsonOk({
        operatorEmail: actorEmail,
        overview,
        waitlist: waitlistStats,
      });
    }

    if (path === "/admin/api/audit" && request.method === "GET") {
      const limitParam = url.searchParams.get("limit");
      const orderParam = url.searchParams.get("order");
      const limit = limitParam === null ? undefined : parseLimit(Number(limitParam), 100);
      const order = orderParam === null ? undefined : parseListOrder(orderParam);
      const events = await admin.listAuditEvents({
        ...(limit === undefined ? {} : { limit }),
        ...(order === undefined ? {} : { order }),
      });
      return jsonOk({ count: events.length, events });
    }

    if (path === "/admin/api/audit" && request.method === "POST") {
      const body = await readJsonObject(request);
      const action = parseAction(body["action"]);
      const target = parseTarget(body["target"]);
      const result = body["result"] === undefined ? "ok" : parseAuditResult(body["result"]);
      const detail = parseDetail(body["detail"]);
      const nowMs = body["nowMs"] === undefined ? undefined : parseTimestampMs(body["nowMs"]);
      const event = await admin.recordAuditEvent({
        actorEmail,
        action,
        target,
        result,
        detail,
        ...(nowMs === undefined ? {} : { nowMs }),
      });
      return jsonOk({ event }, 201);
    }

    if (path === "/admin/api/queries" && request.method === "GET") {
      const limitParam = url.searchParams.get("limit");
      const limit = limitParam === null ? undefined : parseLimit(Number(limitParam), 200);
      const queries = await admin.listSavedQueries(limit === undefined ? undefined : { limit });
      return jsonOk({ count: queries.length, queries });
    }

    if (path === "/admin/api/queries" && request.method === "POST") {
      const body = await readJsonObject(request);
      const id = body["id"] === undefined ? undefined : parseEntityId(body["id"], "id");
      const name = parseName(body["name"], "name");
      const sql = typeof body["sql"] === "string" ? body["sql"] : "";
      const nowMs = body["nowMs"] === undefined ? undefined : parseTimestampMs(body["nowMs"]);
      const query = await admin.saveQuery({
        ...(id === undefined ? {} : { id }),
        name,
        sql,
        actorEmail,
        ...(nowMs === undefined ? {} : { nowMs }),
      });
      return jsonOk({ query }, 201);
    }

    if (path.startsWith("/admin/api/queries/") && request.method === "DELETE") {
      const encoded = path.slice("/admin/api/queries/".length);
      let decoded: string;
      try {
        decoded = decodeURIComponent(encoded);
      } catch {
        throw new RangeError("Invalid URL-encoded query id");
      }
      const id = parseEntityId(decoded, "id");
      const result = await admin.deleteSavedQuery({ id, actorEmail });
      return jsonOk(result);
    }

    if (path === "/admin/api/sql" && request.method === "POST") {
      if (analyticsSql === null) {
        return jsonError("analytics_sql_not_bound", 503);
      }
      const body = await readJsonObject(request);
      const result = await runReadOnlySql(analyticsSql, body["sql"]);
      return jsonOk(result);
    }

    if (path === "/admin/api/units" && request.method === "GET") {
      const units = await admin.listUnits({ limit: 100 });
      return jsonOk({ count: units.length, units });
    }

    if (path === "/admin/api/units" && request.method === "POST") {
      const body = await readJsonObject(request);
      const slug = parseUnitSlug(body["slug"]);
      const name = parseName(body["name"], "name");
      const category =
        body["category"] === undefined ? undefined : parseName(body["category"], "category");
      const bindingName = parseBindingName(body["bindingName"]);
      const summary = parseSummary(body["summary"]);
      const nowMs = body["nowMs"] === undefined ? undefined : parseTimestampMs(body["nowMs"]);
      const unit = await admin.registerUnit({
        slug,
        name,
        ...(category === undefined ? {} : { category }),
        bindingName,
        summary,
        actorEmail,
        ...(nowMs === undefined ? {} : { nowMs }),
      });
      return jsonOk({ unit }, 201);
    }

    if (path.startsWith("/admin/api/units/") && request.method === "DELETE") {
      const encoded = path.slice("/admin/api/units/".length);
      let decoded: string;
      try {
        decoded = decodeURIComponent(encoded);
      } catch {
        throw new RangeError("Invalid URL-encoded unit slug");
      }
      const slug = parseUnitSlug(decoded);
      const result = await admin.unregisterUnit({ slug, actorEmail });
      return jsonOk(result);
    }

    if (path === "/admin/api/mcp/info" && request.method === "GET") {
      return jsonOk({
        endpoint: `${url.origin}/mcp`,
        protocolVersion: MCP_PROTOCOL_VERSION,
        tools: listExposedMcpTools({ waitlistBound: waitlist !== null }),
      });
    }

    // Optional Waitlist RPC bridge routes
    if (path.startsWith("/admin/api/waitlist/")) {
      if (waitlist === null) {
        return jsonError("waitlist_not_bound", 503);
      }

      if (path === "/admin/api/waitlist/stats" && request.method === "GET") {
        const nowParam = url.searchParams.get("nowMs");
        const nowMs =
          nowParam === null
            ? undefined
            : nowParam.trim() === ""
              ? parseTimestampMs(Number.NaN)
              : parseTimestampMs(Number(nowParam));
        return jsonOk(await waitlist.getStats(nowMs));
      }

      if (path === "/admin/api/waitlist/leads" && request.method === "GET") {
        const statusParam = url.searchParams.get("status");
        const limitParam = url.searchParams.get("limit");
        const orderParam = url.searchParams.get("order");
        const status = statusParam === null ? undefined : parseLeadStatus(statusParam);
        const limit = limitParam === null ? undefined : parseLimit(Number(limitParam), 200);
        const order = orderParam === null ? undefined : parseListOrder(orderParam);
        const leads = await waitlist.listLeads({
          ...(status === undefined ? {} : { status }),
          ...(limit === undefined ? {} : { limit }),
          ...(order === undefined ? {} : { order }),
        });
        return jsonOk({ count: leads.length, leads });
      }

      if (path === "/admin/api/waitlist/promote" && request.method === "POST") {
        const body = await readJsonObject(request);
        const count = parsePromoteCount(body["count"]);
        const respectCapsRaw = body["respectCaps"];
        if (respectCapsRaw !== undefined && typeof respectCapsRaw !== "boolean") {
          throw new RangeError("respectCaps must be a boolean");
        }
        const nowMs = body["nowMs"] === undefined ? undefined : parseTimestampMs(body["nowMs"]);
        const res = await waitlist.promoteNext({
          count,
          ...(respectCapsRaw === undefined ? {} : { respectCaps: respectCapsRaw }),
          ...(nowMs === undefined ? {} : { nowMs }),
        });
        await recordAuditEventReliable(admin, {
          actorEmail,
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
        return jsonOk(res);
      }

      if (path === "/admin/api/waitlist/admit" && request.method === "POST") {
        const body = await readJsonObject(request);
        const rawEmails = body["emails"];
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
        const nowMs = body["nowMs"] === undefined ? undefined : parseTimestampMs(body["nowMs"]);
        const res = await waitlist.admitEmails(emails, nowMs);
        await recordAuditEventReliable(admin, {
          actorEmail,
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
        return jsonOk(res);
      }

      if (path.startsWith("/admin/api/waitlist/leads/") && request.method === "DELETE") {
        const encoded = path.slice("/admin/api/waitlist/leads/".length);
        let decoded: string;
        try {
          decoded = decodeURIComponent(encoded);
        } catch {
          throw new RangeError("Invalid URL-encoded email path segment");
        }
        const email = parseNormalizedEmail(decoded);
        const nowParam = url.searchParams.get("nowMs");
        const nowMs =
          nowParam === null
            ? undefined
            : nowParam.trim() === ""
              ? parseTimestampMs(Number.NaN)
              : parseTimestampMs(Number(nowParam));
        const res = await waitlist.deleteLead(email);
        if (res.deleted) {
          await recordAuditEventReliable(admin, {
            actorEmail,
            action: "waitlist.delete",
            target: email,
            result: "ok",
            detail: null,
            ...(nowMs === undefined ? {} : { nowMs }),
          });
        }
        return jsonOk(res);
      }

      if (path === "/admin/api/waitlist/policy" && request.method === "GET") {
        return jsonOk(await waitlist.getPolicy());
      }

      if (
        path === "/admin/api/waitlist/policy" &&
        (request.method === "PATCH" || request.method === "POST")
      ) {
        const body = await readJsonObject(request);
        const patch = parseWaitlistPolicyPatch(body);
        const nowMs = body["nowMs"] === undefined ? undefined : parseTimestampMs(body["nowMs"]);
        const updated = await waitlist.setPolicy(patch);
        await recordAuditEventReliable(admin, {
          actorEmail,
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
        return jsonOk(updated);
      }
    }

    return jsonError("not_found", 404);
  } catch (error) {
    if (error instanceof RangeError) {
      return jsonError(error.message, 400);
    }
    throw error;
  }
}
