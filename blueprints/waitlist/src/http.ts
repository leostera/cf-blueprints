/**
 * Operator HTTP surface (`/admin/api/*` and `/mcp`).
 *
 * Every request passes through `checkOperatorAccess` BEFORE route dispatch:
 * - No Access config -> 404 (pure RPC-only mode).
 * - Bad/missing Access JWT -> 401 / 403 / 503.
 */

import { accessRefusalResponse, checkOperatorAccess, type AccessEnv } from "./access.js";
import { handleMcpRequest } from "./mcp.js";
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

function jsonOk(data: unknown, status = 200): Response {
  return Response.json(data, {
    status,
    headers: { "cache-control": "no-store" },
  });
}

function jsonError(error: string, status: number): Response {
  return Response.json(
    { error },
    { status, headers: { "cache-control": "no-store" } },
  );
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

export async function handleOperatorHttpRequest(
  request: Request,
  env: AccessEnv,
  waitlist: WaitlistServiceApi,
  now = new Date(),
): Promise<Response> {
  const decision = await checkOperatorAccess(request, env, now);
  if (!decision.allowed) {
    return accessRefusalResponse(decision.refusal);
  }

  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/mcp") {
    return handleMcpRequest(request, waitlist);
  }

  try {
    if (path === "/admin/api/stats" && request.method === "GET") {
      const nowParam = url.searchParams.get("nowMs");
      if (nowParam !== null && nowParam.trim().length === 0) {
        throw new RangeError("nowMs query parameter must not be empty");
      }
      const nowMs = nowParam === null ? undefined : parseTimestampMs(Number(nowParam));
      return jsonOk(await waitlist.getStats(nowMs));
    }

    if (path === "/admin/api/leads" && request.method === "GET") {
      const statusParam = url.searchParams.get("status");
      const limitParam = url.searchParams.get("limit");
      const orderParam = url.searchParams.get("order");
      const status = statusParam === null ? undefined : parseLeadStatus(statusParam);
      const limit = limitParam === null ? undefined : parseLimit(Number(limitParam));
      const order = orderParam === null ? undefined : parseListOrder(orderParam);
      const leads = await waitlist.listLeads({
        ...(status === undefined ? {} : { status }),
        ...(limit === undefined ? {} : { limit }),
        ...(order === undefined ? {} : { order }),
      });
      return jsonOk({ count: leads.length, leads });
    }

    if (path === "/admin/api/promote" && request.method === "POST") {
      const body = await readJsonObject(request);
      const count = parsePromoteCount(body["count"]);
      const respectCapsRaw = body["respectCaps"];
      if (respectCapsRaw !== undefined && typeof respectCapsRaw !== "boolean") {
        throw new RangeError("respectCaps must be a boolean");
      }
      const nowMs =
        body["nowMs"] === undefined ? undefined : parseTimestampMs(body["nowMs"]);
      return jsonOk(
        await waitlist.promoteNext({
          count,
          ...(respectCapsRaw === undefined ? {} : { respectCaps: respectCapsRaw }),
          ...(nowMs === undefined ? {} : { nowMs }),
        }),
      );
    }

    if (path === "/admin/api/admit" && request.method === "POST") {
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
      const nowMs =
        body["nowMs"] === undefined ? undefined : parseTimestampMs(body["nowMs"]);
      return jsonOk(await waitlist.admitEmails(emails, nowMs));
    }

    if (path === "/admin/api/delete" && request.method === "POST") {
      const body = await readJsonObject(request);
      const email = parseNormalizedEmail(body["email"]);
      return jsonOk(await waitlist.deleteLead(email));
    }

    if (path.startsWith("/admin/api/leads/") && request.method === "DELETE") {
      const encoded = path.slice("/admin/api/leads/".length);
      let decoded: string;
      try {
        decoded = decodeURIComponent(encoded);
      } catch {
        throw new RangeError("Invalid URL-encoded email path segment");
      }
      const email = parseNormalizedEmail(decoded);
      return jsonOk(await waitlist.deleteLead(email));
    }

    if (path === "/admin/api/policy" && request.method === "GET") {
      return jsonOk(await waitlist.getPolicy());
    }

    if (
      path === "/admin/api/policy" &&
      (request.method === "PATCH" || request.method === "POST")
    ) {
      const body = await readJsonObject(request);
      const patch = parsePolicyPatch(body);
      return jsonOk(await waitlist.setPolicy(patch));
    }

    return jsonError("not_found", 404);
  } catch (error) {
    if (error instanceof RangeError) {
      return jsonError(error.message, 400);
    }
    throw error;
  }
}
