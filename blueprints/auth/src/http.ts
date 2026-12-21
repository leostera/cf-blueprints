/**
 * Operator HTTP surface (`/admin/api/*` and `/mcp`).
 *
 * Every request passes through `checkOperatorAccess` BEFORE route dispatch:
 * - No Access config -> 404 (pure RPC-only mode).
 * - Bad/missing Access JWT -> 401 / 403 / 503.
 */

import { accessRefusalResponse, checkOperatorAccess, type AccessEnv } from "./access.js";
import { handleMcpRequest } from "./mcp.js";
import {
  isPlainRecord,
  parseHandle,
  parseNormalizedEmail,
  parseTimestampMs,
  parseUserId,
  type AuthServiceApi,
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

function decodePathSegment(encoded: string, label: string): string {
  try {
    return decodeURIComponent(encoded);
  } catch {
    throw new RangeError(`Invalid URL-encoded ${label} path segment`);
  }
}

export async function handleOperatorHttpRequest(
  request: Request,
  env: AccessEnv,
  auth: AuthServiceApi,
  now = new Date(),
): Promise<Response> {
  const decision = await checkOperatorAccess(request, env, now);
  if (!decision.allowed) {
    return accessRefusalResponse(decision.refusal);
  }

  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/mcp") {
    return handleMcpRequest(request, auth);
  }

  try {
    if (path === "/admin/api/stats" && request.method === "GET") {
      const nowParam = url.searchParams.get("nowMs");
      let nowMs: number | undefined;
      if (nowParam !== null) {
        if (nowParam.trim().length === 0) {
          throw new RangeError("nowMs must be a non-negative finite epoch millisecond timestamp");
        }
        nowMs = parseTimestampMs(Number(nowParam));
      }
      return jsonOk(await auth.getStats(nowMs));
    }

    if (path === "/admin/api/users" && request.method === "GET") {
      const userIdParam = url.searchParams.get("userId");
      const emailParam = url.searchParams.get("email");
      const handleParam = url.searchParams.get("handle");
      if (userIdParam === null && emailParam === null && handleParam === null) {
        throw new RangeError("Query requires one of userId, email, or handle");
      }
      const summary = await auth.getUser({
        ...(userIdParam === null ? {} : { userId: parseUserId(userIdParam) }),
        ...(emailParam === null ? {} : { email: parseNormalizedEmail(emailParam) }),
        ...(handleParam === null ? {} : { handle: parseHandle(handleParam) }),
      });
      if (summary === null) return jsonError("user_not_found", 404);
      return jsonOk(summary);
    }

    if (path.startsWith("/admin/api/users/") && request.method === "GET") {
      const rest = path.slice("/admin/api/users/".length);
      if (rest.length > 0 && !rest.includes("/")) {
        const userId = parseUserId(decodePathSegment(rest, "userId"));
        const summary = await auth.getUser({ userId });
        if (summary === null) return jsonError("user_not_found", 404);
        return jsonOk(summary);
      }
    }

    if (
      path.startsWith("/admin/api/users/") &&
      path.endsWith("/revoke-sessions") &&
      request.method === "POST"
    ) {
      const encoded = path.slice("/admin/api/users/".length, -"/revoke-sessions".length);
      const userId = parseUserId(decodePathSegment(encoded, "userId"));
      return jsonOk(await auth.revokeAllSessions({ userId }));
    }

    if (path === "/admin/api/revoke-sessions" && request.method === "POST") {
      const body = await readJsonObject(request);
      const userId = parseUserId(body["userId"]);
      const nowMs = body["nowMs"] === undefined ? undefined : parseTimestampMs(body["nowMs"]);
      return jsonOk(
        await auth.revokeAllSessions({
          userId,
          ...(nowMs === undefined ? {} : { nowMs }),
        }),
      );
    }

    if (path.startsWith("/admin/api/users/") && request.method === "DELETE") {
      const rest = path.slice("/admin/api/users/".length);
      if (rest.length > 0 && !rest.includes("/")) {
        const userId = parseUserId(decodePathSegment(rest, "userId"));
        return jsonOk(await auth.deleteUser({ userId }));
      }
    }

    if (path === "/admin/api/delete-user" && request.method === "POST") {
      const body = await readJsonObject(request);
      const userId = parseUserId(body["userId"]);
      return jsonOk(await auth.deleteUser({ userId }));
    }

    return jsonError("not_found", 404);
  } catch (error) {
    if (error instanceof RangeError) {
      return jsonError(error.message, 400);
    }
    throw error;
  }
}
