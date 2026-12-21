/**
 * HTTP surface for the GDPR Privacy blueprint:
 *
 * 1. Optional public `GET /privacy`:
 *    - Served ONLY when `PRIVACY_NOTICE_ENABLED === "true"`.
 *    - Otherwise returns `404` regardless of headers or Access configuration.
 * 2. Fail-closed operator surface (`/admin/api/*` and `/mcp`):
 *    - Every request passes through `checkOperatorAccess` BEFORE route dispatch.
 *    - Unconfigured Access -> `404` (pure RPC-only mode).
 *    - Malformed Access config or unavailable JWKS -> `503`.
 *    - Missing/invalid/expired JWT -> `401`.
 *    - Disallowed email or cross-site write -> `403`.
 */

import {
  accessRefusalResponse,
  checkOperatorAccess,
  type AccessEnv,
  type JwtVerifier,
} from "./access.js";
import { handleMcpRequest } from "./mcp.js";
import {
  isPrivacyNoticeEnabled,
  parsePrivacyNoticeConfigFromEnv,
  renderPrivacyNoticeHtml,
  type PrivacyNoticeEnvVars,
} from "./privacy-notice.js";
import {
  parseDsarStatus,
  parseLimit,
  parseListOrder,
  parseReceiptId,
  parseRequestId,
  type GdprServiceApi,
} from "./types.js";

export interface GdprHttpEnv extends AccessEnv, PrivacyNoticeEnvVars {}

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

export async function handleGdprHttpRequest(
  request: Request,
  env: GdprHttpEnv,
  gdpr: GdprServiceApi,
  now = new Date(),
  verifierOverride?: JwtVerifier,
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  // Optional public zero-JS Privacy Policy page: strictly opt-in via PRIVACY_NOTICE_ENABLED === "true".
  if (path === "/privacy") {
    if (!isPrivacyNoticeEnabled(env)) {
      return jsonError("not_found", 404);
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return Response.json(
        { error: "method_not_allowed" },
        { status: 405, headers: { allow: "GET, HEAD", "cache-control": "no-store" } },
      );
    }
    const html = renderPrivacyNoticeHtml(parsePrivacyNoticeConfigFromEnv(env));
    return new Response(request.method === "HEAD" ? null : html, {
      status: 200,
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "public, max-age=300",
        "content-security-policy":
          "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
      },
    });
  }

  // All operator routes fail closed behind Cloudflare Access JWT verification.
  const decision = await checkOperatorAccess(request, env, now, verifierOverride);
  if (!decision.allowed) {
    return accessRefusalResponse(decision.refusal);
  }

  if (path === "/mcp") {
    return handleMcpRequest(request, gdpr);
  }

  try {
    if (path === "/admin/api/stats" && request.method === "GET") {
      return jsonOk(await gdpr.getStats());
    }

    if (path === "/admin/api/requests" && request.method === "GET") {
      const statusParam = url.searchParams.get("status");
      const limitParam = url.searchParams.get("limit");
      const orderParam = url.searchParams.get("order");
      const status = statusParam === null ? undefined : parseDsarStatus(statusParam);
      const limit = limitParam === null ? undefined : parseLimit(Number(limitParam));
      const order = orderParam === null ? undefined : parseListOrder(orderParam);
      const requests = await gdpr.listRequests({
        ...(status === undefined ? {} : { status }),
        ...(limit === undefined ? {} : { limit }),
        ...(order === undefined ? {} : { order }),
      });
      return jsonOk({ count: requests.length, requests });
    }

    if (path.startsWith("/admin/api/requests/") && request.method === "GET") {
      const encoded = path.slice("/admin/api/requests/".length);
      let decoded: string;
      try {
        decoded = decodeURIComponent(encoded);
      } catch {
        throw new RangeError("Invalid URL-encoded requestId path segment");
      }
      const requestId = parseRequestId(decoded);
      const detail = await gdpr.getRequest({ requestId });
      if (detail === null) {
        return jsonError("not_found", 404);
      }
      return jsonOk(detail);
    }

    if (path.startsWith("/admin/api/receipts/") && request.method === "GET") {
      const encoded = path.slice("/admin/api/receipts/".length);
      let decoded: string;
      try {
        decoded = decodeURIComponent(encoded);
      } catch {
        throw new RangeError("Invalid URL-encoded receiptId path segment");
      }
      const receiptId = parseReceiptId(decoded);
      const result = await gdpr.verifyReceipt({ receiptId });
      if (!result.valid && result.reason === "not_found") {
        return jsonOk(result, 404);
      }
      return jsonOk(result);
    }

    return jsonError("not_found", 404);
  } catch (error) {
    if (error instanceof RangeError) {
      return jsonError(error.message, 400);
    }
    throw error;
  }
}
