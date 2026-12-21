/**
 * HTTP surface for Usage Billing:
 * 1. Dedicated `POST /webhooks/stripe` — active ONLY when `STRIPE_WEBHOOK_SECRET` is
 *    configured (returns 404 when unconfigured). Verifies WebCrypto HMAC-SHA256 strictly.
 * 2. Fail-closed Cloudflare Access-gated `/admin/api/*` and `/mcp` — returns 404 when
 *    Access is unconfigured, 503 when malformed, 401/403 on bad/missing JWT or CSRF.
 */

import { accessRefusalResponse, checkOperatorAccess, type AccessEnv } from "./access.js";
import { handleMcpRequest } from "./mcp.js";
import { verifyStripeWebhookSignature } from "./stripe.js";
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

export interface BillingHttpEnv extends AccessEnv {
  readonly STRIPE_SECRET_KEY?: string;
  readonly STRIPE_WEBHOOK_SECRET?: string;
}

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

function decodePathSegment(encoded: string): string {
  try {
    return decodeURIComponent(encoded);
  } catch {
    throw new RangeError("Invalid URL-encoded path segment");
  }
}

async function handleStripeWebhookHttpRequest(
  request: Request,
  env: BillingHttpEnv,
  billing: UsageBillingServiceApi,
  now: Date,
): Promise<Response> {
  const webhookSecret =
    typeof env.STRIPE_WEBHOOK_SECRET === "string" ? env.STRIPE_WEBHOOK_SECRET.trim() : "";
  if (webhookSecret.length === 0) {
    return jsonError("not_found", 404);
  }

  if (request.method !== "POST") {
    return Response.json(
      { error: "method_not_allowed" },
      { status: 405, headers: { allow: "POST", "cache-control": "no-store" } },
    );
  }

  const rawBody = await request.text();
  const signatureHeader = request.headers.get("stripe-signature");
  const nowMs = now.getTime();

  // Fail closed at the HTTP boundary before dispatching to the ledger engine.
  const signatureValid = await verifyStripeWebhookSignature(
    rawBody,
    signatureHeader,
    webhookSecret,
    { nowMs },
  );
  if (!signatureValid) {
    return jsonError("invalid_signature", 400);
  }

  const result = await billing.processStripeWebhook({
    rawBody,
    signatureHeader,
    webhookSecret,
    nowMs,
  });

  if (!result.ok) {
    return jsonError(result.error, result.status);
  }
  return jsonOk(result, 200);
}

export async function handleBillingHttpRequest(
  request: Request,
  env: BillingHttpEnv,
  billing: UsageBillingServiceApi,
  now = new Date(),
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/webhooks/stripe") {
    return handleStripeWebhookHttpRequest(request, env, billing, now);
  }

  const decision = await checkOperatorAccess(request, env, now);
  if (!decision.allowed) {
    return accessRefusalResponse(decision.refusal);
  }

  if (path === "/mcp") {
    return handleMcpRequest(request, billing);
  }

  try {
    const accountsPrefix = "/admin/api/accounts/";
    if (path.startsWith(accountsPrefix)) {
      const remainder = path.slice(accountsPrefix.length);
      const parts = remainder.split("/").filter((seg) => seg.length > 0);
      const encodedId = parts[0];
      if (encodedId === undefined) {
        return jsonError("not_found", 404);
      }
      const accountId = parseAccountId(decodePathSegment(encodedId));
      const subroute = parts[1];

      if (parts.length === 2 && subroute === "summary" && request.method === "GET") {
        const nowParam = url.searchParams.get("nowMs");
        const nowMs =
          nowParam === null
            ? undefined
            : parseTimestampMs(/^\d+$/.test(nowParam.trim()) ? Number(nowParam.trim()) : Number.NaN);
        return jsonOk(
          await billing.getSummary({
            accountId,
            ...(nowMs === undefined ? {} : { nowMs }),
          }),
        );
      }

      if (parts.length === 2 && subroute === "ledger" && request.method === "GET") {
        const limitParam = url.searchParams.get("limit");
        const orderParam = url.searchParams.get("order");
        const limit = limitParam === null ? undefined : parseLimit(Number(limitParam));
        const order = orderParam === null ? undefined : parseListOrder(orderParam);
        const entries = await billing.listLedger({
          accountId,
          ...(limit === undefined ? {} : { limit }),
          ...(order === undefined ? {} : { order }),
        });
        return jsonOk({ count: entries.length, entries });
      }

      if (parts.length === 2 && subroute === "grant" && request.method === "POST") {
        const body = await readJsonObject(request);
        const credits = parsePositiveCredits(body["credits"], "credits");
        const reason = parseReason(body["reason"]);
        const idempotencyKey = parseIdentifier(body["idempotencyKey"], "idempotencyKey");
        const nowMs =
          body["nowMs"] === undefined ? undefined : parseTimestampMs(body["nowMs"]);
        return jsonOk(
          await billing.grantCredits({
            accountId,
            credits,
            reason,
            idempotencyKey,
            ...(nowMs === undefined ? {} : { nowMs }),
          }),
        );
      }

      if (
        parts.length === 2 &&
        subroute === "limits" &&
        (request.method === "PATCH" || request.method === "POST")
      ) {
        const body = await readJsonObject(request);
        const hasCap = Object.hasOwn(body, "monthlyCapCredits") && body["monthlyCapCredits"] !== undefined;
        const hasAuto = Object.hasOwn(body, "autoTopUp") && body["autoTopUp"] !== undefined;
        const nowMs =
          body["nowMs"] === undefined ? undefined : parseTimestampMs(body["nowMs"]);
        return jsonOk(
          await billing.setLimits({
            accountId,
            ...(hasCap ? { monthlyCapCredits: parseMonthlyCapCredits(body["monthlyCapCredits"]) } : {}),
            ...(hasAuto ? { autoTopUp: parseAutoTopUpConfig(body["autoTopUp"]) } : {}),
            ...(nowMs === undefined ? {} : { nowMs }),
          }),
        );
      }

      if (parts.length === 1 && request.method === "DELETE") {
        return jsonOk(await billing.deleteAccount({ accountId }));
      }
    }

    return jsonError("not_found", 404);
  } catch (error) {
    if (error instanceof RangeError) {
      return jsonError(error.message, 400);
    }
    return jsonError("internal_error", 500);
  }
}
