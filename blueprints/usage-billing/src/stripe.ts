/**
 * Pure fetch-based Stripe REST API client & WebCrypto HMAC-SHA256 webhook verifier.
 * Zero Stripe Node SDK dependencies — runs natively in Cloudflare Workers.
 */

import type { BillingPlan } from "./pricing.js";
import { isPlainRecord } from "./types.js";

const STRIPE_API_SCHEME = "https";
const STRIPE_API_HOST = "api.stripe.com";
const DEFAULT_STRIPE_API_BASE = `${STRIPE_API_SCHEME}://${STRIPE_API_HOST}/v1`;
export const DEFAULT_WEBHOOK_TOLERANCE_SEC = 300; // 5 minutes

export interface CreateStripeCheckoutSessionParams {
  readonly secretKey: string;
  readonly customerEmail: string;
  readonly stripeCustomerId?: string | null;
  readonly plan: BillingPlan;
  readonly accountId: string;
  readonly successUrl: string;
  readonly cancelUrl: string;
  readonly productPrefix?: string;
  readonly fetchImpl?: typeof fetch;
}

export interface StripeCheckoutSessionResult {
  readonly id: string;
  readonly url: string;
}

export interface CreateStripePortalSessionParams {
  readonly secretKey: string;
  readonly stripeCustomerId: string;
  readonly returnUrl: string;
  readonly fetchImpl?: typeof fetch;
}

export interface StripePortalSessionResult {
  readonly id: string;
  readonly url: string;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const byte = bytes[i];
    if (byte === undefined) continue;
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length === 0 || hex.length % 2 !== 0) return null;
  if (!/^[0-9a-f]+$/i.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

async function hmacSha256Bytes(secret: string, payload: string): Promise<Uint8Array> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(payload));
  return new Uint8Array(sig);
}

async function postStripeForm(
  path: string,
  secretKey: string,
  form: URLSearchParams,
  fetchImpl: typeof fetch = fetch,
  apiBase: string = DEFAULT_STRIPE_API_BASE,
): Promise<Record<string, unknown>> {
  const res = await fetchImpl(`${apiBase}${path}`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${secretKey}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: form.toString(),
  });

  const text = await res.text();
  let parsed: unknown = null;
  try {
    parsed = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    parsed = null;
  }

  if (!res.ok) {
    const errorObj = isPlainRecord(parsed) && isPlainRecord(parsed["error"]) ? parsed["error"] : null;
    const rawMsg = errorObj?.["message"];
    const message =
      typeof rawMsg === "string" && rawMsg.trim().length > 0
        ? rawMsg
        : `Stripe API error (${res.status})`;
    throw new Error(message);
  }

  if (!isPlainRecord(parsed)) {
    throw new Error("Stripe API returned a non-object response.");
  }

  return parsed;
}

/**
 * Creates a Stripe Checkout Session for a one-time credit pack or monthly subscription.
 * Pure fetch + URLSearchParams — zero external dependencies.
 */
export async function createStripeCheckoutSession(
  params: CreateStripeCheckoutSessionParams,
): Promise<StripeCheckoutSessionResult> {
  const {
    secretKey,
    customerEmail,
    stripeCustomerId,
    plan,
    accountId,
    successUrl,
    cancelUrl,
    productPrefix,
    fetchImpl = fetch,
  } = params;

  if (!Number.isSafeInteger(plan.credits) || plan.credits <= 0) {
    throw new RangeError("Stripe Checkout plan credits must be a positive integer.");
  }
  if (!Number.isSafeInteger(plan.priceCents) || plan.priceCents <= 0) {
    throw new RangeError("Stripe Checkout plan priceCents must be a positive integer.");
  }

  const isSubscription = plan.kind === "subscription";
  const form = new URLSearchParams();

  form.set("mode", isSubscription ? "subscription" : "payment");
  form.set("payment_method_types[0]", "card");
  form.set("success_url", successUrl);
  form.set("cancel_url", cancelUrl);
  form.set("client_reference_id", accountId);

  if (stripeCustomerId !== undefined && stripeCustomerId !== null && stripeCustomerId.trim().length > 0) {
    form.set("customer", stripeCustomerId.trim());
  } else {
    form.set("customer_email", customerEmail);
    if (!isSubscription) {
      form.set("customer_creation", "always");
    }
  }

  const prefix =
    productPrefix !== undefined && productPrefix.trim().length > 0
      ? `${productPrefix.trim()} `
      : "";
  form.set("line_items[0][quantity]", "1");
  form.set("line_items[0][price_data][currency]", "usd");
  form.set("line_items[0][price_data][unit_amount]", String(plan.priceCents));
  form.set(
    "line_items[0][price_data][product_data][name]",
    `${prefix}${plan.name} (${plan.credits} credits)`,
  );

  if (isSubscription) {
    form.set("line_items[0][price_data][recurring][interval]", plan.interval ?? "month");
    form.set("subscription_data[metadata][account_id]", accountId);
    form.set("subscription_data[metadata][plan_id]", plan.id);
    form.set("subscription_data[metadata][credits]", String(plan.credits));
  }

  form.set("metadata[account_id]", accountId);
  form.set("metadata[plan_id]", plan.id);
  form.set("metadata[credits]", String(plan.credits));

  const session = await postStripeForm(
    "/checkout/sessions",
    secretKey,
    form,
    fetchImpl,
  );

  const sessionId = session["id"];
  const sessionUrl = session["url"];
  if (
    typeof sessionId !== "string" ||
    sessionId.length === 0 ||
    typeof sessionUrl !== "string" ||
    sessionUrl.length === 0
  ) {
    throw new Error("Stripe Checkout response did not include a session URL.");
  }

  return { id: sessionId, url: sessionUrl };
}

/**
 * Creates a Stripe Customer Portal Session so customers can manage payment methods or cancel.
 */
export async function createStripePortalSession(
  params: CreateStripePortalSessionParams,
): Promise<StripePortalSessionResult> {
  const { secretKey, stripeCustomerId, returnUrl, fetchImpl = fetch } = params;
  const form = new URLSearchParams();
  form.set("customer", stripeCustomerId);
  form.set("return_url", returnUrl);

  const session = await postStripeForm(
    "/billing_portal/sessions",
    secretKey,
    form,
    fetchImpl,
  );

  const sessionId = session["id"];
  const sessionUrl = session["url"];
  if (
    typeof sessionId !== "string" ||
    sessionId.length === 0 ||
    typeof sessionUrl !== "string" ||
    sessionUrl.length === 0
  ) {
    throw new Error("Stripe Portal response did not include a portal URL.");
  }

  return { id: sessionId, url: sessionUrl };
}

/**
 * Computes a Stripe `Stripe-Signature` header value (`t=...,v1=...`) using WebCrypto HMAC-SHA256.
 */
export async function computeStripeWebhookSignature(
  rawBody: string,
  webhookSecret: string,
  timestampSec: number,
): Promise<string> {
  const digest = await hmacSha256Bytes(webhookSecret, `${timestampSec}.${rawBody}`);
  return `t=${timestampSec},v1=${bytesToHex(digest)}`;
}

/**
 * Verifies a Stripe `Stripe-Signature` header (`t=...,v1=...`) using WebCrypto HMAC-SHA256,
 * constant-time byte comparison, and a 5-minute replay tolerance window.
 */
export async function verifyStripeWebhookSignature(
  rawBody: string,
  sigHeader: string | null,
  webhookSecret: string,
  options?: { readonly toleranceSec?: number; readonly nowMs?: number },
): Promise<boolean> {
  if (sigHeader === null || sigHeader.length === 0 || webhookSecret.trim().length === 0) {
    return false;
  }

  let timestamp: number | null = null;
  const v1Signatures: string[] = [];

  for (const part of sigHeader.split(",")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (val.length === 0) continue;
    if (key === "t") {
      if (timestamp !== null) return false;
      if (!/^\d+$/.test(val)) return false;
      const parsed = Number.parseInt(val, 10);
      if (!Number.isSafeInteger(parsed)) return false;
      timestamp = parsed;
    } else if (key === "v1") {
      if (v1Signatures.length >= 16) return false;
      v1Signatures.push(val.toLowerCase());
    }
  }

  if (timestamp === null || v1Signatures.length === 0) return false;

  const toleranceSec = options?.toleranceSec ?? DEFAULT_WEBHOOK_TOLERANCE_SEC;
  if (!Number.isSafeInteger(toleranceSec) || toleranceSec < 0) return false;
  const nowMs = options?.nowMs ?? Date.now();
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) return false;
  const nowSec = Math.floor(nowMs / 1000);
  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return false;
  }

  const expectedBytes = await hmacSha256Bytes(webhookSecret, `${timestamp}.${rawBody}`);

  for (const sigHex of v1Signatures) {
    const candidateBytes = hexToBytes(sigHex);
    if (candidateBytes !== null && constantTimeEqual(expectedBytes, candidateBytes)) {
      return true;
    }
  }

  return false;
}
