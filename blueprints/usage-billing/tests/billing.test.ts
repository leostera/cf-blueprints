import { env, SELF } from "cloudflare:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createMemoryKeystone } from "keystonedb/client";
import { beforeEach, describe, expect, it } from "vitest";
import { BILLING_TABLE, createUsageBillingEngine } from "../src/billing.js";
import { handleBillingHttpRequest, type BillingHttpEnv } from "../src/http.js";
import {
  calculateUpfrontCreditPack,
  CREDIT_VALUE_MICRO_USD,
  creditsToMicroUsd,
  DEFAULT_BILLING_PLANS,
  formatCentsUsd,
  formatCredits,
  getBillingPlan,
  microUsdToCents,
} from "../src/pricing.js";
import { computeStripeWebhookSignature } from "../src/stripe.js";
import { isPlainRecord, type UsageBillingServiceApi } from "../src/types.js";

const TEAM_DOMAIN = "acme.cloudflareaccess.com";
const ACCESS_AUD = "a".repeat(64);
const WRONG_AUD = "b".repeat(64);
const OPERATOR_EMAIL = "ops@example.com";
const INTRUDER_EMAIL = "intruder@example.com";
const WEBHOOK_SECRET = "whsec_test_usage_billing_secret";
const SPOOFED_EMAIL_HEADER = ["Cf", "Access", "Authenticated", "User", "Email"].join("-");
const LOOPBACK_ORIGIN = ["http:", "", "127.0.0.1"].join("/");
const EXTERNAL_ORIGIN = ["https:", "", "evil.example"].join("/");
const SELF_ORIGIN = ["https:", "", "billing.example"].join("/");
const SUCCESS_URL = ["https:", "", "app.example", "billing", "success"].join("/");
const CANCEL_URL = ["https:", "", "app.example", "billing", "cancel"].join("/");
const RETURN_URL = ["https:", "", "app.example", "billing"].join("/");
const CHECKOUT_MOCK_URL = ["https:", "", "checkout.stripe.com", "c", "pay", "cs_test_1"].join("/");
const PORTAL_MOCK_URL = ["https:", "", "billing.stripe.com", "p", "session", "bps_test_1"].join("/");

const TEST_ACCOUNTS = [
  "acct_main",
  "acct_stripe",
  "acct_http",
  "acct_mcp",
  "acct_gdpr",
] as const;

async function createTestAccessFixture() {
  const keyPair = await generateKeyPair("RS256");
  const publicJwk = await exportJWK(keyPair.publicKey);
  publicJwk.kid = "billing-test-kid";
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";

  const jwksJson = JSON.stringify({ keys: [publicJwk] });
  const issuer = ["https:", "", TEAM_DOMAIN].join("/");

  const signToken = async (opts: {
    readonly email?: string;
    readonly aud?: string;
    readonly iss?: string;
    readonly expOffsetSec?: number;
  }): Promise<string> => {
    const nowSec = Math.floor(Date.now() / 1000);
    const payload: Record<string, unknown> = {};
    if (opts.email !== undefined) {
      payload["email"] = opts.email;
    }
    return new SignJWT(payload)
      .setProtectedHeader({ alg: "RS256", kid: "billing-test-kid" })
      .setIssuer(opts.iss ?? issuer)
      .setAudience(opts.aud ?? ACCESS_AUD)
      .setIssuedAt(nowSec - 30)
      .setExpirationTime(nowSec + (opts.expOffsetSec ?? 3600))
      .sign(keyPair.privateKey);
  };

  const httpEnv: BillingHttpEnv = {
    ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    ACCESS_AUD: ACCESS_AUD,
    ACCESS_ALLOWED_EMAILS: OPERATOR_EMAIL,
    ACCESS_TEST_JWKS: jwksJson,
    STRIPE_WEBHOOK_SECRET: WEBHOOK_SECRET,
  };

  return { httpEnv, signToken };
}

function getBillingRpc(): UsageBillingServiceApi {
  const binding = env.BILLING;
  if (binding === undefined) {
    throw new Error("BILLING service binding must be configured in test mode");
  }
  return {
    grantCredits: async (input) => await binding.grantCredits(input),
    reserveCredits: async (input) => await binding.reserveCredits(input),
    commitReservation: async (input) => await binding.commitReservation(input),
    releaseReservation: async (input) => await binding.releaseReservation(input),
    getSummary: async (input) => await binding.getSummary(input),
    listLedger: async (input) => await binding.listLedger(input),
    setLimits: async (input) => await binding.setLimits(input),
    createCheckoutSession: async (input) => await binding.createCheckoutSession(input),
    createPortalSession: async (input) => await binding.createPortalSession(input),
    processStripeWebhook: async (input) => await binding.processStripeWebhook(input),
    deleteAccount: async (input) => await binding.deleteAccount(input),
  };
}

beforeEach(async () => {
  const billing = getBillingRpc();
  await Promise.all(TEST_ACCOUNTS.map((accountId) => billing.deleteAccount({ accountId })));
});

describe("Pure integer pricing & credit-pack calculators", () => {
  it("computes exact integer micro-USD, cents, and 10%/15%/20% tiered pack quotes with zero float drift", () => {
    expect(CREDIT_VALUE_MICRO_USD).toBe(25_000);
    expect(creditsToMicroUsd(40)).toBe(1_000_000);
    expect(microUsdToCents(22_500_000)).toBe(2_250);
    expect(microUsdToCents(15_000)).toBe(2);
    expect(microUsdToCents(14_999)).toBe(1);

    const tier10 = calculateUpfrontCreditPack(1_000);
    expect(tier10).toEqual({
      credits: 1_000,
      basePriceCents: 2_500,
      discountPercent: 10,
      finalPriceCents: 2_250,
      effectiveMicroUsdPerCredit: 22_500,
    });

    const tier15 = calculateUpfrontCreditPack(5_000);
    expect(tier15).toEqual({
      credits: 5_000,
      basePriceCents: 12_500,
      discountPercent: 15,
      finalPriceCents: 10_625,
      effectiveMicroUsdPerCredit: 21_250,
    });

    const tier20 = calculateUpfrontCreditPack(10_000);
    expect(tier20).toEqual({
      credits: 10_000,
      basePriceCents: 25_000,
      discountPercent: 20,
      finalPriceCents: 20_000,
      effectiveMicroUsdPerCredit: 20_000,
    });

    expect(DEFAULT_BILLING_PLANS).toHaveLength(4);
    expect(getBillingPlan("pack_5000")?.priceCents).toBe(10_625);
    expect(getBillingPlan("unknown_plan")).toBeNull();
    expect(formatCentsUsd(10_625)).toBe("$106.25");
    expect(formatCentsUsd(20_000)).toBe("$200.00");
    expect(formatCredits(12_500)).toBe("12,500 cr");

    expect(() => calculateUpfrontCreditPack(999)).toThrow(RangeError);
    expect(() => calculateUpfrontCreditPack(1_000.5)).toThrow(RangeError);
  });
});

describe("UsageBilling Workers RPC + embedded KeystoneDB DOs", () => {
  it("enforces idempotent grants, two-phase reserve/commit/release, partial-commit refunds, monthly caps, ledger conservation, and GDPR erasure", async () => {
    const billing = getBillingRpc();
    const baseMs = Date.UTC(2026, 6, 15, 10, 0, 0);
    const nextMonthMs = Date.UTC(2026, 7, 1, 10, 0, 0);

    // 1. Grant credits idempotently
    const grant1 = await billing.grantCredits({
      accountId: "acct_main",
      credits: 1_000,
      reason: "welcome_bonus",
      idempotencyKey: "grant_welcome_1",
      nowMs: baseMs,
    });
    expect(grant1.granted).toBe(true);
    expect(grant1.duplicate).toBe(false);
    expect(grant1.balanceCredits).toBe(1_000);
    expect(grant1.availableCredits).toBe(1_000);

    // Retry with exact same idempotencyKey -> no double credit
    const grant1Dup = await billing.grantCredits({
      accountId: "acct_main",
      credits: 1_000,
      reason: "welcome_bonus",
      idempotencyKey: "grant_welcome_1",
      nowMs: baseMs + 50,
    });
    expect(grant1Dup.granted).toBe(false);
    expect(grant1Dup.duplicate).toBe(true);
    expect(grant1Dup.balanceCredits).toBe(1_000);

    // Same idempotencyKey with different amount throws RangeError
    await expect(
      billing.grantCredits({
        accountId: "acct_main",
        credits: 500,
        reason: "conflict",
        idempotencyKey: "grant_welcome_1",
        nowMs: baseMs + 60,
      }),
    ).rejects.toThrow(/idempotencyKey/);

    // 2. Configure monthly cap & autoTopUp
    const limitsSummary = await billing.setLimits({
      accountId: "acct_main",
      monthlyCapCredits: 400,
      autoTopUp: { enabled: true, thresholdCredits: 100, topUpCredits: 1_000 },
      nowMs: baseMs + 100,
    });
    expect(limitsSummary.monthlyCapCredits).toBe(400);
    expect(limitsSummary.autoTopUp).toEqual({
      enabled: true,
      thresholdCredits: 100,
      topUpCredits: 1_000,
    });

    // 3. Reserve 300 credits (within balance 1000 and monthly cap 400)
    const res1 = await billing.reserveCredits({
      accountId: "acct_main",
      credits: 300,
      reservationId: "job_1",
      nowMs: baseMs + 200,
    });
    expect(res1.ok).toBe(true);
    if (res1.ok) {
      expect(res1.idempotent).toBe(false);
      expect(res1.reservedCredits).toBe(300);
      expect(res1.availableCredits).toBe(700);
    }

    // Idempotent retry of open reservation
    const res1Dup = await billing.reserveCredits({
      accountId: "acct_main",
      credits: 300,
      reservationId: "job_1",
      nowMs: baseMs + 210,
    });
    expect(res1Dup.ok).toBe(true);
    if (res1Dup.ok) {
      expect(res1Dup.idempotent).toBe(true);
      expect(res1Dup.reservedCredits).toBe(300);
    }

    // Second reservation of 200 exceeds monthly cap (300 held + 200 > 400)
    const resCapDenied = await billing.reserveCredits({
      accountId: "acct_main",
      credits: 200,
      reservationId: "job_cap_blocked",
      nowMs: baseMs + 220,
    });
    expect(resCapDenied.ok).toBe(false);
    if (!resCapDenied.ok) {
      expect(resCapDenied.reason).toBe("monthly_cap_exceeded");
    }

    // 4. Partial commit of job_1: actualCredits=120 <= reserved=300 -> 180 auto-refunded!
    const commit1 = await billing.commitReservation({
      accountId: "acct_main",
      reservationId: "job_1",
      actualCredits: 120,
      nowMs: baseMs + 300,
    });
    expect(commit1.ok).toBe(true);
    if (commit1.ok) {
      expect(commit1.idempotent).toBe(false);
      expect(commit1.chargedCredits).toBe(120);
      expect(commit1.refundedCredits).toBe(180);
      expect(commit1.balanceCredits).toBe(880);
      expect(commit1.reservedCredits).toBe(0);
      expect(commit1.availableCredits).toBe(880);
    }

    // Idempotent retry of commit1 -> no double debit
    const commit1Dup = await billing.commitReservation({
      accountId: "acct_main",
      reservationId: "job_1",
      actualCredits: 120,
      nowMs: baseMs + 310,
    });
    expect(commit1Dup.ok).toBe(true);
    if (commit1Dup.ok) {
      expect(commit1Dup.idempotent).toBe(true);
      expect(commit1Dup.balanceCredits).toBe(880);
    }

    // Release after commit is rejected (finality invariant!)
    const releaseAfterCommit = await billing.releaseReservation({
      accountId: "acct_main",
      reservationId: "job_1",
      nowMs: baseMs + 320,
    });
    expect(releaseAfterCommit.ok).toBe(false);
    if (!releaseAfterCommit.ok) {
      expect(releaseAfterCommit.reason).toBe("reservation_already_committed");
    }

    // 5. Reserve & release job_2 on failure
    const res2 = await billing.reserveCredits({
      accountId: "acct_main",
      credits: 250,
      reservationId: "job_2",
      nowMs: baseMs + 400,
    });
    expect(res2.ok).toBe(true);

    const rel2 = await billing.releaseReservation({
      accountId: "acct_main",
      reservationId: "job_2",
      nowMs: baseMs + 410,
    });
    expect(rel2.ok).toBe(true);
    if (rel2.ok) {
      expect(rel2.releasedCredits).toBe(250);
      expect(rel2.balanceCredits).toBe(880);
      expect(rel2.reservedCredits).toBe(0);
    }

    // Commit after release is rejected (finality invariant!)
    const commitAfterRelease = await billing.commitReservation({
      accountId: "acct_main",
      reservationId: "job_2",
      actualCredits: 50,
      nowMs: baseMs + 420,
    });
    expect(commitAfterRelease.ok).toBe(false);
    if (!commitAfterRelease.ok) {
      expect(commitAfterRelease.reason).toBe("reservation_already_released");
    }

    // 6. Summary, micro-USD math, KeystoneDB metrics, next-month rollover, and ledger conservation
    const summary = await billing.getSummary({ accountId: "acct_main", nowMs: baseMs + 500 });
    expect(summary.exists).toBe(true);
    expect(summary.balanceCredits).toBe(880);
    expect(summary.balanceMicroUsd).toBe(880 * CREDIT_VALUE_MICRO_USD);
    expect(summary.monthlySpentCredits).toBe(120);
    expect(summary.keystone?.shardCount).toBeGreaterThanOrEqual(1);

    const nextMonthSummary = await billing.getSummary({
      accountId: "acct_main",
      nowMs: nextMonthMs,
    });
    expect(nextMonthSummary.monthlySpentCredits).toBe(0);

    const ledger = await billing.listLedger({ accountId: "acct_main", order: "asc" });
    expect(ledger).toHaveLength(2);
    const ledgerSum = ledger.reduce((acc, e) => acc + e.deltaCredits, 0);
    expect(ledgerSum).toBe(summary.balanceCredits);

    // 7. GDPR erasure wipes account + ledger + reservations + idempotency + monthly usage
    const deleted = await billing.deleteAccount({ accountId: "acct_main" });
    expect(deleted.deleted).toBe(true);
    expect(deleted.deletedRecords).toBeGreaterThanOrEqual(6);

    const afterDelete = await billing.getSummary({ accountId: "acct_main", nowMs: baseMs + 600 });
    expect(afterDelete.exists).toBe(false);
    expect(afterDelete.balanceCredits).toBe(0);
    const ledgerAfter = await billing.listLedger({ accountId: "acct_main" });
    expect(ledgerAfter).toHaveLength(0);
  });

  it("verifies Stripe webhooks via HMAC-SHA256, deduplicates eventId & subscription invoices, and handles subscription lifecycle", async () => {
    const billing = getBillingRpc();
    const nowMs = Date.UTC(2026, 6, 20, 12, 0, 0);
    const nowSec = Math.floor(nowMs / 1000);

    const checkoutBody = JSON.stringify({
      id: "evt_checkout_sub_1",
      type: "checkout.session.completed",
      data: {
        object: {
          mode: "subscription",
          payment_status: "paid",
          customer: "cus_stripe_1",
          subscription: "sub_stripe_1",
          invoice: "in_initial_1",
          client_reference_id: "acct_stripe",
          metadata: {
            account_id: "acct_stripe",
            plan_id: "sub_studio_monthly",
            credits: "1000",
          },
        },
      },
    });

    // Tampered signature rejected with 400
    const badRes = await billing.processStripeWebhook({
      rawBody: checkoutBody,
      signatureHeader: `t=${nowSec},v1=${"0".repeat(64)}`,
      webhookSecret: WEBHOOK_SECRET,
      nowMs,
    });
    expect(badRes.ok).toBe(false);

    // Expired timestamp (>300s) rejected with 400
    const staleSig = await computeStripeWebhookSignature(
      checkoutBody,
      WEBHOOK_SECRET,
      nowSec - 600,
    );
    const staleRes = await billing.processStripeWebhook({
      rawBody: checkoutBody,
      signatureHeader: staleSig,
      webhookSecret: WEBHOOK_SECRET,
      nowMs,
    });
    expect(staleRes.ok).toBe(false);

    // Valid signature credits 1000
    const validSig = await computeStripeWebhookSignature(checkoutBody, WEBHOOK_SECRET, nowSec);
    const first = await billing.processStripeWebhook({
      rawBody: checkoutBody,
      signatureHeader: validSig,
      webhookSecret: WEBHOOK_SECRET,
      nowMs,
    });
    expect(first.ok).toBe(true);
    if (first.ok) {
      expect(first.duplicate).toBe(false);
      expect(first.creditsGranted).toBe(1_000);
      expect(first.balanceCredits).toBe(1_000);
    }

    // Retried webhook with same eventId -> duplicate, 0 credits granted
    const retry = await billing.processStripeWebhook({
      rawBody: checkoutBody,
      signatureHeader: validSig,
      webhookSecret: WEBHOOK_SECRET,
      nowMs: nowMs + 10_000,
    });
    expect(retry.ok).toBe(true);
    if (retry.ok) {
      expect(retry.duplicate).toBe(true);
      expect(retry.creditsGranted).toBe(0);
    }

    // Companion invoice.paid for the SAME initial invoice `in_initial_1` -> deduplicated, no double credit!
    const initialInvoiceBody = JSON.stringify({
      id: "evt_invoice_initial_1",
      type: "invoice.paid",
      data: {
        object: {
          id: "in_initial_1",
          customer: "cus_stripe_1",
          subscription: "sub_stripe_1",
        },
      },
    });
    const initialInvoiceSig = await computeStripeWebhookSignature(
      initialInvoiceBody,
      WEBHOOK_SECRET,
      nowSec + 5,
    );
    const initialInvoiceRes = await billing.processStripeWebhook({
      rawBody: initialInvoiceBody,
      signatureHeader: initialInvoiceSig,
      webhookSecret: WEBHOOK_SECRET,
      nowMs: nowMs + 5_000,
    });
    expect(initialInvoiceRes.ok).toBe(true);
    if (initialInvoiceRes.ok) {
      expect(initialInvoiceRes.duplicate).toBe(true);
      expect(initialInvoiceRes.creditsGranted).toBe(0);
    }

    // Next month's renewal invoice `in_renewal_2` (resolved via stripe_customer reverse lookup!) credits 1000
    const renewalBody = JSON.stringify({
      id: "evt_invoice_renewal_2",
      type: "invoice.paid",
      data: {
        object: {
          id: "in_renewal_2",
          customer: "cus_stripe_1",
          subscription: "sub_stripe_1",
        },
      },
    });
    const renewalSig = await computeStripeWebhookSignature(renewalBody, WEBHOOK_SECRET, nowSec + 10);
    const renewalRes = await billing.processStripeWebhook({
      rawBody: renewalBody,
      signatureHeader: renewalSig,
      webhookSecret: WEBHOOK_SECRET,
      nowMs: nowMs + 10_000,
    });
    expect(renewalRes.ok).toBe(true);
    if (renewalRes.ok) {
      expect(renewalRes.duplicate).toBe(false);
      expect(renewalRes.creditsGranted).toBe(1_000);
      expect(renewalRes.balanceCredits).toBe(2_000);
    }

    // Subscription deletion updates status to canceled
    const cancelBody = JSON.stringify({
      id: "evt_sub_deleted_1",
      type: "customer.subscription.deleted",
      data: {
        object: {
          id: "sub_stripe_1",
          customer: "cus_stripe_1",
          status: "canceled",
        },
      },
    });
    const cancelSig = await computeStripeWebhookSignature(cancelBody, WEBHOOK_SECRET, nowSec + 15);
    const cancelRes = await billing.processStripeWebhook({
      rawBody: cancelBody,
      signatureHeader: cancelSig,
      webhookSecret: WEBHOOK_SECRET,
      nowMs: nowMs + 15_000,
    });
    expect(cancelRes.ok).toBe(true);

    const summary = await billing.getSummary({ accountId: "acct_stripe", nowMs: nowMs + 20_000 });
    expect(summary.balanceCredits).toBe(2_000);
    expect(summary.stripeCustomerId).toBe("cus_stripe_1");
    expect(summary.subscriptionStatus).toBe("canceled");
  });

  it("creates Stripe Checkout and Billing Portal sessions via pure fetch with zero Stripe SDK", async () => {
    const captured: Array<{ readonly url: string; readonly body: URLSearchParams }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const bodyStr = typeof init?.body === "string" ? init.body : "";
      captured.push({ url, body: new URLSearchParams(bodyStr) });
      if (url.endsWith("/checkout/sessions")) {
        return Response.json({ id: "cs_test_1", url: CHECKOUT_MOCK_URL });
      }
      return Response.json({ id: "bps_test_1", url: PORTAL_MOCK_URL });
    };

    const table = createMemoryKeystone().open(BILLING_TABLE);
    const engine = createUsageBillingEngine(table, {
      stripeSecretKey: "sk_test_mock_key",
      fetchImpl: mockFetch,
    });

    const checkout = await engine.createCheckoutSession({
      accountId: "acct_checkout_1",
      customerEmail: "buyer@example.com",
      customCredits: 5_000,
      successUrl: SUCCESS_URL,
      cancelUrl: CANCEL_URL,
      productPrefix: "Acme",
    });
    expect(checkout).toEqual({
      id: "cs_test_1",
      url: CHECKOUT_MOCK_URL,
      planId: "pack_5000",
      credits: 5_000,
      priceCents: 10_625,
      discountPercent: 15,
    });
    expect(captured[0]?.body.get("line_items[0][price_data][unit_amount]")).toBe("10625");
    expect(captured[0]?.body.get("metadata[account_id]")).toBe("acct_checkout_1");
    expect(captured[0]?.body.get("metadata[credits]")).toBe("5000");

    const portal = await engine.createPortalSession({
      accountId: "acct_checkout_1",
      stripeCustomerId: "cus_portal_1",
      returnUrl: RETURN_URL,
    });
    expect(portal).toEqual({ id: "bps_test_1", url: PORTAL_MOCK_URL });
    expect(captured[1]?.body.get("customer")).toBe("cus_portal_1");
  });
});

describe("HTTP surface: POST /webhooks/stripe & fail-closed Access /admin/api/* + /mcp", () => {
  it("returns 404 on /webhooks/stripe, /admin/api/*, and /mcp when unconfigured", async () => {
    const resWebhook = await SELF.fetch(`${SELF_ORIGIN}/webhooks/stripe`, {
      method: "POST",
      body: "{}",
    });
    expect(resWebhook.status).toBe(404);

    const resAdmin = await SELF.fetch(`${SELF_ORIGIN}/admin/api/accounts/acct_http/summary`);
    expect(resAdmin.status).toBe(404);

    const resMcp = await SELF.fetch(`${SELF_ORIGIN}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(resMcp.status).toBe(404);
  });

  it("enforces Stripe HMAC on POST /webhooks/stripe and Cloudflare Access JWT on /admin/api/* and /mcp", async () => {
    const { httpEnv, signToken } = await createTestAccessFixture();
    const billing = getBillingRpc();
    const now = new Date();
    const nowSec = Math.floor(now.getTime() / 1000);

    // 1. POST /webhooks/stripe rejects invalid signature with 400
    const webhookBody = JSON.stringify({
      id: "evt_http_1",
      type: "checkout.session.completed",
      data: {
        object: {
          customer: "cus_http_1",
          client_reference_id: "acct_http",
          metadata: { account_id: "acct_http", credits: "250" },
        },
      },
    });
    const invalidWebhookRes = await handleBillingHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/webhooks/stripe`, {
        method: "POST",
        headers: { "content-type": "application/json", "stripe-signature": "t=1,v1=deadbeef" },
        body: webhookBody,
      }),
      httpEnv,
      billing,
      now,
    );
    expect(invalidWebhookRes.status).toBe(400);

    // Valid signature succeeds and credits 250
    const validWebhookSig = await computeStripeWebhookSignature(
      webhookBody,
      WEBHOOK_SECRET,
      nowSec,
    );
    const validWebhookRes = await handleBillingHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/webhooks/stripe`, {
        method: "POST",
        headers: { "content-type": "application/json", "stripe-signature": validWebhookSig },
        body: webhookBody,
      }),
      httpEnv,
      billing,
      now,
    );
    expect(validWebhookRes.status).toBe(200);
    const webhookJson: unknown = await validWebhookRes.json();
    expect(isPlainRecord(webhookJson) && webhookJson["creditsGranted"]).toBe(250);

    // 2. Access fail-closed checks on /admin/api/*
    const malformedRes = await handleBillingHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/accounts/acct_http/summary`),
      { ACCESS_TEAM_DOMAIN: "bad-domain", ACCESS_AUD: "bad-aud" },
      billing,
      now,
    );
    expect(malformedRes.status).toBe(503);

    const spoofedRes = await handleBillingHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/accounts/acct_http/summary`, {
        headers: { [SPOOFED_EMAIL_HEADER]: OPERATOR_EMAIL },
      }),
      httpEnv,
      billing,
      now,
    );
    expect(spoofedRes.status).toBe(401);

    const wrongAudToken = await signToken({ email: OPERATOR_EMAIL, aud: WRONG_AUD });
    const wrongAudRes = await handleBillingHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/accounts/acct_http/summary`, {
        headers: { "cf-access-jwt-assertion": wrongAudToken },
      }),
      httpEnv,
      billing,
      now,
    );
    expect(wrongAudRes.status).toBe(401);

    const intruderToken = await signToken({ email: INTRUDER_EMAIL });
    const intruderRes = await handleBillingHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/accounts/acct_http/summary`, {
        headers: { "cf-access-jwt-assertion": intruderToken },
      }),
      httpEnv,
      billing,
      now,
    );
    expect(intruderRes.status).toBe(403);

    const validToken = await signToken({ email: OPERATOR_EMAIL });
    const crossSiteRes = await handleBillingHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/accounts/acct_http/grant`, {
        method: "POST",
        headers: {
          "cf-access-jwt-assertion": validToken,
          "content-type": "application/json",
          "sec-fetch-site": "cross-site",
          origin: EXTERNAL_ORIGIN,
        },
        body: JSON.stringify({ credits: 100, reason: "csrf", idempotencyKey: "csrf_1" }),
      }),
      httpEnv,
      billing,
      now,
    );
    expect(crossSiteRes.status).toBe(403);

    // 3. Authorized operator /admin/api/* calls
    const authHeaders = {
      "cf-access-jwt-assertion": validToken,
      "content-type": "application/json",
      "sec-fetch-site": "same-origin",
    };

    const summaryRes = await handleBillingHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/accounts/acct_http/summary`, {
        headers: authHeaders,
      }),
      httpEnv,
      billing,
      now,
    );
    expect(summaryRes.status).toBe(200);
    const summaryJson: unknown = await summaryRes.json();
    expect(isPlainRecord(summaryJson) && summaryJson["balanceCredits"]).toBe(250);

    const grantRes = await handleBillingHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/accounts/acct_http/grant`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          credits: 50,
          reason: "support_comp",
          idempotencyKey: "http_comp_1",
        }),
      }),
      httpEnv,
      billing,
      now,
    );
    expect(grantRes.status).toBe(200);
    const grantJson: unknown = await grantRes.json();
    expect(isPlainRecord(grantJson) && grantJson["balanceCredits"]).toBe(300);

    const ledgerRes = await handleBillingHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/accounts/acct_http/ledger?limit=10`, {
        headers: authHeaders,
      }),
      httpEnv,
      billing,
      now,
    );
    expect(ledgerRes.status).toBe(200);
    const ledgerJson: unknown = await ledgerRes.json();
    expect(isPlainRecord(ledgerJson) && ledgerJson["count"]).toBe(2);

    // 4. Streamable HTTP /mcp: initialize, tools/list, and all 4 operator tools
    const mcpCall = async (method: string, params?: Record<string, unknown>, id = 1) => {
      const response = await handleBillingHttpRequest(
        new Request(`${LOOPBACK_ORIGIN}/mcp`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
        }),
        httpEnv,
        billing,
        now,
      );
      expect(response.status).toBe(200);
      const body: unknown = await response.json();
      if (!isPlainRecord(body)) throw new Error("Expected JSON-RPC object");
      return body;
    };

    const init = await mcpCall("initialize", {});
    expect(isPlainRecord(init["result"]) && init["result"]["protocolVersion"]).toBe("2025-03-26");

    const listTools = await mcpCall("tools/list", {});
    const toolsList =
      isPlainRecord(listTools["result"]) && Array.isArray(listTools["result"]["tools"])
        ? listTools["result"]["tools"]
        : [];
    const toolNames = toolsList
      .map((t) => (isPlainRecord(t) && typeof t["name"] === "string" ? t["name"] : ""))
      .sort((a, b) => a.localeCompare(b));
    expect(toolNames).toEqual([
      "billing_grant_credits",
      "billing_ledger",
      "billing_set_limits",
      "billing_summary",
    ]);

    const callTool = async (name: string, args: Record<string, unknown>) => {
      const res = await mcpCall("tools/call", { name, arguments: args });
      const result = res["result"];
      if (!isPlainRecord(result)) throw new Error("Expected tool call result");
      expect(result["isError"]).toBe(false);
      return result["structuredContent"];
    };

    const mcpGrant = await callTool("billing_grant_credits", {
      accountId: "acct_mcp",
      credits: 500,
      reason: "mcp_grant",
      idempotencyKey: "mcp_k1",
    });
    expect(isPlainRecord(mcpGrant) && mcpGrant["balanceCredits"]).toBe(500);

    const mcpLimits = await callTool("billing_set_limits", {
      accountId: "acct_mcp",
      monthlyCapCredits: 250,
    });
    expect(isPlainRecord(mcpLimits) && mcpLimits["monthlyCapCredits"]).toBe(250);

    const mcpSummary = await callTool("billing_summary", { accountId: "acct_mcp" });
    expect(isPlainRecord(mcpSummary) && mcpSummary["balanceCredits"]).toBe(500);

    const mcpLedger = await callTool("billing_ledger", { accountId: "acct_mcp", limit: 10 });
    expect(isPlainRecord(mcpLedger) && mcpLedger["count"]).toBe(1);
  });
});
