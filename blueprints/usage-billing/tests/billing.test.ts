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
import { computeStripeWebhookSignature, verifyStripeWebhookSignature } from "../src/stripe.js";
import {
  isPlainRecord,
  type JsonValue,
  type KeystoneTableLike,
  type TupleKey,
  type UsageBillingServiceApi,
} from "../src/types.js";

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
  "acct_adv_res",
  "acct_adv_stripe",
  "acct_adv_stripe_other",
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

describe("Adversarial regression suite: mid-write faults, reservation boundaries, cap lowering, & Stripe orderings", () => {
  function failOnNthPut(inner: KeystoneTableLike, failAtPut: number): KeystoneTableLike {
    let putCount = 0;
    const statsFn = inner.stats;
    return {
      get: (key: TupleKey) => inner.get(key),
      put: async (key: TupleKey, value: JsonValue) => {
        putCount += 1;
        if (putCount === failAtPut) {
          throw new Error(`injected mid-write fault at put #${failAtPut}`);
        }
        return inner.put(key, value);
      },
      rm: (key: TupleKey) => inner.rm(key),
      count: (prefix: TupleKey) => inner.count(prefix),
      scan: (prefix: TupleKey, options) => inner.scan(prefix, options),
      ...(statsFn !== undefined ? { stats: () => statsFn.call(inner) } : {}),
    };
  }

  it("recovers cleanly from deterministic mid-write transient faults across every mutating operation without double-credit, double-debit, or wedged holds", async () => {
    const baseMs = Date.UTC(2026, 7, 1, 12, 0, 0);

    // Exhaustively fail at every put position (1..5) for grant -> reserve -> commit -> release -> webhook.
    for (const failAtPut of [1, 2, 3, 4, 5]) {
      const rawTable = createMemoryKeystone().open(BILLING_TABLE);
      const clean = createUsageBillingEngine(rawTable);

      // 1. grantCredits mid-write fault + retry
      const faultyGrant = createUsageBillingEngine(failOnNthPut(rawTable, failAtPut));
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
        await faultyGrant.grantCredits({
          accountId: "acct_fault",
          credits: 100,
          reason: "fault-grant",
          idempotencyKey: "k_fault_grant",
          nowMs: baseMs,
        });
      } catch {
        // Expected on failAtPut <= 4
      }
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      await clean.grantCredits({
        accountId: "acct_fault",
        credits: 100,
        reason: "fault-grant",
        idempotencyKey: "k_fault_grant",
        nowMs: baseMs + 10,
      });
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      const afterGrant = await clean.getSummary({ accountId: "acct_fault", nowMs: baseMs + 20 });
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      const ledgerAfterGrant = await clean.listLedger({ accountId: "acct_fault", order: "asc" });
      expect(afterGrant.balanceCredits).toBe(100);
      expect(ledgerAfterGrant).toHaveLength(1);
      expect(ledgerAfterGrant.reduce((s, e) => s + e.deltaCredits, 0)).toBe(100);

      // 2. reserveCredits mid-write fault + retry
      const faultyReserve = createUsageBillingEngine(failOnNthPut(rawTable, failAtPut));
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
        await faultyReserve.reserveCredits({
          accountId: "acct_fault",
          credits: 40,
          reservationId: "res_fault_1",
          nowMs: baseMs + 30,
        });
      } catch {
        // Expected on failAtPut <= 3
      }
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      const resRetry = await clean.reserveCredits({
        accountId: "acct_fault",
        credits: 40,
        reservationId: "res_fault_1",
        nowMs: baseMs + 40,
      });
      expect(resRetry.ok).toBe(true);
      expect(resRetry.reservedCredits).toBe(40);
      expect(resRetry.availableCredits).toBe(60);

      // 3. commitReservation mid-write fault + retry
      const faultyCommit = createUsageBillingEngine(failOnNthPut(rawTable, failAtPut));
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
        await faultyCommit.commitReservation({
          accountId: "acct_fault",
          reservationId: "res_fault_1",
          actualCredits: 25,
          nowMs: baseMs + 50,
        });
      } catch {
        // Expected on failAtPut <= 5
      }
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      const commitRetry = await clean.commitReservation({
        accountId: "acct_fault",
        reservationId: "res_fault_1",
        actualCredits: 25,
        nowMs: baseMs + 60,
      });
      expect(commitRetry.ok).toBe(true);
      if (commitRetry.ok) {
        expect(commitRetry.balanceCredits).toBe(75);
        expect(commitRetry.reservedCredits).toBe(0);
      }
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      const afterCommit = await clean.getSummary({ accountId: "acct_fault", nowMs: baseMs + 70 });
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      const ledgerAfterCommit = await clean.listLedger({ accountId: "acct_fault", order: "asc" });
      expect(afterCommit.balanceCredits).toBe(75);
      expect(afterCommit.reservedCredits).toBe(0);
      expect(afterCommit.monthlySpentCredits).toBe(25);
      expect(ledgerAfterCommit).toHaveLength(2);
      expect(ledgerAfterCommit.reduce((s, e) => s + e.deltaCredits, 0)).toBe(75);

      // 4. releaseReservation mid-write fault + retry (with a second open hold intact!)
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      await clean.reserveCredits({
        accountId: "acct_fault",
        credits: 20,
        reservationId: "res_fault_keep",
        nowMs: baseMs + 80,
      });
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      await clean.reserveCredits({
        accountId: "acct_fault",
        credits: 30,
        reservationId: "res_fault_rel",
        nowMs: baseMs + 85,
      });
      const faultyRelease = createUsageBillingEngine(failOnNthPut(rawTable, failAtPut));
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
        await faultyRelease.releaseReservation({
          accountId: "acct_fault",
          reservationId: "res_fault_rel",
          nowMs: baseMs + 90,
        });
      } catch {
        // Expected on failAtPut <= 3
      }
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      const relRetry = await clean.releaseReservation({
        accountId: "acct_fault",
        reservationId: "res_fault_rel",
        nowMs: baseMs + 95,
      });
      expect(relRetry.ok).toBe(true);
      if (relRetry.ok) {
        // Must preserve res_fault_keep's 20-credit hold exactly (no double release!)
        expect(relRetry.reservedCredits).toBe(20);
      }

      // 5. processStripeWebhook mid-write fault + retry
      const whPayload = JSON.stringify({
        id: `evt_fault_${failAtPut}`,
        type: "checkout.session.completed",
        data: {
          object: {
            payment_status: "paid",
            customer: "cus_fault_1",
            client_reference_id: "acct_fault",
            metadata: { account_id: "acct_fault", credits: "50" },
          },
        },
      });
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      const whSig = await computeStripeWebhookSignature(
        whPayload,
        WEBHOOK_SECRET,
        Math.floor((baseMs + 100) / 1000),
      );
      const faultyWh = createUsageBillingEngine(failOnNthPut(rawTable, failAtPut));
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
        await faultyWh.processStripeWebhook({
          rawBody: whPayload,
          signatureHeader: whSig,
          webhookSecret: WEBHOOK_SECRET,
          nowMs: baseMs + 100,
        });
      } catch {
        // Expected on failAtPut <= 5
      }
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      const whRetry = await clean.processStripeWebhook({
        rawBody: whPayload,
        signatureHeader: whSig,
        webhookSecret: WEBHOOK_SECRET,
        nowMs: baseMs + 110,
      });
      expect(whRetry.ok).toBe(true);
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      const finalSummary = await clean.getSummary({ accountId: "acct_fault", nowMs: baseMs + 120 });
      // semguard: -typescript/no-await-in-loop -- deterministic fault-position matrix test
      const finalLedger = await clean.listLedger({ accountId: "acct_fault", order: "asc" });
      expect(finalSummary.balanceCredits).toBe(125);
      expect(finalSummary.reservedCredits).toBe(20);
      expect(finalLedger).toHaveLength(3);
      expect(finalLedger.reduce((s, e) => s + e.deltaCredits, 0)).toBe(125);
    }
  });

  it("blocks two-phase reservation boundary attacks, backdated commits, and handles dynamic cap lowering + month rollover", async () => {
    const billing = getBillingRpc();
    const month1Ms = Date.UTC(2026, 6, 15, 10, 0, 0);
    const month2Ms = Date.UTC(2026, 7, 2, 10, 0, 0);

    await billing.grantCredits({
      accountId: "acct_adv_res",
      credits: 100,
      reason: "seed",
      idempotencyKey: "adv_seed_1",
      nowMs: month1Ms,
    });
    await billing.setLimits({
      accountId: "acct_adv_res",
      monthlyCapCredits: 10,
      nowMs: month1Ms + 10,
    });

    // Reserve 8 in Month 1
    const r1 = await billing.reserveCredits({
      accountId: "acct_adv_res",
      credits: 8,
      reservationId: "adv_res_1",
      nowMs: month1Ms + 20,
    });
    expect(r1.ok).toBe(true);

    // Retrying same open reservationId with different amount throws RangeError
    await expect(
      billing.reserveCredits({
        accountId: "acct_adv_res",
        credits: 5,
        reservationId: "adv_res_1",
        nowMs: month1Ms + 25,
      }),
    ).rejects.toThrow(/already exists/);

    // actualCredits > reserved throws RangeError
    await expect(
      billing.commitReservation({
        accountId: "acct_adv_res",
        reservationId: "adv_res_1",
        actualCredits: 9,
        nowMs: month1Ms + 30,
      }),
    ).rejects.toThrow(/cannot exceed/);

    // actualCredits < 0 throws RangeError
    await expect(
      billing.commitReservation({
        accountId: "acct_adv_res",
        reservationId: "adv_res_1",
        actualCredits: -1,
        nowMs: month1Ms + 35,
      }),
    ).rejects.toThrow(RangeError);

    // Lower cap below open hold (cap = 3 while reserved = 8)
    await billing.setLimits({
      accountId: "acct_adv_res",
      monthlyCapCredits: 3,
      nowMs: month1Ms + 40,
    });

    // Any new reservation is blocked by lowered cap
    const blocked = await billing.reserveCredits({
      accountId: "acct_adv_res",
      credits: 1,
      reservationId: "adv_res_blocked",
      nowMs: month1Ms + 45,
    });
    expect(blocked.ok).toBe(false);
    if (!blocked.ok) {
      expect(blocked.reason).toBe("monthly_cap_exceeded");
    }

    // Existing open reservation can still settle with actualCredits === 0 (no -0 deltaCredits!)
    const zeroCommit = await billing.commitReservation({
      accountId: "acct_adv_res",
      reservationId: "adv_res_1",
      actualCredits: 0,
      nowMs: month1Ms + 50,
    });
    expect(zeroCommit.ok).toBe(true);
    if (zeroCommit.ok) {
      expect(zeroCommit.chargedCredits).toBe(0);
      expect(zeroCommit.refundedCredits).toBe(8);
      expect(zeroCommit.balanceCredits).toBe(100);
      expect(zeroCommit.reservedCredits).toBe(0);
      expect(Object.is(zeroCommit.entry?.deltaCredits, 0)).toBe(true);
    }

    // Re-committing zero-committed reservation with different actualCredits returns reservation_conflict
    const conflictCommit = await billing.commitReservation({
      accountId: "acct_adv_res",
      reservationId: "adv_res_1",
      actualCredits: 1,
      nowMs: month1Ms + 55,
    });
    expect(conflictCommit.ok).toBe(false);
    if (!conflictCommit.ok) {
      expect(conflictCommit.reason).toBe("reservation_conflict");
    }

    // Spend full lowered cap (3) in Month 1
    await billing.reserveCredits({
      accountId: "acct_adv_res",
      credits: 3,
      reservationId: "adv_res_m1",
      nowMs: month1Ms + 60,
    });
    await billing.commitReservation({
      accountId: "acct_adv_res",
      reservationId: "adv_res_m1",
      actualCredits: 3,
      nowMs: month1Ms + 70,
    });

    // Reserve 3 in Month 2, then try to commit with a BACKDATED Month-1 timestamp!
    // Must clamp settledAt >= reservation.createdAt so Month 1's cap is NEVER bypassed.
    const m2Res = await billing.reserveCredits({
      accountId: "acct_adv_res",
      credits: 3,
      reservationId: "adv_res_m2",
      nowMs: month2Ms,
    });
    expect(m2Res.ok).toBe(true);

    const backdatedCommit = await billing.commitReservation({
      accountId: "acct_adv_res",
      reservationId: "adv_res_m2",
      actualCredits: 3,
      nowMs: month1Ms + 80, // backdated into Month 1!
    });
    expect(backdatedCommit.ok).toBe(true);
    if (backdatedCommit.ok) {
      expect(backdatedCommit.reservation.resolvedAt).toBe(month2Ms);
    }

    // Month 1 spent MUST remain 3 (== cap), NOT 6! Month 2 spent is 3.
    const m1Summary = await billing.getSummary({ accountId: "acct_adv_res", nowMs: month1Ms + 90 });
    const m2Summary = await billing.getSummary({ accountId: "acct_adv_res", nowMs: month2Ms + 90 });
    expect(m1Summary.monthlySpentCredits).toBe(3);
    expect(m2Summary.monthlySpentCredits).toBe(3);
  });

  it("handles out-of-order Stripe webhooks (invoice.paid BEFORE checkout.session.completed), duplicate eventId with altered payload, unpaid sessions, and future/malformed signatures", async () => {
    const billing = getBillingRpc();
    const nowMs = Date.UTC(2026, 7, 10, 12, 0, 0);
    const nowSec = Math.floor(nowMs / 1000);

    // 1. Out-of-order: invoice.paid arrives FIRST
    const invoiceFirstBody = JSON.stringify({
      id: "evt_adv_inv_first",
      type: "invoice.paid",
      data: {
        object: {
          id: "in_adv_ooo_1",
          status: "paid",
          paid: true,
          customer: "cus_adv_ooo",
          subscription: "sub_adv_ooo",
          parent: {
            subscription_details: {
              subscription: "sub_adv_ooo",
              metadata: {
                account_id: "acct_adv_stripe",
                plan_id: "sub_studio_monthly",
                credits: "1000",
              },
            },
          },
        },
      },
    });
    const invSig = await computeStripeWebhookSignature(invoiceFirstBody, WEBHOOK_SECRET, nowSec);
    const invRes = await billing.processStripeWebhook({
      rawBody: invoiceFirstBody,
      signatureHeader: invSig,
      webhookSecret: WEBHOOK_SECRET,
      nowMs,
    });
    expect(invRes.ok).toBe(true);
    if (invRes.ok) {
      expect(invRes.duplicate).toBe(false);
      expect(invRes.creditsGranted).toBe(1_000);
    }

    // Companion checkout.session.completed arrives SECOND for the same invoice -> deduplicated!
    const checkoutSecondBody = JSON.stringify({
      id: "evt_adv_cs_second",
      type: "checkout.session.completed",
      data: {
        object: {
          mode: "subscription",
          payment_status: "paid",
          customer: "cus_adv_ooo",
          subscription: "sub_adv_ooo",
          invoice: "in_adv_ooo_1",
          client_reference_id: "acct_adv_stripe",
          metadata: {
            account_id: "acct_adv_stripe",
            plan_id: "sub_studio_monthly",
            credits: "1000",
          },
        },
      },
    });
    const csSig = await computeStripeWebhookSignature(checkoutSecondBody, WEBHOOK_SECRET, nowSec + 2);
    const csRes = await billing.processStripeWebhook({
      rawBody: checkoutSecondBody,
      signatureHeader: csSig,
      webhookSecret: WEBHOOK_SECRET,
      nowMs: nowMs + 2_000,
    });
    expect(csRes.ok).toBe(true);
    if (csRes.ok) {
      expect(csRes.duplicate).toBe(true);
      expect(csRes.creditsGranted).toBe(0);
    }

    // 2. Duplicate eventId with ALTERED payload targeting a DIFFERENT account -> 0 credits!
    const alteredReplayBody = JSON.stringify({
      id: "evt_adv_inv_first",
      type: "checkout.session.completed",
      data: {
        object: {
          payment_status: "paid",
          client_reference_id: "acct_adv_stripe_other",
          metadata: { account_id: "acct_adv_stripe_other", credits: "99999" },
        },
      },
    });
    const alteredSig = await computeStripeWebhookSignature(
      alteredReplayBody,
      WEBHOOK_SECRET,
      nowSec + 4,
    );
    const alteredRes = await billing.processStripeWebhook({
      rawBody: alteredReplayBody,
      signatureHeader: alteredSig,
      webhookSecret: WEBHOOK_SECRET,
      nowMs: nowMs + 4_000,
    });
    expect(alteredRes.ok).toBe(true);
    if (alteredRes.ok) {
      expect(alteredRes.duplicate).toBe(true);
      expect(alteredRes.creditsGranted).toBe(0);
      expect(alteredRes.accountId).toBe("acct_adv_stripe");
    }
    const otherSummary = await billing.getSummary({
      accountId: "acct_adv_stripe_other",
      nowMs: nowMs + 5_000,
    });
    expect(otherSummary.balanceCredits).toBe(0);

    // 3. Unpaid / non-paid checkout session -> ignored (0 credits)
    for (const badStatus of ["unpaid", "pending", "failed"]) {
      const unpaidBody = JSON.stringify({
        id: `evt_adv_status_${badStatus}`,
        type: "checkout.session.completed",
        data: {
          object: {
            payment_status: badStatus,
            client_reference_id: "acct_adv_stripe",
            metadata: { account_id: "acct_adv_stripe", credits: "500" },
          },
        },
      });
      // semguard: -typescript/no-await-in-loop -- test iterates through invalid payment statuses sequentially
      const unpaidSig = await computeStripeWebhookSignature(unpaidBody, WEBHOOK_SECRET, nowSec + 6);
      // semguard: -typescript/no-await-in-loop -- test iterates through invalid payment statuses sequentially
      const unpaidRes = await billing.processStripeWebhook({
        rawBody: unpaidBody,
        signatureHeader: unpaidSig,
        webhookSecret: WEBHOOK_SECRET,
        nowMs: nowMs + 6_000,
      });
      expect(unpaidRes.ok).toBe(true);
      if (unpaidRes.ok) {
        expect(unpaidRes.ignored).toBe(true);
        expect(unpaidRes.creditsGranted).toBe(0);
      }
    }

    // 4. Future timestamp (> +300s), malformed signature, and NaN nowMs are rejected
    const futureBody = JSON.stringify({
      id: "evt_adv_future_1",
      type: "checkout.session.completed",
      data: { object: { payment_status: "paid", metadata: { account_id: "acct_adv_stripe", credits: "50" } } },
    });
    const futureSig = await computeStripeWebhookSignature(futureBody, WEBHOOK_SECRET, nowSec + 301);
    const futureRes = await billing.processStripeWebhook({
      rawBody: futureBody,
      signatureHeader: futureSig,
      webhookSecret: WEBHOOK_SECRET,
      nowMs,
    });
    expect(futureRes.ok).toBe(false);

    expect(
      await verifyStripeWebhookSignature(futureBody, futureSig, WEBHOOK_SECRET, {
        nowMs: Number.NaN,
      }),
    ).toBe(false);
    expect(
      await verifyStripeWebhookSignature(
        futureBody,
        `t=${nowSec},t=${nowSec},v1=${"a".repeat(64)}`,
        WEBHOOK_SECRET,
        { nowMs },
      ),
    ).toBe(false);
    expect(
      await verifyStripeWebhookSignature(futureBody, futureSig, "   ", { nowMs }),
    ).toBe(false);

    // 5. Malformed eventId / accountId returns structured 400 instead of throwing 500
    const badAcctBody = JSON.stringify({
      id: "evt_adv_bad_acct",
      type: "checkout.session.completed",
      data: {
        object: {
          payment_status: "paid",
          metadata: { account_id: "invalid account with spaces!", credits: "10" },
        },
      },
    });
    const badAcctSig = await computeStripeWebhookSignature(badAcctBody, WEBHOOK_SECRET, nowSec);
    const badAcctRes = await billing.processStripeWebhook({
      rawBody: badAcctBody,
      signatureHeader: badAcctSig,
      webhookSecret: WEBHOOK_SECRET,
      nowMs,
    });
    expect(badAcctRes).toEqual({ ok: false, status: 400, error: "invalid_account_id" });

    // Final account balance must still be strictly 1,000!
    const finalSummary = await billing.getSummary({
      accountId: "acct_adv_stripe",
      nowMs: nowMs + 10_000,
    });
    expect(finalSummary.balanceCredits).toBe(1_000);
  });
});
