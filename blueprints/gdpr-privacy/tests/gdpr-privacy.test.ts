import { env, SELF } from "cloudflare:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createMemoryKeystone } from "keystonedb/client";
import { describe, expect, it } from "vitest";
import { createGdprEngine, GDPR_TABLE } from "../src/gdpr.js";
import { handleGdprHttpRequest, type GdprHttpEnv } from "../src/http.js";
import { renderPrivacyNoticeHtml } from "../src/privacy-notice.js";
import {
  computeExportChecksum,
  findForbiddenExportKeys,
  sanitizeExportSources,
} from "../src/sanitize.js";
import {
  hashSubjectId,
  isPlainRecord,
  type GdprServiceApi,
  type JsonValue,
  type KeystoneTableLike,
  type TupleKey,
} from "../src/types.js";

const TEAM_DOMAIN = "acme.cloudflareaccess.com";
const ACCESS_AUD = "a".repeat(64);
const WRONG_AUD = "b".repeat(64);
const OPERATOR_EMAIL = "privacy-ops@example.com";
const INTRUDER_EMAIL = "intruder@example.com";
const SPOOFED_EMAIL_HEADER = ["Cf", "Access", "Authenticated", "User", "Email"].join("-");
const LOOPBACK_ORIGIN = ["http:", "", "127.0.0.1"].join("/");
const EXTERNAL_ORIGIN = ["https:", "", "evil.example"].join("/");
const SELF_ORIGIN = ["https:", "", "privacy.example"].join("/");

async function createTestAccessFixture() {
  const keyPair = await generateKeyPair("RS256");
  const publicJwk = await exportJWK(keyPair.publicKey);
  publicJwk.kid = "gdpr-test-kid";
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
      .setProtectedHeader({ alg: "RS256", kid: "gdpr-test-kid" })
      .setIssuer(opts.iss ?? issuer)
      .setAudience(opts.aud ?? ACCESS_AUD)
      .setIssuedAt(nowSec - 30)
      .setExpirationTime(nowSec + (opts.expOffsetSec ?? 3600))
      .sign(keyPair.privateKey);
  };

  const accessEnv: GdprHttpEnv = {
    ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    ACCESS_AUD: ACCESS_AUD,
    ACCESS_ALLOWED_EMAILS: OPERATOR_EMAIL,
    ACCESS_TEST_JWKS: jwksJson,
  };

  return { accessEnv, signToken };
}

function getGdprRpc(): GdprServiceApi & {
  renderPrivacyNoticeHtml: (config?: Parameters<typeof renderPrivacyNoticeHtml>[0]) => Promise<string>;
} {
  const binding = env.GDPR;
  if (binding === undefined) {
    throw new Error("GDPR service binding must be configured in test mode");
  }
  return {
    recordConsent: async (input) => await binding.recordConsent(input),
    getConsents: async (input) => await binding.getConsents(input),
    buildPortableExport: async (input) => await binding.buildPortableExport(input),
    startErasure: async (input) => await binding.startErasure(input),
    recordTargetErased: async (input) => await binding.recordTargetErased(input),
    completeErasure: async (input) => await binding.completeErasure(input),
    getRequest: async (input) => await binding.getRequest(input),
    listRequests: async (input) => await binding.listRequests(input),
    verifyReceipt: async (input) => await binding.verifyReceipt(input),
    getStats: async () => await binding.getStats(),
    renderPrivacyNoticeHtml: async (config) => await binding.renderPrivacyNoticeHtml(config),
  };
}

describe("GDPR Privacy Workers RPC + embedded KeystoneDB DOs", () => {
  it("tracks monotonic versioned consents with immutable history and rejects version downgrades", async () => {
    const gdpr = getGdprRpc();
    const subjectId = "user:alice@example.com";
    const baseMs = Date.UTC(2026, 6, 10, 12, 0, 0);

    const first = await gdpr.recordConsent({
      subjectId,
      purpose: "marketing_email",
      policyVersion: 1,
      granted: true,
      nowMs: baseMs,
    });
    expect(first.consent.policyVersion).toBe(1);
    expect(first.consent.granted).toBe(true);
    expect(first.consent.eventCount).toBe(1);

    // Same version update (withdraw consent) is allowed
    const withdrawn = await gdpr.recordConsent({
      subjectId,
      purpose: "marketing_email",
      policyVersion: 1,
      granted: false,
      nowMs: baseMs + 1_000,
    });
    expect(withdrawn.consent.policyVersion).toBe(1);
    expect(withdrawn.consent.granted).toBe(false);
    expect(withdrawn.consent.eventCount).toBe(2);

    // Advancing policyVersion is allowed
    const v2 = await gdpr.recordConsent({
      subjectId,
      purpose: "marketing_email",
      policyVersion: 2,
      granted: true,
      nowMs: baseMs + 2_000,
    });
    expect(v2.consent.policyVersion).toBe(2);
    expect(v2.consent.eventCount).toBe(3);

    // Downgrading policyVersion MUST be rejected (monotonicity invariant)
    await expect(
      gdpr.recordConsent({
        subjectId,
        purpose: "marketing_email",
        policyVersion: 1,
        granted: false,
        nowMs: baseMs + 3_000,
      }),
    ).rejects.toThrow(/Cannot downgrade consent policyVersion/);

    // Verify stored consent and immutable consent_log count in KeystoneDB
    const listed = await gdpr.getConsents({ subjectId });
    expect(listed.consents).toHaveLength(1);
    expect(listed.consents[0]?.policyVersion).toBe(2);
    expect(listed.consents[0]?.granted).toBe(true);
    expect(listed.historyCount).toBe(3);
  });

  it("builds secret-free Art. 20 portable JSON exports with SHA-256 checksums", async () => {
    const gdpr = getGdprRpc();
    const subjectId = "user:bob@example.com";
    const nowMs = Date.UTC(2026, 6, 10, 14, 0, 0);

    await gdpr.recordConsent({
      subjectId,
      purpose: "product_analytics",
      policyVersion: 2,
      granted: true,
      nowMs: nowMs - 5_000,
    });

    const exported = await gdpr.buildPortableExport({
      subjectId,
      nowMs,
      allowedFields: {
        // Even if caller mistakenly includes a forbidden key in allowedFields, sanitizer strips it!
        billing: ["plan", "status", "apiKey", "clientSecret"],
      },
      sources: {
        account: {
          username: "bob",
          email: "bob@example.com",
          password: "raw-password",
          passwordHash: "scrypt$123",
          oauthSecret: "sec_abc",
          accessToken: "tok_xyz",
          sessionHash: "deadbeef",
          signingKey: "rsa_private",
          credentialBlob: "cred_99",
          authCookie: "sid=123",
          authorization: "Bearer secret",
          encryptedNotes: "aes-gcm-blob",
          devices: [
            {
              label: "MacBook Pro",
              refreshToken: "rt_secret",
              nested: {
                encryptionKey: "k_1",
                region: "eu-west",
              },
            },
          ],
        },
        billing: {
          plan: "pro",
          status: "active",
          internalNote: "excluded-by-allowlist",
          apiKey: "sk_live_never",
          clientSecret: "cs_never",
        },
        // Source key itself containing a secret pattern is dropped entirely
        secretVault: {
          value: "should-never-appear",
        },
      },
    });

    // Zero forbidden keys anywhere in the export tree
    expect(findForbiddenExportKeys(exported)).toEqual([]);
    expect(exported.schemaVersion).toBe(1);
    expect(exported.redactedFieldCount).toBeGreaterThanOrEqual(13);
    expect(exported.consents).toHaveLength(1);
    expect(exported.consents[0]?.purpose).toBe("product_analytics");

    expect(exported.sources).toEqual({
      account: {
        devices: [
          {
            label: "MacBook Pro",
            nested: {
              region: "eu-west",
            },
          },
        ],
        email: "bob@example.com",
        username: "bob",
      },
      billing: {
        plan: "pro",
        status: "active",
      },
    });

    // Verify deterministic SHA-256 export checksum
    const expectedChecksum = await computeExportChecksum({
      schemaVersion: exported.schemaVersion,
      requestId: exported.requestId,
      exportedAt: exported.exportedAt,
      notice: exported.notice,
      consents: exported.consents.map((c) => ({
        purpose: c.purpose,
        policyVersion: c.policyVersion,
        granted: c.granted,
        createdAt: c.createdAt,
        updatedAt: c.updatedAt,
      })),
      sources: exported.sources,
    });
    expect(exported.checksum).toBe(expectedChecksum);
    expect(exported.checksum).toMatch(/^[a-f0-9]{64}$/);

    // Verify export DSAR audit record exists and contains no raw email/PII
    const detail = await gdpr.getRequest({ requestId: exported.requestId });
    expect(detail?.request.kind).toBe("export");
    expect(detail?.request.status).toBe("completed");
    expect(detail?.request.exportChecksum).toBe(exported.checksum);
    expect(JSON.stringify(detail?.request)).not.toContain("bob@example.com");
  });

  it("orchestrates idempotent multi-target Art. 17 erasure, enforces completeness, purges consents, and emits non-PII receipts", async () => {
    const gdpr = getGdprRpc();
    const subjectId = "user:carol@example.com";
    const subjectHash = await hashSubjectId(subjectId);
    const baseMs = Date.UTC(2026, 6, 10, 15, 0, 0);
    const statsBefore = await gdpr.getStats();

    await gdpr.recordConsent({
      subjectId,
      purpose: "marketing_email",
      policyVersion: 1,
      granted: true,
      nowMs: baseMs,
    });
    await gdpr.recordConsent({
      subjectId,
      purpose: "waitlist_updates",
      policyVersion: 2,
      granted: true,
      nowMs: baseMs + 10,
    });

    // 1. Start multi-target erasure (targets normalized, deduped, sorted)
    const started = await gdpr.startErasure({
      subjectId,
      targets: ["waitlist", "auth", "billing", "auth"],
      requestId: "erasure_carol_1",
      nowMs: baseMs + 100,
    });
    expect(started.alreadyExists).toBe(false);
    expect(started.request.status).toBe("pending");
    expect(started.request.targets).toEqual(["auth", "billing", "waitlist"]);
    expect(started.targets.every((t) => t.status === "pending")).toBe(true);

    // 2. Idempotent startErasure retry returns existing request cleanly
    const retriedStart = await gdpr.startErasure({
      subjectId,
      targets: ["billing", "waitlist", "auth"],
      requestId: "erasure_carol_1",
      nowMs: baseMs + 150,
    });
    expect(retriedStart.alreadyExists).toBe(true);
    expect(retriedStart.request.requestId).toBe("erasure_carol_1");

    // 3. Premature completeErasure MUST fail while targets remain pending
    await expect(
      gdpr.completeErasure({ requestId: "erasure_carol_1", nowMs: baseMs + 200 }),
    ).rejects.toThrow(/targets still pending/);

    // Consents remain untouched after failed premature completion
    expect((await gdpr.getConsents({ subjectId })).consents).toHaveLength(2);

    // 4. Mark targets erased one by one (with idempotent duplicate retry)
    const erasedAuth = await gdpr.recordTargetErased({
      requestId: "erasure_carol_1",
      target: "auth",
      nowMs: baseMs + 300,
    });
    expect(erasedAuth.request.status).toBe("in_progress");
    expect(erasedAuth.remainingTargets).toEqual(["billing", "waitlist"]);
    expect(erasedAuth.allTargetsErased).toBe(false);

    // Duplicate retry preserves original erasedAt
    const erasedAuthAgain = await gdpr.recordTargetErased({
      requestId: "erasure_carol_1",
      target: "auth",
      nowMs: baseMs + 350,
    });
    expect(erasedAuthAgain.target.erasedAt).toBe(baseMs + 300);

    // Unknown target is rejected
    await expect(
      gdpr.recordTargetErased({
        requestId: "erasure_carol_1",
        target: "nonexistent",
        nowMs: baseMs + 360,
      }),
    ).rejects.toThrow(/not registered/);

    await gdpr.recordTargetErased({
      requestId: "erasure_carol_1",
      target: "billing",
      nowMs: baseMs + 400,
    });

    // Still cannot complete with 1 target remaining
    await expect(
      gdpr.completeErasure({ requestId: "erasure_carol_1", nowMs: baseMs + 450 }),
    ).rejects.toThrow(/waitlist/);

    const erasedWaitlist = await gdpr.recordTargetErased({
      requestId: "erasure_carol_1",
      target: "waitlist",
      nowMs: baseMs + 500,
    });
    expect(erasedWaitlist.remainingTargets).toEqual([]);
    expect(erasedWaitlist.allTargetsErased).toBe(true);

    // 5. Complete erasure: purges consents + consent_log and issues non-PII receipt
    const completed = await gdpr.completeErasure({
      requestId: "erasure_carol_1",
      nowMs: baseMs + 600,
    });
    expect(completed.alreadyCompleted).toBe(false);
    expect(completed.request.status).toBe("completed");
    expect(completed.request.completedAt).toBe(baseMs + 600);
    expect(completed.receipt).toEqual({
      receiptId: "rcpt_erasure_carol_1",
      requestId: "erasure_carol_1",
      subjectHash,
      requestedAt: baseMs + 100,
      completedAt: baseMs + 600,
      erasedTargets: ["auth", "billing", "waitlist"],
      consentsRemoved: 2,
    });

    // ZERO PII in receipt or DSAR record
    expect(JSON.stringify(completed.receipt)).not.toContain("carol@example.com");
    expect(JSON.stringify(completed.request)).not.toContain("carol@example.com");

    // ZERO consent rows or consent_log rows retained after erasure
    const consentsAfter = await gdpr.getConsents({ subjectId });
    expect(consentsAfter.consents).toEqual([]);
    expect(consentsAfter.historyCount).toBe(0);

    // 6. Post-completion retries of completeErasure & recordTargetErased are idempotent
    const completedAgain = await gdpr.completeErasure({
      requestId: "erasure_carol_1",
      nowMs: baseMs + 900,
    });
    expect(completedAgain.alreadyCompleted).toBe(true);
    expect(completedAgain.receipt).toEqual(completed.receipt);

    const lateTargetRetry = await gdpr.recordTargetErased({
      requestId: "erasure_carol_1",
      target: "auth",
      nowMs: baseMs + 950,
    });
    expect(lateTargetRetry.request.status).toBe("completed");
    expect(lateTargetRetry.allTargetsErased).toBe(true);

    // 7. Receipt verification & stats (with live KeystoneDB metrics)
    const verified = await gdpr.verifyReceipt({ receiptId: completed.receipt.receiptId });
    expect(verified).toEqual({ valid: true, receipt: completed.receipt });

    const missingReceipt = await gdpr.verifyReceipt({ receiptId: "rcpt_missing" });
    expect(missingReceipt).toEqual({ valid: false, receipt: null, reason: "not_found" });

    const statsAfter = await gdpr.getStats();
    expect(statsAfter.pendingRequests - statsBefore.pendingRequests).toBe(0);
    expect(statsAfter.inProgressRequests - statsBefore.inProgressRequests).toBe(0);
    expect(statsAfter.completedRequests - statsBefore.completedRequests).toBe(1);
    expect(statsAfter.totalRequests - statsBefore.totalRequests).toBe(1);
    expect(statsAfter.totalReceipts - statsBefore.totalReceipts).toBe(1);
    expect(statsAfter.activeConsents - statsBefore.activeConsents).toBe(0);
    expect(statsAfter.keystone).toBeDefined();
    expect(statsAfter.keystone?.shardCount).toBeGreaterThanOrEqual(1);
  });

  it("renders a zero-JS, theme-aware, XSS-safe HTML Privacy Policy via RPC", async () => {
    const gdpr = getGdprRpc();
    const html = await gdpr.renderPrivacyNoticeHtml({
      serviceName: 'Acme <App> "Test"',
      controllerName: "Acme Corp & Co",
      contactEmail: "privacy@acme.example",
      domains: ["acme.example", "app.acme.example"],
      navLinks: [
        { label: "Home", href: "/" },
        { label: "Bad Link", href: "javascript:alert(1)" },
        { label: "Docs", href: "https://docs.acme.example" },
      ],
    });

    expect(html).toContain("<!doctype html>");
    expect(html).toContain("prefers-color-scheme: dark");
    expect(html).toContain("Acme &lt;App&gt; &quot;Test&quot;");
    expect(html).toContain("Acme Corp &amp; Co");
    expect(html).toContain("<code>acme.example</code> and <code>app.acme.example</code>");
    expect(html).not.toMatch(/<script/i);
    expect(html).not.toContain("javascript:");
  });

  it("strips circular references and non-JSON values safely in sanitizeExportSources", () => {
    const cyclic: Record<string, unknown> = { label: "ok", apiKey: "secret" };
    cyclic["self"] = cyclic;
    const res = sanitizeExportSources({
      profile: cyclic,
    });
    expect(findForbiddenExportKeys(res.sources)).toEqual([]);
    expect(res.redactedFieldCount).toBe(1);
    expect(res.sources).toEqual({
      profile: {
        label: "ok",
        self: null,
      },
    });
  });
});

describe("HTTP surface: optional GET /privacy and fail-closed Access /admin/api/* & /mcp", () => {
  it("returns 404 on /privacy, /admin/api/*, and /mcp by default (pure RPC-only mode)", async () => {
    const resPrivacy = await SELF.fetch(`${SELF_ORIGIN}/privacy`);
    expect(resPrivacy.status).toBe(404);

    const resStats = await SELF.fetch(`${SELF_ORIGIN}/admin/api/stats`);
    expect(resStats.status).toBe(404);

    const resMcp = await SELF.fetch(`${SELF_ORIGIN}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(resMcp.status).toBe(404);
  });

  it("serves zero-JS GET /privacy ONLY when PRIVACY_NOTICE_ENABLED === 'true'", async () => {
    const engine = getGdprRpc();

    const disabledRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/privacy`),
      { PRIVACY_NOTICE_ENABLED: "false" },
      engine,
    );
    expect(disabledRes.status).toBe(404);

    const enabledRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/privacy`),
      {
        PRIVACY_NOTICE_ENABLED: "true",
        PRIVACY_SERVICE_NAME: "Acme Cloud",
        PRIVACY_CONTROLLER_NAME: "Acme Ltd.",
        PRIVACY_CONTACT_EMAIL: "privacy@acme.example",
        PRIVACY_DOMAINS: "acme.example",
      },
      engine,
    );
    expect(enabledRes.status).toBe(200);
    expect(enabledRes.headers.get("content-type")).toBe("text/html; charset=utf-8");
    expect(enabledRes.headers.get("content-security-policy")).toContain("default-src 'none'");
    const body = await enabledRes.text();
    expect(body).toContain("Privacy Policy — Acme Cloud");
    expect(body).toContain("Acme Ltd.");
    expect(body).not.toMatch(/<script/i);

    const postRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/privacy`, { method: "POST" }),
      { PRIVACY_NOTICE_ENABLED: "true" },
      engine,
    );
    expect(postRes.status).toBe(405);
  });

  it("enforces cryptographic Access JWT verification fail-closed and serves /admin/api/* and /mcp", async () => {
    const { accessEnv, signToken } = await createTestAccessFixture();
    const engine = getGdprRpc();
    const nowMs = Date.UTC(2026, 6, 11, 10, 0, 0);
    const statsBefore = await engine.getStats();

    // Seed one completed erasure + one pending erasure via RPC
    await engine.recordConsent({
      subjectId: "user:done@example.com",
      purpose: "newsletter",
      policyVersion: 1,
      granted: true,
      nowMs,
    });
    await engine.startErasure({
      subjectId: "user:done@example.com",
      targets: ["auth"],
      requestId: "req_done_1",
      nowMs: nowMs + 10,
    });
    await engine.recordTargetErased({
      requestId: "req_done_1",
      target: "auth",
      nowMs: nowMs + 20,
    });
    const completed = await engine.completeErasure({
      requestId: "req_done_1",
      nowMs: nowMs + 30,
    });

    await engine.startErasure({
      subjectId: "user:pending@example.com",
      targets: ["auth", "waitlist"],
      requestId: "req_pending_1",
      nowMs: nowMs + 40,
    });

    // Malformed Access config fails closed with 503
    const malformedRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`),
      { ACCESS_TEAM_DOMAIN: "bad-domain", ACCESS_AUD: "not-64-hex" },
      engine,
    );
    expect(malformedRes.status).toBe(503);

    // Missing JWT fails closed with 401 EVEN when spoofed email header is supplied
    const spoofedRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { [SPOOFED_EMAIL_HEADER]: OPERATOR_EMAIL },
      }),
      accessEnv,
      engine,
    );
    expect(spoofedRes.status).toBe(401);

    // Expired JWT fails closed with 401
    const expiredToken = await signToken({ email: OPERATOR_EMAIL, expOffsetSec: -120 });
    const expiredRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { "cf-access-jwt-assertion": expiredToken },
      }),
      accessEnv,
      engine,
    );
    expect(expiredRes.status).toBe(401);

    // Wrong AUD fails closed with 401
    const wrongAudToken = await signToken({ email: OPERATOR_EMAIL, aud: WRONG_AUD });
    const wrongAudRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { "cf-access-jwt-assertion": wrongAudToken },
      }),
      accessEnv,
      engine,
    );
    expect(wrongAudRes.status).toBe(401);

    // Tampered JWT fails closed with 401
    const validToken = await signToken({ email: OPERATOR_EMAIL });
    const tamperedToken = `${validToken.slice(0, -4)}AAAA`;
    const tamperedRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { "cf-access-jwt-assertion": tamperedToken },
      }),
      accessEnv,
      engine,
    );
    expect(tamperedRes.status).toBe(401);

    // Valid JWT for non-allowlisted email fails closed with 403
    const intruderToken = await signToken({ email: INTRUDER_EMAIL });
    const intruderRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { "cf-access-jwt-assertion": intruderToken },
      }),
      accessEnv,
      engine,
    );
    expect(intruderRes.status).toBe(403);

    // Cross-site POST /mcp with valid JWT fails closed with 403
    const crossSiteRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/mcp`, {
        method: "POST",
        headers: {
          "cf-access-jwt-assertion": validToken,
          "content-type": "application/json",
          "sec-fetch-site": "cross-site",
          origin: EXTERNAL_ORIGIN,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      accessEnv,
      engine,
    );
    expect(crossSiteRes.status).toBe(403);

    // Valid JWT succeeds on /admin/api/stats, /admin/api/requests, /admin/api/requests/:id, /admin/api/receipts/:id
    const authHeaders = {
      "cf-access-jwt-assertion": validToken,
      "content-type": "application/json",
      "sec-fetch-site": "same-origin",
    };

    const statsRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, { headers: authHeaders }),
      accessEnv,
      engine,
    );
    expect(statsRes.status).toBe(200);
    const statsJson: unknown = await statsRes.json();
    expect(isPlainRecord(statsJson) && statsJson["completedRequests"]).toBe(
      statsBefore.completedRequests + 1,
    );
    expect(isPlainRecord(statsJson) && statsJson["pendingRequests"]).toBe(
      statsBefore.pendingRequests + 1,
    );
    expect(isPlainRecord(statsJson) && statsJson["totalReceipts"]).toBe(
      statsBefore.totalReceipts + 1,
    );

    const listRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/requests?status=pending&limit=10`, {
        headers: authHeaders,
      }),
      accessEnv,
      engine,
    );
    expect(listRes.status).toBe(200);
    const listJson: unknown = await listRes.json();
    expect(isPlainRecord(listJson) && listJson["count"]).toBe(statsBefore.pendingRequests + 1);

    const reqDetailRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/requests/req_done_1`, {
        headers: authHeaders,
      }),
      accessEnv,
      engine,
    );
    expect(reqDetailRes.status).toBe(200);
    const reqDetailJson: unknown = await reqDetailRes.json();
    expect(
      isPlainRecord(reqDetailJson) &&
        isPlainRecord(reqDetailJson["receipt"]) &&
        reqDetailJson["receipt"]["receiptId"],
    ).toBe(completed.receipt.receiptId);

    const receiptRes = await handleGdprHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/receipts/${completed.receipt.receiptId}`, {
        headers: authHeaders,
      }),
      accessEnv,
      engine,
    );
    expect(receiptRes.status).toBe(200);
    const receiptJson: unknown = await receiptRes.json();
    expect(isPlainRecord(receiptJson) && receiptJson["valid"]).toBe(true);

    // Streamable HTTP /mcp: initialize, tools/list, and all 4 tools/call
    const mcpCall = async (method: string, params?: Record<string, unknown>, id = 1) => {
      const response = await handleGdprHttpRequest(
        new Request(`${LOOPBACK_ORIGIN}/mcp`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
        }),
        accessEnv,
        engine,
      );
      expect(response.status).toBe(200);
      const body: unknown = await response.json();
      if (!isPlainRecord(body)) {
        throw new Error("Expected JSON-RPC object response");
      }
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
      "gdpr_get_request",
      "gdpr_list_requests",
      "gdpr_stats",
      "gdpr_verify_receipt",
    ]);

    const callTool = async (name: string, args: Record<string, unknown>) => {
      const res = await mcpCall("tools/call", { name, arguments: args });
      const result = res["result"];
      if (!isPlainRecord(result)) throw new Error("Expected tool call result object");
      expect(result["isError"]).toBe(false);
      return result["structuredContent"];
    };

    const mcpStats = await callTool("gdpr_stats", {});
    expect(isPlainRecord(mcpStats) && mcpStats["totalRequests"]).toBe(
      statsBefore.totalRequests + 2,
    );

    const mcpList = await callTool("gdpr_list_requests", { status: "completed", limit: 10 });
    expect(isPlainRecord(mcpList) && mcpList["count"]).toBe(
      statsBefore.completedRequests + 1,
    );

    const mcpGet = await callTool("gdpr_get_request", { requestId: "req_pending_1" });
    expect(
      isPlainRecord(mcpGet) &&
        isPlainRecord(mcpGet["request"]) &&
        mcpGet["request"]["status"],
    ).toBe("pending");

    const mcpVerify = await callTool("gdpr_verify_receipt", {
      receiptId: completed.receipt.receiptId,
    });
    expect(isPlainRecord(mcpVerify) && mcpVerify["valid"]).toBe(true);
  });
});

describe("Adversarial security, interleaving, edge-case & mid-write fault regressions", () => {
  it("handles consent vs erasure interleaving: purges late consents during Pending/InProgress, rejects concurrent active erasures, preserves post-erasure consents on retry, and allows subsequent erasure after completion", async () => {
    const gdpr = getGdprRpc();
    const subjectId = "user:interleave@example.com";
    const baseMs = Date.UTC(2026, 7, 1, 10, 0, 0);

    // Initial consent
    await gdpr.recordConsent({
      subjectId,
      purpose: "marketing_email",
      policyVersion: 1,
      granted: true,
      nowMs: baseMs,
    });

    // Exact duplicate retry at same timestamp does not double-count eventCount
    const dupRetry = await gdpr.recordConsent({
      subjectId,
      purpose: "marketing_email",
      policyVersion: 1,
      granted: true,
      nowMs: baseMs,
    });
    expect(dupRetry.consent.eventCount).toBe(1);
    expect((await gdpr.getConsents({ subjectId })).historyCount).toBe(1);

    // Start first erasure (Pending)
    await gdpr.startErasure({
      subjectId,
      targets: ["auth", "waitlist"],
      requestId: "erasure_interleave_1",
      nowMs: baseMs + 100,
    });

    // Concurrent second startErasure while Pending MUST be rejected
    await expect(
      gdpr.startErasure({
        subjectId,
        targets: ["auth"],
        requestId: "erasure_interleave_concurrent_1",
        nowMs: baseMs + 110,
      }),
    ).rejects.toThrow(/already has an active erasure request/);

    // Late consent recorded while erasure is Pending
    await gdpr.recordConsent({
      subjectId,
      purpose: "product_analytics",
      policyVersion: 2,
      granted: true,
      nowMs: baseMs + 120,
    });

    // Advance erasure to InProgress
    await gdpr.recordTargetErased({
      requestId: "erasure_interleave_1",
      target: "auth",
      nowMs: baseMs + 130,
    });

    // Concurrent second startErasure while InProgress MUST ALSO be rejected
    await expect(
      gdpr.startErasure({
        subjectId,
        targets: ["waitlist"],
        requestId: "erasure_interleave_concurrent_2",
        nowMs: baseMs + 140,
      }),
    ).rejects.toThrow(/already has an active erasure request/);

    // Late consent recorded while erasure is InProgress
    await gdpr.recordConsent({
      subjectId,
      purpose: "marketing_email",
      policyVersion: 3,
      granted: false,
      nowMs: baseMs + 150,
    });

    // buildPortableExport CANNOT clobber an existing erasure requestId
    await expect(
      gdpr.buildPortableExport({
        subjectId,
        requestId: "erasure_interleave_1",
        sources: { account: { name: "should fail" } },
        nowMs: baseMs + 155,
      }),
    ).rejects.toThrow(/already exists with different parameters/);

    await gdpr.recordTargetErased({
      requestId: "erasure_interleave_1",
      target: "waitlist",
      nowMs: baseMs + 160,
    });

    // Complete erasure: ALL pre-existing AND late consents + consent_log rows MUST be purged
    const done1 = await gdpr.completeErasure({
      requestId: "erasure_interleave_1",
      nowMs: baseMs + 200,
    });
    expect(done1.alreadyCompleted).toBe(false);
    expect(done1.receipt.consentsRemoved).toBe(2);

    const afterDone1 = await gdpr.getConsents({ subjectId });
    expect(afterDone1.consents).toEqual([]);
    expect(afterDone1.historyCount).toBe(0);

    // Subject re-registers and records fresh consent v1 AFTER erasure completed
    const reconsent = await gdpr.recordConsent({
      subjectId,
      purpose: "marketing_email",
      policyVersion: 1,
      granted: true,
      nowMs: baseMs + 500,
    });
    expect(reconsent.consent.policyVersion).toBe(1);
    expect(reconsent.consent.eventCount).toBe(1);

    // Idempotent retry of the ALREADY-COMPLETED erasure MUST NOT wipe post-erasure consents!
    const retryDone1 = await gdpr.completeErasure({
      requestId: "erasure_interleave_1",
      nowMs: baseMs + 600,
    });
    expect(retryDone1.alreadyCompleted).toBe(true);
    expect(retryDone1.receipt).toEqual(done1.receipt);

    const stillPresent = await gdpr.getConsents({ subjectId });
    expect(stillPresent.consents).toHaveLength(1);
    expect(stillPresent.consents[0]?.policyVersion).toBe(1);
    expect(stillPresent.historyCount).toBe(1);

    // Starting a NEW erasure AFTER prior erasure completed IS allowed
    const started2 = await gdpr.startErasure({
      subjectId,
      targets: ["auth"],
      requestId: "erasure_interleave_2",
      nowMs: baseMs + 700,
    });
    expect(started2.alreadyExists).toBe(false);
    expect(started2.request.status).toBe("pending");

    await gdpr.recordTargetErased({
      requestId: "erasure_interleave_2",
      target: "auth",
      nowMs: baseMs + 710,
    });
    const done2 = await gdpr.completeErasure({
      requestId: "erasure_interleave_2",
      nowMs: baseMs + 720,
    });
    expect(done2.receipt.consentsRemoved).toBe(1);
    expect((await gdpr.getConsents({ subjectId })).consents).toEqual([]);
    expect((await gdpr.getConsents({ subjectId })).historyCount).toBe(0);
  });

  it("rejects empty targets, handles duplicate targets, and recovers from deterministic mid-write faults in completeErasure & recordConsent without losing consentsRemoved or corrupting indexes", async () => {
    const rawTable = createMemoryKeystone().open(GDPR_TABLE);

    let failOnKeyMatch: ((op: "put" | "rm", key: TupleKey) => boolean) | null = null;
    const scriptedTable: KeystoneTableLike = {
      get: (key) => rawTable.get(key),
      count: (prefix) => rawTable.count(prefix),
      scan: (prefix, options) => rawTable.scan(prefix, options),
      async put(key: TupleKey, value: JsonValue) {
        if (failOnKeyMatch !== null && failOnKeyMatch("put", key)) {
          failOnKeyMatch = null;
          throw new Error("INJECTED_MID_WRITE_FAULT");
        }
        return rawTable.put(key, value);
      },
      async rm(key: TupleKey) {
        if (failOnKeyMatch !== null && failOnKeyMatch("rm", key)) {
          failOnKeyMatch = null;
          throw new Error("INJECTED_MID_WRITE_FAULT");
        }
        return rawTable.rm(key);
      },
    };

    const engine = createGdprEngine(scriptedTable);
    const subjectId = "user:midfault@example.com";
    const baseMs = Date.UTC(2026, 7, 2, 12, 0, 0);

    // Empty targets rejected
    await expect(
      engine.startErasure({ subjectId, targets: [], nowMs: baseMs }),
    ).rejects.toThrow(/non-empty array/);

    // Mid-write fault in recordConsent: consent_log succeeds, consent put fails -> retry preserves eventCount === 1
    failOnKeyMatch = (op, key) => op === "put" && key[0] === "consent";
    await expect(
      engine.recordConsent({
        subjectId,
        purpose: "marketing_email",
        policyVersion: 1,
        granted: true,
        nowMs: baseMs,
      }),
    ).rejects.toThrow("INJECTED_MID_WRITE_FAULT");

    const consent1 = await engine.recordConsent({
      subjectId,
      purpose: "marketing_email",
      policyVersion: 1,
      granted: true,
      nowMs: baseMs,
    });
    expect(consent1.consent.eventCount).toBe(1);

    await engine.recordConsent({
      subjectId,
      purpose: "analytics",
      policyVersion: 2,
      granted: true,
      nowMs: baseMs + 10,
    });
    expect((await engine.getConsents({ subjectId })).consents).toHaveLength(2);
    expect((await engine.getConsents({ subjectId })).historyCount).toBe(2);

    // Start erasure with duplicate & mixed-case targets
    const started = await engine.startErasure({
      subjectId,
      targets: ["Auth", "waitlist", "auth"],
      requestId: "erasure_fault_1",
      nowMs: baseMs + 100,
    });
    expect(started.request.targets).toEqual(["auth", "waitlist"]);

    await engine.recordTargetErased({
      requestId: "erasure_fault_1",
      target: "auth",
      nowMs: baseMs + 110,
    });
    await engine.recordTargetErased({
      requestId: "erasure_fault_1",
      target: "waitlist",
      nowMs: baseMs + 120,
    });

    // Fault 1: fail mid-purge during consent_log deletion AFTER consent rows were already deleted!
    failOnKeyMatch = (op, key) => op === "rm" && key[0] === "consent_log";
    await expect(
      engine.completeErasure({ requestId: "erasure_fault_1", nowMs: baseMs + 200 }),
    ).rejects.toThrow("INJECTED_MID_WRITE_FAULT");

    // Fault 2: on retry, fail AFTER writing receipt and BEFORE writing dsar completed!
    failOnKeyMatch = (op, key) => op === "put" && key[0] === "dsar";
    await expect(
      engine.completeErasure({ requestId: "erasure_fault_1", nowMs: baseMs + 250 }),
    ).rejects.toThrow("INJECTED_MID_WRITE_FAULT");

    // Fault 3: on retry, fail on removing stale dsar_by_status("in_progress")!
    failOnKeyMatch = (op, key) => op === "rm" && key[0] === "dsar_by_status" && key[1] === "in_progress";
    await expect(
      engine.completeErasure({ requestId: "erasure_fault_1", nowMs: baseMs + 300 }),
    ).rejects.toThrow("INJECTED_MID_WRITE_FAULT");

    // Final retry converges cleanly: preserves EXACT original consentsRemoved (2) & completedAt (baseMs + 200)!
    const completed = await engine.completeErasure({
      requestId: "erasure_fault_1",
      nowMs: baseMs + 350,
    });
    expect(completed.request.status).toBe("completed");
    expect(completed.receipt.consentsRemoved).toBe(2);
    expect(completed.receipt.completedAt).toBe(baseMs + 200);

    // Zero consents & zero consent_log rows remain, and secondary indexes are 100% consistent!
    const consentsAfter = await engine.getConsents({ subjectId });
    expect(consentsAfter.consents).toEqual([]);
    expect(consentsAfter.historyCount).toBe(0);
    const stats = await engine.getStats();
    expect(stats.pendingRequests).toBe(0);
    expect(stats.inProgressRequests).toBe(0);
    expect(stats.completedRequests).toBe(1);
    expect(stats.totalRequests).toBe(1);
    expect(stats.totalReceipts).toBe(1);
    expect((await engine.verifyReceipt({ receiptId: completed.receipt.receiptId })).valid).toBe(true);
  });

  it("strips all adversarial Art. 20 secret keys (mixed-case, hyphenated, passphrase, bearer, jwt, __proto__, constructor, deep nesting, cycles, allowedFields smuggling)", () => {
    // Deeply nested object (> 32 levels) with a secret at depth 35
    let deep: Record<string, unknown> = { jwt: "deep-secret", ok: true };
    for (let i = 0; i < 36; i += 1) {
      deep = { child: deep };
    }

    const parsedAdversarial: unknown = JSON.parse(
      '{"__proto__":{"polluted":true},"constructor":{"prototype":{"x":1}},"prototype":{"y":2},"email":"u@example.com","apiKey":"k1","api-key":"k2","X-Api-Key":"k3","set-cookie":"c1","authToken":"t1","refresh_token":"t2","sessionHash":"h1","encryptedPayload":"e1","private_key":"p1","passphrase":"pp1","pass-phrase":"pp2","passwd":"pw1","bearer":"b1","jwt":"j1","signingSecret":"s1","items":[{"label":"safe","X-JWT":"bad","bearerToken":"bad","__proto__":{"z":1}}]}',
    );
    if (!isPlainRecord(parsedAdversarial)) {
      throw new Error("Expected parsed adversarial JSON object");
    }
    const adversarial = parsedAdversarial;
    adversarial["deep"] = deep;
    adversarial["cycle"] = adversarial;

    const sanitized = sanitizeExportSources(
      {
        account: adversarial,
        // Source named "toString" exercises prototype lookup safety on `allowedFields`
        toString: { note: "safe", passphrase: "strip-me" },
        // Forbidden top-level source names
        jwt: { raw: "nope" },
        bearer: { raw: "nope" },
      },
      {
        account: [
          "email",
          "items",
          "deep",
          "cycle",
          "apiKey",
          "api-key",
          "X-Api-Key",
          "set-cookie",
          "authToken",
          "refresh_token",
          "sessionHash",
          "encryptedPayload",
          "private_key",
          "passphrase",
          "bearer",
          "jwt",
          "signingSecret",
          "__proto__",
          "constructor",
          "prototype",
        ],
      },
    );

    expect(findForbiddenExportKeys(sanitized.sources)).toEqual([]);
    const accountOut = sanitized.sources["account"];
    expect(isPlainRecord(accountOut)).toBe(true);
    if (isPlainRecord(accountOut)) {
      expect(Object.getPrototypeOf(accountOut)).toBe(Object.prototype);
      expect(Object.hasOwn(accountOut, "__proto__")).toBe(false);
      expect(Object.hasOwn(accountOut, "constructor")).toBe(false);
      expect(Object.hasOwn(accountOut, "prototype")).toBe(false);
      expect("polluted" in accountOut).toBe(false);
      expect(accountOut["email"]).toBe("u@example.com");
      expect(accountOut["cycle"]).toBeNull();
      expect(accountOut["items"]).toEqual([{ label: "safe" }]);
    }
    expect(sanitized.sources["toString"]).toEqual({ note: "safe" });
    expect("jwt" in sanitized.sources).toBe(false);
    expect("bearer" in sanitized.sources).toBe(false);
    expect(sanitized.redactedFieldCount).toBeGreaterThanOrEqual(21);

    // Duplicate normalized source names are rejected
    expect(() =>
      sanitizeExportSources({
        account: { a: 1 },
        " account ": { b: 2 },
      }),
    ).toThrow(/Duplicate normalized source name/);
  });

  it("blocks XSS, protocol smuggling (javascript:, data:, /\\\\evil, mailto injection), and ASCII control chars in renderPrivacyNoticeHtml", () => {
    const html = renderPrivacyNoticeHtml({
      serviceName: 'Evil\x00<script>alert(1)</script>"\'',
      controllerName: 'Corp\x07"><img src=x onerror=alert(1)>',
      contactEmail: "privacy@acme.example\r\nBcc: attacker@evil.example?subject=phish",
      domains: ["acme.example\x1b<script>", "   "],
      updatedDate: "2026-04-17\x00<svg onload=alert(1)>",
      summary: "Safe\x00 summary <script>x</script>",
      homeUrl: "/\\evil.example/phish",
      exportPath: "data:text/html,<script>alert(1)</script>",
      erasurePath: "java\tscript:alert(1)",
      footerTagline: "Footer\x7f<script>bad</script>",
      navLinks: [
        { label: "JS Upper", href: "JAVASCRIPT:alert(1)" },
        { label: "Data URI", href: "data:text/html;base64,PHNjcmlwdD4=" },
        { label: "Proto Rel", href: "//evil.example/x" },
        { label: "Creds URL", href: "https://user:pass@evil.example/x" },
        { label: "Bad Mailto", href: "mailto:javascript:alert(1)" },
        { label: "Good Mailto", href: "mailto:privacy@acme.example" },
        { label: "Good HTTPS", href: "https://docs.acme.example/privacy" },
      ],
      dataCategories: [
        {
          title: 'Cat<script>"1"</script>',
          basis: "Art.\x00 6",
          description: "Desc 'quoted' & <tag>",
        },
      ],
    });

    // Zero script tags, event handlers, or dangerous URI schemes
    expect(html).not.toMatch(/<script/i);
    expect(html).not.toMatch(/javascript:/i);
    expect(html).not.toMatch(/data:text\/html/i);
    expect(html).not.toContain("<img ");
    expect(html).not.toContain("<svg ");
    expect(html).not.toContain("/\\evil.example");
    expect(html).not.toContain("//evil.example");
    expect(html).not.toContain("user:pass@");
    expect(html).not.toContain("mailto:javascript");
    expect(html).not.toContain("Bcc:");
    // Malicious contactEmail falls back to safe default mailto href
    expect(html).toContain('href="mailto:privacy@example.com"');
    // Legitimate mailto & https links are preserved
    expect(html).toContain('href="mailto:privacy@acme.example"');
    expect(html).toContain('href="https://docs.acme.example/privacy"');
    // Zero non-whitespace ASCII control characters anywhere in the output HTML
    expect(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(html)).toBe(false);
  });
});
