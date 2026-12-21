import { env, SELF } from "cloudflare:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createMemoryKeystone } from "keystonedb/client";
import { beforeEach, describe, expect, it } from "vitest";
import {
  accessRefusalResponse,
  checkOperatorAccess,
  createAccessVerifier,
  isCrossSiteWrite,
  remoteAccessKeys,
  type AccessEnv,
} from "../src/access.js";
import { handleOperatorHttpRequest } from "../src/http.js";
import { resolvePolicyWithFlags } from "../src/policy.js";
import {
  hourBucketForMs,
  isPlainRecord,
  parseTimestampMs,
  type FlagshipEvaluator,
  type JsonValue,
  type KeystoneTableLike,
  type TupleKey,
  type WaitlistPolicy,
  type WaitlistServiceApi,
} from "../src/types.js";
import { createWaitlistEngine, WAITLIST_TABLE } from "../src/waitlist.js";

const TEAM_DOMAIN = "acme.cloudflareaccess.com";
const ACCESS_AUD = "a".repeat(64);
const WRONG_AUD = "b".repeat(64);
const OPERATOR_EMAIL = "ops@example.com";
const INTRUDER_EMAIL = "intruder@example.com";
const SPOOFED_EMAIL_HEADER = ["Cf", "Access", "Authenticated", "User", "Email"].join("-");
const LOOPBACK_ORIGIN = ["http:", "", "127.0.0.1"].join("/");
const EXTERNAL_ORIGIN = ["https:", "", "evil.example"].join("/");
const SELF_ORIGIN = ["https:", "", "waitlist.example"].join("/");

async function createTestAccessFixture() {
  const keyPair = await generateKeyPair("RS256");
  const publicJwk = await exportJWK(keyPair.publicKey);
  publicJwk.kid = "waitlist-test-kid";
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
      .setProtectedHeader({ alg: "RS256", kid: "waitlist-test-kid" })
      .setIssuer(opts.iss ?? issuer)
      .setAudience(opts.aud ?? ACCESS_AUD)
      .setIssuedAt(nowSec - 30)
      .setExpirationTime(nowSec + (opts.expOffsetSec ?? 3600))
      .sign(keyPair.privateKey);
  };

  const accessEnv: AccessEnv = {
    ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    ACCESS_AUD: ACCESS_AUD,
    ACCESS_ALLOWED_EMAILS: OPERATOR_EMAIL,
    ACCESS_TEST_JWKS: jwksJson,
  };

  return { accessEnv, signToken };
}

function getWaitlistRpc(): WaitlistServiceApi {
  const binding = env.WAITLIST;
  if (binding === undefined) {
    throw new Error("WAITLIST service binding must be configured in test mode");
  }
  return {
    evaluateSignup: async (input) => await binding.evaluateSignup(input),
    promoteNext: async (input) => await binding.promoteNext(input),
    admitEmails: async (emails, nowMs) => await binding.admitEmails(emails, nowMs),
    listLeads: async (input) => await binding.listLeads(input),
    getStats: async (nowMs) => await binding.getStats(nowMs),
    deleteLead: async (email) => await binding.deleteLead(email),
    getPolicy: async () => await binding.getPolicy(),
    setPolicy: async (patch) => await binding.setPolicy(patch),
  };
}

beforeEach(async () => {
  const waitlist = getWaitlistRpc();
  const existing = await waitlist.listLeads({ limit: 1000 });
  await Promise.all(existing.map((lead) => waitlist.deleteLead(lead.email)));
  await waitlist.setPolicy({ signupsEnabled: true, totalCap: 1000, hourlyCap: 300 });
});

describe("Waitlist Workers RPC + embedded KeystoneDB DOs", () => {
  it("enforces caps, idempotent retries, monotonicity, FIFO promotion, explicit admission, policy, stats, and GDPR erasure", async () => {
    const waitlist = getWaitlistRpc();
    const baseMs = Date.UTC(2026, 6, 10, 14, 0, 0);
    const nextHourMs = baseMs + 3_600_000;

    // 1. Default policy from cloudflare.config.ts env vars
    const initialPolicy = await waitlist.getPolicy();
    expect(initialPolicy).toEqual({
      signupsEnabled: true,
      totalCap: 1000,
      hourlyCap: 300,
    });

    // 2. Tighten runtime policy stored in KeystoneDB ["policy"]
    const updatedPolicy = await waitlist.setPolicy({
      signupsEnabled: true,
      totalCap: 2,
      hourlyCap: 1,
    });
    expect(updatedPolicy).toEqual({
      signupsEnabled: true,
      totalCap: 2,
      hourlyCap: 1,
    });

    // 3. First signup admitted (email normalized + metadata saved)
    const alice = await waitlist.evaluateSignup({
      email: "  Alice@Example.COM ",
      source: "web",
      metadata: { referral: "launch" },
      nowMs: baseMs + 100,
    });
    expect(alice.admitted).toBe(true);
    expect(alice.waitlisted).toBe(false);
    expect(alice.sendWaitlistEmail).toBe(false);
    if (alice.admitted) {
      expect(alice.alreadyAdmitted).toBe(false);
    }
    expect(alice.email).toBe("alice@example.com");
    expect(alice.lead.metadata).toEqual({ referral: "launch" });

    // 4. Second signup hits hourlyCap -> waitlisted with sendWaitlistEmail: true ONLY once
    const bobFirst = await waitlist.evaluateSignup({
      email: "bob@example.com",
      source: "cli",
      nowMs: baseMs + 200,
    });
    expect(bobFirst.admitted).toBe(false);
    expect(bobFirst.waitlisted).toBe(true);
    expect(bobFirst.sendWaitlistEmail).toBe(true);
    if (bobFirst.waitlisted) {
      expect(bobFirst.reason).toBe("hourly_cap");
    }

    const bobRetry = await waitlist.evaluateSignup({
      email: "BOB@example.com",
      source: "cli",
      nowMs: baseMs + 300,
    });
    expect(bobRetry.admitted).toBe(false);
    expect(bobRetry.waitlisted).toBe(true);
    expect(bobRetry.sendWaitlistEmail).toBe(false);
    expect(bobRetry.lead.attempts).toBe(2);

    // 5. Third signup arrives later -> waitlisted behind Bob (FIFO order: Bob < Carol < Dave)
    const carol = await waitlist.evaluateSignup({
      email: "carol@example.com",
      source: "web",
      nowMs: baseMs + 400,
    });
    expect(carol.waitlisted).toBe(true);
    expect(carol.sendWaitlistEmail).toBe(true);

    // 6. Close signups -> Alice (already admitted) is NEVER downgraded!
    await waitlist.setPolicy({ signupsEnabled: false });
    const aliceRetryClosed = await waitlist.evaluateSignup({
      email: "alice@example.com",
      metadata: { plan: "pro" },
      nowMs: baseMs + 500,
    });
    expect(aliceRetryClosed.admitted).toBe(true);
    expect(aliceRetryClosed.waitlisted).toBe(false);
    expect(aliceRetryClosed.sendWaitlistEmail).toBe(false);
    if (aliceRetryClosed.admitted) {
      expect(aliceRetryClosed.alreadyAdmitted).toBe(true);
    }
    expect(aliceRetryClosed.lead.metadata).toEqual({ referral: "launch", plan: "pro" });

    // New lead while closed gets reason: "closed"
    const dave = await waitlist.evaluateSignup({
      email: "dave@example.com",
      nowMs: baseMs + 600,
    });
    expect(dave.waitlisted).toBe(true);
    if (dave.waitlisted) {
      expect(dave.reason).toBe("closed");
    }

    // 7. Next hour opens room for 1 more admission (totalCap=2, hourlyCap=1)
    await waitlist.setPolicy({ signupsEnabled: true });
    const eveAdmitted = await waitlist.evaluateSignup({
      email: "eve@example.com",
      nowMs: nextHourMs + 100,
    });
    expect(eveAdmitted.admitted).toBe(true);

    // Next signup hits totalCap (2 admitted: alice + eve)
    const frank = await waitlist.evaluateSignup({
      email: "frank@example.com",
      nowMs: nextHourMs + 200,
    });
    expect(frank.waitlisted).toBe(true);
    if (frank.waitlisted) {
      expect(frank.reason).toBe("total_cap");
    }

    // 8. listLeads: waitlisted is FIFO oldest-first (bob, carol, dave, frank)
    const waitlistedFifo = await waitlist.listLeads({ status: "waitlisted" });
    expect(waitlistedFifo.map((l) => l.email)).toEqual([
      "bob@example.com",
      "carol@example.com",
      "dave@example.com",
      "frank@example.com",
    ]);

    // 9. promoteNext with respectCaps: true promotes 0 because totalCap (2) is full
    const cappedPromote = await waitlist.promoteNext({
      count: 2,
      respectCaps: true,
      nowMs: nextHourMs + 300,
    });
    expect(cappedPromote.promotedCount).toBe(0);
    expect(cappedPromote.remainingWaitlisted).toBe(4);

    // 10. promoteNext (default operator override) promotes strictly oldest 2 FIFO (bob, carol)
    const promoted = await waitlist.promoteNext({
      count: 2,
      nowMs: nextHourMs + 400,
    });
    expect(promoted.promoted.map((l) => l.email)).toEqual([
      "bob@example.com",
      "carol@example.com",
    ]);
    expect(promoted.promotedCount).toBe(2);
    expect(promoted.remainingWaitlisted).toBe(2);
    expect(promoted.totalAdmitted).toBe(4);

    // 11. admitEmails explicitly admits existing waitlisted (dave), new (vip), skips already admitted (alice), reports invalid
    const admitRes = await waitlist.admitEmails(
      ["dave@example.com", "vip@example.com", "alice@example.com", "not-an-email"],
      nextHourMs + 500,
    );
    expect(admitRes.admittedCount).toBe(2);
    expect(admitRes.admittedEmails).toEqual(["dave@example.com", "vip@example.com"]);
    expect(admitRes.alreadyAdmitted).toEqual(["alice@example.com"]);
    expect(admitRes.invalidEmails).toEqual(["not-an-email"]);

    // 12. getStats returns exact totals, current hour bucket, policy, and live KeystoneDB metrics
    const stats = await waitlist.getStats(nextHourMs + 600);
    expect(stats.totalAdmitted).toBe(6);
    expect(stats.totalWaitlisted).toBe(1);
    expect(stats.currentHourAdmitted).toBe(5);
    expect(stats.currentHourBucket).toBe("2026-07-10T15");
    expect(stats.keystone).toBeDefined();
    expect(stats.keystone?.shardCount).toBeGreaterThanOrEqual(1);

    // 13. deleteLead performs complete GDPR erasure of primary record + all indexes
    const deletedVip = await waitlist.deleteLead("vip@example.com");
    expect(deletedVip).toEqual({ deleted: true, email: "vip@example.com" });

    const deletedMissing = await waitlist.deleteLead("nobody@example.com");
    expect(deletedMissing).toEqual({ deleted: false, email: "nobody@example.com" });

    const statsAfterDelete = await waitlist.getStats(nextHourMs + 700);
    expect(statsAfterDelete.totalAdmitted).toBe(5);
    expect(statsAfterDelete.currentHourAdmitted).toBe(4);
    const remainingAll = await waitlist.listLeads({ limit: 50 });
    expect(remainingAll.some((l) => l.email === "vip@example.com")).toBe(false);
  });

  it("supports optional Flagship feature-flag evaluator hook with graceful fallback", async () => {
    const base: WaitlistPolicy = { signupsEnabled: true, totalCap: 500, hourlyCap: 50 };
    const flags: FlagshipEvaluator = {
      async getBooleanValue() {
        return false;
      },
      async getNumberValue(key) {
        if (key === "signup-total-cap") return 42;
        throw new Error("simulated flag service outage");
      },
    };
    const resolved = await resolvePolicyWithFlags(base, flags);
    expect(resolved).toEqual({
      signupsEnabled: false,
      totalCap: 42,
      hourlyCap: 50,
    });
  });
});

describe("Fail-closed operator HTTP surface (/admin/api/* and /mcp)", () => {
  it("returns 404 on every HTTP request in pure RPC-only mode (Access unconfigured)", async () => {
    const resStats = await SELF.fetch(`${SELF_ORIGIN}/admin/api/stats`);
    expect(resStats.status).toBe(404);

    const resMcp = await SELF.fetch(`${SELF_ORIGIN}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(resMcp.status).toBe(404);
  });

  it("enforces cryptographic Access JWT verification fail-closed and serves /admin/api/* and /mcp", async () => {
    const { accessEnv, signToken } = await createTestAccessFixture();
    const engine = getWaitlistRpc();
    const nowMs = Date.UTC(2026, 6, 11, 10, 0, 0);

    // Seed waitlisted leads via RPC
    await engine.setPolicy({ signupsEnabled: false, totalCap: 10, hourlyCap: 5 });
    await engine.evaluateSignup({ email: "first@example.com", nowMs: nowMs + 10 });
    await engine.evaluateSignup({ email: "second@example.com", nowMs: nowMs + 20 });

    // Malformed Access config fails closed with 503
    const malformedRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`),
      { ACCESS_TEAM_DOMAIN: "bad-domain", ACCESS_AUD: "not-64-hex" },
      engine,
    );
    expect(malformedRes.status).toBe(503);

    // Missing JWT fails closed with 401 EVEN when spoofed email header is supplied
    const spoofedRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { [SPOOFED_EMAIL_HEADER]: OPERATOR_EMAIL },
      }),
      accessEnv,
      engine,
    );
    expect(spoofedRes.status).toBe(401);

    // Expired JWT fails closed with 401
    const expiredToken = await signToken({ email: OPERATOR_EMAIL, expOffsetSec: -120 });
    const expiredRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { "cf-access-jwt-assertion": expiredToken },
      }),
      accessEnv,
      engine,
    );
    expect(expiredRes.status).toBe(401);

    // Wrong AUD fails closed with 401
    const wrongAudToken = await signToken({ email: OPERATOR_EMAIL, aud: WRONG_AUD });
    const wrongAudRes = await handleOperatorHttpRequest(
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
    const tamperedRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { "cf-access-jwt-assertion": tamperedToken },
      }),
      accessEnv,
      engine,
    );
    expect(tamperedRes.status).toBe(401);

    // Valid JWT for non-allowlisted email fails closed with 403
    const intruderToken = await signToken({ email: INTRUDER_EMAIL });
    const intruderRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { "cf-access-jwt-assertion": intruderToken },
      }),
      accessEnv,
      engine,
    );
    expect(intruderRes.status).toBe(403);

    // Cross-site write with valid JWT fails closed with 403
    const crossSiteRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/promote`, {
        method: "POST",
        headers: {
          "cf-access-jwt-assertion": validToken,
          "content-type": "application/json",
          "sec-fetch-site": "cross-site",
          origin: EXTERNAL_ORIGIN,
        },
        body: JSON.stringify({ count: 1 }),
      }),
      accessEnv,
      engine,
    );
    expect(crossSiteRes.status).toBe(403);

    // Valid JWT succeeds on /admin/api/stats, /admin/api/leads, /admin/api/promote, /admin/api/policy, DELETE
    const authHeaders = {
      "cf-access-jwt-assertion": validToken,
      "content-type": "application/json",
      "sec-fetch-site": "same-origin",
    };

    const statsRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats?nowMs=${nowMs + 30}`, {
        headers: authHeaders,
      }),
      accessEnv,
      engine,
    );
    expect(statsRes.status).toBe(200);
    const statsJson: unknown = await statsRes.json();
    expect(isPlainRecord(statsJson) && statsJson["totalWaitlisted"]).toBe(2);

    const promoteRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/promote`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ count: 1, nowMs: nowMs + 40 }),
      }),
      accessEnv,
      engine,
    );
    expect(promoteRes.status).toBe(200);
    const promoteJson: unknown = await promoteRes.json();
    expect(isPlainRecord(promoteJson) && promoteJson["promotedCount"]).toBe(1);

    // DELETE /admin/api/leads/:email works with URL-encoded email
    const deleteApiRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/leads/${encodeURIComponent("first@example.com")}`, {
        method: "DELETE",
        headers: authHeaders,
      }),
      accessEnv,
      engine,
    );
    expect(deleteApiRes.status).toBe(200);
    expect(await deleteApiRes.json()).toEqual({ deleted: true, email: "first@example.com" });

    // Streamable HTTP /mcp: initialize, tools/list, and all 6 tools/call
    const mcpCall = async (method: string, params?: Record<string, unknown>, id = 1) => {
      const response = await handleOperatorHttpRequest(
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
    expect(isPlainRecord(listTools["result"])).toBe(true);
    const toolsList =
      isPlainRecord(listTools["result"]) && Array.isArray(listTools["result"]["tools"])
        ? listTools["result"]["tools"]
        : [];
    const toolNames = toolsList
      .map((t) => (isPlainRecord(t) && typeof t["name"] === "string" ? t["name"] : ""))
      .sort((a, b) => a.localeCompare(b));
    expect(toolNames).toEqual([
      "waitlist_admit",
      "waitlist_delete",
      "waitlist_list",
      "waitlist_promote_next",
      "waitlist_set_policy",
      "waitlist_stats",
    ]);

    const callTool = async (name: string, args: Record<string, unknown>) => {
      const res = await mcpCall("tools/call", { name, arguments: args });
      const result = res["result"];
      if (!isPlainRecord(result)) throw new Error("Expected tool call result object");
      expect(result["isError"]).toBe(false);
      return result["structuredContent"];
    };

    const mcpPolicy = await callTool("waitlist_set_policy", {
      signupsEnabled: true,
      totalCap: 50,
      hourlyCap: 10,
    });
    expect(mcpPolicy).toEqual({ signupsEnabled: true, totalCap: 50, hourlyCap: 10 });

    const mcpAdmit = await callTool("waitlist_admit", {
      emails: ["vip-mcp@example.com"],
      nowMs: nowMs + 50,
    });
    expect(isPlainRecord(mcpAdmit) && mcpAdmit["admittedCount"]).toBe(1);

    const mcpPromote = await callTool("waitlist_promote_next", {
      count: 1,
      nowMs: nowMs + 60,
    });
    expect(isPlainRecord(mcpPromote) && mcpPromote["promotedCount"]).toBe(1);

    const mcpList = await callTool("waitlist_list", { status: "admitted", limit: 10 });
    expect(isPlainRecord(mcpList) && mcpList["count"]).toBe(2);

    const mcpDelete = await callTool("waitlist_delete", { email: "vip-mcp@example.com" });
    expect(mcpDelete).toEqual({ deleted: true, email: "vip-mcp@example.com" });

    const mcpStats = await callTool("waitlist_stats", { nowMs: nowMs + 70 });
    expect(isPlainRecord(mcpStats) && mcpStats["totalAdmitted"]).toBe(1);
    expect(isPlainRecord(mcpStats) && mcpStats["totalWaitlisted"]).toBe(0);

    // Empty ?nowMs= query param must be rejected with 400 (not parsed as epoch 0)
    const emptyNowRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats?nowMs=`, { headers: authHeaders }),
      accessEnv,
      engine,
    );
    expect(emptyNowRes.status).toBe(400);
  });

  it("fails closed with 503 access_keys_unavailable on JWKS outage and normalizes Sec-Fetch-Site", async () => {
    const { accessEnv, signToken } = await createTestAccessFixture();
    const validToken = await signToken({ email: OPERATOR_EMAIL });
    const issuer = ["https:", "", TEAM_DOMAIN].join("/");

    const failingVerifier = createAccessVerifier(
      { issuer, audience: ACCESS_AUD },
      remoteAccessKeys(
        { issuer, audience: ACCESS_AUD },
        { fetch: async () => new Response("down", { status: 503 }) },
      ),
      { keysDeadlineMs: 1 },
    );

    const decision = await checkOperatorAccess(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { "cf-access-jwt-assertion": validToken },
      }),
      accessEnv,
      new Date(),
      { verifier: failingVerifier },
    );
    expect(decision).toEqual({ allowed: false, refusal: "access_keys_unavailable" });
    if (!decision.allowed) {
      const response = accessRefusalResponse(decision.refusal);
      expect(response.status).toBe(503);
      expect(response.headers.get("retry-after")).toBe("5");
    }

    expect(
      isCrossSiteWrite(
        new Request(`${LOOPBACK_ORIGIN}/admin/api/promote`, {
          method: "POST",
          headers: { "sec-fetch-site": " Cross-Site " },
        }),
      ),
    ).toBe(true);
    expect(
      isCrossSiteWrite(
        new Request(`${LOOPBACK_ORIGIN}/admin/api/promote`, {
          method: "POST",
          headers: { "sec-fetch-site": "SAME-ORIGIN" },
        }),
      ),
    ).toBe(false);
  });
});

describe("Adversarial regression suite: fault healing, delete+resignup, lowered caps, same-ms FIFO", () => {
  it("heals secondary indexes across mid-write transient failures and retries on all mutations", async () => {
    const rawTable = createMemoryKeystone().open(WAITLIST_TABLE);
    const baseMs = Date.UTC(2026, 7, 1, 10, 0, 0);
    const bucket = hourBucketForMs(baseMs);
    const policy: WaitlistPolicy = { signupsEnabled: true, totalCap: 10, hourlyCap: 10 };

    // Deterministic fault injector: fails once when a matching (op, prefix) is hit.
    let failPredicate: ((op: "put" | "rm", key: TupleKey) => boolean) | null = null;
    const faultTable: KeystoneTableLike = {
      get: (k) => rawTable.get(k),
      count: (p) => rawTable.count(p),
      scan: (p, opts) => rawTable.scan(p, opts),
      async put(key: TupleKey, value: JsonValue) {
        if (failPredicate !== null && failPredicate("put", key)) {
          failPredicate = null;
          throw new Error(`injected put fault on ${JSON.stringify(key)}`);
        }
        return rawTable.put(key, value);
      },
      async rm(key: TupleKey) {
        if (failPredicate !== null && failPredicate("rm", key)) {
          failPredicate = null;
          throw new Error(`injected rm fault on ${JSON.stringify(key)}`);
        }
        return rawTable.rm(key);
      },
    };

    const engine = createWaitlistEngine(faultTable, { envDefaults: policy });
    const clean = createWaitlistEngine(rawTable, { envDefaults: policy });

    const assertAllIndexesExact = async (expectedAdmitted: number, expectedWaitlisted: number, expectedHour: number) => {
      const [rawLeads, rawAdm, rawWait, rawCreated, rawHour, stats] = await Promise.all([
        rawTable.scan(["lead"], { limit: 100 }),
        rawTable.scan(["by_status", "admitted"], { limit: 100 }),
        rawTable.scan(["by_status", "waitlisted"], { limit: 100 }),
        rawTable.scan(["by_created"], { limit: 100 }),
        rawTable.scan(["hour", bucket], { limit: 100 }),
        clean.getStats(baseMs),
      ]);
      expect(rawAdm.entries.length).toBe(expectedAdmitted);
      expect(rawWait.entries.length).toBe(expectedWaitlisted);
      expect(rawLeads.entries.length).toBe(expectedAdmitted + expectedWaitlisted);
      expect(rawCreated.entries.length).toBe(expectedAdmitted + expectedWaitlisted);
      expect(rawHour.entries.length).toBe(expectedHour);
      expect(stats.totalAdmitted).toBe(expectedAdmitted);
      expect(stats.totalWaitlisted).toBe(expectedWaitlisted);
      expect(stats.currentHourAdmitted).toBe(expectedHour);
    };

    // 1. evaluateSignup (new admitted): fail mid-write on by_status/admitted, retry at later ms
    failPredicate = (op, key) => op === "put" && key[0] === "by_status" && key[1] === "admitted";
    await expect(
      engine.evaluateSignup({ email: "a@example.com", nowMs: baseMs + 10 }),
    ).rejects.toThrow(/injected put fault/);
    const retryA = await engine.evaluateSignup({ email: "a@example.com", nowMs: baseMs + 25 });
    expect(retryA.admitted).toBe(true);
    expect(retryA.lead.createdAt).toBe(baseMs + 10);
    await assertAllIndexesExact(1, 0, 1);

    // 2. evaluateSignup (new waitlisted): fail mid-write on by_status/waitlisted, retry must STILL emit sendWaitlistEmail: true ONCE
    await clean.setPolicy({ signupsEnabled: false });
    failPredicate = (op, key) => op === "put" && key[0] === "by_status" && key[1] === "waitlisted";
    await expect(
      engine.evaluateSignup({ email: "b@example.com", nowMs: baseMs + 30 }),
    ).rejects.toThrow(/injected put fault/);
    const retryB = await engine.evaluateSignup({ email: "b@example.com", nowMs: baseMs + 40 });
    expect(retryB.waitlisted).toBe(true);
    expect(retryB.sendWaitlistEmail).toBe(true);
    expect(retryB.lead.createdAt).toBe(baseMs + 30);
    // Second call after returning sendWaitlistEmail: true must return false
    const secondB = await engine.evaluateSignup({ email: "b@example.com", nowMs: baseMs + 45 });
    expect(secondB.waitlisted).toBe(true);
    expect(secondB.sendWaitlistEmail).toBe(false);
    await assertAllIndexesExact(1, 1, 1);

    // Add c@example.com to waitlist so we can verify promoteNext({ count: 1 }) never double-promotes
    await clean.evaluateSignup({ email: "c@example.com", nowMs: baseMs + 50 });
    await assertAllIndexesExact(1, 2, 1);

    // 3. promoteNext({ count: 1, respectCaps: true }): fail on rm(by_status/waitlisted) after primary + admitted indexes succeeded
    await clean.setPolicy({ signupsEnabled: true, totalCap: 2, hourlyCap: 2 });
    failPredicate = (op, key) => op === "rm" && key[0] === "by_status" && key[1] === "waitlisted";
    await expect(
      engine.promoteNext({ count: 1, respectCaps: true, nowMs: baseMs + 60 }),
    ).rejects.toThrow(/injected rm fault/);
    const retryPromote = await engine.promoteNext({
      count: 1,
      respectCaps: true,
      nowMs: baseMs + 70,
    });
    expect(retryPromote.promoted.map((l) => l.email)).toEqual(["b@example.com"]);
    expect(retryPromote.promotedCount).toBe(1);
    expect(retryPromote.totalAdmitted).toBe(2);
    expect(retryPromote.remainingWaitlisted).toBe(1);
    await assertAllIndexesExact(2, 1, 2);

    // 4. admitEmails: fail on put(hour) for c@example.com, retry heals all indexes
    failPredicate = (op, key) => op === "put" && key[0] === "hour";
    await expect(engine.admitEmails(["c@example.com"], baseMs + 80)).rejects.toThrow(
      /injected put fault/,
    );
    await engine.admitEmails(["c@example.com"], baseMs + 90);
    await assertAllIndexesExact(3, 0, 3);

    // 5. deleteLead: fail on rm(hour), then fail on rm(lead), retry leaves ZERO orphans
    failPredicate = (op, key) => op === "rm" && key[0] === "hour";
    await expect(engine.deleteLead("c@example.com")).rejects.toThrow(/injected rm fault/);
    failPredicate = (op, key) => op === "rm" && key[0] === "lead";
    await expect(engine.deleteLead("c@example.com")).rejects.toThrow(/injected rm fault/);
    const deletedC = await engine.deleteLead("c@example.com");
    expect(deletedC).toEqual({ deleted: true, email: "c@example.com" });
    await assertAllIndexesExact(2, 0, 2);
  });

  it("handles GDPR delete + re-signup cleanly in both the same hour and a later hour", async () => {
    const waitlist = getWaitlistRpc();
    const hour1 = Date.UTC(2026, 7, 2, 10, 0, 0);
    const hour2 = hour1 + 3_600_000;
    await waitlist.setPolicy({ signupsEnabled: true, totalCap: 10, hourlyCap: 10 });

    // Admit Carol in hour 1, delete in same hour 1, verify hour 1 count returns to 0
    await waitlist.evaluateSignup({ email: "carol@example.com", nowMs: hour1 + 10 });
    expect((await waitlist.getStats(hour1 + 20)).currentHourAdmitted).toBe(1);
    await waitlist.deleteLead("carol@example.com");
    const statsAfterSameHourDelete = await waitlist.getStats(hour1 + 30);
    expect(statsAfterSameHourDelete.totalAdmitted).toBe(0);
    expect(statsAfterSameHourDelete.currentHourAdmitted).toBe(0);

    // Carol re-signs up in hour 1 -> fresh admission
    const carolRe = await waitlist.evaluateSignup({ email: "carol@example.com", nowMs: hour1 + 40 });
    expect(carolRe.admitted).toBe(true);
    if (carolRe.admitted) {
      expect(carolRe.alreadyAdmitted).toBe(false);
    }
    expect(carolRe.lead.attempts).toBe(1);

    // Advance to hour 2, admit Eve in hour 2, then delete Carol (admitted in hour 1)
    await waitlist.evaluateSignup({ email: "eve@example.com", nowMs: hour2 + 10 });
    await waitlist.deleteLead("carol@example.com");

    // Hour 2 count must still be 1 (Eve), while old hour 1 bucket must be 0 (Carol erased!)
    const statsHour2 = await waitlist.getStats(hour2 + 20);
    expect(statsHour2.totalAdmitted).toBe(1);
    expect(statsHour2.currentHourAdmitted).toBe(1);
    const statsOldHour1 = await waitlist.getStats(hour1 + 50);
    expect(statsOldHour1.currentHourAdmitted).toBe(0);

    // Carol re-signs up while signups are closed -> waitlisted fresh with sendWaitlistEmail: true
    await waitlist.setPolicy({ signupsEnabled: false });
    const carolClosed = await waitlist.evaluateSignup({
      email: "carol@example.com",
      nowMs: hour2 + 30,
    });
    expect(carolClosed.waitlisted).toBe(true);
    expect(carolClosed.sendWaitlistEmail).toBe(true);
    expect(carolClosed.lead.attempts).toBe(1);
  });

  it("preserves admitted monotonicity and blocks new/capped promotions when caps are lowered below admitted counts", async () => {
    const waitlist = getWaitlistRpc();
    const nowMs = Date.UTC(2026, 7, 3, 12, 0, 0);
    await waitlist.setPolicy({ signupsEnabled: true, totalCap: 5, hourlyCap: 5 });

    await waitlist.evaluateSignup({ email: "alice@example.com", nowMs: nowMs + 10 });
    await waitlist.evaluateSignup({ email: "bob@example.com", nowMs: nowMs + 20 });

    // Lower totalCap to 1 (below existing totalAdmitted = 2) and hourlyCap to 0
    await waitlist.setPolicy({ signupsEnabled: true, totalCap: 1, hourlyCap: 0 });

    // Already-admitted Alice stays admitted (monotonicity)
    const aliceRetry = await waitlist.evaluateSignup({
      email: "alice@example.com",
      nowMs: nowMs + 30,
    });
    expect(aliceRetry.admitted).toBe(true);
    if (aliceRetry.admitted) {
      expect(aliceRetry.alreadyAdmitted).toBe(true);
    }

    // New lead Carol is blocked by lowered totalCap
    const carol = await waitlist.evaluateSignup({
      email: "carol@example.com",
      nowMs: nowMs + 40,
    });
    expect(carol.waitlisted).toBe(true);
    if (carol.waitlisted) {
      expect(carol.reason).toBe("total_cap");
    }

    // promoteNext({ respectCaps: true }) respects lowered totalCap -> promotes 0
    const promoteLowTotal = await waitlist.promoteNext({
      count: 2,
      respectCaps: true,
      nowMs: nowMs + 50,
    });
    expect(promoteLowTotal.promotedCount).toBe(0);

    // Raise totalCap above totalAdmitted, keep hourlyCap at 0 -> blocked by hourlyCap
    await waitlist.setPolicy({ totalCap: 10, hourlyCap: 0 });
    const dave = await waitlist.evaluateSignup({
      email: "dave@example.com",
      nowMs: nowMs + 60,
    });
    expect(dave.waitlisted).toBe(true);
    if (dave.waitlisted) {
      expect(dave.reason).toBe("hourly_cap");
    }

    const promoteZeroHourly = await waitlist.promoteNext({
      count: 2,
      respectCaps: true,
      nowMs: nowMs + 70,
    });
    expect(promoteZeroHourly.promotedCount).toBe(0);
  });

  it("maintains deterministic FIFO tie-breaking between listLeads and promoteNext on identical millisecond timestamps", async () => {
    const waitlist = getWaitlistRpc();
    const sameMs = Date.UTC(2026, 7, 4, 15, 30, 0);
    await waitlist.setPolicy({ signupsEnabled: false, totalCap: 10, hourlyCap: 10 });

    // Sign up 3 leads at the EXACT SAME millisecond in reverse alphabetical order
    await waitlist.evaluateSignup({ email: "zoe@example.com", nowMs: sameMs });
    await waitlist.evaluateSignup({ email: "mid@example.com", nowMs: sameMs });
    await waitlist.evaluateSignup({ email: "amy@example.com", nowMs: sameMs });

    const listed = await waitlist.listLeads({ status: "waitlisted" });
    const expectedOrder = ["amy@example.com", "mid@example.com", "zoe@example.com"];
    expect(listed.map((l) => l.email)).toEqual(expectedOrder);

    const p1 = await waitlist.promoteNext({ count: 1, nowMs: sameMs + 1 });
    const p2 = await waitlist.promoteNext({ count: 1, nowMs: sameMs + 2 });
    const p3 = await waitlist.promoteNext({ count: 1, nowMs: sameMs + 3 });
    expect([
      p1.promoted[0]?.email,
      p2.promoted[0]?.email,
      p3.promoted[0]?.email,
    ]).toEqual(expectedOrder);
  });

  it("rejects out-of-range timestamps that would corrupt ISO hour buckets", () => {
    expect(() => parseTimestampMs(-1)).toThrow(RangeError);
    expect(() => parseTimestampMs(Number.NaN)).toThrow(RangeError);
    expect(() => parseTimestampMs(Date.UTC(10000, 0, 1))).toThrow(RangeError);
    expect(hourBucketForMs(parseTimestampMs(Date.UTC(9999, 11, 31, 23, 59, 59)))).toBe(
      "9999-12-31T23",
    );
  });
});
