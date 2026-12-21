import { env, SELF } from "cloudflare:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { beforeEach, describe, expect, it } from "vitest";
import type { AccessEnv } from "../src/access.js";
import { handleOperatorHttpRequest } from "../src/http.js";
import { resolvePolicyWithFlags } from "../src/policy.js";
import {
  isPlainRecord,
  type FlagshipEvaluator,
  type WaitlistPolicy,
  type WaitlistServiceApi,
} from "../src/types.js";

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
  });
});
