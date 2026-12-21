import { env, SELF } from "cloudflare:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { beforeEach, describe, expect, it } from "vitest";
import type { AccessEnv } from "../src/access.js";
import { handleAdminHttpRequest } from "../src/http.js";
import { runReadOnlySql, validateReadOnlySql } from "../src/sql.js";
import {
  isPlainRecord,
  type AdminConsoleServiceApi,
  type AnalyticsSqlBindingLike,
  type WaitlistLeadLike,
  type WaitlistPolicyLike,
  type WaitlistRpcBinding,
} from "../src/types.js";

const TEAM_DOMAIN = "acme.cloudflareaccess.com";
const ACCESS_AUD = "a".repeat(64);
const WRONG_AUD = "b".repeat(64);
const OPERATOR_EMAIL = "ops@example.com";
const INTRUDER_EMAIL = "intruder@example.com";
const SPOOFED_EMAIL_HEADER = ["Cf", "Access", "Authenticated", "User", "Email"].join("-");
const LOOPBACK_ORIGIN = ["http:", "", "127.0.0.1"].join("/");
const EXTERNAL_ORIGIN = ["https:", "", "evil.example"].join("/");
const SELF_ORIGIN = ["https:", "", "admin.example"].join("/");

async function createTestAccessFixture() {
  const keyPair = await generateKeyPair("RS256");
  const publicJwk = await exportJWK(keyPair.publicKey);
  publicJwk.kid = "admin-console-test-kid";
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
      .setProtectedHeader({ alg: "RS256", kid: "admin-console-test-kid" })
      .setIssuer(opts.iss ?? issuer)
      .setAudience(opts.aud ?? ACCESS_AUD)
      .setIssuedAt(nowSec - 30)
      .setExpirationTime(nowSec + (opts.expOffsetSec ?? 3600))
      .sign(keyPair.privateKey);
  };

  const accessEnv: AccessEnv = {
    ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    ACCESS_AUD,
    ADMIN_ALLOWED_EMAILS: OPERATOR_EMAIL,
    ACCESS_TEST_JWKS: jwksJson,
  };

  return { accessEnv, signToken };
}

function getAdminRpc(): AdminConsoleServiceApi {
  const binding = env.ADMIN;
  if (binding === undefined) {
    throw new Error("ADMIN service binding must be configured in test mode");
  }
  return {
    recordAuditEvent: async (input) => await binding.recordAuditEvent(input),
    listAuditEvents: async (input) => await binding.listAuditEvents(input),
    saveQuery: async (input) => await binding.saveQuery(input),
    listSavedQueries: async (input) => await binding.listSavedQueries(input),
    deleteSavedQuery: async (input) => await binding.deleteSavedQuery(input),
    registerUnit: async (input) => await binding.registerUnit(input),
    listUnits: async (input) => await binding.listUnits(input),
    unregisterUnit: async (input) => await binding.unregisterUnit(input),
    getOverview: async (nowMs) => await binding.getOverview(nowMs),
  };
}

function createInMemoryWaitlistStub(): WaitlistRpcBinding {
  const baseMs = Date.UTC(2026, 6, 12, 12, 0, 0);
  let policy: WaitlistPolicyLike = { signupsEnabled: true, totalCap: 100, hourlyCap: 25 };
  const leads = new Map<string, WaitlistLeadLike>([
    [
      "alice@example.com",
      {
        email: "alice@example.com",
        status: "waitlisted",
        source: "web",
        metadata: null,
        createdAt: baseMs + 100,
        updatedAt: baseMs + 100,
        admittedAt: null,
        waitlistEmailSentAt: baseMs + 100,
        attempts: 1,
      },
    ],
    [
      "bob@example.com",
      {
        email: "bob@example.com",
        status: "waitlisted",
        source: "cli",
        metadata: null,
        createdAt: baseMs + 200,
        updatedAt: baseMs + 200,
        admittedAt: null,
        waitlistEmailSentAt: baseMs + 200,
        attempts: 1,
      },
    ],
  ]);

  return {
    async getStats(nowMs = baseMs + 500) {
      const all = [...leads.values()];
      return {
        totalAdmitted: all.filter((l) => l.status === "admitted").length,
        totalWaitlisted: all.filter((l) => l.status === "waitlisted").length,
        currentHourAdmitted: all.filter((l) => l.status === "admitted").length,
        currentHourBucket: new Date(nowMs).toISOString().slice(0, 13),
        policy,
      };
    },
    async listLeads(input) {
      let arr = [...leads.values()];
      if (input?.status !== undefined) {
        arr = arr.filter((l) => l.status === input.status);
      }
      arr.sort((a, b) =>
        input?.order === "desc" ? b.createdAt - a.createdAt : a.createdAt - b.createdAt,
      );
      return arr.slice(0, input?.limit ?? 100);
    },
    async promoteNext(input) {
      const waitlisted = [...leads.values()]
        .filter((l) => l.status === "waitlisted")
        .sort((a, b) => a.createdAt - b.createdAt);
      const promoted: WaitlistLeadLike[] = [];
      const nowMs = input.nowMs ?? baseMs + 600;
      for (const lead of waitlisted.slice(0, input.count)) {
        const next: WaitlistLeadLike = {
          ...lead,
          status: "admitted",
          admittedAt: nowMs,
          updatedAt: nowMs,
        };
        leads.set(lead.email, next);
        promoted.push(next);
      }
      const all = [...leads.values()];
      return {
        promoted,
        promotedCount: promoted.length,
        remainingWaitlisted: all.filter((l) => l.status === "waitlisted").length,
        totalAdmitted: all.filter((l) => l.status === "admitted").length,
      };
    },
    async admitEmails(emails, nowMs = baseMs + 700) {
      const admittedEmails: string[] = [];
      const alreadyAdmitted: string[] = [];
      const invalidEmails: string[] = [];
      for (const raw of emails) {
        const email = raw.trim().toLowerCase();
        if (!email.includes("@")) {
          invalidEmails.push(raw);
          continue;
        }
        const existing = leads.get(email);
        if (existing?.status === "admitted") {
          alreadyAdmitted.push(email);
          continue;
        }
        leads.set(email, {
          email,
          status: "admitted",
          source: existing?.source ?? "admin",
          metadata: existing?.metadata ?? null,
          createdAt: existing?.createdAt ?? nowMs,
          updatedAt: nowMs,
          admittedAt: nowMs,
          waitlistEmailSentAt: existing?.waitlistEmailSentAt ?? null,
          attempts: existing?.attempts ?? 0,
        });
        admittedEmails.push(email);
      }
      return {
        admittedCount: admittedEmails.length,
        admittedEmails,
        alreadyAdmitted,
        invalidEmails,
      };
    },
    async deleteLead(email) {
      const normalized = email.trim().toLowerCase();
      const deleted = leads.delete(normalized);
      return { deleted, email: normalized };
    },
    async getPolicy() {
      return policy;
    },
    async setPolicy(patch) {
      policy = {
        signupsEnabled: patch.signupsEnabled ?? policy.signupsEnabled,
        totalCap: patch.totalCap ?? policy.totalCap,
        hourlyCap: patch.hourlyCap ?? policy.hourlyCap,
      };
      return policy;
    },
  };
}

function createMockAnalyticsSql(): {
  readonly binding: AnalyticsSqlBindingLike;
  readonly executedSql: string[];
} {
  const executedSql: string[] = [];
  const binding: AnalyticsSqlBindingLike = {
    async query({ query }) {
      executedSql.push(query);
      return {
        data: [
          { event: "signup", total: 42 },
          { event: "tool_call", total: 128 },
        ],
        statistics: { elapsed_ms: 14 },
      };
    },
  };
  return { binding, executedSql };
}

beforeEach(async () => {
  const admin = getAdminRpc();
  const [queries, units] = await Promise.all([
    admin.listSavedQueries({ limit: 200 }),
    admin.listUnits({ limit: 100 }),
  ]);
  await Promise.all([
    ...queries.map((q) => admin.deleteSavedQuery({ id: q.id, actorEmail: "cleanup@admin.local" })),
    ...units.map((u) => admin.unregisterUnit({ slug: u.slug, actorEmail: "cleanup@admin.local" })),
  ]);
});

describe("AdminConsole Workers RPC + embedded KeystoneDB DOs", () => {
  it("persists append-only audit log, saved read-only SQL queries, unit registry, and overview metrics", async () => {
    const admin = getAdminRpc();
    const baseMs = Date.UTC(2026, 6, 15, 9, 0, 0);
    const beforeOverview = await admin.getOverview(baseMs);
    const startAuditCount = beforeOverview.auditCount;

    // 1. Record explicit audit event & enforce append-only immutability
    const audit1 = await admin.recordAuditEvent({
      id: `manual-${baseMs}`,
      actorEmail: "  Ops@Example.COM ",
      action: "deploy.verify",
      target: "admin-console",
      result: "ok",
      detail: { version: "0.1.0" },
      nowMs: baseMs + 10,
    });
    expect(audit1.actorEmail).toBe("ops@example.com");
    expect(audit1.action).toBe("deploy.verify");

    // Duplicate (createdAt, id) must fail closed (append-only)
    await expect(
      admin.recordAuditEvent({
        id: audit1.id,
        actorEmail: "attacker@example.com",
        action: "overwrite",
        target: "audit",
        result: "ok",
        nowMs: audit1.createdAt,
      }),
    ).rejects.toThrow(/append-only/i);

    // 2. Save validated read-only query (automatically appends LIMIT and records audit event)
    const saved = await admin.saveQuery({
      id: "events-24h",
      name: "Events 24h",
      sql: "SELECT blob1 AS event, SUM(double1) AS total FROM events GROUP BY blob1",
      actorEmail: OPERATOR_EMAIL,
      nowMs: baseMs + 20,
    });
    expect(saved.id).toBe("events-24h");
    expect(saved.sql).toContain("LIMIT 200");

    // Reject write / DDL SQL when saving
    await expect(
      admin.saveQuery({
        name: "Evil Drop",
        sql: "DROP TABLE events",
        actorEmail: OPERATOR_EMAIL,
        nowMs: baseMs + 25,
      }),
    ).rejects.toThrow(/read-only SELECT/i);

    // 3. Register and list a connected unit
    const unit = await admin.registerUnit({
      slug: "waitlist",
      name: "Waitlist",
      category: "growth",
      bindingName: "WAITLIST",
      summary: "Sharded signup waitlist",
      actorEmail: OPERATOR_EMAIL,
      nowMs: baseMs + 30,
    });
    expect(unit.slug).toBe("waitlist");
    expect(unit.bindingName).toBe("WAITLIST");

    const overview = await admin.getOverview(baseMs + 40);
    expect(overview.auditCount).toBe(startAuditCount + 3);
    expect(overview.savedQueryCount).toBe(1);
    expect(overview.registeredUnitCount).toBe(1);
    expect(overview.keystone).toBeDefined();
    expect(overview.keystone?.shardCount).toBeGreaterThanOrEqual(1);

    // 4. Delete saved query records an audit event; deleting missing query is a no-op
    const delFound = await admin.deleteSavedQuery({
      id: "events-24h",
      actorEmail: OPERATOR_EMAIL,
      nowMs: baseMs + 50,
    });
    expect(delFound).toEqual({ deleted: true, id: "events-24h" });

    const delMissing = await admin.deleteSavedQuery({
      id: "does-not-exist",
      actorEmail: OPERATOR_EMAIL,
      nowMs: baseMs + 60,
    });
    expect(delMissing).toEqual({ deleted: false, id: "does-not-exist" });

    const afterOverview = await admin.getOverview(baseMs + 70);
    expect(afterOverview.auditCount).toBe(startAuditCount + 4);
    expect(afterOverview.savedQueryCount).toBe(0);
  });

  it("enforces strict read-only SQL guard across all write/DDL/comment/multi-statement payloads", async () => {
    const blocked = [
      "",
      "INSERT INTO events VALUES (1)",
      "UPDATE events SET blob1 = 'x'",
      "DELETE FROM events",
      "DROP TABLE events",
      "ALTER TABLE events ADD COLUMN x INT",
      "ATTACH DATABASE ':memory:' AS aux",
      "PRAGMA table_info(events)",
      "SELECT 1 FROM events; DROP TABLE events",
      "SELECT 1 FROM events -- comment",
      "SELECT /* comment */ 1 FROM events",
      "SELECT * FROM events WHERE accountTag = 'abc'",
      "SELECT * FROM events LIMIT 99999",
      "SELECT * FROM (SELECT * FROM events LIMIT 10) LIMIT 50000",
    ];
    for (const sql of blocked) {
      expect(validateReadOnlySql(sql).ok).toBe(false);
    }

    const { binding, executedSql } = createMockAnalyticsSql();
    const res = await runReadOnlySql(
      binding,
      "SELECT blob1 AS event, SUM(double1) AS total FROM events GROUP BY blob1;",
    );
    expect(res.rowCount).toBe(2);
    expect(res.columns).toEqual(["event", "total"]);
    expect(executedSql).toHaveLength(1);
    expect(executedSql[0]).toContain("LIMIT 200");

    // Forbidden SQL never reaches binding.query
    await expect(runReadOnlySql(binding, "PRAGMA user_version")).rejects.toThrow(RangeError);
    expect(executedSql).toHaveLength(1);
  });
});

describe("Fail-closed HTTP surface (/ , /admin/api/* , /mcp)", () => {
  it("returns 404 on every HTTP route when Access config is absent (never boots open)", async () => {
    const resHome = await SELF.fetch(`${SELF_ORIGIN}/`);
    expect(resHome.status).toBe(404);

    const resApi = await SELF.fetch(`${SELF_ORIGIN}/admin/api/overview`);
    expect(resApi.status).toBe(404);

    const resMcp = await SELF.fetch(`${SELF_ORIGIN}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(resMcp.status).toBe(404);
  });

  it("enforces Access JWT, allowlist, CSRF, SSR dashboard, SQL explorer, Waitlist bridge, and unified /mcp", async () => {
    const { accessEnv, signToken } = await createTestAccessFixture();
    const admin = getAdminRpc();
    const waitlist = createInMemoryWaitlistStub();
    const { binding: analyticsSql } = createMockAnalyticsSql();
    const nowMs = Date.UTC(2026, 6, 16, 14, 0, 0);

    // Malformed Access config fails closed with 503
    const malformed = await handleAdminHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/overview`),
      { ACCESS_TEAM_DOMAIN: "bad-domain", ACCESS_AUD: "bad-aud" },
      admin,
    );
    expect(malformed.status).toBe(503);

    // Missing JWT fails closed with 401 EVEN when spoofed email header is provided
    const spoofed = await handleAdminHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/overview`, {
        headers: { [SPOOFED_EMAIL_HEADER]: OPERATOR_EMAIL },
      }),
      accessEnv,
      admin,
    );
    expect(spoofed.status).toBe(401);

    // Expired & wrong-AUD JWT fail closed with 401
    const expiredToken = await signToken({ email: OPERATOR_EMAIL, expOffsetSec: -120 });
    expect(
      (
        await handleAdminHttpRequest(
          new Request(`${LOOPBACK_ORIGIN}/admin/api/overview`, {
            headers: { "cf-access-jwt-assertion": expiredToken },
          }),
          accessEnv,
          admin,
        )
      ).status,
    ).toBe(401);

    const wrongAudToken = await signToken({ email: OPERATOR_EMAIL, aud: WRONG_AUD });
    expect(
      (
        await handleAdminHttpRequest(
          new Request(`${LOOPBACK_ORIGIN}/admin/api/overview`, {
            headers: { "cf-access-jwt-assertion": wrongAudToken },
          }),
          accessEnv,
          admin,
        )
      ).status,
    ).toBe(401);

    // Non-allowlisted verified JWT fails closed with 403
    const intruderToken = await signToken({ email: INTRUDER_EMAIL });
    expect(
      (
        await handleAdminHttpRequest(
          new Request(`${LOOPBACK_ORIGIN}/admin/api/overview`, {
            headers: { "cf-access-jwt-assertion": intruderToken },
          }),
          accessEnv,
          admin,
        )
      ).status,
    ).toBe(403);

    // Cross-site write with valid JWT fails closed with 403
    const validToken = await signToken({ email: OPERATOR_EMAIL });
    const crossSite = await handleAdminHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/queries`, {
        method: "POST",
        headers: {
          "cf-access-jwt-assertion": validToken,
          "content-type": "application/json",
          "sec-fetch-site": "cross-site",
          origin: EXTERNAL_ORIGIN,
        },
        body: JSON.stringify({ name: "CSRF", sql: "SELECT 1" }),
      }),
      accessEnv,
      admin,
    );
    expect(crossSite.status).toBe(403);

    const authHeaders = {
      "cf-access-jwt-assertion": validToken,
      "content-type": "application/json",
      "sec-fetch-site": "same-origin",
    };

    // SSR HTML dashboard at / renders cleanly with zero CDN scripts and strict security headers
    const htmlRes = await handleAdminHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/`, { headers: authHeaders }),
      accessEnv,
      admin,
      { waitlist, analyticsSql },
    );
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get("content-type")).toContain("text/html");
    expect(htmlRes.headers.get("x-frame-options")).toBe("DENY");
    expect(htmlRes.headers.get("content-security-policy")).toContain("script-src 'self'");
    const html = await htmlRes.text();
    expect(html).toContain("Operations Overview");
    expect(html).toContain("Waitlist Control");
    expect(html).toContain("Read-Only SQL Explorer");
    expect(html).toContain("Append-Only Audit Log");
    expect(html).toContain("MCP Connection Info");
    expect(html).toContain(OPERATOR_EMAIL);

    // /console.css and /console.js are served behind Access gate
    const cssRes = await handleAdminHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/console.css`, { headers: authHeaders }),
      accessEnv,
      admin,
    );
    expect(cssRes.status).toBe(200);
    expect(await cssRes.text()).toContain("prefers-color-scheme: dark");

    const jsRes = await handleAdminHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/console.js`, { headers: authHeaders }),
      accessEnv,
      admin,
    );
    expect(jsRes.status).toBe(200);

    // JSON API: save query, run read-only SQL, reject write SQL, waitlist promote & audit log
    const saveRes = await handleAdminHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/queries`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          id: "api-q1",
          name: "API Query",
          sql: "SELECT event, total FROM events LIMIT 10",
          nowMs: nowMs + 10,
        }),
      }),
      accessEnv,
      admin,
      { waitlist, analyticsSql },
    );
    expect(saveRes.status).toBe(201);

    const runSqlOk = await handleAdminHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/sql`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ sql: "SELECT event, total FROM events LIMIT 5" }),
      }),
      accessEnv,
      admin,
      { waitlist, analyticsSql },
    );
    expect(runSqlOk.status).toBe(200);
    const runSqlBody: unknown = await runSqlOk.json();
    expect(isPlainRecord(runSqlBody) && runSqlBody["rowCount"]).toBe(2);

    const runSqlBad = await handleAdminHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/sql`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ sql: "DELETE FROM events" }),
      }),
      accessEnv,
      admin,
      { waitlist, analyticsSql },
    );
    expect(runSqlBad.status).toBe(400);

    const promoteRes = await handleAdminHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/waitlist/promote`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ count: 1, nowMs: nowMs + 20 }),
      }),
      accessEnv,
      admin,
      { waitlist, analyticsSql },
    );
    expect(promoteRes.status).toBe(200);
    const promoteJson: unknown = await promoteRes.json();
    expect(isPlainRecord(promoteJson) && promoteJson["promotedCount"]).toBe(1);

    // /mcp without WAITLIST exposes only core admin_* tools
    const mcpNoWaitlist = await handleAdminHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/mcp`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      accessEnv,
      admin,
      { analyticsSql },
    );
    expect(mcpNoWaitlist.status).toBe(200);
    const noWlBody: unknown = await mcpNoWaitlist.json();
    const noWlTools =
      isPlainRecord(noWlBody) &&
      isPlainRecord(noWlBody["result"]) &&
      Array.isArray(noWlBody["result"]["tools"])
        ? noWlBody["result"]["tools"]
            .map((t) => (isPlainRecord(t) && typeof t["name"] === "string" ? t["name"] : ""))
            .sort((a, b) => a.localeCompare(b))
        : [];
    expect(noWlTools).toEqual([
      "admin_audit_log",
      "admin_delete_saved_query",
      "admin_list_saved_queries",
      "admin_overview",
      "admin_run_readonly_sql",
      "admin_save_query",
    ]);

    // /mcp WITH WAITLIST auto-exposes waitlist_* tools AND audits every mutation
    const mcpCall = async (method: string, params?: Record<string, unknown>, id = 1) => {
      const response = await handleAdminHttpRequest(
        new Request(`${LOOPBACK_ORIGIN}/mcp`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
        }),
        accessEnv,
        admin,
        { waitlist, analyticsSql },
      );
      expect(response.status).toBe(200);
      const body: unknown = await response.json();
      if (!isPlainRecord(body)) throw new Error("Expected JSON-RPC object");
      return body;
    };

    const withWlList = await mcpCall("tools/list", {});
    const withWlTools =
      isPlainRecord(withWlList["result"]) && Array.isArray(withWlList["result"]["tools"])
        ? withWlList["result"]["tools"]
            .map((t) => (isPlainRecord(t) && typeof t["name"] === "string" ? t["name"] : ""))
            .sort((a, b) => a.localeCompare(b))
        : [];
    expect(withWlTools).toEqual([
      "admin_audit_log",
      "admin_delete_saved_query",
      "admin_list_saved_queries",
      "admin_overview",
      "admin_run_readonly_sql",
      "admin_save_query",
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
      if (!isPlainRecord(result)) throw new Error("Expected tool call result");
      return result;
    };

    const mcpSave = await callTool("admin_save_query", {
      id: "mcp-q1",
      name: "MCP Saved Query",
      sql: "SELECT event FROM events LIMIT 15",
      nowMs: nowMs + 30,
    });
    expect(mcpSave["isError"]).toBe(false);

    const mcpRunSql = await callTool("admin_run_readonly_sql", {
      sql: "SELECT event, total FROM events LIMIT 5",
    });
    expect(mcpRunSql["isError"]).toBe(false);

    const mcpBadSql = await callTool("admin_run_readonly_sql", {
      sql: "DROP TABLE events",
    });
    expect(mcpBadSql["isError"]).toBe(true);

    const mcpAdmit = await callTool("waitlist_admit", {
      emails: ["vip@example.com"],
      nowMs: nowMs + 40,
    });
    expect(mcpAdmit["isError"]).toBe(false);

    const mcpPolicy = await callTool("waitlist_set_policy", {
      totalCap: 500,
      nowMs: nowMs + 50,
    });
    expect(mcpPolicy["isError"]).toBe(false);

    const mcpAudit = await callTool("admin_audit_log", { limit: 20, order: "desc" });
    expect(mcpAudit["isError"]).toBe(false);
    const structured = mcpAudit["structuredContent"];
    const events =
      isPlainRecord(structured) && Array.isArray(structured["events"]) ? structured["events"] : [];
    const actions = events.map((e) => (isPlainRecord(e) ? e["action"] : ""));
    expect(actions).toContain("query.save");
    expect(actions).toContain("waitlist.promote");
    expect(actions).toContain("waitlist.admit");
    expect(actions).toContain("waitlist.set_policy");
  });
});
