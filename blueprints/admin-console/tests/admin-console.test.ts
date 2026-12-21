import { env, SELF } from "cloudflare:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createMemoryKeystone } from "keystonedb/client";
import { beforeEach, describe, expect, it } from "vitest";
import type { AccessEnv } from "../src/access.js";
import { ADMIN_TABLE, createAdminConsoleEngine } from "../src/console.js";
import { handleAdminHttpRequest } from "../src/http.js";
import { listExposedMcpTools } from "../src/mcp.js";
import { runReadOnlySql, validateReadOnlySql } from "../src/sql.js";
import {
  isPlainRecord,
  type AdminConsoleServiceApi,
  type AnalyticsSqlBindingLike,
  type JsonValue,
  type KeystoneTableLike,
  type TupleKey,
  type WaitlistLeadLike,
  type WaitlistPolicyLike,
  type WaitlistRpcBinding,
} from "../src/types.js";
import { escapeHtml, renderAdminDashboardHtml } from "../src/view.js";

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
    readonly expOffsetSec?: number | null;
    readonly nbfOffsetSec?: number;
  }): Promise<string> => {
    const nowSec = Math.floor(Date.now() / 1000);
    const payload: Record<string, unknown> = {};
    if (opts.email !== undefined) {
      payload["email"] = opts.email;
    }
    let builder = new SignJWT(payload)
      .setProtectedHeader({ alg: "RS256", kid: "admin-console-test-kid" })
      .setIssuer(opts.iss ?? issuer)
      .setAudience(opts.aud ?? ACCESS_AUD)
      .setIssuedAt(nowSec - 30);
    if (opts.expOffsetSec !== null) {
      builder = builder.setExpirationTime(nowSec + (opts.expOffsetSec ?? 3600));
    }
    if (opts.nbfOffsetSec !== undefined) {
      builder = builder.setNotBefore(nowSec + opts.nbfOffsetSec);
    }
    return builder.sign(keyPair.privateKey);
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

describe("Adversarial security & fault-recovery regressions", () => {
  it("blocks CTEs, UNION, stacked queries, unicode/null bypasses, two-arg/hex/scientific LIMIT, unbounded OFFSET, FORMAT, EXPLAIN, VACUUM, and backslash breakouts while allowing benign string literals", () => {
    const blockedPayloads = [
      // CTEs & set operations
      "WITH x AS (DELETE FROM events) SELECT * FROM x",
      "WITH x AS (SELECT 1) SELECT * FROM x",
      "SELECT * FROM (WITH x AS (SELECT 1) SELECT * FROM x) LIMIT 10",
      "SELECT blob1 FROM events UNION SELECT secret FROM other_table LIMIT 10",
      "SELECT blob1 FROM events UNION ALL SELECT blob1 FROM events LIMIT 10",
      "SELECT blob1 FROM events INTERSECT SELECT blob1 FROM events LIMIT 10",
      "SELECT blob1 FROM events EXCEPT SELECT blob1 FROM events LIMIT 10",
      // Stacked queries & double semicolons
      "SELECT 1 FROM events; SELECT 2 FROM events",
      "SELECT 1 FROM events;;",
      // Null bytes, control chars, & unicode whitespace / zero-width chars
      "SELECT 1\u0000 FROM events",
      "SELECT\u00a01 FROM events",
      "SELECT\u200b1 FROM events",
      "SELECT 1 FROM events\u3000LIMIT 10",
      "SELECT 1\x07 FROM events",
      // Two-arg MySQL/ClickHouse LIMIT & unbounded OFFSET
      "SELECT * FROM events LIMIT 10, 50000",
      "SELECT * FROM (SELECT * FROM events LIMIT 10, 50000) LIMIT 10",
      "SELECT * FROM events LIMIT 1000 OFFSET 999999999",
      "SELECT * FROM events LIMIT 1000 OFFSET 10001",
      "SELECT * FROM events OFFSET 500",
      // Non-decimal / hex / scientific / expression / zero / negative / ALL limits
      "SELECT * FROM events LIMIT 0x1000",
      "SELECT * FROM (SELECT * FROM events LIMIT 0x1000) LIMIT 10",
      "SELECT * FROM events LIMIT 1e6",
      "SELECT * FROM (SELECT * FROM events LIMIT 1e6) LIMIT 10",
      "SELECT * FROM events LIMIT 0",
      "SELECT * FROM events LIMIT -5",
      "SELECT * FROM events LIMIT ALL",
      "SELECT * FROM events LIMIT (100)",
      "SELECT * FROM events LIMIT 10 + 99999",
      "SELECT * FROM events LIMIT 10 BY blob1",
      "SELECT * FROM events LIMIT 1001",
      // Dangerous ClickHouse / SQLite / ANSI directives
      "SELECT * FROM events INTO OUTFILE '/tmp/dump'",
      "SELECT * FROM events FORMAT JSON",
      "SELECT * FROM events FORMAT TabSeparated",
      "SELECT * FROM events LIMIT 10 SETTINGS max_rows_to_read = 999999",
      "EXPLAIN SELECT * FROM events",
      "PRAGMA table_info(events)",
      "ATTACH DATABASE ':memory:' AS aux",
      "VACUUM",
      // Quoted scope override & backslash lexer differential injection
      'SELECT "accountTag" FROM events LIMIT 10',
      "SELECT `zoneTag` FROM events LIMIT 10",
      "SELECT * FROM events WHERE blob1 = 'x\\' AND blob2 = ' ; DROP TABLE events -- '",
      "SELECT * FROM events WHERE blob1 = 'unterminated",
    ];

    for (const sql of blockedPayloads) {
      expect(validateReadOnlySql(sql).ok, `Expected SQL to be rejected: ${sql}`).toBe(false);
    }

    // Benign string literals containing `--`, `;`, `#`, `/*`, keywords, and ANSI `''` quotes MUST pass
    const allowedPayloads = [
      "SELECT timestamp, blob1 FROM events WHERE blob2 = 'a--b;c#d/*e*/' LIMIT 20",
      "SELECT timestamp, blob1 FROM events WHERE blob2 = 'query.delete' LIMIT 1000 OFFSET 10000",
      "SELECT blob1 FROM events WHERE blob2 = 'it''s fine; still a literal' LIMIT 1;",
      "SELECT * FROM (SELECT blob1 FROM events LIMIT 50) LIMIT 10 OFFSET 0",
    ];
    for (const sql of allowedPayloads) {
      const checked = validateReadOnlySql(sql);
      expect(checked.ok, `Expected benign SQL to pass: ${sql}`).toBe(true);
    }
  });

  it("enforces write-ahead audit durability across mid-operation write faults, same-ms events, cross-ms duplicate IDs, and proxied waitlist audit retries", async () => {
    const rawTable = createMemoryKeystone().open(ADMIN_TABLE);
    let failStateWrite = false;
    let seq = 0;

    const faultTable: KeystoneTableLike = {
      get: (key: TupleKey) => rawTable.get(key),
      put: async (key: TupleKey, value: JsonValue, options?: { readonly ifAbsent?: true }) => {
        if (failStateWrite && (key[0] === "saved_query" || key[0] === "unit")) {
          failStateWrite = false;
          throw new Error("injected state put fault");
        }
        return rawTable.put(key, value, options);
      },
      rm: async (key: TupleKey) => {
        if (failStateWrite && (key[0] === "saved_query" || key[0] === "unit")) {
          failStateWrite = false;
          throw new Error("injected state rm fault");
        }
        return rawTable.rm(key);
      },
      count: (prefix: TupleKey) => rawTable.count(prefix),
      scan: (prefix: TupleKey, options) => rawTable.scan(prefix, options),
    };

    const engine = createAdminConsoleEngine(faultTable, {
      generateId: (prefix) => {
        seq += 1;
        return `${prefix}_t_${seq}`;
      },
    });

    const sameMs = Date.UTC(2026, 6, 20, 12, 0, 0);

    // 1. Multiple mutations in the EXACT same millisecond all persist distinct audit entries
    await engine.saveQuery({
      id: "q1",
      name: "Same-ms Q1",
      sql: "SELECT blob1 FROM events LIMIT 10",
      actorEmail: OPERATOR_EMAIL,
      nowMs: sameMs,
    });
    await engine.registerUnit({
      slug: "waitlist",
      name: "Waitlist",
      actorEmail: OPERATOR_EMAIL,
      nowMs: sameMs,
    });
    await engine.recordAuditEvent({
      id: "explicit-same-ms",
      actorEmail: OPERATOR_EMAIL,
      action: "ops.ping",
      target: "console",
      result: "ok",
      nowMs: sameMs,
    });

    const sameMsAudits = await engine.listAuditEvents({ limit: 100, order: "asc" });
    expect(sameMsAudits).toHaveLength(3);
    expect(sameMsAudits.every((e) => e.createdAt === sameMs)).toBe(true);

    // 2. Duplicate explicit audit ID rejected BOTH at same-ms AND at a different timestamp
    await expect(
      engine.recordAuditEvent({
        id: "explicit-same-ms",
        actorEmail: "attacker@example.com",
        action: "tamper",
        target: "audit",
        result: "ok",
        nowMs: sameMs,
      }),
    ).rejects.toThrow(/append-only/i);

    await expect(
      engine.recordAuditEvent({
        id: "explicit-same-ms",
        actorEmail: "attacker@example.com",
        action: "tamper",
        target: "audit",
        result: "ok",
        nowMs: sameMs + 5000,
      }),
    ).rejects.toThrow(/append-only/i);

    // 3. Mid-operation rm() fault on deleteSavedQuery: audit persists FIRST, query stays retryable!
    failStateWrite = true;
    await expect(
      engine.deleteSavedQuery({ id: "q1", actorEmail: OPERATOR_EMAIL, nowMs: sameMs + 10 }),
    ).rejects.toThrow("injected state rm fault");

    // Query is STILL present (retryable!) and audit log recorded the attempt (never an unlogged delete!)
    expect(await engine.listSavedQueries()).toHaveLength(1);
    expect((await engine.getOverview()).auditCount).toBe(4);

    // Retry completes deletion cleanly
    const retryDel = await engine.deleteSavedQuery({
      id: "q1",
      actorEmail: OPERATOR_EMAIL,
      nowMs: sameMs + 20,
    });
    expect(retryDel).toEqual({ deleted: true, id: "q1" });
    expect(await engine.listSavedQueries()).toHaveLength(0);
    expect((await engine.getOverview()).auditCount).toBe(5);

    // 4. Proxied waitlist mutation retries transient audit failure idempotently (HTTP + MCP)
    const { accessEnv, signToken } = await createTestAccessFixture();
    const validToken = await signToken({ email: OPERATOR_EMAIL });
    const waitlist = createInMemoryWaitlistStub();

    let auditFailCount = 1;
    const flakyAdmin: AdminConsoleServiceApi = {
      ...engine,
      async recordAuditEvent(input) {
        if (auditFailCount > 0) {
          auditFailCount -= 1;
          throw new Error("transient keystone rpc error");
        }
        return engine.recordAuditEvent(input);
      },
    };

    const promoteRes = await handleAdminHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/waitlist/promote`, {
        method: "POST",
        headers: {
          "cf-access-jwt-assertion": validToken,
          "content-type": "application/json",
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({ count: 1, nowMs: sameMs + 30 }),
      }),
      accessEnv,
      flakyAdmin,
      { waitlist },
    );
    expect(promoteRes.status).toBe(200);
    expect((await engine.getOverview()).auditCount).toBe(6);
  });

  it("hardens Access allowlist (case/whitespace/empty-closed), CSRF (Origin/Referer/Sec-Fetch-Site), and JWT claims (alg:none, missing exp, future nbf, wrong iss)", async () => {
    const { accessEnv, signToken } = await createTestAccessFixture();
    const admin = getAdminRpc();

    // Mixed-case & whitespace allowlist matches case-insensitively
    const mixedCaseEnv: AccessEnv = {
      ...accessEnv,
      ADMIN_ALLOWED_EMAILS: "  OPS@Example.COM ; \t lead@example.com  ",
    };
    const validToken = await signToken({ email: "Ops@Example.com" });
    const okRes = await handleAdminHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/overview`, {
        headers: { "cf-access-jwt-assertion": validToken },
      }),
      mixedCaseEnv,
      admin,
    );
    expect(okRes.status).toBe(200);

    // Explicitly empty / whitespace-only ADMIN_ALLOWED_EMAILS fails CLOSED with 403 (never opens!)
    for (const emptyAllowlist of ["", "   ", " , ; \t "]) {
      const closedRes = await handleAdminHttpRequest(
        new Request(`${LOOPBACK_ORIGIN}/admin/api/overview`, {
          headers: { "cf-access-jwt-assertion": validToken },
        }),
        { ...accessEnv, ADMIN_ALLOWED_EMAILS: emptyAllowlist },
        admin,
      );
      expect(closedRes.status).toBe(403);
    }

    // Unset ADMIN_ALLOWED_EMAILS allows any verified Access user
    const { ADMIN_ALLOWED_EMAILS: _ignored, ...unsetEnv } = accessEnv;
    void _ignored;
    const anyUserToken = await signToken({ email: INTRUDER_EMAIL });
    expect(
      (
        await handleAdminHttpRequest(
          new Request(`${LOOPBACK_ORIGIN}/admin/api/overview`, {
            headers: { "cf-access-jwt-assertion": anyUserToken },
          }),
          unsetEnv,
          admin,
        )
      ).status,
    ).toBe(200);

    // JWT edge cases: alg:none, missing exp, future nbf, wrong iss -> all 401
    const nowSec = Math.floor(Date.now() / 1000);
    const algNone =
      Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url") +
      "." +
      Buffer.from(
        JSON.stringify({
          email: OPERATOR_EMAIL,
          iss: `https://${TEAM_DOMAIN}`,
          aud: ACCESS_AUD,
          exp: nowSec + 3600,
        }),
      ).toString("base64url") +
      ".";
    const missingExp = await signToken({ email: OPERATOR_EMAIL, expOffsetSec: null });
    const futureNbf = await signToken({ email: OPERATOR_EMAIL, nbfOffsetSec: 300 });
    const wrongIss = await signToken({
      email: OPERATOR_EMAIL,
      iss: "https://other.cloudflareaccess.com",
    });

    for (const badToken of [algNone, missingExp, futureNbf, wrongIss]) {
      const res = await handleAdminHttpRequest(
        new Request(`${LOOPBACK_ORIGIN}/admin/api/overview`, {
          headers: {
            "cf-access-jwt-assertion": badToken,
            [SPOOFED_EMAIL_HEADER]: OPERATOR_EMAIL,
          },
        }),
        accessEnv,
        admin,
      );
      expect(res.status).toBe(401);
    }

    // CSRF edge cases: Origin: null, foreign Referer without Origin/Sec-Fetch-Site, Sec-Fetch-Site: same-site -> 403
    const csrfHeaderSets: Array<Record<string, string>> = [
      { origin: "null" },
      { referer: `${EXTERNAL_ORIGIN}/csrf.html` },
      { "sec-fetch-site": "same-site" },
      { origin: EXTERNAL_ORIGIN },
    ];
    for (const extraHeaders of csrfHeaderSets) {
      const csrfRes = await handleAdminHttpRequest(
        new Request(`${LOOPBACK_ORIGIN}/admin/api/queries`, {
          method: "POST",
          headers: {
            "cf-access-jwt-assertion": validToken,
            "content-type": "application/json",
            ...extraHeaders,
          },
          body: JSON.stringify({ name: "CSRF Test", sql: "SELECT 1" }),
        }),
        accessEnv,
        admin,
      );
      expect(csrfRes.status).toBe(403);
    }
  });

  it("escapes XSS payloads (</script>, <img onerror>, quotes, backticks) and handles invalid timestamps safely in SSR dashboard", () => {
    const xssPayload = `</script><img src=x onerror=alert(1)>"'\``;
    expect(escapeHtml(xssPayload)).toBe(
      "&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;&quot;&#39;&#96;",
    );

    const html = renderAdminDashboardHtml({
      origin: SELF_ORIGIN,
      operatorEmail: `ops+${xssPayload}@example.com`,
      overview: {
        auditCount: 1,
        savedQueryCount: 1,
        registeredUnitCount: 1,
        units: [
          {
            slug: `unit-${xssPayload}`,
            name: `Unit ${xssPayload}`,
            category: `ops-${xssPayload}`,
            bindingName: `BIND_${xssPayload}`,
            summary: `Summary ${xssPayload}`,
            registeredBy: OPERATOR_EMAIL,
            registeredAt: Date.UTC(2026, 6, 20),
            updatedAt: Date.UTC(2026, 6, 20),
          },
        ],
        capabilities: { waitlistBound: false, analyticsBound: true },
        generatedAt: Date.UTC(2026, 6, 20),
      },
      auditEvents: [
        {
          id: "aud_xss",
          actorEmail: `actor-${xssPayload}@example.com`,
          action: `action.${xssPayload}`,
          target: `target:${xssPayload}`,
          result: "ok",
          detail: null,
          createdAt: Number.NaN,
        },
      ],
      savedQueries: [
        {
          id: `qry-${xssPayload}`,
          name: `Query ${xssPayload}`,
          sql: `SELECT blob1 FROM events WHERE blob2 = '</script><img src=x onerror=alert(1)>''"\`' LIMIT 5`,
          createdBy: `author-${xssPayload}@example.com`,
          createdAt: Date.UTC(2026, 6, 20),
          updatedAt: Date.UTC(2026, 6, 20),
        },
      ],
      waitlistStats: null,
      waitlistLeads: [],
      mcpTools: listExposedMcpTools({ waitlistBound: false }),
    });

    // Only the static <script src="/console.js" defer></script> tag may appear unescaped
    const scriptCloses = html.match(/<\/script>/gi) ?? [];
    expect(scriptCloses).toHaveLength(1);
    expect(html).not.toContain("<img ");
    expect(html).toContain("&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;");
    expect(html).toContain("&#96;");
    expect(html).toContain("Invalid timestamp");
  });
});
