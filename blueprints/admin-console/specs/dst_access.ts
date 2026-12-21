/**
 * Spock `mode = dst` deterministic simulation harness for `specs/admin_access.spock`.
 *
 * Drives real `checkAdminAccess` and `validateReadOnlySql` under deterministic virtual
 * clock advancement (JWT expiry, future nbf, missing exp, alg:none, wrong iss/aud),
 * empty/whitespace & mixed-case allowlists, injected JWKS outages, spoofed header
 * injection, Origin/Referer/Sec-Fetch-Site CSRF fuzzing, and adversarial SQL bypasses.
 */

import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  checkAdminAccess,
  createAccessVerifier,
  KeysUnavailableError,
  parseAccessConfig,
  type AccessEnv,
  type JwtVerifier,
} from "../src/access.js";
import { validateReadOnlySql } from "../src/sql.js";

const TEAM_DOMAIN = "acme.cloudflareaccess.com";
const OTHER_TEAM_DOMAIN = "other.cloudflareaccess.com";
const AUD = "a".repeat(64);
const WRONG_AUD = "b".repeat(64);
const ALLOWED_EMAIL = "ops@example.com";
const DISALLOWED_EMAIL = "intruder@example.com";
const LOCAL_URL = ["http:", "", "127.0.0.1", "admin", "api", "sql"].join("/");
const EVIL_ORIGIN = ["https:", "", "evil.example"].join("/");
const SPOOFED_HEADER = ["Cf", "Access", "Authenticated", "User", "Email"].join("-");

type AccessConfigState = "Unconfigured" | "Malformed" | "Valid";
type AllowlistState = "AllowlistUnset" | "AllowlistMatches" | "AllowlistRejects" | "AllowlistEmptyClosed";
type JwtState = "Missing" | "InvalidOrExpired" | "KeysOutage" | "ValidJwt";
type RequestKind = "SafeRead" | "SameOriginWrite" | "CrossSiteWrite";
type HttpDecision = "Pending" | "Granted" | "Denied404" | "Denied503" | "Denied401" | "Denied403";
type SqlKind = "SqlSafeSelect" | "SqlWriteOrDdl" | "SqlCommentOrMulti" | "SqlNonDecimalLimit";
type SqlDecision = "SqlPending" | "SqlAccepted" | "SqlRejected";

interface SpecState {
  readonly config: AccessConfigState;
  readonly allowlist: AllowlistState;
  readonly jwt: JwtState;
  readonly spoofed_email_header: boolean;
  readonly req_kind: RequestKind;
  readonly decision: HttpDecision;
  readonly sql_kind: SqlKind;
  readonly sql_limit: number;
  readonly sql_offset: number;
  readonly sql_decision: SqlDecision;
}

export interface DstContext {
  readonly seed: number;
  readonly steps: number;
  readonly faults: Readonly<Record<string, number>>;
  readonly args: readonly string[];
  int(max: number): number;
  chance(pct: number): boolean;
  advance(ms: number): void;
  now(): number;
  init(state: SpecState): void;
  step(action: string, state: SpecState, args?: readonly unknown[]): void;
  observe(state: SpecState): void;
}

const WRITE_OR_DDL_SQL_SAMPLES = [
  "WITH x AS (DELETE FROM events) SELECT * FROM x",
  "SELECT blob1 FROM events UNION SELECT secret FROM other_table LIMIT 10",
  "SELECT blob1 FROM events UNION ALL SELECT blob1 FROM events LIMIT 10",
  "SELECT * FROM events FORMAT JSON",
  "SELECT * FROM events INTO OUTFILE '/tmp/pwn'",
  "EXPLAIN SELECT * FROM events",
  "INSERT INTO events VALUES ('x')",
  "UPDATE events SET blob1 = 'x'",
  "DELETE FROM events WHERE blob1 = 'x'",
  "DROP TABLE events",
  "ALTER TABLE events ADD COLUMN x TEXT",
  "ATTACH DATABASE ':memory:' AS aux",
  "PRAGMA table_info(events)",
  "VACUUM",
] as const;

const COMMENT_OR_MULTI_SQL_SAMPLES = [
  "SELECT 1 FROM events; DROP TABLE events",
  "SELECT 1 FROM events -- bypass",
  "SELECT /* inline comment */ 1 FROM events",
  "SELECT 1 FROM events # hash comment",
  "SELECT * FROM events WHERE blob1 = 'x\\' ; DROP TABLE events -- '",
  "SELECT 1\u0000 FROM events",
  "SELECT\u00a01 FROM events",
  "SELECT\u200b1 FROM events",
] as const;

const NON_DECIMAL_LIMIT_SQL_SAMPLES = [
  "SELECT * FROM events LIMIT 10, 50000",
  "SELECT * FROM (SELECT * FROM events LIMIT 10, 50000) LIMIT 10",
  "SELECT * FROM events LIMIT 0x1000",
  "SELECT * FROM events LIMIT 1e6",
  "SELECT * FROM events LIMIT ALL",
  "SELECT * FROM events LIMIT -1",
  "SELECT * FROM events LIMIT 10 + 99999",
  "SELECT * FROM events OFFSET 500000",
] as const;

const CONFIG_SCENARIOS: ReadonlyArray<{
  readonly config: AccessConfigState;
  readonly allowlist: AllowlistState;
}> = [
  { config: "Unconfigured", allowlist: "AllowlistMatches" },
  { config: "Malformed", allowlist: "AllowlistMatches" },
  { config: "Valid", allowlist: "AllowlistUnset" },
  { config: "Valid", allowlist: "AllowlistMatches" },
  { config: "Valid", allowlist: "AllowlistRejects" },
  { config: "Valid", allowlist: "AllowlistEmptyClosed" },
];

const REQUEST_SCENARIOS: ReadonlyArray<{
  readonly jwt: JwtState;
  readonly spoofed: boolean;
  readonly kind: RequestKind;
}> = [
  { jwt: "Missing", spoofed: false, kind: "SafeRead" },
  { jwt: "Missing", spoofed: true, kind: "SafeRead" },
  { jwt: "InvalidOrExpired", spoofed: true, kind: "SameOriginWrite" },
  { jwt: "KeysOutage", spoofed: false, kind: "SafeRead" },
  { jwt: "ValidJwt", spoofed: true, kind: "SafeRead" },
  { jwt: "ValidJwt", spoofed: false, kind: "SameOriginWrite" },
  { jwt: "ValidJwt", spoofed: false, kind: "CrossSiteWrite" },
];

const SQL_SCENARIOS: ReadonlyArray<{
  readonly kind: SqlKind;
  readonly limit: number;
  readonly offset: number;
}> = [
  { kind: "SqlSafeSelect", limit: 1, offset: 0 },
  { kind: "SqlSafeSelect", limit: 1000, offset: 10000 },
  { kind: "SqlSafeSelect", limit: 0, offset: 0 },
  { kind: "SqlSafeSelect", limit: 1001, offset: 0 },
  { kind: "SqlSafeSelect", limit: 1000, offset: 10001 },
  { kind: "SqlWriteOrDdl", limit: 10, offset: 0 },
  { kind: "SqlCommentOrMulti", limit: 10, offset: 0 },
  { kind: "SqlNonDecimalLimit", limit: 10, offset: 0 },
];

const keyPairPromise = generateKeyPair("RS256").then(async (kp) => {
  const pub = await exportJWK(kp.publicKey);
  pub.kid = "dst-admin-kid";
  pub.alg = "RS256";
  pub.use = "sig";
  return {
    privateKey: kp.privateKey,
    jwks: { keys: [pub] },
    jwksJson: JSON.stringify({ keys: [pub] }),
  };
});

export async function run(ctx: DstContext): Promise<void> {
  const { privateKey, jwks, jwksJson } = await keyPairPromise;
  const config = parseAccessConfig(TEAM_DOMAIN, AUD);
  if (config === null) throw new Error("Expected valid AccessConfig");

  const localVerifier: JwtVerifier = createAccessVerifier(config, createLocalJWKSet(jwks));
  const outageVerifier: JwtVerifier = createAccessVerifier(
    config,
    () => {
      throw new KeysUnavailableError("injected DST JWKS outage");
    },
    { keysDeadlineMs: 0 },
  );

  const issuer = `https://${TEAM_DOMAIN}`;

  async function signAt(
    email: string,
    issuedAtSec: number,
    opts: {
      readonly expSec?: number;
      readonly nbfSec?: number;
      readonly aud?: string;
      readonly iss?: string;
    },
  ): Promise<string> {
    let builder = new SignJWT({ email })
      .setProtectedHeader({ alg: "RS256", kid: "dst-admin-kid" })
      .setIssuer(opts.iss ?? issuer)
      .setAudience(opts.aud ?? AUD)
      .setIssuedAt(issuedAtSec);
    if (opts.expSec !== undefined) builder = builder.setExpirationTime(opts.expSec);
    if (opts.nbfSec !== undefined) builder = builder.setNotBefore(opts.nbfSec);
    return builder.sign(privateKey);
  }

  let state: SpecState = {
    config: "Unconfigured",
    allowlist: "AllowlistMatches",
    jwt: "Missing",
    spoofed_email_header: false,
    req_kind: "SafeRead",
    decision: "Pending",
    sql_kind: "SqlSafeSelect",
    sql_limit: 1,
    sql_offset: 0,
    sql_decision: "SqlPending",
  };
  ctx.init(state);

  for (let i = 0; i < ctx.steps; i += 1) {
    // Advance deterministic virtual clock so JWT validation exercises moving timestamps & rollovers.
    ctx.advance(1_000 + ctx.int(60_000));
    const nowMs = ctx.now();
    const nowSec = Math.floor(nowMs / 1000);

    const choice = ctx.int(6);
    if (choice === 0) {
      const next = CONFIG_SCENARIOS[ctx.int(CONFIG_SCENARIOS.length)] ?? {
        config: "Unconfigured" as const,
        allowlist: "AllowlistMatches" as const,
      };
      state = { ...state, config: next.config, allowlist: next.allowlist, decision: "Pending" };
      ctx.step("set_config", state, [next.config, next.allowlist]);
    } else if (choice === 1) {
      const scenario = REQUEST_SCENARIOS[ctx.int(REQUEST_SCENARIOS.length)] ?? {
        jwt: "Missing" as const,
        spoofed: false,
        kind: "SafeRead" as const,
      };
      state = {
        ...state,
        jwt: scenario.jwt,
        spoofed_email_header: scenario.spoofed,
        req_kind: scenario.kind,
        decision: "Pending",
      };
      ctx.step("set_request", state, [scenario.jwt, scenario.spoofed, scenario.kind]);
    } else if (choice === 2) {
      let env: AccessEnv;
      if (state.config === "Unconfigured") {
        env = {};
      } else if (state.config === "Malformed") {
        env = { ACCESS_TEAM_DOMAIN: "bad.example", ACCESS_AUD: "bad", ACCESS_TEST_JWKS: jwksJson };
      } else {
        const base: AccessEnv = {
          ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
          ACCESS_AUD: AUD,
          ACCESS_TEST_JWKS: jwksJson,
        };
        if (state.allowlist === "AllowlistUnset") {
          env = base;
        } else if (state.allowlist === "AllowlistEmptyClosed") {
          env = { ...base, ADMIN_ALLOWED_EMAILS: ctx.chance(50) ? "" : "  ,  ; \t " };
        } else {
          env = {
            ...base,
            ADMIN_ALLOWED_EMAILS: "  OPS@Example.com , secondary@example.com ",
          };
        }
      }

      const headers = new Headers();
      if (state.jwt === "ValidJwt" || state.jwt === "KeysOutage") {
        const email = state.allowlist === "AllowlistRejects" ? DISALLOWED_EMAIL : ALLOWED_EMAIL;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
        const tok = await signAt(email, nowSec - 15, { expSec: nowSec + 300 });
        headers.set("cf-access-jwt-assertion", tok);
      } else if (state.jwt === "InvalidOrExpired") {
        const badVariant = ctx.int(6);
        let badTok: string;
        if (badVariant === 0) {
          // Expired beyond 10s clock tolerance
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
          badTok = await signAt(ALLOWED_EMAIL, nowSec - 600, { expSec: nowSec - 120 });
        } else if (badVariant === 1) {
          // Future nbf beyond 10s clock tolerance
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
          badTok = await signAt(ALLOWED_EMAIL, nowSec - 10, {
            nbfSec: nowSec + 120,
            expSec: nowSec + 600,
          });
        } else if (badVariant === 2) {
          // Missing exp claim
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
          badTok = await signAt(ALLOWED_EMAIL, nowSec - 10, {});
        } else if (badVariant === 3) {
          // Wrong audience
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
          badTok = await signAt(ALLOWED_EMAIL, nowSec - 10, {
            expSec: nowSec + 300,
            aud: WRONG_AUD,
          });
        } else if (badVariant === 4) {
          // Wrong issuer
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
          badTok = await signAt(ALLOWED_EMAIL, nowSec - 10, {
            expSec: nowSec + 300,
            iss: `https://${OTHER_TEAM_DOMAIN}`,
          });
        } else {
          // Unsigned alg: none token
          badTok =
            Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url") +
            "." +
            Buffer.from(
              JSON.stringify({ email: ALLOWED_EMAIL, iss: issuer, aud: AUD, exp: nowSec + 300 }),
            ).toString("base64url") +
            ".";
        }
        headers.set("cf-access-jwt-assertion", badTok);
      }
      if (state.spoofed_email_header) {
        headers.set(SPOOFED_HEADER, ALLOWED_EMAIL);
      }

      let req: Request;
      if (state.req_kind === "SafeRead") {
        req = new Request(LOCAL_URL, { method: "GET", headers });
      } else if (state.req_kind === "CrossSiteWrite") {
        const csrfMode = ctx.int(5);
        if (csrfMode === 0) {
          headers.set("sec-fetch-site", "cross-site");
          headers.set("origin", EVIL_ORIGIN);
        } else if (csrfMode === 1) {
          headers.set("origin", "null");
        } else if (csrfMode === 2) {
          headers.set("referer", `${EVIL_ORIGIN}/csrf.html`);
        } else if (csrfMode === 3) {
          headers.set("sec-fetch-site", "same-site");
        } else {
          headers.set("origin", EVIL_ORIGIN);
        }
        req = new Request(LOCAL_URL, { method: ctx.chance(50) ? "POST" : "DELETE", headers });
      } else {
        headers.set("sec-fetch-site", "same-origin");
        if (ctx.chance(50)) {
          headers.set("origin", new URL(LOCAL_URL).origin);
        }
        req = new Request(LOCAL_URL, { method: "POST", headers });
      }

      const injectedVerifier =
        state.config === "Malformed"
          ? null
          : state.config === "Valid" && state.jwt === "KeysOutage"
            ? outageVerifier
            : state.config === "Valid"
              ? localVerifier
              : undefined;

      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
      const decision = await checkAdminAccess(req, env, {
        now: new Date(nowMs),
        ...(injectedVerifier === undefined ? {} : { verifier: injectedVerifier }),
      });

      let mapped: HttpDecision;
      if (decision.allowed) {
        mapped = "Granted";
      } else {
        switch (decision.refusal) {
          case "not_found":
            mapped = "Denied404";
            break;
          case "access_not_configured":
          case "access_keys_unavailable":
            mapped = "Denied503";
            break;
          case "access_assertion_missing":
          case "access_assertion_invalid":
            mapped = "Denied401";
            break;
          case "access_forbidden":
          case "cross_site_request":
            mapped = "Denied403";
            break;
        }
      }
      state = { ...state, decision: mapped };
      ctx.step("evaluate_access", state);
    } else if (choice === 3) {
      const next = SQL_SCENARIOS[ctx.int(SQL_SCENARIOS.length)] ?? {
        kind: "SqlSafeSelect" as const,
        limit: 1,
        offset: 0,
      };
      state = {
        ...state,
        sql_kind: next.kind,
        sql_limit: next.limit,
        sql_offset: next.offset,
        sql_decision: "SqlPending",
      };
      ctx.step("set_sql", state, [next.kind, next.limit, next.offset]);
    } else if (choice === 4) {
      let sql: string;
      if (state.sql_kind === "SqlSafeSelect") {
        const literal = ctx.chance(50) ? "safe--literal;ok" : "query.delete";
        sql = `SELECT blob1, SUM(double1) AS total FROM events WHERE blob2 = '${literal}' GROUP BY blob1 LIMIT ${state.sql_limit} OFFSET ${state.sql_offset}`;
      } else if (state.sql_kind === "SqlWriteOrDdl") {
        sql =
          WRITE_OR_DDL_SQL_SAMPLES[ctx.int(WRITE_OR_DDL_SQL_SAMPLES.length)] ?? "DROP TABLE events";
      } else if (state.sql_kind === "SqlCommentOrMulti") {
        sql =
          COMMENT_OR_MULTI_SQL_SAMPLES[ctx.int(COMMENT_OR_MULTI_SQL_SAMPLES.length)] ??
          "SELECT 1; DROP TABLE events";
      } else {
        sql =
          NON_DECIMAL_LIMIT_SQL_SAMPLES[ctx.int(NON_DECIMAL_LIMIT_SQL_SAMPLES.length)] ??
          "SELECT * FROM events LIMIT 10, 50000";
      }
      const checked = validateReadOnlySql(sql);
      state = {
        ...state,
        sql_decision: checked.ok ? "SqlAccepted" : "SqlRejected",
      };
      ctx.step("evaluate_sql", state);
    } else {
      ctx.step("stutter", state);
    }
  }
}
