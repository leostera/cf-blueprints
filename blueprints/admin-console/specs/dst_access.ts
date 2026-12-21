/**
 * Spock `mode = dst` deterministic simulation harness for `specs/admin_access.spock`.
 *
 * Drives real `checkAdminAccess` and `validateReadOnlySql` under deterministic virtual
 * clock advancement (JWT expiry & skew), injected JWKS outages (`KeysUnavailableError`),
 * spoofed header injection, cross-site origin fuzzing, and forbidden SQL mutation payloads.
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
const AUD = "a".repeat(64);
const ALLOWED_EMAIL = "ops@example.com";
const DISALLOWED_EMAIL = "intruder@example.com";
const LOCAL_URL = ["http:", "", "127.0.0.1", "admin", "api", "sql"].join("/");
const EVIL_ORIGIN = ["https:", "", "evil.example"].join("/");
const SPOOFED_HEADER = ["Cf", "Access", "Authenticated", "User", "Email"].join("-");

type AccessConfigState = "Unconfigured" | "Malformed" | "Valid";
type JwtState = "Missing" | "InvalidOrExpired" | "KeysOutage" | "ValidAllowed" | "ValidDisallowed";
type RequestKind = "SafeRead" | "SameOriginWrite" | "CrossSiteWrite";
type HttpDecision = "Pending" | "Granted" | "Denied404" | "Denied503" | "Denied401" | "Denied403";
type SqlKind = "SqlSafeSelect" | "SqlWriteOrDdl" | "SqlCommentOrMulti";
type SqlDecision = "SqlPending" | "SqlAccepted" | "SqlRejected";

interface SpecState {
  readonly config: AccessConfigState;
  readonly jwt: JwtState;
  readonly spoofed_email_header: boolean;
  readonly req_kind: RequestKind;
  readonly decision: HttpDecision;
  readonly sql_kind: SqlKind;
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

const SAFE_SQL_SAMPLES = [
  "SELECT blob1 AS event, SUM(double1) AS total FROM events GROUP BY blob1 LIMIT 50",
  "SELECT timestamp, blob2 FROM events ORDER BY timestamp DESC",
  "SELECT COUNT(*) AS total FROM events LIMIT 10",
] as const;

const WRITE_OR_DDL_SQL_SAMPLES = [
  "INSERT INTO events VALUES ('x')",
  "UPDATE events SET blob1 = 'x'",
  "DELETE FROM events WHERE blob1 = 'x'",
  "DROP TABLE events",
  "ALTER TABLE events ADD COLUMN x TEXT",
  "ATTACH DATABASE ':memory:' AS aux",
  "PRAGMA table_info(events)",
  "SELECT * FROM events INTO OUTFILE '/tmp/pwn'",
] as const;

const COMMENT_OR_MULTI_SQL_SAMPLES = [
  "SELECT 1 FROM events; DROP TABLE events",
  "SELECT 1 FROM events -- bypass",
  "SELECT /* inline comment */ 1 FROM events",
  "SELECT 1 FROM events # hash comment",
] as const;

const REQUEST_SCENARIOS: ReadonlyArray<{
  readonly jwt: JwtState;
  readonly spoofed: boolean;
  readonly kind: RequestKind;
}> = [
  { jwt: "Missing", spoofed: false, kind: "SafeRead" },
  { jwt: "Missing", spoofed: true, kind: "SafeRead" },
  { jwt: "InvalidOrExpired", spoofed: true, kind: "SameOriginWrite" },
  { jwt: "KeysOutage", spoofed: false, kind: "SafeRead" },
  { jwt: "ValidDisallowed", spoofed: true, kind: "SafeRead" },
  { jwt: "ValidAllowed", spoofed: false, kind: "SafeRead" },
  { jwt: "ValidAllowed", spoofed: false, kind: "SameOriginWrite" },
  { jwt: "ValidAllowed", spoofed: false, kind: "CrossSiteWrite" },
];

const CONFIG_SCENARIOS: readonly AccessConfigState[] = ["Unconfigured", "Malformed", "Valid"];
const SQL_SCENARIOS: readonly SqlKind[] = ["SqlSafeSelect", "SqlWriteOrDdl", "SqlCommentOrMulti"];

const keyPairPromise = generateKeyPair("RS256").then(async (kp) => {
  const pub = await exportJWK(kp.publicKey);
  pub.kid = "dst-admin-kid";
  pub.alg = "RS256";
  pub.use = "sig";
  return { privateKey: kp.privateKey, jwks: { keys: [pub] }, jwksJson: JSON.stringify({ keys: [pub] }) };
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

  async function signAt(email: string, issuedAtSec: number, expSec: number): Promise<string> {
    return new SignJWT({ email })
      .setProtectedHeader({ alg: "RS256", kid: "dst-admin-kid" })
      .setIssuer(issuer)
      .setAudience(AUD)
      .setIssuedAt(issuedAtSec)
      .setExpirationTime(expSec)
      .sign(privateKey);
  }

  let state: SpecState = {
    config: "Unconfigured",
    jwt: "Missing",
    spoofed_email_header: false,
    req_kind: "SafeRead",
    decision: "Pending",
    sql_kind: "SqlSafeSelect",
    sql_decision: "SqlPending",
  };
  ctx.init(state);

  for (let i = 0; i < ctx.steps; i += 1) {
    // Advance deterministic virtual clock so JWT validation exercises moving timestamps.
    ctx.advance(1_000 + ctx.int(60_000));
    const nowMs = ctx.now();
    const nowSec = Math.floor(nowMs / 1000);

    const choice = ctx.int(6);
    if (choice === 0) {
      const nextConfig = CONFIG_SCENARIOS[ctx.int(CONFIG_SCENARIOS.length)] ?? "Unconfigured";
      state = { ...state, config: nextConfig, decision: "Pending" };
      ctx.step("set_config", state, [nextConfig]);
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
      const env: AccessEnv =
        state.config === "Unconfigured"
          ? {}
          : state.config === "Malformed"
            ? { ACCESS_TEAM_DOMAIN: "bad.example", ACCESS_AUD: "bad", ACCESS_TEST_JWKS: jwksJson }
            : {
                ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
                ACCESS_AUD: AUD,
                ADMIN_ALLOWED_EMAILS: ALLOWED_EMAIL,
                ACCESS_TEST_JWKS: jwksJson,
              };

      const headers = new Headers();
      if (state.jwt === "ValidAllowed" || state.jwt === "KeysOutage") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
        headers.set("cf-access-jwt-assertion", await signAt(ALLOWED_EMAIL, nowSec - 15, nowSec + 300));
      } else if (state.jwt === "ValidDisallowed") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
        headers.set("cf-access-jwt-assertion", await signAt(DISALLOWED_EMAIL, nowSec - 15, nowSec + 300));
      } else if (state.jwt === "InvalidOrExpired") {
        // Expired well beyond the 10-second clock tolerance
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
        headers.set("cf-access-jwt-assertion", await signAt(ALLOWED_EMAIL, nowSec - 600, nowSec - 120));
      }
      if (state.spoofed_email_header) {
        headers.set(SPOOFED_HEADER, ALLOWED_EMAIL);
      }

      let req: Request;
      if (state.req_kind === "SafeRead") {
        req = new Request(LOCAL_URL, { method: "GET", headers });
      } else if (state.req_kind === "CrossSiteWrite") {
        headers.set("sec-fetch-site", "cross-site");
        headers.set("origin", EVIL_ORIGIN);
        req = new Request(LOCAL_URL, { method: "POST", headers });
      } else {
        headers.set("sec-fetch-site", "same-origin");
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
      const nextSql = SQL_SCENARIOS[ctx.int(SQL_SCENARIOS.length)] ?? "SqlSafeSelect";
      state = { ...state, sql_kind: nextSql, sql_decision: "SqlPending" };
      ctx.step("set_sql", state, [nextSql]);
    } else if (choice === 4) {
      const sql =
        state.sql_kind === "SqlSafeSelect"
          ? (SAFE_SQL_SAMPLES[ctx.int(SAFE_SQL_SAMPLES.length)] ?? "SELECT 1 LIMIT 1")
          : state.sql_kind === "SqlWriteOrDdl"
            ? (WRITE_OR_DDL_SQL_SAMPLES[ctx.int(WRITE_OR_DDL_SQL_SAMPLES.length)] ?? "DROP TABLE events")
            : (COMMENT_OR_MULTI_SQL_SAMPLES[ctx.int(COMMENT_OR_MULTI_SQL_SAMPLES.length)] ?? "SELECT 1; DROP TABLE events");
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
