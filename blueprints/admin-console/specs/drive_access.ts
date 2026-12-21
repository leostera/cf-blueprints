#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/admin_access.spock`.
 *
 * Drives the real `checkAdminAccess` (RS256 `jose` JWTs, alg:none, missing exp,
 * future nbf, wrong aud/iss, mixed-case & empty-closed allowlist, JWKS outages,
 * Origin/Referer/Sec-Fetch-Site CSRF) and real `validateReadOnlySql` lexer/guard.
 */

import { createInterface } from "node:readline";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  checkAdminAccess,
  createAccessVerifier,
  KeysUnavailableError,
  parseAccessConfig,
  type AccessEnv,
  type JwtVerifier,
} from "../src/access.js";
import { validateReadOnlySql } from "../src/sql.js";
import { isPlainRecord } from "../src/types.js";

const TEAM_DOMAIN = "acme.cloudflareaccess.com";
const AUD = "a".repeat(64);
const WRONG_AUD = "b".repeat(64);
const ALLOWED_EMAIL = "ops@example.com";
const DISALLOWED_EMAIL = "intruder@example.com";
const LOCAL_URL = ["http:", "", "127.0.0.1", "admin", "api", "queries"].join("/");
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

const keyPair = await generateKeyPair("RS256");
const publicJwk = await exportJWK(keyPair.publicKey);
publicJwk.kid = "admin-drive-kid";
publicJwk.alg = "RS256";
publicJwk.use = "sig";
const TEST_JWKS = JSON.stringify({ keys: [publicJwk] });

const issuer = `https://${TEAM_DOMAIN}`;
const nowEpochSec = Math.floor(Date.now() / 1000);

const validAllowedJwt = await new SignJWT({ email: ALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "admin-drive-kid" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowEpochSec - 30)
  .setExpirationTime(nowEpochSec + 3600)
  .sign(keyPair.privateKey);

const validDisallowedJwt = await new SignJWT({ email: DISALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "admin-drive-kid" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowEpochSec - 30)
  .setExpirationTime(nowEpochSec + 3600)
  .sign(keyPair.privateKey);

const expiredJwt = await new SignJWT({ email: ALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "admin-drive-kid" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowEpochSec - 7200)
  .setExpirationTime(nowEpochSec - 3600)
  .sign(keyPair.privateKey);

const futureNbfJwt = await new SignJWT({ email: ALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "admin-drive-kid" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setNotBefore(nowEpochSec + 600)
  .setExpirationTime(nowEpochSec + 3600)
  .sign(keyPair.privateKey);

const missingExpJwt = await new SignJWT({ email: ALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "admin-drive-kid" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowEpochSec - 30)
  .sign(keyPair.privateKey);

const wrongAudJwt = await new SignJWT({ email: ALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "admin-drive-kid" })
  .setIssuer(issuer)
  .setAudience(WRONG_AUD)
  .setIssuedAt(nowEpochSec - 30)
  .setExpirationTime(nowEpochSec + 3600)
  .sign(keyPair.privateKey);

const algNoneJwt =
  Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url") +
  "." +
  Buffer.from(
    JSON.stringify({ email: ALLOWED_EMAIL, iss: issuer, aud: AUD, exp: nowEpochSec + 3600 }),
  ).toString("base64url") +
  ".";

const INVALID_JWTS = [expiredJwt, futureNbfJwt, missingExpJwt, wrongAudJwt, algNoneJwt] as const;

const WRITE_OR_DDL_SQL = [
  "WITH x AS (DELETE FROM events) SELECT * FROM x",
  "SELECT blob1 FROM events UNION SELECT secret FROM other_table LIMIT 10",
  "SELECT * FROM events FORMAT JSON",
  "SELECT * FROM events INTO OUTFILE '/tmp/dump'",
  "EXPLAIN SELECT * FROM events",
  "PRAGMA table_info(events)",
  "ATTACH DATABASE ':memory:' AS aux",
  "VACUUM",
  "DROP TABLE events",
  "DELETE FROM events WHERE blob1 = 'audit'",
] as const;

const COMMENT_OR_MULTI_SQL = [
  "SELECT 1 FROM events; DROP TABLE events --",
  "SELECT 1 FROM events -- trailing comment",
  "SELECT /* block */ 1 FROM events",
  "SELECT 1 FROM events # hash comment",
  "SELECT * FROM events WHERE blob1 = 'x\\' ; DROP TABLE events -- '",
  "SELECT 1\u0000 FROM events",
  "SELECT\u00a01 FROM events",
] as const;

const NON_DECIMAL_LIMIT_SQL = [
  "SELECT * FROM events LIMIT 10, 50000",
  "SELECT * FROM events LIMIT 0x1000",
  "SELECT * FROM events LIMIT 1e6",
  "SELECT * FROM events LIMIT ALL",
  "SELECT * FROM events LIMIT -5",
  "SELECT * FROM events LIMIT 10 + 99999",
] as const;

const validConfig = parseAccessConfig(TEAM_DOMAIN, AUD);
if (validConfig === null) {
  throw new Error("Expected valid test AccessConfig");
}

const outageVerifier: JwtVerifier = createAccessVerifier(
  validConfig,
  () => {
    throw new KeysUnavailableError("simulated JWKS outage");
  },
  { keysDeadlineMs: 0 },
);

let variantSeq = 0;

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

function resetState(): SpecState {
  state = {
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
  return state;
}

function buildEnv(config: AccessConfigState, allowlist: AllowlistState): AccessEnv {
  if (config === "Unconfigured") return {};
  if (config === "Malformed") {
    return {
      ACCESS_TEAM_DOMAIN: "invalid-domain.example",
      ACCESS_AUD: "not-64-hex",
      ACCESS_TEST_JWKS: TEST_JWKS,
    };
  }
  const base: AccessEnv = {
    ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    ACCESS_AUD: AUD,
    ACCESS_TEST_JWKS: TEST_JWKS,
  };
  if (allowlist === "AllowlistUnset") return base;
  if (allowlist === "AllowlistEmptyClosed") {
    return { ...base, ADMIN_ALLOWED_EMAILS: "   " };
  }
  return {
    ...base,
    ADMIN_ALLOWED_EMAILS: "  Ops@Example.COM ; lead@example.com  ",
  };
}

function buildRequest(s: SpecState): Request {
  variantSeq += 1;
  const headers = new Headers();
  if (s.jwt === "ValidJwt" || s.jwt === "KeysOutage") {
    const token = s.allowlist === "AllowlistRejects" ? validDisallowedJwt : validAllowedJwt;
    headers.set("cf-access-jwt-assertion", token);
  } else if (s.jwt === "InvalidOrExpired") {
    const invalidToken = INVALID_JWTS[variantSeq % INVALID_JWTS.length] ?? expiredJwt;
    headers.set("cf-access-jwt-assertion", invalidToken);
  }
  if (s.spoofed_email_header) {
    headers.set(SPOOFED_HEADER, ALLOWED_EMAIL);
  }

  if (s.req_kind === "SafeRead") {
    return new Request(LOCAL_URL, { method: "GET", headers });
  }
  if (s.req_kind === "CrossSiteWrite") {
    const csrfVariant = variantSeq % 4;
    if (csrfVariant === 0) {
      headers.set("sec-fetch-site", "cross-site");
      headers.set("origin", EVIL_ORIGIN);
    } else if (csrfVariant === 1) {
      headers.set("origin", "null");
    } else if (csrfVariant === 2) {
      headers.set("referer", `${EVIL_ORIGIN}/attack.html`);
    } else {
      headers.set("sec-fetch-site", "same-site");
    }
    return new Request(LOCAL_URL, { method: "POST", headers });
  }
  headers.set("sec-fetch-site", "same-origin");
  return new Request(LOCAL_URL, { method: "POST", headers });
}

function sqlSampleForState(s: SpecState): string {
  variantSeq += 1;
  switch (s.sql_kind) {
    case "SqlSafeSelect": {
      const literal = variantSeq % 2 === 0 ? "a--b;c" : "delete";
      return `SELECT timestamp, blob1 FROM events WHERE blob2 = '${literal}' LIMIT ${s.sql_limit} OFFSET ${s.sql_offset}`;
    }
    case "SqlWriteOrDdl":
      return WRITE_OR_DDL_SQL[variantSeq % WRITE_OR_DDL_SQL.length] ?? "DROP TABLE events";
    case "SqlCommentOrMulti":
      return (
        COMMENT_OR_MULTI_SQL[variantSeq % COMMENT_OR_MULTI_SQL.length] ??
        "SELECT 1 FROM events; DROP TABLE events"
      );
    case "SqlNonDecimalLimit":
      return (
        NON_DECIMAL_LIMIT_SQL[variantSeq % NON_DECIMAL_LIMIT_SQL.length] ??
        "SELECT * FROM events LIMIT 10, 50000"
      );
  }
}

function parseConfigArg(raw: unknown): AccessConfigState {
  if (raw === "Unconfigured" || raw === "Malformed" || raw === "Valid") return raw;
  throw new Error(`Invalid AccessConfigState arg: ${JSON.stringify(raw)}`);
}

function parseAllowlistArg(raw: unknown): AllowlistState {
  if (
    raw === "AllowlistUnset" ||
    raw === "AllowlistMatches" ||
    raw === "AllowlistRejects" ||
    raw === "AllowlistEmptyClosed"
  ) {
    return raw;
  }
  throw new Error(`Invalid AllowlistState arg: ${JSON.stringify(raw)}`);
}

function parseJwtArg(raw: unknown): JwtState {
  if (raw === "Missing" || raw === "InvalidOrExpired" || raw === "KeysOutage" || raw === "ValidJwt") {
    return raw;
  }
  throw new Error(`Invalid JwtState arg: ${JSON.stringify(raw)}`);
}

function parseRequestKindArg(raw: unknown): RequestKind {
  if (raw === "SafeRead" || raw === "SameOriginWrite" || raw === "CrossSiteWrite") return raw;
  throw new Error(`Invalid RequestKind arg: ${JSON.stringify(raw)}`);
}

function parseSqlKindArg(raw: unknown): SqlKind {
  if (
    raw === "SqlSafeSelect" ||
    raw === "SqlWriteOrDdl" ||
    raw === "SqlCommentOrMulti" ||
    raw === "SqlNonDecimalLimit"
  ) {
    return raw;
  }
  throw new Error(`Invalid SqlKind arg: ${JSON.stringify(raw)}`);
}

function parseIntArg(raw: unknown, label: string): number {
  if (typeof raw !== "number" || !Number.isInteger(raw)) {
    throw new Error(`Invalid integer arg ${label}: ${JSON.stringify(raw)}`);
  }
  return raw;
}

function stripQualifier(action: string): string {
  const idx = action.lastIndexOf("::");
  return idx >= 0 ? action.slice(idx + 2) : action;
}

async function handleAction(rawAction: string, args: readonly unknown[]): Promise<SpecState> {
  switch (stripQualifier(rawAction)) {
    case "set_config": {
      state = {
        ...state,
        config: parseConfigArg(args[0]),
        allowlist: parseAllowlistArg(args[1]),
        decision: "Pending",
      };
      return state;
    }
    case "set_request": {
      const spoofed = args[1];
      if (typeof spoofed !== "boolean") {
        throw new Error(`Invalid boolean arg: ${JSON.stringify(spoofed)}`);
      }
      state = {
        ...state,
        jwt: parseJwtArg(args[0]),
        spoofed_email_header: spoofed,
        req_kind: parseRequestKindArg(args[2]),
        decision: "Pending",
      };
      return state;
    }
    case "evaluate_access": {
      const useOutage = state.config === "Valid" && state.jwt === "KeysOutage";
      const result = await checkAdminAccess(
        buildRequest(state),
        buildEnv(state.config, state.allowlist),
        useOutage ? { verifier: outageVerifier } : {},
      );
      let nextDecision: HttpDecision;
      if (result.allowed) {
        nextDecision = "Granted";
      } else {
        switch (result.refusal) {
          case "not_found":
            nextDecision = "Denied404";
            break;
          case "access_not_configured":
          case "access_keys_unavailable":
            nextDecision = "Denied503";
            break;
          case "access_assertion_missing":
          case "access_assertion_invalid":
            nextDecision = "Denied401";
            break;
          case "access_forbidden":
          case "cross_site_request":
            nextDecision = "Denied403";
            break;
        }
      }
      state = { ...state, decision: nextDecision };
      return state;
    }
    case "set_sql": {
      state = {
        ...state,
        sql_kind: parseSqlKindArg(args[0]),
        sql_limit: parseIntArg(args[1], "sql_limit"),
        sql_offset: parseIntArg(args[2], "sql_offset"),
        sql_decision: "SqlPending",
      };
      return state;
    }
    case "evaluate_sql": {
      const checked = validateReadOnlySql(sqlSampleForState(state));
      state = {
        ...state,
        sql_decision: checked.ok ? "SqlAccepted" : "SqlRejected",
      };
      return state;
    }
    case "stutter":
      return state;
    default:
      throw new Error(`Unknown action: ${rawAction}`);
  }
}

function writeLine(payload: unknown): Promise<void> {
  return new Promise((resolve, reject) => {
    process.stdout.write(`${JSON.stringify(payload)}\n`, (err) => {
      if (err !== undefined && err !== null) reject(err);
      else resolve();
    });
  });
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
try {
  for await (const rawLine of rl) {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0) continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
      await writeLine({ error: `invalid JSON: ${message}` });
      continue;
    }

    if (!isPlainRecord(parsed)) {
      // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
      await writeLine({ error: "expected JSON object" });
      continue;
    }

    const op = parsed["op"];
    if (op === "quit") {
      break;
    }

    try {
      if (op === "reset") {
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        await writeLine({ state: resetState() });
      } else if (op === "step") {
        const action = parsed["action"];
        if (typeof action !== "string" || action.length === 0) {
          // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
          await writeLine({ error: "missing action string" });
          continue;
        }
        const args = Array.isArray(parsed["args"]) ? parsed["args"] : [];
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        const nextState = await handleAction(action, args);
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        await writeLine({ state: nextState });
      } else {
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        await writeLine({ error: `unknown op: ${String(op)}` });
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
      await writeLine({ error: message });
    }
  }
} finally {
  rl.close();
}
