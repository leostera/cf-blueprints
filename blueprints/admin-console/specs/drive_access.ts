#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/admin_access.spock`.
 *
 * Drives the real `checkAdminAccess` (with real RS256 `jose` JWTs, allowlist,
 * JWKS outage handling, and CSRF check) and real `validateReadOnlySql` guard.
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
const ALLOWED_EMAIL = "ops@example.com";
const DISALLOWED_EMAIL = "intruder@example.com";
const LOCAL_URL = ["http:", "", "127.0.0.1", "admin", "api", "queries"].join("/");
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

let state: SpecState = {
  config: "Unconfigured",
  jwt: "Missing",
  spoofed_email_header: false,
  req_kind: "SafeRead",
  decision: "Pending",
  sql_kind: "SqlSafeSelect",
  sql_decision: "SqlPending",
};

function resetState(): SpecState {
  state = {
    config: "Unconfigured",
    jwt: "Missing",
    spoofed_email_header: false,
    req_kind: "SafeRead",
    decision: "Pending",
    sql_kind: "SqlSafeSelect",
    sql_decision: "SqlPending",
  };
  return state;
}

function buildEnv(config: AccessConfigState): AccessEnv {
  if (config === "Unconfigured") return {};
  if (config === "Malformed") {
    return {
      ACCESS_TEAM_DOMAIN: "invalid-domain.example",
      ACCESS_AUD: "not-64-hex",
      ACCESS_TEST_JWKS: TEST_JWKS,
    };
  }
  return {
    ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    ACCESS_AUD: AUD,
    ADMIN_ALLOWED_EMAILS: ALLOWED_EMAIL,
    ACCESS_TEST_JWKS: TEST_JWKS,
  };
}

function buildRequest(s: SpecState): Request {
  const headers = new Headers();
  if (s.jwt === "ValidAllowed" || s.jwt === "KeysOutage") {
    headers.set("cf-access-jwt-assertion", validAllowedJwt);
  } else if (s.jwt === "ValidDisallowed") {
    headers.set("cf-access-jwt-assertion", validDisallowedJwt);
  } else if (s.jwt === "InvalidOrExpired") {
    headers.set("cf-access-jwt-assertion", expiredJwt);
  }
  if (s.spoofed_email_header) {
    headers.set(SPOOFED_HEADER, ALLOWED_EMAIL);
  }

  if (s.req_kind === "SafeRead") {
    return new Request(LOCAL_URL, { method: "GET", headers });
  }
  if (s.req_kind === "CrossSiteWrite") {
    headers.set("sec-fetch-site", "cross-site");
    headers.set("origin", EVIL_ORIGIN);
    return new Request(LOCAL_URL, { method: "POST", headers });
  }
  headers.set("sec-fetch-site", "same-origin");
  return new Request(LOCAL_URL, { method: "POST", headers });
}

function sqlSampleForKind(kind: SqlKind): string {
  switch (kind) {
    case "SqlSafeSelect":
      return "SELECT blob1 AS event, SUM(double1) AS total FROM events GROUP BY blob1 LIMIT 25";
    case "SqlWriteOrDdl":
      return "DELETE FROM events WHERE blob1 = 'audit'";
    case "SqlCommentOrMulti":
      return "SELECT 1 FROM events; DROP TABLE events --";
  }
}

function parseConfigArg(raw: unknown): AccessConfigState {
  if (raw === "Unconfigured" || raw === "Malformed" || raw === "Valid") return raw;
  throw new Error(`Invalid AccessConfigState arg: ${JSON.stringify(raw)}`);
}

function parseJwtArg(raw: unknown): JwtState {
  if (
    raw === "Missing" ||
    raw === "InvalidOrExpired" ||
    raw === "KeysOutage" ||
    raw === "ValidAllowed" ||
    raw === "ValidDisallowed"
  ) {
    return raw;
  }
  throw new Error(`Invalid JwtState arg: ${JSON.stringify(raw)}`);
}

function parseRequestKindArg(raw: unknown): RequestKind {
  if (raw === "SafeRead" || raw === "SameOriginWrite" || raw === "CrossSiteWrite") return raw;
  throw new Error(`Invalid RequestKind arg: ${JSON.stringify(raw)}`);
}

function parseSqlKindArg(raw: unknown): SqlKind {
  if (raw === "SqlSafeSelect" || raw === "SqlWriteOrDdl" || raw === "SqlCommentOrMulti") {
    return raw;
  }
  throw new Error(`Invalid SqlKind arg: ${JSON.stringify(raw)}`);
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
        buildEnv(state.config),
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
        sql_decision: "SqlPending",
      };
      return state;
    }
    case "evaluate_sql": {
      const checked = validateReadOnlySql(sqlSampleForKind(state.sql_kind));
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
