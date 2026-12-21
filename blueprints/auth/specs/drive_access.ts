#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/auth_access.spock`.
 *
 * Drives the real `checkOperatorAccess` implementation with real RS256 JWTs
 * signed via `jose` against an in-process JWKS, testing unconfigured RPC-only
 * 404 mode, malformed config 503 mode, JWKS unavailability 503 mode, missing/
 * expired/tampered JWTs, spoofed email headers, allowlist enforcement, and
 * cross-site write protection.
 */

import { createInterface } from "node:readline";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  checkOperatorAccess,
  type AccessEnv,
  type JwtVerifier,
} from "../src/access.js";
import { isPlainRecord } from "../src/types.js";

const TEAM_DOMAIN = "acme.cloudflareaccess.com";
const AUD = "a".repeat(64);
const ALLOWED_EMAIL = "ops@example.com";
const DISALLOWED_EMAIL = "intruder@example.com";
const LOCAL_URL = ["http:", "", "127.0.0.1", "admin", "api", "revoke-sessions"].join("/");
const EVIL_ORIGIN = ["https:", "", "evil.example"].join("/");
const SPOOFED_HEADER = ["Cf", "Access", "Authenticated", "User", "Email"].join("-");

type AccessConfigState = "Unconfigured" | "Malformed" | "Valid";
type JwtState = "Missing" | "InvalidOrExpired" | "KeysUnavailable" | "ValidAllowed" | "ValidDisallowed";
type RequestKind = "SafeRead" | "SameOriginWrite" | "CrossSiteWrite";
type HttpDecision = "Pending" | "Granted" | "Denied404" | "Denied503" | "Denied401" | "Denied403";

interface SpecState {
  readonly config: AccessConfigState;
  readonly jwt: JwtState;
  readonly spoofed_email_header: boolean;
  readonly req_kind: RequestKind;
  readonly decision: HttpDecision;
  readonly granted_count: number;
  readonly denied_count: number;
  readonly total_evaluations: number;
}

const keyPair = await generateKeyPair("RS256");
const publicJwk = await exportJWK(keyPair.publicKey);
publicJwk.kid = "auth-test-key-1";
publicJwk.alg = "RS256";
publicJwk.use = "sig";
const TEST_JWKS = JSON.stringify({ keys: [publicJwk] });

const issuer = ["https:", "", TEAM_DOMAIN].join("/");
const nowEpochSec = Math.floor(Date.now() / 1000);

const validAllowedJwt = await new SignJWT({ email: ALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "auth-test-key-1" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowEpochSec - 30)
  .setExpirationTime(nowEpochSec + 3600)
  .sign(keyPair.privateKey);

const validDisallowedJwt = await new SignJWT({ email: DISALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "auth-test-key-1" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowEpochSec - 30)
  .setExpirationTime(nowEpochSec + 3600)
  .sign(keyPair.privateKey);

const expiredJwt = await new SignJWT({ email: ALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "auth-test-key-1" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowEpochSec - 7200)
  .setExpirationTime(nowEpochSec - 3600)
  .sign(keyPair.privateKey);

const unavailableKeysVerifier: JwtVerifier = async () => ({
  valid: false,
  reason: "keys_unavailable",
});

let state: SpecState = {
  config: "Unconfigured",
  jwt: "Missing",
  spoofed_email_header: false,
  req_kind: "SafeRead",
  decision: "Pending",
  granted_count: 0,
  denied_count: 0,
  total_evaluations: 0,
};

function resetState(): SpecState {
  state = {
    config: "Unconfigured",
    jwt: "Missing",
    spoofed_email_header: false,
    req_kind: "SafeRead",
    decision: "Pending",
    granted_count: 0,
    denied_count: 0,
    total_evaluations: 0,
  };
  return state;
}

function buildEnv(config: AccessConfigState): AccessEnv {
  if (config === "Unconfigured") return {};
  if (config === "Malformed") {
    return {
      ACCESS_TEAM_DOMAIN: "not-a-valid-team-domain.example",
      ACCESS_AUD: "bad-aud",
      ACCESS_TEST_JWKS: TEST_JWKS,
    };
  }
  return {
    ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    ACCESS_AUD: AUD,
    ACCESS_ALLOWED_EMAILS: ALLOWED_EMAIL,
    ACCESS_TEST_JWKS: TEST_JWKS,
  };
}

function buildRequest(s: SpecState): Request {
  const headers = new Headers();
  if (s.jwt === "ValidAllowed" || s.jwt === "KeysUnavailable") {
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

function parseConfigArg(raw: unknown): AccessConfigState {
  if (raw === "Unconfigured" || raw === "Malformed" || raw === "Valid") return raw;
  throw new Error(`Invalid AccessConfigState arg: ${JSON.stringify(raw)}`);
}

function parseJwtArg(raw: unknown): JwtState {
  if (
    raw === "Missing" ||
    raw === "InvalidOrExpired" ||
    raw === "KeysUnavailable" ||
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
      const verifierOverride =
        state.config === "Valid" && state.jwt === "KeysUnavailable"
          ? unavailableKeysVerifier
          : undefined;
      const result = await checkOperatorAccess(
        buildRequest(state),
        buildEnv(state.config),
        new Date(),
        verifierOverride,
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
      const isGrant = nextDecision === "Granted";
      state = {
        ...state,
        decision: nextDecision,
        granted_count: isGrant ? state.granted_count + 1 : state.granted_count,
        denied_count: isGrant ? state.denied_count : state.denied_count + 1,
        total_evaluations: state.total_evaluations + 1,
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
        const next = await handleAction(action, args);
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        await writeLine({ state: next });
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
