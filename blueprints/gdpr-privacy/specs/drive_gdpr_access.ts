#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/gdpr_access.spock`.
 *
 * Drives the real `handleGdprHttpRequest` + `checkOperatorAccess` implementation
 * over line-delimited JSON stdio with real RS256 JWTs signed via `jose`.
 */

import { createInterface } from "node:readline";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createMemoryKeystone } from "keystonedb/client";
import type { JwtVerifier } from "../src/access.js";
import { createGdprEngine, GDPR_TABLE } from "../src/gdpr.js";
import { handleGdprHttpRequest, type GdprHttpEnv } from "../src/http.js";
import { isPlainRecord } from "../src/types.js";

const TEAM_DOMAIN = "acme.cloudflareaccess.com";
const AUD = "b".repeat(64);
const ALLOWED_EMAIL = "privacy-ops@example.com";
const DISALLOWED_EMAIL = "intruder@example.com";
const LOCAL_ADMIN_URL = ["http:", "", "127.0.0.1", "admin", "api", "stats"].join("/");
const LOCAL_MCP_URL = ["http:", "", "127.0.0.1", "mcp"].join("/");
const LOCAL_PRIVACY_URL = ["http:", "", "127.0.0.1", "privacy"].join("/");
const EVIL_ORIGIN = ["https:", "", "evil.example"].join("/");
const SPOOFED_HEADER = ["Cf", "Access", "Authenticated", "User", "Email"].join("-");

type RouteKind = "OperatorRoute" | "PrivacyRoute";
type AccessConfigState = "Unconfigured" | "PartialConfig" | "Malformed" | "Valid" | "KeysDown";
type JwtState = "Missing" | "InvalidOrExpired" | "MissingEmail" | "ValidAllowed" | "ValidDisallowed";
type RequestKind = "SafeRead" | "SameOriginWrite" | "CrossSiteWrite";
type HttpDecision =
  | "Pending"
  | "Granted"
  | "PrivacyServed"
  | "Denied404"
  | "Denied503"
  | "Denied401"
  | "Denied403";

interface SpecState {
  readonly route: RouteKind;
  readonly privacy_enabled: boolean;
  readonly config: AccessConfigState;
  readonly jwt: JwtState;
  readonly spoofed_email_header: boolean;
  readonly req_kind: RequestKind;
  readonly decision: HttpDecision;
  readonly total_evaluated: number;
  readonly total_granted: number;
  readonly total_denied: number;
  readonly total_privacy_served: number;
}

const keyPair = await generateKeyPair("RS256");
const publicJwk = await exportJWK(keyPair.publicKey);
publicJwk.kid = "gdpr-test-key-1";
publicJwk.alg = "RS256";
publicJwk.use = "sig";
const TEST_JWKS = JSON.stringify({ keys: [publicJwk] });

const issuer = `https://${TEAM_DOMAIN}`;
const nowEpochSec = Math.floor(Date.now() / 1000);

const validAllowedJwt = await new SignJWT({ email: ALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "gdpr-test-key-1" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowEpochSec - 30)
  .setExpirationTime(nowEpochSec + 3600)
  .sign(keyPair.privateKey);

const validDisallowedJwt = await new SignJWT({ email: DISALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "gdpr-test-key-1" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowEpochSec - 30)
  .setExpirationTime(nowEpochSec + 3600)
  .sign(keyPair.privateKey);

const missingEmailJwt = await new SignJWT({ sub: "user-no-email" })
  .setProtectedHeader({ alg: "RS256", kid: "gdpr-test-key-1" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowEpochSec - 30)
  .setExpirationTime(nowEpochSec + 3600)
  .sign(keyPair.privateKey);

const expiredJwt = await new SignJWT({ email: ALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "gdpr-test-key-1" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowEpochSec - 7200)
  .setExpirationTime(nowEpochSec - 3600)
  .sign(keyPair.privateKey);

const keysDownVerifier: JwtVerifier = async () => ({
  valid: false,
  reason: "keys_unavailable",
});

const engine = createGdprEngine(createMemoryKeystone().open(GDPR_TABLE));

let state: SpecState = {
  route: "OperatorRoute",
  privacy_enabled: false,
  config: "Unconfigured",
  jwt: "Missing",
  spoofed_email_header: false,
  req_kind: "SafeRead",
  decision: "Pending",
  total_evaluated: 0,
  total_granted: 0,
  total_denied: 0,
  total_privacy_served: 0,
};

function resetState(): SpecState {
  state = {
    route: "OperatorRoute",
    privacy_enabled: false,
    config: "Unconfigured",
    jwt: "Missing",
    spoofed_email_header: false,
    req_kind: "SafeRead",
    decision: "Pending",
    total_evaluated: 0,
    total_granted: 0,
    total_denied: 0,
    total_privacy_served: 0,
  };
  return state;
}

function buildEnv(s: SpecState): GdprHttpEnv {
  const privacyFlag = s.privacy_enabled ? "true" : "false";
  if (s.config === "Unconfigured") {
    return { PRIVACY_NOTICE_ENABLED: privacyFlag };
  }
  if (s.config === "PartialConfig") {
    return {
      PRIVACY_NOTICE_ENABLED: privacyFlag,
      ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    };
  }
  if (s.config === "Malformed") {
    return {
      PRIVACY_NOTICE_ENABLED: privacyFlag,
      ACCESS_TEAM_DOMAIN: "bad-domain.example",
      ACCESS_AUD: "bad-aud",
      ACCESS_TEST_JWKS: TEST_JWKS,
    };
  }
  return {
    PRIVACY_NOTICE_ENABLED: privacyFlag,
    ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    ACCESS_AUD: AUD,
    ACCESS_ALLOWED_EMAILS: ALLOWED_EMAIL,
    ACCESS_TEST_JWKS: TEST_JWKS,
  };
}

function buildRequest(s: SpecState): Request {
  const headers = new Headers();
  if (s.jwt === "ValidAllowed") {
    headers.set("cf-access-jwt-assertion", validAllowedJwt);
  } else if (s.jwt === "ValidDisallowed") {
    headers.set("cf-access-jwt-assertion", validDisallowedJwt);
  } else if (s.jwt === "MissingEmail") {
    headers.set("cf-access-jwt-assertion", missingEmailJwt);
  } else if (s.jwt === "InvalidOrExpired") {
    headers.set("cf-access-jwt-assertion", expiredJwt);
  }
  if (s.spoofed_email_header) {
    headers.set(SPOOFED_HEADER, ALLOWED_EMAIL);
  }

  if (s.route === "PrivacyRoute") {
    return new Request(LOCAL_PRIVACY_URL, { method: "GET", headers });
  }

  if (s.req_kind === "SafeRead") {
    return new Request(LOCAL_ADMIN_URL, { method: "GET", headers });
  }

  headers.set("content-type", "application/json");
  const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" });
  if (s.req_kind === "CrossSiteWrite") {
    headers.set("sec-fetch-site", "cross-site");
    headers.set("origin", EVIL_ORIGIN);
    return new Request(LOCAL_MCP_URL, { method: "POST", headers, body });
  }
  headers.set("sec-fetch-site", "same-origin");
  return new Request(LOCAL_MCP_URL, { method: "POST", headers, body });
}

function parseRouteArg(raw: unknown): RouteKind {
  if (raw === "OperatorRoute" || raw === "PrivacyRoute") return raw;
  throw new Error(`Invalid RouteKind arg: ${JSON.stringify(raw)}`);
}

function parseConfigArg(raw: unknown): AccessConfigState {
  if (
    raw === "Unconfigured" ||
    raw === "PartialConfig" ||
    raw === "Malformed" ||
    raw === "Valid" ||
    raw === "KeysDown"
  ) {
    return raw;
  }
  throw new Error(`Invalid AccessConfigState arg: ${JSON.stringify(raw)}`);
}

function parseJwtArg(raw: unknown): JwtState {
  if (
    raw === "Missing" ||
    raw === "InvalidOrExpired" ||
    raw === "MissingEmail" ||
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
    case "set_privacy_flag": {
      const enabled = args[0];
      if (typeof enabled !== "boolean") {
        throw new Error(`Invalid boolean arg: ${JSON.stringify(enabled)}`);
      }
      state = { ...state, privacy_enabled: enabled, decision: "Pending" };
      return state;
    }
    case "set_config": {
      state = { ...state, config: parseConfigArg(args[0]), decision: "Pending" };
      return state;
    }
    case "set_request": {
      const spoofed = args[2];
      if (typeof spoofed !== "boolean") {
        throw new Error(`Invalid boolean arg: ${JSON.stringify(spoofed)}`);
      }
      state = {
        ...state,
        route: parseRouteArg(args[0]),
        jwt: parseJwtArg(args[1]),
        spoofed_email_header: spoofed,
        req_kind: parseRequestKindArg(args[3]),
        decision: "Pending",
      };
      return state;
    }
    case "evaluate_http": {
      const verifier = state.config === "KeysDown" ? keysDownVerifier : undefined;
      const response = await handleGdprHttpRequest(
        buildRequest(state),
        buildEnv(state),
        engine,
        new Date(),
        verifier,
      );
      let nextDecision: HttpDecision;
      if (response.status === 200) {
        nextDecision = state.route === "PrivacyRoute" ? "PrivacyServed" : "Granted";
      } else if (response.status === 404) {
        nextDecision = "Denied404";
      } else if (response.status === 503) {
        nextDecision = "Denied503";
      } else if (response.status === 401) {
        nextDecision = "Denied401";
      } else if (response.status === 403) {
        nextDecision = "Denied403";
      } else {
        throw new Error(`Unexpected HTTP status ${response.status}`);
      }
      state = {
        ...state,
        decision: nextDecision,
        total_evaluated: state.total_evaluated + 1,
        total_granted: state.total_granted + (nextDecision === "Granted" ? 1 : 0),
        total_privacy_served:
          state.total_privacy_served + (nextDecision === "PrivacyServed" ? 1 : 0),
        total_denied:
          state.total_denied +
          (nextDecision === "Granted" || nextDecision === "PrivacyServed" ? 0 : 1),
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
