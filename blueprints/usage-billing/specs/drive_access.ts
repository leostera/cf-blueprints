#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/billing_access.spock`.
 *
 * Drives the real `handleBillingHttpRequest` implementation with real RS256 Access JWTs
 * (signed via `jose`) and real WebCrypto HMAC-SHA256 Stripe webhook signatures across
 * `/admin/api/*`, `/mcp`, and `/webhooks/stripe`.
 */

import { createInterface } from "node:readline";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createMemoryKeystone } from "keystonedb/client";
import { BILLING_TABLE, createUsageBillingEngine } from "../src/billing.js";
import { handleBillingHttpRequest, type BillingHttpEnv } from "../src/http.js";
import { computeStripeWebhookSignature } from "../src/stripe.js";
import { isPlainRecord } from "../src/types.js";

const TEAM_DOMAIN = "acme.cloudflareaccess.com";
const AUD = "a".repeat(64);
const ALLOWED_EMAIL = "ops@example.com";
const DISALLOWED_EMAIL = "intruder@example.com";
const WEBHOOK_SECRET = "whsec_billing_access_drive_secret";
const LOCAL_BASE = ["http:", "", "127.0.0.1"].join("/");
const EVIL_ORIGIN = ["https:", "", "evil.example"].join("/");
const SPOOFED_HEADER = ["Cf", "Access", "Authenticated", "User", "Email"].join("-");

type RouteKind =
  | "AdminRead"
  | "AdminSameOriginWrite"
  | "AdminCrossSiteWrite"
  | "AdminMcpSameOrigin"
  | "StripeWebhook";
type AccessConfigState = "Unconfigured" | "Malformed" | "Valid";
type JwtState =
  | "Missing"
  | "InvalidOrExpired"
  | "ValidMissingEmail"
  | "ValidAllowed"
  | "ValidDisallowed";
type WebhookConfigState = "Disabled" | "Enabled";
type StripeSigState = "SigMissing" | "SigInvalidOrExpired" | "SigFuture" | "SigValid";
type HttpDecision =
  | "Pending"
  | "Granted"
  | "Denied400"
  | "Denied401"
  | "Denied403"
  | "Denied404"
  | "Denied503";

interface SpecState {
  readonly route: RouteKind;
  readonly access_cfg: AccessConfigState;
  readonly jwt: JwtState;
  readonly spoofed_email_header: boolean;
  readonly webhook_cfg: WebhookConfigState;
  readonly stripe_sig: StripeSigState;
  readonly decision: HttpDecision;
}

const keyPair = await generateKeyPair("RS256");
const publicJwk = await exportJWK(keyPair.publicKey);
publicJwk.kid = "billing-access-kid";
publicJwk.alg = "RS256";
publicJwk.use = "sig";
const TEST_JWKS = JSON.stringify({ keys: [publicJwk] });

const issuer = `https://${TEAM_DOMAIN}`;
const nowDate = new Date();
const nowSec = Math.floor(nowDate.getTime() / 1000);

const validAllowedJwt = await new SignJWT({ email: ALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "billing-access-kid" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowSec - 30)
  .setExpirationTime(nowSec + 3600)
  .sign(keyPair.privateKey);

const validDisallowedJwt = await new SignJWT({ email: DISALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "billing-access-kid" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowSec - 30)
  .setExpirationTime(nowSec + 3600)
  .sign(keyPair.privateKey);

const validMissingEmailJwt = await new SignJWT({})
  .setProtectedHeader({ alg: "RS256", kid: "billing-access-kid" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowSec - 30)
  .setExpirationTime(nowSec + 3600)
  .sign(keyPair.privateKey);

const expiredJwt = await new SignJWT({ email: ALLOWED_EMAIL })
  .setProtectedHeader({ alg: "RS256", kid: "billing-access-kid" })
  .setIssuer(issuer)
  .setAudience(AUD)
  .setIssuedAt(nowSec - 7200)
  .setExpirationTime(nowSec - 3600)
  .sign(keyPair.privateKey);

let engine = createUsageBillingEngine(createMemoryKeystone().open(BILLING_TABLE));
let seqCounter = 0;

let state: SpecState = {
  route: "AdminRead",
  access_cfg: "Unconfigured",
  jwt: "Missing",
  spoofed_email_header: false,
  webhook_cfg: "Disabled",
  stripe_sig: "SigMissing",
  decision: "Pending",
};

function resetState(): SpecState {
  engine = createUsageBillingEngine(createMemoryKeystone().open(BILLING_TABLE));
  seqCounter = 0;
  state = {
    route: "AdminRead",
    access_cfg: "Unconfigured",
    jwt: "Missing",
    spoofed_email_header: false,
    webhook_cfg: "Disabled",
    stripe_sig: "SigMissing",
    decision: "Pending",
  };
  return state;
}

function buildEnv(s: SpecState): BillingHttpEnv {
  const env: Record<string, string> = {};
  if (s.access_cfg === "Malformed") {
    env["ACCESS_TEAM_DOMAIN"] = "not-a-valid-domain";
    env["ACCESS_AUD"] = "short";
  } else if (s.access_cfg === "Valid") {
    env["ACCESS_TEAM_DOMAIN"] = TEAM_DOMAIN;
    env["ACCESS_AUD"] = AUD;
    env["ACCESS_ALLOWED_EMAILS"] = ALLOWED_EMAIL;
    env["ACCESS_TEST_JWKS"] = TEST_JWKS;
  }
  if (s.webhook_cfg === "Enabled") {
    env["STRIPE_WEBHOOK_SECRET"] = WEBHOOK_SECRET;
  }
  return env;
}

async function buildRequest(s: SpecState): Promise<Request> {
  seqCounter += 1;
  if (s.route === "StripeWebhook") {
    const rawBody = JSON.stringify({
      id: `evt_access_${seqCounter}`,
      type: "checkout.session.completed",
      data: {
        object: {
          payment_status: "paid",
          client_reference_id: "acct_1",
          metadata: { account_id: "acct_1", credits: "10" },
        },
      },
    });
    const headers = new Headers({ "content-type": "application/json" });
    if (s.stripe_sig === "SigValid") {
      const sig = await computeStripeWebhookSignature(rawBody, WEBHOOK_SECRET, nowSec);
      headers.set("stripe-signature", sig);
    } else if (s.stripe_sig === "SigInvalidOrExpired") {
      const staleSig = await computeStripeWebhookSignature(rawBody, WEBHOOK_SECRET, nowSec - 600);
      headers.set("stripe-signature", staleSig);
    } else if (s.stripe_sig === "SigFuture") {
      const futureSig = await computeStripeWebhookSignature(rawBody, WEBHOOK_SECRET, nowSec + 600);
      headers.set("stripe-signature", futureSig);
    }
    return new Request(`${LOCAL_BASE}/webhooks/stripe`, {
      method: "POST",
      headers,
      body: rawBody,
    });
  }

  const headers = new Headers();
  if (s.spoofed_email_header) {
    headers.set(SPOOFED_HEADER, ALLOWED_EMAIL);
  }
  if (s.jwt === "ValidAllowed") {
    headers.set("cf-access-jwt-assertion", validAllowedJwt);
  } else if (s.jwt === "ValidDisallowed") {
    headers.set("cf-access-jwt-assertion", validDisallowedJwt);
  } else if (s.jwt === "ValidMissingEmail") {
    headers.set("cf-access-jwt-assertion", validMissingEmailJwt);
  } else if (s.jwt === "InvalidOrExpired") {
    headers.set("cf-access-jwt-assertion", expiredJwt);
  }

  if (s.route === "AdminRead") {
    return new Request(`${LOCAL_BASE}/admin/api/accounts/acct_1/summary`, {
      method: "GET",
      headers,
    });
  }

  headers.set("content-type", "application/json");
  if (s.route === "AdminMcpSameOrigin") {
    headers.set("sec-fetch-site", "same-origin");
    headers.set("origin", LOCAL_BASE);
    return new Request(`${LOCAL_BASE}/mcp`, {
      method: "POST",
      headers,
      body: JSON.stringify({ jsonrpc: "2.0", id: seqCounter, method: "tools/list" }),
    });
  }

  if (s.route === "AdminSameOriginWrite") {
    headers.set("sec-fetch-site", "same-origin");
    headers.set("origin", LOCAL_BASE);
  } else {
    headers.set("sec-fetch-site", "cross-site");
    headers.set("origin", EVIL_ORIGIN);
  }

  return new Request(`${LOCAL_BASE}/admin/api/accounts/acct_1/grant`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      credits: 10,
      reason: "drive-test",
      idempotencyKey: `k_${seqCounter}`,
    }),
  });
}

function statusToDecision(status: number): HttpDecision {
  switch (status) {
    case 200:
      return "Granted";
    case 400:
      return "Denied400";
    case 401:
      return "Denied401";
    case 403:
      return "Denied403";
    case 404:
      return "Denied404";
    case 503:
      return "Denied503";
    default:
      throw new Error(`Unexpected HTTP status from handleBillingHttpRequest: ${status}`);
  }
}

function stripQualifier(action: string): string {
  const idx = action.lastIndexOf("::");
  return idx >= 0 ? action.slice(idx + 2) : action;
}

function parseRouteArg(raw: unknown): RouteKind {
  if (
    raw === "AdminRead" ||
    raw === "AdminSameOriginWrite" ||
    raw === "AdminCrossSiteWrite" ||
    raw === "AdminMcpSameOrigin" ||
    raw === "StripeWebhook"
  ) {
    return raw;
  }
  throw new Error(`Invalid RouteKind arg: ${String(raw)}`);
}

function parseAccessConfigArg(raw: unknown): AccessConfigState {
  if (raw === "Unconfigured" || raw === "Malformed" || raw === "Valid") return raw;
  throw new Error(`Invalid AccessConfigState arg: ${String(raw)}`);
}

function parseJwtArg(raw: unknown): JwtState {
  if (
    raw === "Missing" ||
    raw === "InvalidOrExpired" ||
    raw === "ValidMissingEmail" ||
    raw === "ValidAllowed" ||
    raw === "ValidDisallowed"
  ) {
    return raw;
  }
  throw new Error(`Invalid JwtState arg: ${String(raw)}`);
}

function parseWebhookConfigArg(raw: unknown): WebhookConfigState {
  if (raw === "Disabled" || raw === "Enabled") return raw;
  throw new Error(`Invalid WebhookConfigState arg: ${String(raw)}`);
}

function parseStripeSigArg(raw: unknown): StripeSigState {
  if (
    raw === "SigMissing" ||
    raw === "SigInvalidOrExpired" ||
    raw === "SigFuture" ||
    raw === "SigValid"
  ) {
    return raw;
  }
  throw new Error(`Invalid StripeSigState arg: ${String(raw)}`);
}

async function handleAction(rawAction: string, args: readonly unknown[]): Promise<SpecState> {
  switch (stripQualifier(rawAction)) {
    case "set_env": {
      state = {
        ...state,
        access_cfg: parseAccessConfigArg(args[0]),
        webhook_cfg: parseWebhookConfigArg(args[1]),
        decision: "Pending",
      };
      return state;
    }
    case "set_admin_request": {
      const spoofed = args[2];
      if (typeof spoofed !== "boolean") {
        throw new Error(`Invalid spoofed boolean arg: ${String(spoofed)}`);
      }
      state = {
        ...state,
        route: parseRouteArg(args[0]),
        jwt: parseJwtArg(args[1]),
        spoofed_email_header: spoofed,
        decision: "Pending",
      };
      return state;
    }
    case "set_webhook_request": {
      state = {
        ...state,
        route: "StripeWebhook",
        stripe_sig: parseStripeSigArg(args[0]),
        decision: "Pending",
      };
      return state;
    }
    case "evaluate_http": {
      const req = await buildRequest(state);
      const res = await handleBillingHttpRequest(req, buildEnv(state), engine, nowDate);
      state = {
        ...state,
        decision: statusToDecision(res.status),
      };
      return state;
    }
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
