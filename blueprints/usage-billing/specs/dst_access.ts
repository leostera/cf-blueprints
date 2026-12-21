/**
 * Spock `mode = dst` deterministic simulation harness for `specs/billing_access.spock`.
 *
 * Drives the real `handleBillingHttpRequest` implementation under virtual clock progression
 * (`ctx.advance` / `ctx.now()`), testing real RS256 JWT verification, JWT expiry, missing
 * email claims, spoofed email header rejection, CSRF protection, `/mcp`, route isolation,
 * and Stripe HMAC-SHA256 replay window (both expired >300s AND future >300s + malformed).
 */

import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createMemoryKeystone } from "keystonedb/client";
import { BILLING_TABLE, createUsageBillingEngine } from "../src/billing.js";
import { handleBillingHttpRequest, type BillingHttpEnv } from "../src/http.js";
import { computeStripeWebhookSignature } from "../src/stripe.js";

const TEAM_DOMAIN = "acme.cloudflareaccess.com";
const AUD = "a".repeat(64);
const ALLOWED_EMAIL = "ops@example.com";
const DISALLOWED_EMAIL = "intruder@example.com";
const WEBHOOK_SECRET = "whsec_billing_access_dst_secret";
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

const keyPairPromise = generateKeyPair("RS256").then(async (pair) => {
  const publicJwk = await exportJWK(pair.publicKey);
  publicJwk.kid = "billing-dst-kid";
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";
  return {
    privateKey: pair.privateKey,
    jwksJson: JSON.stringify({ keys: [publicJwk] }),
  };
});

function buildEnv(s: SpecState, jwksJson: string): BillingHttpEnv {
  const env: Record<string, string> = {};
  if (s.access_cfg === "Malformed") {
    env["ACCESS_TEAM_DOMAIN"] = "bad-domain";
    env["ACCESS_AUD"] = "not-64-hex";
  } else if (s.access_cfg === "Valid") {
    env["ACCESS_TEAM_DOMAIN"] = TEAM_DOMAIN;
    env["ACCESS_AUD"] = AUD;
    env["ACCESS_ALLOWED_EMAILS"] = ALLOWED_EMAIL;
    env["ACCESS_TEST_JWKS"] = jwksJson;
  }
  if (s.webhook_cfg === "Enabled") {
    env["STRIPE_WEBHOOK_SECRET"] = WEBHOOK_SECRET;
  }
  return env;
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
      throw new Error(`Unexpected HTTP status: ${status}`);
  }
}

const ENV_CHOICES: ReadonlyArray<readonly [AccessConfigState, WebhookConfigState]> = [
  ["Unconfigured", "Disabled"],
  ["Malformed", "Disabled"],
  ["Malformed", "Enabled"],
  ["Valid", "Disabled"],
  ["Unconfigured", "Enabled"],
  ["Valid", "Enabled"],
];

const ADMIN_REQ_CHOICES: ReadonlyArray<readonly [RouteKind, JwtState, boolean]> = [
  ["AdminRead", "Missing", false],
  ["AdminRead", "Missing", true],
  ["AdminSameOriginWrite", "InvalidOrExpired", true],
  ["AdminRead", "ValidMissingEmail", true],
  ["AdminRead", "ValidDisallowed", true],
  ["AdminRead", "ValidAllowed", false],
  ["AdminSameOriginWrite", "ValidAllowed", false],
  ["AdminMcpSameOrigin", "ValidAllowed", false],
  ["AdminCrossSiteWrite", "ValidAllowed", false],
];

const WEBHOOK_SIG_CHOICES: readonly StripeSigState[] = [
  "SigMissing",
  "SigInvalidOrExpired",
  "SigFuture",
  "SigValid",
];

export async function run(ctx: DstContext): Promise<void> {
  const { privateKey, jwksJson } = await keyPairPromise;
  const issuer = `https://${TEAM_DOMAIN}`;
  const engine = createUsageBillingEngine(
    createMemoryKeystone({ now: () => ctx.now() }).open(BILLING_TABLE),
  );

  let state: SpecState = {
    route: "AdminRead",
    access_cfg: "Unconfigured",
    jwt: "Missing",
    spoofed_email_header: false,
    webhook_cfg: "Disabled",
    stripe_sig: "SigMissing",
    decision: "Pending",
  };
  ctx.init(state);

  const signJwt = async (
    email: string | undefined,
    nowSec: number,
    expOffsetSec: number,
  ): Promise<string> => {
    const claims: Record<string, unknown> = email === undefined ? {} : { email };
    return new SignJWT(claims)
      .setProtectedHeader({ alg: "RS256", kid: "billing-dst-kid" })
      .setIssuer(issuer)
      .setAudience(AUD)
      .setIssuedAt(nowSec - 30)
      .setExpirationTime(nowSec + expOffsetSec)
      .sign(privateKey);
  };

  for (let stepIdx = 0; stepIdx < ctx.steps; stepIdx += 1) {
    ctx.advance(1_000 + ctx.int(60_000));
    const nowMs = ctx.now();
    const nowDate = new Date(nowMs);
    const nowSec = Math.floor(nowMs / 1000);

    const bucket = ctx.int(4);
    if (bucket === 0) {
      const choice = ENV_CHOICES[ctx.int(ENV_CHOICES.length)];
      if (choice === undefined) continue;
      state = {
        ...state,
        access_cfg: choice[0],
        webhook_cfg: choice[1],
        decision: "Pending",
      };
      ctx.step("set_env", state, [choice[0], choice[1]]);
    } else if (bucket === 1) {
      const choice = ADMIN_REQ_CHOICES[ctx.int(ADMIN_REQ_CHOICES.length)];
      if (choice === undefined) continue;
      state = {
        ...state,
        route: choice[0],
        jwt: choice[1],
        spoofed_email_header: choice[2],
        decision: "Pending",
      };
      ctx.step("set_admin_request", state, [choice[0], choice[1], choice[2]]);
    } else if (bucket === 2) {
      const sigChoice = WEBHOOK_SIG_CHOICES[ctx.int(WEBHOOK_SIG_CHOICES.length)];
      if (sigChoice === undefined) continue;
      state = {
        ...state,
        route: "StripeWebhook",
        stripe_sig: sigChoice,
        decision: "Pending",
      };
      ctx.step("set_webhook_request", state, [sigChoice]);
    } else {
      let req: Request;
      if (state.route === "StripeWebhook") {
        const rawBody = JSON.stringify({
          id: `evt_dst_http_${stepIdx}`,
          type: "checkout.session.completed",
          data: {
            object: {
              payment_status: "paid",
              client_reference_id: "acct_1",
              metadata: { account_id: "acct_1", credits: "5" },
            },
          },
        });
        const headers = new Headers({ "content-type": "application/json" });
        if (state.stripe_sig === "SigValid") {
          // Test valid signature within 300s clock skew window.
          const jitterSec = ctx.int(120) - 60;
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          const sig = await computeStripeWebhookSignature(
            rawBody,
            WEBHOOK_SECRET,
            nowSec + jitterSec,
          );
          headers.set("stripe-signature", sig);
        } else if (state.stripe_sig === "SigFuture") {
          // Future timestamp beyond +300s replay window.
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          const futureSig = await computeStripeWebhookSignature(
            rawBody,
            WEBHOOK_SECRET,
            nowSec + 301 + ctx.int(600),
          );
          headers.set("stripe-signature", futureSig);
        } else if (state.stripe_sig === "SigInvalidOrExpired") {
          const mode = ctx.int(3);
          if (mode === 0) {
            // Replay-expired signature (> 300s old).
            // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
            const stale = await computeStripeWebhookSignature(
              rawBody,
              WEBHOOK_SECRET,
              nowSec - 301 - ctx.int(600),
            );
            headers.set("stripe-signature", stale);
          } else if (mode === 1) {
            // Tampered signature with wrong secret.
            // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
            const bad = await computeStripeWebhookSignature(rawBody, "whsec_wrong", nowSec);
            headers.set("stripe-signature", bad);
          } else {
            // Malformed header (duplicate t=, non-hex v1, etc.).
            headers.set("stripe-signature", `t=${nowSec},t=${nowSec},v1=not-hex`);
          }
        }
        req = new Request(`${LOCAL_BASE}/webhooks/stripe`, {
          method: "POST",
          headers,
          body: rawBody,
        });
      } else {
        const headers = new Headers();
        if (state.spoofed_email_header) {
          headers.set(SPOOFED_HEADER, ALLOWED_EMAIL);
        }
        if (state.jwt === "ValidAllowed") {
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          headers.set("cf-access-jwt-assertion", await signJwt(ALLOWED_EMAIL, nowSec, 3600));
        } else if (state.jwt === "ValidDisallowed") {
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          headers.set("cf-access-jwt-assertion", await signJwt(DISALLOWED_EMAIL, nowSec, 3600));
        } else if (state.jwt === "ValidMissingEmail") {
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          headers.set("cf-access-jwt-assertion", await signJwt(undefined, nowSec, 3600));
        } else if (state.jwt === "InvalidOrExpired") {
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          headers.set("cf-access-jwt-assertion", await signJwt(ALLOWED_EMAIL, nowSec, -120));
        }

        if (state.route === "AdminRead") {
          req = new Request(`${LOCAL_BASE}/admin/api/accounts/acct_1/summary`, {
            method: "GET",
            headers,
          });
        } else if (state.route === "AdminMcpSameOrigin") {
          headers.set("content-type", "application/json");
          headers.set("sec-fetch-site", "same-origin");
          headers.set("origin", LOCAL_BASE);
          req = new Request(`${LOCAL_BASE}/mcp`, {
            method: "POST",
            headers,
            body: JSON.stringify({ jsonrpc: "2.0", id: stepIdx, method: "tools/list" }),
          });
        } else {
          headers.set("content-type", "application/json");
          if (state.route === "AdminSameOriginWrite") {
            headers.set("sec-fetch-site", "same-origin");
            headers.set("origin", LOCAL_BASE);
          } else {
            headers.set("sec-fetch-site", "cross-site");
            headers.set("origin", EVIL_ORIGIN);
          }
          req = new Request(`${LOCAL_BASE}/admin/api/accounts/acct_1/grant`, {
            method: "POST",
            headers,
            body: JSON.stringify({
              credits: 5,
              reason: "dst-grant",
              idempotencyKey: `dst_${stepIdx}`,
            }),
          });
        }
      }

      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
      const res = await handleBillingHttpRequest(req, buildEnv(state, jwksJson), engine, nowDate);
      state = {
        ...state,
        decision: statusToDecision(res.status),
      };
      ctx.step("evaluate_http", state);
    }
  }
}
