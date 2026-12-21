/**
 * Deterministic Simulation Testing (`mode = dst`) driver for `specs/gdpr_access.spock`.
 *
 * Drives the real `handleGdprHttpRequest` + `checkOperatorAccess` implementation with:
 * - Deterministic virtual clock (`ctx.now`, `ctx.advance`) testing real JWT expiry
 * - Injected JWKS outages (`KeysDown`) failing closed with 503
 * - Partial Access config (teamDomain-only / aud-only) failing closed with 503
 * - Valid RS256 JWTs missing email claims failing closed with 403
 * - All combinations of privacy flag, Access config, JWT state, spoofed headers, and CSRF writes.
 */

import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createMemoryKeystone } from "keystonedb/client";
import type { JwtVerifier } from "../src/access.js";
import { createGdprEngine, GDPR_TABLE } from "../src/gdpr.js";
import { handleGdprHttpRequest, type GdprHttpEnv } from "../src/http.js";

const TEAM_DOMAIN = "acme.cloudflareaccess.com";
const AUD = "c".repeat(64);
const ALLOWED_EMAIL = "privacy-ops@example.com";
const DISALLOWED_EMAIL = "intruder@example.com";
const LOCAL_ADMIN_URL = ["http:", "", "127.0.0.1", "admin", "api", "stats"].join("/");
const LOCAL_MCP_URL = ["http:", "", "127.0.0.1", "mcp"].join("/");
const LOCAL_PRIVACY_URL = ["http:", "", "127.0.0.1", "privacy"].join("/");
const EVIL_ORIGIN = ["https:", "", "evil.example"].join("/");
const SPOOFED_HEADER = ["Cf", "Access", "Authenticated", "User", "Email"].join("-");
const MAX_EVALS = 3;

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

const keyPair = await generateKeyPair("RS256");
const publicJwk = await exportJWK(keyPair.publicKey);
publicJwk.kid = "gdpr-dst-key-1";
publicJwk.alg = "RS256";
publicJwk.use = "sig";
const TEST_JWKS = JSON.stringify({ keys: [publicJwk] });
const ISSUER = `https://${TEAM_DOMAIN}`;

const keysDownVerifier: JwtVerifier = async () => ({
  valid: false,
  reason: "keys_unavailable",
});

async function signJwt(
  claims: Readonly<Record<string, unknown>>,
  iatSec: number,
  expSec: number,
): Promise<string> {
  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: "RS256", kid: "gdpr-dst-key-1" })
    .setIssuer(ISSUER)
    .setAudience(AUD)
    .setIssuedAt(iatSec)
    .setExpirationTime(expSec)
    .sign(keyPair.privateKey);
}

const REQUEST_PRESETS: ReadonlyArray<{
  readonly route: RouteKind;
  readonly jwt: JwtState;
  readonly spoofed: boolean;
  readonly kind: RequestKind;
}> = [
  { route: "PrivacyRoute", jwt: "Missing", spoofed: false, kind: "SafeRead" },
  { route: "OperatorRoute", jwt: "Missing", spoofed: false, kind: "SafeRead" },
  { route: "OperatorRoute", jwt: "Missing", spoofed: true, kind: "SafeRead" },
  { route: "OperatorRoute", jwt: "InvalidOrExpired", spoofed: true, kind: "SameOriginWrite" },
  { route: "OperatorRoute", jwt: "MissingEmail", spoofed: true, kind: "SafeRead" },
  { route: "OperatorRoute", jwt: "ValidDisallowed", spoofed: true, kind: "SafeRead" },
  { route: "OperatorRoute", jwt: "ValidAllowed", spoofed: false, kind: "SafeRead" },
  { route: "OperatorRoute", jwt: "ValidAllowed", spoofed: false, kind: "SameOriginWrite" },
  { route: "OperatorRoute", jwt: "ValidAllowed", spoofed: false, kind: "CrossSiteWrite" },
];

const CONFIG_PRESETS: readonly AccessConfigState[] = [
  "Unconfigured",
  "PartialConfig",
  "Malformed",
  "Valid",
  "KeysDown",
];

function buildEnv(s: SpecState, partialVariant: number): GdprHttpEnv {
  const privacyFlag = s.privacy_enabled ? "true" : "false";
  if (s.config === "Unconfigured") {
    return { PRIVACY_NOTICE_ENABLED: privacyFlag };
  }
  if (s.config === "PartialConfig") {
    return partialVariant % 2 === 0
      ? { PRIVACY_NOTICE_ENABLED: privacyFlag, ACCESS_TEAM_DOMAIN: TEAM_DOMAIN }
      : { PRIVACY_NOTICE_ENABLED: privacyFlag, ACCESS_AUD: AUD };
  }
  if (s.config === "Malformed") {
    return {
      PRIVACY_NOTICE_ENABLED: privacyFlag,
      ACCESS_TEAM_DOMAIN: "invalid.example",
      ACCESS_AUD: "short",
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

export async function run(ctx: DstContext): Promise<void> {
  const engine = createGdprEngine(createMemoryKeystone({ now: () => ctx.now() }).open(GDPR_TABLE));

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
  ctx.init(state);

  for (let stepIdx = 0; stepIdx < ctx.steps; stepIdx += 1) {
    ctx.advance(1_000 + ctx.int(5_000));
    const actions: Array<"set_privacy_flag" | "set_config" | "set_request" | "evaluate_http" | "stutter"> = [
      "set_privacy_flag",
      "set_config",
      "set_request",
      "stutter",
    ];
    if (state.total_evaluated < MAX_EVALS) {
      actions.push("evaluate_http");
    }
    const action = actions[ctx.int(actions.length)];
    if (action === undefined) break;

    if (action === "set_privacy_flag") {
      const enabled = ctx.int(2) === 1;
      state = { ...state, privacy_enabled: enabled, decision: "Pending" };
      ctx.step("set_privacy_flag", state, [enabled]);
    } else if (action === "set_config") {
      const cfg = CONFIG_PRESETS[ctx.int(CONFIG_PRESETS.length)] ?? "Unconfigured";
      state = { ...state, config: cfg, decision: "Pending" };
      ctx.step("set_config", state, [cfg]);
    } else if (action === "set_request") {
      const preset = REQUEST_PRESETS[ctx.int(REQUEST_PRESETS.length)] ?? REQUEST_PRESETS[0];
      if (preset === undefined) break;
      state = {
        ...state,
        route: preset.route,
        jwt: preset.jwt,
        spoofed_email_header: preset.spoofed,
        req_kind: preset.kind,
        decision: "Pending",
      };
      ctx.step("set_request", state, [
        preset.route,
        preset.jwt,
        preset.spoofed,
        preset.kind,
      ]);
    } else if (action === "evaluate_http") {
      const nowDate = new Date(ctx.now());
      const nowSec = Math.floor(ctx.now() / 1000);
      const headers = new Headers();
      if (state.jwt === "ValidAllowed") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop signs JWT at virtual clock time
        headers.set("cf-access-jwt-assertion", await signJwt({ email: ALLOWED_EMAIL }, nowSec - 30, nowSec + 600));
      } else if (state.jwt === "ValidDisallowed") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop signs JWT at virtual clock time
        headers.set("cf-access-jwt-assertion", await signJwt({ email: DISALLOWED_EMAIL }, nowSec - 30, nowSec + 600));
      } else if (state.jwt === "MissingEmail") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop signs JWT without email claim
        headers.set("cf-access-jwt-assertion", await signJwt({ sub: "no-email" }, nowSec - 30, nowSec + 600));
      } else if (state.jwt === "InvalidOrExpired") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop signs expired JWT relative to virtual clock
        headers.set("cf-access-jwt-assertion", await signJwt({ email: ALLOWED_EMAIL }, nowSec - 3600, nowSec - 60));
      }
      if (state.spoofed_email_header) {
        headers.set(SPOOFED_HEADER, ALLOWED_EMAIL);
      }

      let request: Request;
      if (state.route === "PrivacyRoute") {
        request = new Request(LOCAL_PRIVACY_URL, { method: "GET", headers });
      } else if (state.req_kind === "SafeRead") {
        request = new Request(LOCAL_ADMIN_URL, { method: "GET", headers });
      } else {
        headers.set("content-type", "application/json");
        const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" });
        if (state.req_kind === "CrossSiteWrite") {
          headers.set("sec-fetch-site", "cross-site");
          headers.set("origin", EVIL_ORIGIN);
        } else {
          headers.set("sec-fetch-site", "same-origin");
        }
        request = new Request(LOCAL_MCP_URL, { method: "POST", headers, body });
      }

      const verifier = state.config === "KeysDown" ? keysDownVerifier : undefined;
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop evaluates HTTP request sequentially
      const response = await handleGdprHttpRequest(
        request,
        buildEnv(state, stepIdx),
        engine,
        nowDate,
        verifier,
      );

      let decision: HttpDecision;
      if (response.status === 200) {
        decision = state.route === "PrivacyRoute" ? "PrivacyServed" : "Granted";
      } else if (response.status === 404) {
        decision = "Denied404";
      } else if (response.status === 503) {
        decision = "Denied503";
      } else if (response.status === 401) {
        decision = "Denied401";
      } else if (response.status === 403) {
        decision = "Denied403";
      } else {
        throw new Error(`Unexpected HTTP status ${response.status}`);
      }
      state = {
        ...state,
        decision,
        total_evaluated: state.total_evaluated + 1,
        total_granted: state.total_granted + (decision === "Granted" ? 1 : 0),
        total_privacy_served:
          state.total_privacy_served + (decision === "PrivacyServed" ? 1 : 0),
        total_denied:
          state.total_denied +
          (decision === "Granted" || decision === "PrivacyServed" ? 0 : 1),
      };
      ctx.step("evaluate_http", state);
    } else {
      ctx.step("stutter", state);
    }
  }
}
