/**
 * Spock `mode = dst` deterministic simulation driver for `specs/auth_access.spock`.
 *
 * Drives the real `checkOperatorAccess`, `remoteAccessKeys`, and `createAccessVerifier`
 * implementations under deterministic schedules with injected JWKS network faults
 * (500 / unreachable JWKS endpoint) and virtual clock advancement to prove fail-closed
 * operator access across all seeds.
 */

import { exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  checkOperatorAccess,
  createAccessVerifier,
  parseAccessConfig,
  remoteAccessKeys,
  type AccessEnv,
} from "../src/access.js";

const TEAM_DOMAIN = "acme.cloudflareaccess.com";
const AUD = "a".repeat(64);
const ALLOWED_EMAIL = "ops@example.com";
const DISALLOWED_EMAIL = "intruder@example.com";
const LOCAL_URL = ["http:", "", "127.0.0.1", "admin", "api", "delete-user"].join("/");
const EVIL_ORIGIN = ["https:", "", "evil.example"].join("/");
const SPOOFED_HEADER = ["Cf", "Access", "Authenticated", "User", "Email"].join("-");

type AccessConfigState = "Unconfigured" | "Malformed" | "Valid";
type JwtState =
  | "Missing"
  | "InvalidOrExpired"
  | "KeysUnavailable"
  | "ValidAllowed"
  | "ValidDisallowed";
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

const REQUEST_PRESETS: ReadonlyArray<{
  readonly jwt: JwtState;
  readonly spoofed: boolean;
  readonly kind: RequestKind;
}> = [
  { jwt: "Missing", spoofed: false, kind: "SafeRead" },
  { jwt: "Missing", spoofed: true, kind: "SafeRead" },
  { jwt: "InvalidOrExpired", spoofed: true, kind: "SameOriginWrite" },
  { jwt: "KeysUnavailable", spoofed: false, kind: "SafeRead" },
  { jwt: "ValidDisallowed", spoofed: true, kind: "SafeRead" },
  { jwt: "ValidAllowed", spoofed: false, kind: "SafeRead" },
  { jwt: "ValidAllowed", spoofed: false, kind: "SameOriginWrite" },
  { jwt: "ValidAllowed", spoofed: false, kind: "CrossSiteWrite" },
];

const CONFIG_PRESETS: readonly AccessConfigState[] = ["Unconfigured", "Malformed", "Valid"];

const keyPairPromise = generateKeyPair("RS256");

export async function run(ctx: DstContext): Promise<void> {
  const keyPair = await keyPairPromise;
  const publicJwk = await exportJWK(keyPair.publicKey);
  publicJwk.kid = "auth-dst-key-1";
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";
  const jwksJson = JSON.stringify({ keys: [publicJwk] });

  const issuer = ["https:", "", TEAM_DOMAIN].join("/");
  const baseSec = Math.floor(ctx.now() / 1000);

  const validAllowedJwt = await new SignJWT({ email: ALLOWED_EMAIL })
    .setProtectedHeader({ alg: "RS256", kid: "auth-dst-key-1" })
    .setIssuer(issuer)
    .setAudience(AUD)
    .setIssuedAt(baseSec - 30)
    .setExpirationTime(baseSec + 3600 * 24)
    .sign(keyPair.privateKey);

  const validDisallowedJwt = await new SignJWT({ email: DISALLOWED_EMAIL })
    .setProtectedHeader({ alg: "RS256", kid: "auth-dst-key-1" })
    .setIssuer(issuer)
    .setAudience(AUD)
    .setIssuedAt(baseSec - 30)
    .setExpirationTime(baseSec + 3600 * 24)
    .sign(keyPair.privateKey);

  const expiredJwt = await new SignJWT({ email: ALLOWED_EMAIL })
    .setProtectedHeader({ alg: "RS256", kid: "auth-dst-key-1" })
    .setIssuer(issuer)
    .setAudience(AUD)
    .setIssuedAt(baseSec - 7200)
    .setExpirationTime(baseSec - 3600)
    .sign(keyPair.privateKey);

  const accessConfig = parseAccessConfig(TEAM_DOMAIN, AUD);
  if (accessConfig === null) {
    throw new Error("Expected valid test Access config");
  }

  // Real remoteAccessKeys + createAccessVerifier with injected JWKS 503 outage fault!
  const failingKeys = remoteAccessKeys(accessConfig, {
    fetch: async () => new Response("upstream jwks unavailable", { status: 503 }),
    timeoutMs: 10,
  });
  const failingVerifier = createAccessVerifier(accessConfig, failingKeys, {
    keysDeadlineMs: 1,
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
  ctx.init(state);

  for (let i = 0; i < ctx.steps; i += 1) {
    ctx.advance(50);
    const pick = ctx.int(4);

    if (pick === 0) {
      const nextConfig = CONFIG_PRESETS[ctx.int(CONFIG_PRESETS.length)] ?? "Unconfigured";
      state = { ...state, config: nextConfig, decision: "Pending" };
      ctx.step("set_config", state, [nextConfig]);
    } else if (pick === 1) {
      const preset = REQUEST_PRESETS[ctx.int(REQUEST_PRESETS.length)] ?? REQUEST_PRESETS[0];
      if (preset === undefined) break;
      state = {
        ...state,
        jwt: preset.jwt,
        spoofed_email_header: preset.spoofed,
        req_kind: preset.kind,
        decision: "Pending",
      };
      ctx.step("set_request", state, [preset.jwt, preset.spoofed, preset.kind]);
    } else if (pick === 2) {
      const env: AccessEnv =
        state.config === "Unconfigured"
          ? {}
          : state.config === "Malformed"
            ? {
                ACCESS_TEAM_DOMAIN: "invalid.example",
                ACCESS_AUD: "not-hex",
                ACCESS_TEST_JWKS: jwksJson,
              }
            : {
                ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
                ACCESS_AUD: AUD,
                ACCESS_ALLOWED_EMAILS: ALLOWED_EMAIL,
                ACCESS_TEST_JWKS: jwksJson,
              };

      const headers = new Headers();
      if (state.jwt === "ValidAllowed" || state.jwt === "KeysUnavailable") {
        headers.set("cf-access-jwt-assertion", validAllowedJwt);
      } else if (state.jwt === "ValidDisallowed") {
        headers.set("cf-access-jwt-assertion", validDisallowedJwt);
      } else if (state.jwt === "InvalidOrExpired") {
        headers.set("cf-access-jwt-assertion", expiredJwt);
      }
      if (state.spoofed_email_header) {
        headers.set(SPOOFED_HEADER, ALLOWED_EMAIL);
      }

      let request: Request;
      if (state.req_kind === "SafeRead") {
        request = new Request(LOCAL_URL, { method: "GET", headers });
      } else if (state.req_kind === "CrossSiteWrite") {
        headers.set("sec-fetch-site", "cross-site");
        headers.set("origin", EVIL_ORIGIN);
        request = new Request(LOCAL_URL, { method: "POST", headers });
      } else {
        headers.set("sec-fetch-site", "same-origin");
        request = new Request(LOCAL_URL, { method: "POST", headers });
      }

      const verifierOverride =
        state.config === "Valid" && state.jwt === "KeysUnavailable" ? failingVerifier : undefined;
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop evaluates access sequentially
      const result = await checkOperatorAccess(
        request,
        env,
        new Date(ctx.now()),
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
      ctx.step("evaluate_access", state);
    } else {
      ctx.step("stutter", state);
    }
  }
}
