/**
 * Fail-closed Cloudflare Access JWT verification for the operator HTTP surface
 * (`/admin/api/*` and `/mcp`).
 *
 * - If neither `ACCESS_TEAM_DOMAIN` nor `ACCESS_AUD` is configured, the Worker runs
 *   in pure RPC-only mode and returns `404` on every HTTP request.
 * - If Access configuration is partially set or malformed, every HTTP request fails
 *   closed with `503`.
 * - When configured, every request's `Cf-Access-Jwt-Assertion` is cryptographically
 *   verified (RS256, issuer, audience, expiry) via `jose` against the team's JWKS.
 * - Raw identity headers are never read or trusted.
 */

import {
  createLocalJWKSet,
  createRemoteJWKSet,
  customFetch,
  jwtVerify,
  type JSONWebKeySet,
  type JWTPayload,
  type JWTVerifyGetKey,
} from "jose";
import { isPlainRecord, parseNormalizedEmail } from "./types.js";

export interface AccessConfig {
  readonly issuer: string;
  readonly audience: string;
}

export interface AccessEnv {
  readonly ACCESS_TEAM_DOMAIN?: string;
  readonly ACCESS_AUD?: string;
  readonly ACCESS_ALLOWED_EMAILS?: string;
  /** Inline JWKS JSON honored ONLY on loopback hosts (`localhost` / `127.0.0.1`) for local tests. */
  readonly ACCESS_TEST_JWKS?: string;
}

export type AccessRefusal =
  | "not_found"
  | "access_not_configured"
  | "access_keys_unavailable"
  | "access_assertion_missing"
  | "access_assertion_invalid"
  | "access_forbidden"
  | "cross_site_request";

export type AccessDecision =
  | { readonly allowed: true; readonly email: string; readonly payload: JWTPayload }
  | { readonly allowed: false; readonly refusal: AccessRefusal };

export type VerifiedJwt =
  | { readonly valid: true; readonly payload: JWTPayload }
  | { readonly valid: false; readonly reason: "invalid" | "keys_unavailable" };

export type JwtVerifier = (token: string, now: Date) => Promise<VerifiedJwt>;

const TEAM_DOMAIN_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/;
const ACCESS_AUD_PATTERN = /^[a-f0-9]{64}$/;
const KEYS_DEADLINE_MS = 10_000;
const KEYS_BACKOFF_MS = 50;
const KEYS_BACKOFF_MAX_MS = 1_000;

const REFUSAL_STATUS: Readonly<Record<AccessRefusal, number>> = {
  not_found: 404,
  access_not_configured: 503,
  access_keys_unavailable: 503,
  access_assertion_missing: 401,
  access_assertion_invalid: 401,
  access_forbidden: 403,
  cross_site_request: 403,
};

export class KeysUnavailableError extends Error {
  override readonly name = "KeysUnavailableError";
}

function hasValue(raw: string | undefined): boolean {
  return typeof raw === "string" && raw.trim().length > 0;
}

/** Returns true when Access env vars are completely absent (pure RPC-only mode). */
export function isRpcOnlyMode(env: AccessEnv): boolean {
  return !hasValue(env.ACCESS_TEAM_DOMAIN) && !hasValue(env.ACCESS_AUD);
}

/** Parses `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD`. Returns null on malformed/placeholder values. */
export function parseAccessConfig(
  teamDomain: string | undefined,
  audience: string | undefined,
): AccessConfig | null {
  if (typeof teamDomain !== "string" || typeof audience !== "string") return null;
  const domain = teamDomain.trim().toLowerCase();
  const aud = audience.trim().toLowerCase();
  if (!TEAM_DOMAIN_PATTERN.test(domain) || !ACCESS_AUD_PATTERN.test(aud)) {
    return null;
  }
  const scheme = "https";
  return {
    issuer: `${scheme}://${domain}`,
    audience: aud,
  };
}

function parseAllowedEmails(raw: string | undefined): ReadonlySet<string> | null {
  if (!hasValue(raw) || raw === undefined) return null;
  const allowed = new Set<string>();
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (trimmed.length === 0) continue;
    try {
      allowed.add(parseNormalizedEmail(trimmed));
    } catch {
      // Malformed entry is ignored; an empty allowlist after parsing fails closed below.
    }
  }
  return allowed;
}

function parseJsonWebKeySet(raw: string): JSONWebKeySet | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!isPlainRecord(parsed) || !Array.isArray(parsed["keys"])) {
    return null;
  }
  const keys = parsed["keys"];
  for (const item of keys) {
    if (!isPlainRecord(item)) return null;
  }
  return { keys };
}

function isLoopbackRequest(request: Request): boolean {
  const host = new URL(request.url).hostname;
  return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
}

/** Rejects cross-site browser writes (Access cookies ride along on cross-site POST/DELETE). */
export function isCrossSiteWrite(request: Request): boolean {
  if (request.method === "GET" || request.method === "HEAD") return false;
  const rawSite = request.headers.get("sec-fetch-site");
  if (rawSite !== null) {
    const site = rawSite.trim().toLowerCase();
    if (site !== "same-origin" && site !== "none") return true;
  }
  const origin = request.headers.get("origin");
  return origin !== null && origin !== new URL(request.url).origin;
}

export interface RemoteKeysOptions {
  readonly fetch?: typeof fetch;
  readonly timeoutMs?: number;
}

export function remoteAccessKeys(
  config: AccessConfig,
  options: RemoteKeysOptions = {},
): JWTVerifyGetKey {
  const fetchImpl = options.fetch ?? fetch;
  const fetchKeys = async (
    url: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    let response: Response;
    try {
      response = await fetchImpl(url, init);
    } catch (error) {
      throw new KeysUnavailableError("fetching Access JWKS failed", { cause: error });
    }
    if (response.status !== 200) {
      throw new KeysUnavailableError(`Access JWKS answered HTTP ${response.status}`);
    }
    let body: unknown;
    try {
      body = await response.json();
    } catch (error) {
      throw new KeysUnavailableError("Access JWKS response is not JSON", { cause: error });
    }
    if (!isPlainRecord(body) || !Array.isArray(body["keys"])) {
      throw new KeysUnavailableError("Access JWKS response is not a key set");
    }
    return Response.json(body);
  };

  return createRemoteJWKSet(new URL(`${config.issuer}/cdn-cgi/access/certs`), {
    [customFetch]: fetchKeys,
    ...(options.timeoutMs === undefined ? {} : { timeoutDuration: options.timeoutMs }),
  });
}

export interface VerifierOptions {
  readonly keysDeadlineMs?: number;
}

export function createAccessVerifier(
  config: AccessConfig,
  keys: JWTVerifyGetKey,
  options: VerifierOptions = {},
): JwtVerifier {
  const deadlineMs = options.keysDeadlineMs ?? KEYS_DEADLINE_MS;
  return async (token: string, now: Date): Promise<VerifiedJwt> => {
    const started = Date.now();
    for (let wait = KEYS_BACKOFF_MS; ; wait = Math.min(wait * 2, KEYS_BACKOFF_MAX_MS)) {
      try {
        // semguard: -typescript/no-await-in-loop -- sequential retry loop for JWKS fetch backoff
        const { payload } = await jwtVerify(token, keys, {
          algorithms: ["RS256"],
          issuer: config.issuer,
          audience: config.audience,
          currentDate: now,
          clockTolerance: 10,
        });
        return { valid: true, payload };
      } catch (error) {
        if (!(error instanceof KeysUnavailableError)) {
          return { valid: false, reason: "invalid" };
        }
        if (Date.now() - started + wait > deadlineMs) {
          return { valid: false, reason: "keys_unavailable" };
        }
        // semguard: -typescript/no-await-in-loop -- backoff delay between JWKS fetch retries
        await new Promise((resolve) =>
          setTimeout(resolve, wait / 2 + Math.random() * (wait / 2)),
        );
      }
    }
  };
}

let cachedVerifier: { readonly key: string; readonly verifier: JwtVerifier | null } | null = null;

function verifierForEnv(env: AccessEnv, request: Request): JwtVerifier | null {
  const testJwksRaw =
    hasValue(env.ACCESS_TEST_JWKS) && isLoopbackRequest(request)
      ? env.ACCESS_TEST_JWKS ?? null
      : null;
  const cacheKey = `${env.ACCESS_TEAM_DOMAIN ?? ""}\0${env.ACCESS_AUD ?? ""}\0${testJwksRaw ?? ""}`;
  if (cachedVerifier !== null && cachedVerifier.key === cacheKey) {
    return cachedVerifier.verifier;
  }

  const config = parseAccessConfig(env.ACCESS_TEAM_DOMAIN, env.ACCESS_AUD);
  if (config === null) {
    cachedVerifier = { key: cacheKey, verifier: null };
    return null;
  }

  let keys: JWTVerifyGetKey;
  if (testJwksRaw !== null) {
    const jwks = parseJsonWebKeySet(testJwksRaw);
    if (jwks === null) {
      cachedVerifier = { key: cacheKey, verifier: null };
      return null;
    }
    keys = createLocalJWKSet(jwks);
  } else {
    keys = remoteAccessKeys(config);
  }

  const verifier = createAccessVerifier(config, keys);
  cachedVerifier = { key: cacheKey, verifier };
  return verifier;
}

function verifiedEmailFromPayload(payload: JWTPayload): string | null {
  const rawEmail = payload["email"];
  if (typeof rawEmail !== "string") return null;
  try {
    return parseNormalizedEmail(rawEmail);
  } catch {
    return null;
  }
}

export interface CheckOperatorAccessOptions {
  readonly verifier?: JwtVerifier;
}

/** Evaluates Cloudflare Access authentication & CSRF rules fail-closed before any route runs. */
export async function checkOperatorAccess(
  request: Request,
  env: AccessEnv,
  now = new Date(),
  options?: CheckOperatorAccessOptions,
): Promise<AccessDecision> {
  if (isRpcOnlyMode(env)) {
    return { allowed: false, refusal: "not_found" };
  }

  const config = parseAccessConfig(env.ACCESS_TEAM_DOMAIN, env.ACCESS_AUD);
  if (config === null) {
    return { allowed: false, refusal: "access_not_configured" };
  }

  const verifier = options?.verifier ?? verifierForEnv(env, request);
  if (verifier === null) {
    return { allowed: false, refusal: "access_not_configured" };
  }

  const assertion = request.headers.get("cf-access-jwt-assertion");
  if (assertion === null || assertion.trim().length === 0) {
    return { allowed: false, refusal: "access_assertion_missing" };
  }

  const verified = await verifier(assertion.trim(), now);
  if (!verified.valid) {
    return {
      allowed: false,
      refusal:
        verified.reason === "keys_unavailable"
          ? "access_keys_unavailable"
          : "access_assertion_invalid",
    };
  }

  const email = verifiedEmailFromPayload(verified.payload);
  if (email === null) {
    return { allowed: false, refusal: "access_forbidden" };
  }

  const allowlist = parseAllowedEmails(env.ACCESS_ALLOWED_EMAILS);
  if (allowlist !== null && !allowlist.has(email)) {
    return { allowed: false, refusal: "access_forbidden" };
  }

  if (isCrossSiteWrite(request)) {
    return { allowed: false, refusal: "cross_site_request" };
  }

  return { allowed: true, email, payload: verified.payload };
}

export function accessRefusalResponse(refusal: AccessRefusal): Response {
  const headers: Record<string, string> = {
    "cache-control": "no-store",
  };
  if (refusal === "access_keys_unavailable") {
    headers["retry-after"] = "5";
  }
  return Response.json({ error: refusal }, { status: REFUSAL_STATUS[refusal], headers });
}
