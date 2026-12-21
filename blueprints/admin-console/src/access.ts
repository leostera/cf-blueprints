/**
 * Mandatory fail-closed Cloudflare Access security layer for the Admin Console.
 *
 * Security invariants:
 * - When BOTH `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` are absent, EVERY HTTP request
 *   returns `404` (NEVER boots open).
 * - When Access config is partially set or malformed, EVERY HTTP request fails
 *   closed with `503`.
 * - Every request must present a cryptographically verified RS256 Cloudflare Access
 *   JWT (`Cf-Access-Jwt-Assertion`) matching issuer, audience, and expiry.
 * - Raw identity headers are never read or trusted.
 * - When `ADMIN_ALLOWED_EMAILS` is set, only verified emails on that allowlist pass
 *   (an empty/unparseable allowlist fails closed with `403`).
 * - Every non-GET/HEAD request must pass cross-site write / CSRF origin checks.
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
  readonly ADMIN_ALLOWED_EMAILS?: string;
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

/** Returns true when Access env vars are completely absent (HTTP closed with 404). */
export function isAccessUnconfigured(env: AccessEnv): boolean {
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

/**
 * Parses `ADMIN_ALLOWED_EMAILS`.
 * Returns `null` when unset (`undefined`, allow any Access-authenticated email).
 * Returns a Set (possibly empty -> fail-closed 403) whenever configured, including
 * an explicitly empty/whitespace-only string (never fails open).
 */
export function parseAllowedEmails(raw: string | undefined): ReadonlySet<string> | null {
  if (raw === undefined) return null;
  const allowed = new Set<string>();
  for (const part of raw.split(/[,;\s]+/)) {
    const trimmed = part.trim();
    if (trimmed.length === 0) continue;
    try {
      allowed.add(parseNormalizedEmail(trimmed));
    } catch {
      // Malformed entries are ignored; an empty parsed allowlist fails closed.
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

/** Rejects cross-site browser writes (Access cookies ride along on cross-site POST/PATCH/DELETE). */
export function isCrossSiteWrite(request: Request): boolean {
  const method = request.method.toUpperCase();
  if (method === "GET" || method === "HEAD") return false;

  const site = request.headers.get("sec-fetch-site");
  if (site !== null) {
    const normalizedSite = site.trim().toLowerCase();
    if (normalizedSite !== "same-origin" && normalizedSite !== "none") {
      return true;
    }
  }

  let requestOrigin: string;
  try {
    requestOrigin = new URL(request.url).origin;
  } catch {
    return true;
  }

  const origin = request.headers.get("origin");
  if (origin !== null) {
    try {
      if (new URL(origin).origin !== requestOrigin) return true;
    } catch {
      return true;
    }
  }

  const referer = request.headers.get("referer");
  if (referer !== null) {
    try {
      if (new URL(referer).origin !== requestOrigin) return true;
    } catch {
      return true;
    }
  }

  return false;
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
        if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
          return { valid: false, reason: "invalid" };
        }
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
  const cacheKey = JSON.stringify([
    env.ACCESS_TEAM_DOMAIN ?? null,
    env.ACCESS_AUD ?? null,
    testJwksRaw,
  ]);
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

export interface CheckAdminAccessOptions {
  readonly now?: Date;
  /** Optional injected verifier for deterministic simulation tests. */
  readonly verifier?: JwtVerifier | null;
}

/** Evaluates Cloudflare Access authentication, allowlist, and CSRF rules fail-closed. */
export async function checkAdminAccess(
  request: Request,
  env: AccessEnv,
  options: CheckAdminAccessOptions = {},
): Promise<AccessDecision> {
  if (isAccessUnconfigured(env)) {
    return { allowed: false, refusal: "not_found" };
  }

  const verifier =
    options.verifier !== undefined ? options.verifier : verifierForEnv(env, request);
  if (verifier === null) {
    return { allowed: false, refusal: "access_not_configured" };
  }

  const assertion = request.headers.get("cf-access-jwt-assertion");
  if (assertion === null || assertion.trim().length === 0) {
    return { allowed: false, refusal: "access_assertion_missing" };
  }

  const now = options.now ?? new Date();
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

  const allowlist = parseAllowedEmails(env.ADMIN_ALLOWED_EMAILS);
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
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
  };
  if (refusal === "access_keys_unavailable") {
    headers["retry-after"] = "5";
  }
  return Response.json({ error: refusal }, { status: REFUSAL_STATUS[refusal], headers });
}
