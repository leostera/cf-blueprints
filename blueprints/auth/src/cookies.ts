/**
 * Session cookie & constant-time CSRF helpers for host apps integrating the Auth Worker.
 *
 * Security invariants:
 * - Session cookies ALWAYS set `HttpOnly`, `Secure`, `SameSite=Lax`, and `Path=/`.
 * - CSRF verification uses constant-time comparison (`constantTimeEqual`).
 * - Same-origin checks block cross-site browser mutations via `Sec-Fetch-Site` and `Origin`.
 */

import { constantTimeEqual, randomToken } from "./crypto.js";

export const DEFAULT_SESSION_COOKIE_NAME = "__Host-auth_session";
export const DEFAULT_CSRF_COOKIE_NAME = "__Host-auth_csrf";
export const DEFAULT_SESSION_MAX_AGE_SECONDS = 30 * 24 * 60 * 60; // 30 days
export const DEFAULT_CSRF_MAX_AGE_SECONDS = 24 * 60 * 60; // 24 hours

const COOKIE_NAME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const COOKIE_VALUE_PATTERN = /^[!#$%&'()*+\-./0-9:<=>?@A-Z[\]^_`a-z{|}~]*$/;
const MUTATING_METHODS: ReadonlySet<string> = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export interface SessionCookieOptions {
  readonly cookieName?: string;
  readonly maxAgeSeconds?: number;
  readonly sameSite?: "Lax" | "Strict";
  readonly path?: string;
  readonly domain?: string;
}

export interface CsrfCookieOptions {
  readonly cookieName?: string;
  readonly maxAgeSeconds?: number;
  readonly sameSite?: "Lax" | "Strict";
  readonly path?: string;
}

function validateCookieName(name: string): string {
  if (!COOKIE_NAME_PATTERN.test(name)) {
    throw new RangeError(`Invalid cookie name: ${JSON.stringify(name)}`);
  }
  return name;
}

function validateCookieValue(value: string): string {
  if (!COOKIE_VALUE_PATTERN.test(value)) {
    throw new RangeError("Cookie value contains illegal characters");
  }
  return value;
}

function validateCookiePath(path: string): string {
  if (!path.startsWith("/") || /[\r\n;\0]/.test(path)) {
    throw new RangeError(`Invalid cookie path: ${JSON.stringify(path)}`);
  }
  return path;
}

/**
 * Builds a hardened `Set-Cookie` header value for a session token.
 * Always emits `HttpOnly`, `Secure`, `SameSite=Lax` (or `Strict`), and `Path=/`.
 */
export function buildSessionCookie(
  token: string,
  options: SessionCookieOptions = {},
): string {
  if (typeof token !== "string" || token.length === 0) {
    throw new RangeError("session token must be a non-empty string");
  }
  const name = validateCookieName(options.cookieName ?? DEFAULT_SESSION_COOKIE_NAME);
  const value = validateCookieValue(token);
  const maxAge = Math.max(
    0,
    Math.trunc(options.maxAgeSeconds ?? DEFAULT_SESSION_MAX_AGE_SECONDS),
  );
  const sameSite = options.sameSite ?? "Lax";
  const path = validateCookiePath(options.path ?? "/");

  const attrs = [
    `${name}=${value}`,
    "HttpOnly",
    "Secure",
    `SameSite=${sameSite}`,
    `Path=${path}`,
    `Max-Age=${maxAge}`,
  ];
  if (options.domain !== undefined && !name.startsWith("__Host-")) {
    if (/[\r\n;\s\0]/.test(options.domain) || options.domain.length === 0) {
      throw new RangeError("Invalid cookie domain");
    }
    attrs.push(`Domain=${options.domain}`);
  }
  return attrs.join("; ");
}

/** Builds a `Set-Cookie` header value that immediately expires the session cookie. */
export function clearSessionCookie(
  options: Omit<SessionCookieOptions, "maxAgeSeconds"> = {},
): string {
  const name = validateCookieName(options.cookieName ?? DEFAULT_SESSION_COOKIE_NAME);
  const sameSite = options.sameSite ?? "Lax";
  const path = validateCookiePath(options.path ?? "/");
  const attrs = [
    `${name}=`,
    "HttpOnly",
    "Secure",
    `SameSite=${sameSite}`,
    `Path=${path}`,
    "Max-Age=0",
  ];
  if (options.domain !== undefined && !name.startsWith("__Host-")) {
    if (/[\r\n;\s\0]/.test(options.domain) || options.domain.length === 0) {
      throw new RangeError("Invalid cookie domain");
    }
    attrs.push(`Domain=${options.domain}`);
  }
  return attrs.join("; ");
}

/** Extracts a named cookie value from a `Cookie` request header, or returns `null`. */
export function parseCookieValue(
  cookieHeader: string | null | undefined,
  cookieName: string,
): string | null {
  if (typeof cookieHeader !== "string" || cookieHeader.length === 0) return null;
  for (const part of cookieHeader.split(";")) {
    const eqIndex = part.indexOf("=");
    if (eqIndex <= 0) continue;
    const name = part.slice(0, eqIndex).trim();
    if (name !== cookieName) continue;
    let rawValue = part.slice(eqIndex + 1).trim();
    if (rawValue.length >= 2 && rawValue.startsWith('"') && rawValue.endsWith('"')) {
      rawValue = rawValue.slice(1, -1);
    }
    return rawValue.length > 0 ? rawValue : null;
  }
  return null;
}

/** Extracts the session token from a `Cookie` request header. */
export function parseSessionCookie(
  cookieHeader: string | null | undefined,
  cookieName = DEFAULT_SESSION_COOKIE_NAME,
): string | null {
  return parseCookieValue(cookieHeader, cookieName);
}

/** Generates a 256-bit random CSRF token (base64url). */
export function generateCsrfToken(): string {
  return randomToken(32);
}

/**
 * Builds a double-submit CSRF cookie (`Secure; SameSite=Lax; Path=/`).
 * Note: double-submit CSRF cookies are readable by same-origin JS to echo in an `X-CSRF-Token` header;
 * session cookies MUST always use `buildSessionCookie` (which enforces `HttpOnly`).
 */
export function buildCsrfCookie(
  csrfToken: string,
  options: CsrfCookieOptions = {},
): string {
  if (typeof csrfToken !== "string" || csrfToken.length < 16) {
    throw new RangeError("csrfToken must be at least 16 characters");
  }
  const name = validateCookieName(options.cookieName ?? DEFAULT_CSRF_COOKIE_NAME);
  const value = validateCookieValue(csrfToken);
  const maxAge = Math.max(0, Math.trunc(options.maxAgeSeconds ?? DEFAULT_CSRF_MAX_AGE_SECONDS));
  const sameSite = options.sameSite ?? "Lax";
  const path = validateCookiePath(options.path ?? "/");
  return [
    `${name}=${value}`,
    "Secure",
    `SameSite=${sameSite}`,
    `Path=${path}`,
    `Max-Age=${maxAge}`,
  ].join("; ");
}

/** Constant-time CSRF token verification. Rejects empty or short tokens. */
export function verifyCsrfToken(
  expectedToken: string | null | undefined,
  providedToken: string | null | undefined,
): boolean {
  if (
    typeof expectedToken !== "string" ||
    typeof providedToken !== "string" ||
    expectedToken.length < 16 ||
    providedToken.length < 16
  ) {
    return false;
  }
  return constantTimeEqual(expectedToken, providedToken);
}

/**
 * Verifies same-origin CSRF headers on mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`).
 * Returns `true` if allowed, `false` if cross-site.
 */
export function isSameOriginMutation(request: Request, expectedOrigin?: string): boolean {
  if (!MUTATING_METHODS.has(request.method.toUpperCase())) return true;
  const site = request.headers.get("sec-fetch-site");
  if (site !== null && site !== "same-origin" && site !== "none") {
    return false;
  }
  const targetOrigin = expectedOrigin ?? new URL(request.url).origin;
  const origin = request.headers.get("origin");
  if (origin !== null && origin !== targetOrigin) {
    return false;
  }
  return true;
}

/** Throws a RangeError if a mutating request fails same-origin CSRF verification. */
export function assertCsrfOrigin(request: Request, expectedOrigin?: string): void {
  if (!isSameOriginMutation(request, expectedOrigin)) {
    throw new RangeError("Cross-site mutating request rejected by CSRF guard");
  }
}

export { constantTimeEqual };
