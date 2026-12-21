import type { JsonValue, TupleKey } from "keystonedb/shared";

export type { JsonValue, TupleKey };

export interface AuthProviderLink {
  readonly provider: string;
  readonly subject: string;
}

export interface AuthUserRecord {
  readonly id: string;
  readonly email: string | null;
  readonly handle: string | null;
  readonly name: string | null;
  readonly providers: readonly AuthProviderLink[];
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface IssuedSession {
  readonly token: string;
  readonly tokenHash: string;
  readonly userId: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly deviceName: string | null;
}

export interface SessionInfo {
  readonly tokenHash: string;
  readonly userId: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly deviceName: string | null;
}

export interface StartEmailChallengeInput {
  readonly email: string;
  readonly nowMs?: number;
}

export type StartEmailChallengeResult =
  | {
      readonly sent: true;
      readonly email: string;
      readonly code: string;
      readonly expiresAt: number;
    }
  | {
      readonly sent: false;
      readonly reason: "cooldown";
      readonly email: string;
      readonly retryAfterMs: number;
      readonly expiresAt: number;
    };

export interface VerifyEmailChallengeInput {
  readonly email: string;
  readonly code: string;
  readonly deviceName?: string;
  readonly nowMs?: number;
}

export type VerifyEmailChallengeFailureReason =
  | "not_found"
  | "expired"
  | "invalid_code"
  | "max_attempts";

export type VerifyEmailChallengeResult =
  | {
      readonly verified: true;
      readonly user: AuthUserRecord;
      readonly isNewUser: boolean;
      readonly session: IssuedSession;
    }
  | {
      readonly verified: false;
      readonly reason: VerifyEmailChallengeFailureReason;
      readonly attemptsRemaining?: number;
    };

export interface ClaimHandleInput {
  readonly userId: string;
  readonly handle: string;
  readonly nowMs?: number;
}

export type ClaimHandleResult =
  | {
      readonly claimed: true;
      readonly user: AuthUserRecord;
    }
  | {
      readonly claimed: false;
      readonly reason: "user_not_found" | "handle_taken";
    };

export interface StartOAuthInput {
  readonly provider: string;
  readonly redirectUri: string;
  readonly nowMs?: number;
}

export interface StartOAuthResult {
  readonly state: string;
  readonly codeVerifier: string;
  readonly codeChallenge: string;
  readonly codeChallengeMethod: "S256";
  readonly provider: string;
  readonly redirectUri: string;
  readonly expiresAt: number;
}

export interface OAuthProviderUser {
  readonly provider: string;
  readonly subject: string;
  readonly email?: string | null;
  readonly name?: string | null;
}

export interface CompleteOAuthInput {
  readonly state: string;
  readonly codeVerifier: string;
  readonly providerUser: OAuthProviderUser;
  readonly deviceName?: string;
  readonly nowMs?: number;
}

export type CompleteOAuthFailureReason =
  | "invalid_state"
  | "expired"
  | "provider_mismatch"
  | "pkce_mismatch";

export type CompleteOAuthResult =
  | {
      readonly completed: true;
      readonly user: AuthUserRecord;
      readonly isNewUser: boolean;
      readonly redirectUri: string;
      readonly session: IssuedSession;
    }
  | {
      readonly completed: false;
      readonly reason: CompleteOAuthFailureReason;
    };

export interface VerifySessionInput {
  readonly token: string;
  readonly nowMs?: number;
}

export type VerifySessionResult =
  | {
      readonly valid: true;
      readonly user: AuthUserRecord;
      readonly session: SessionInfo;
    }
  | {
      readonly valid: false;
      readonly reason: "not_found" | "revoked" | "expired" | "user_not_found";
    };

export interface RevokeSessionInput {
  readonly token: string;
  readonly nowMs?: number;
}

export interface RevokeSessionResult {
  readonly revoked: boolean;
}

export interface RevokeAllSessionsInput {
  readonly userId: string;
  readonly nowMs?: number;
}

export interface RevokeAllSessionsResult {
  readonly userId: string;
  readonly revokedCount: number;
}

export interface CreatePairingInput {
  readonly deviceName: string;
  readonly nowMs?: number;
}

export interface CreatePairingResult {
  readonly userCode: string;
  readonly deviceSecret: string;
  readonly deviceName: string;
  readonly expiresAt: number;
  readonly pollIntervalMs: number;
}

export interface ApprovePairingInput {
  readonly userCode: string;
  readonly userId: string;
  readonly decision?: "approve" | "deny";
  readonly nowMs?: number;
}

export type ApprovePairingResult =
  | {
      readonly ok: true;
      readonly status: "approved" | "denied";
      readonly deviceName: string;
      readonly userId: string;
    }
  | {
      readonly ok: false;
      readonly reason: "not_found" | "expired" | "already_decided" | "user_not_found";
    };

export interface PollPairingInput {
  readonly deviceSecret: string;
  readonly nowMs?: number;
}

export type PollPairingResult =
  | {
      readonly status: "pending";
      readonly attemptsRemaining: number;
      readonly expiresAt: number;
    }
  | {
      readonly status: "approved";
      readonly user: AuthUserRecord;
      readonly session: IssuedSession;
    }
  | {
      readonly status: "denied" | "expired" | "max_attempts" | "not_found";
    };

export interface DeleteUserInput {
  readonly userId: string;
}

export interface DeleteUserResult {
  readonly deleted: boolean;
  readonly userId: string;
  readonly sessionsRevoked: number;
}

export interface GetUserInput {
  readonly userId?: string;
  readonly email?: string;
  readonly handle?: string;
}

export interface AuthUserSummary {
  readonly user: AuthUserRecord;
  readonly activeSessionCount: number;
}

export interface AuthKeystoneMetrics {
  readonly shardCount: number;
  readonly totalRows: number;
  readonly totalLiveBytes: number;
  readonly totalRps: number;
}

export interface AuthStats {
  readonly totalUsers: number;
  readonly activeSessions: number;
  readonly pendingChallenges: number;
  readonly pendingPairings: number;
  readonly keystone?: AuthKeystoneMetrics;
}

export interface AuthConfig {
  readonly otpTtlMs: number;
  readonly otpCooldownMs: number;
  readonly otpMaxAttempts: number;
  readonly sessionTtlMs: number;
  readonly oauthStateTtlMs: number;
  readonly pairingTtlMs: number;
  readonly pairingMaxPollAttempts: number;
  readonly pairingPollIntervalMs: number;
}

export interface AuthConfigEnvVars {
  readonly AUTH_OTP_TTL_MS?: string;
  readonly AUTH_OTP_COOLDOWN_MS?: string;
  readonly AUTH_OTP_MAX_ATTEMPTS?: string;
  readonly AUTH_SESSION_TTL_MS?: string;
  readonly AUTH_OAUTH_STATE_TTL_MS?: string;
  readonly AUTH_PAIRING_TTL_MS?: string;
}

export const DEFAULT_AUTH_CONFIG: AuthConfig = {
  otpTtlMs: 10 * 60 * 1000, // 10 minutes
  otpCooldownMs: 30 * 1000, // 30 seconds
  otpMaxAttempts: 5,
  sessionTtlMs: 30 * 24 * 60 * 60 * 1000, // 30 days
  oauthStateTtlMs: 10 * 60 * 1000, // 10 minutes
  pairingTtlMs: 10 * 60 * 1000, // 10 minutes
  pairingMaxPollAttempts: 120,
  pairingPollIntervalMs: 5 * 1000, // 5 seconds
};

export interface KeystonePutOptions {
  readonly ifAbsent?: true;
  readonly expected?: JsonValue;
  readonly expectedVersion?: number;
}

export interface KeystoneRmOptions {
  readonly ifExists?: true;
  readonly expected?: JsonValue;
  readonly expectedVersion?: number;
}

export interface KeystoneTableLike {
  get(key: TupleKey): Promise<{
    readonly found: boolean;
    readonly value?: JsonValue | undefined;
    readonly version?: number | undefined;
  }>;
  put(
    key: TupleKey,
    value: JsonValue,
    options?: KeystonePutOptions,
  ): Promise<{
    readonly swapped: boolean;
    readonly value?: JsonValue | undefined;
    readonly previous?: JsonValue | undefined;
    readonly version?: number | undefined;
  }>;
  rm(
    key: TupleKey,
    options?: KeystoneRmOptions,
  ): Promise<{
    readonly deleted: boolean;
    readonly previous?: JsonValue | undefined;
  }>;
  count(prefix: TupleKey): Promise<{ readonly count: number }>;
  scan(
    prefix: TupleKey,
    options?: { readonly limit?: number; readonly direction?: "asc" | "desc" },
  ): Promise<{
    readonly entries: ReadonlyArray<{ readonly key: TupleKey; readonly value: JsonValue }>;
    readonly cursor: string | null;
  }>;
  stats?(): Promise<{
    readonly routeCount: number;
    readonly totalRows: number;
    readonly totalLiveBytes: number;
    readonly totalRps: number;
  }>;
}

export interface AuthServiceApi {
  startEmailChallenge(input: StartEmailChallengeInput): Promise<StartEmailChallengeResult>;
  verifyEmailChallenge(input: VerifyEmailChallengeInput): Promise<VerifyEmailChallengeResult>;
  claimHandle(input: ClaimHandleInput): Promise<ClaimHandleResult>;
  startOAuth(input: StartOAuthInput): Promise<StartOAuthResult>;
  completeOAuth(input: CompleteOAuthInput): Promise<CompleteOAuthResult>;
  verifySession(input: VerifySessionInput): Promise<VerifySessionResult>;
  revokeSession(input: RevokeSessionInput): Promise<RevokeSessionResult>;
  revokeAllSessions(input: RevokeAllSessionsInput): Promise<RevokeAllSessionsResult>;
  createPairing(input: CreatePairingInput): Promise<CreatePairingResult>;
  approvePairing(input: ApprovePairingInput): Promise<ApprovePairingResult>;
  pollPairing(input: PollPairingInput): Promise<PollPairingResult>;
  deleteUser(input: DeleteUserInput): Promise<DeleteUserResult>;
  getUser(input: GetUserInput): Promise<AuthUserSummary | null>;
  getStats(nowMs?: number): Promise<AuthStats>;
}

const EMAIL_LOCAL_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/;
const EMAIL_DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const MAX_EMAIL_LENGTH = 254;

export const HANDLE_PATTERN = /^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;
export const RESERVED_HANDLES: ReadonlySet<string> = new Set([
  "admin",
  "api",
  "app",
  "auth",
  "billing",
  "cdn",
  "docs",
  "help",
  "login",
  "logout",
  "mail",
  "mcp",
  "oauth",
  "root",
  "security",
  "settings",
  "signup",
  "static",
  "status",
  "support",
  "system",
  "www",
]);

const PROVIDER_PATTERN = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const USER_ID_PATTERN = /^[a-zA-Z0-9_-]{1,128}$/;
const OTP_CODE_PATTERN = /^\d{6}$/;

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isJsonObject(
  value: JsonValue | undefined,
): value is { readonly [key: string]: JsonValue } {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Parses and normalizes an email address (lowercase, trimmed). Throws RangeError on invalid input. */
export function parseNormalizedEmail(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("email must be a string");
  }
  if (/[\r\n\0]/.test(raw)) {
    throw new RangeError("email contains illegal control characters");
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized.length < 3 || normalized.length > MAX_EMAIL_LENGTH || /\s/.test(normalized)) {
    throw new RangeError(`Invalid email address: ${JSON.stringify(raw)}`);
  }
  const atIdx = normalized.indexOf("@");
  if (atIdx <= 0 || atIdx !== normalized.lastIndexOf("@")) {
    throw new RangeError(`Invalid email address: ${JSON.stringify(raw)}`);
  }
  const local = normalized.slice(0, atIdx);
  const domain = normalized.slice(atIdx + 1);
  if (
    local.length === 0 ||
    local.length > 64 ||
    local.startsWith(".") ||
    local.endsWith(".") ||
    local.includes("..") ||
    !EMAIL_LOCAL_RE.test(local)
  ) {
    throw new RangeError(`Invalid email address: ${JSON.stringify(raw)}`);
  }
  if (domain.length < 3 || domain.length > 253 || !domain.includes(".")) {
    throw new RangeError(`Invalid email address: ${JSON.stringify(raw)}`);
  }
  const labels = domain.split(".");
  if (labels.some((label) => !EMAIL_DOMAIN_LABEL_RE.test(label))) {
    throw new RangeError(`Invalid email address: ${JSON.stringify(raw)}`);
  }
  const tld = labels[labels.length - 1] ?? "";
  if (tld.length < 2) {
    throw new RangeError(`Invalid email address: ${JSON.stringify(raw)}`);
  }
  return normalized;
}

/** Parses and validates a handle (lowercase, 3..32 chars, not reserved). Throws RangeError if invalid. */
export function parseHandle(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("handle must be a string");
  }
  const normalized = raw.trim().toLowerCase();
  if (!HANDLE_PATTERN.test(normalized)) {
    throw new RangeError(
      "handle must be 3-32 lowercase letters, digits, or hyphens, starting and ending with a letter or digit",
    );
  }
  if (RESERVED_HANDLES.has(normalized)) {
    throw new RangeError(`handle ${JSON.stringify(normalized)} is reserved`);
  }
  return normalized;
}

export function isReservedHandle(handle: string): boolean {
  return RESERVED_HANDLES.has(handle.trim().toLowerCase());
}

export function parseUserId(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("userId must be a string");
  }
  const trimmed = raw.trim();
  if (!USER_ID_PATTERN.test(trimmed)) {
    throw new RangeError("userId must be 1-128 URL-safe identifier characters");
  }
  return trimmed;
}

export function parseOtpCode(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("code must be a string");
  }
  const trimmed = raw.trim();
  if (!OTP_CODE_PATTERN.test(trimmed)) {
    throw new RangeError("code must be a 6-digit numeric string");
  }
  return trimmed;
}

export function parseNonEmptySecret(raw: unknown, label: string): string {
  if (typeof raw !== "string") {
    throw new RangeError(`${label} must be a string`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 512 || /[\r\n\0]/.test(trimmed)) {
    throw new RangeError(`${label} must be a non-empty printable string (max 512 chars)`);
  }
  return trimmed;
}

export function parseDeviceName(raw: unknown, fallback?: string): string | null {
  if (raw === undefined || raw === null) {
    return fallback ?? null;
  }
  if (typeof raw !== "string") {
    throw new RangeError("deviceName must be a string");
  }
  const cleaned = raw.replace(/[\x00-\x1f\x7f]+/g, " ").replace(/\s+/g, " ").trim();
  if (cleaned.length === 0 || cleaned.length > 100) {
    throw new RangeError("deviceName must be 1-100 printable characters");
  }
  return cleaned;
}

export function parseRequiredDeviceName(raw: unknown): string {
  const parsed = parseDeviceName(raw);
  if (parsed === null) {
    throw new RangeError("deviceName is required");
  }
  return parsed;
}

export function parseProviderName(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("provider must be a string");
  }
  const normalized = raw.trim().toLowerCase();
  if (!PROVIDER_PATTERN.test(normalized)) {
    throw new RangeError("provider must be 1-32 lowercase alphanumeric, underscore, or hyphen characters");
  }
  return normalized;
}

export function parseRedirectUri(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("redirectUri must be a string");
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 2048 || /[\r\n\0\\]/.test(trimmed)) {
    throw new RangeError("redirectUri must be a valid URL");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new RangeError("redirectUri must be a valid URL");
  }
  if (parsed.username !== "" || parsed.password !== "" || parsed.hash !== "") {
    throw new RangeError("redirectUri must not include credentials or URL fragments");
  }
  const isLoopback =
    parsed.hostname === "localhost" ||
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "[::1]" ||
    parsed.hostname === "::1";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new RangeError("redirectUri must use https: (or http: on localhost/127.0.0.1)");
  }
  return parsed.toString();
}

export function parseTimestampMs(raw: unknown): number {
  if (raw === undefined) return Date.now();
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0) {
    throw new RangeError("nowMs must be a non-negative finite epoch millisecond timestamp");
  }
  return Math.floor(raw);
}

export function parseOptionalDisplayName(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") {
    throw new RangeError("name must be a string");
  }
  const cleaned = raw.replace(/[\x00-\x1f\x7f]+/g, " ").replace(/\s+/g, " ").trim();
  if (cleaned.length === 0) return null;
  if (cleaned.length > 128) {
    throw new RangeError("name must be at most 128 characters");
  }
  return cleaned;
}

function parsePositiveIntEnv(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim().length === 0) return fallback;
  const n = Number(raw.trim());
  if (!Number.isInteger(n) || n <= 0) return fallback;
  return n;
}

export function parseAuthConfigFromEnv(env: AuthConfigEnvVars): AuthConfig {
  return {
    otpTtlMs: parsePositiveIntEnv(env.AUTH_OTP_TTL_MS, DEFAULT_AUTH_CONFIG.otpTtlMs),
    otpCooldownMs: parsePositiveIntEnv(
      env.AUTH_OTP_COOLDOWN_MS,
      DEFAULT_AUTH_CONFIG.otpCooldownMs,
    ),
    otpMaxAttempts: parsePositiveIntEnv(
      env.AUTH_OTP_MAX_ATTEMPTS,
      DEFAULT_AUTH_CONFIG.otpMaxAttempts,
    ),
    sessionTtlMs: parsePositiveIntEnv(
      env.AUTH_SESSION_TTL_MS,
      DEFAULT_AUTH_CONFIG.sessionTtlMs,
    ),
    oauthStateTtlMs: parsePositiveIntEnv(
      env.AUTH_OAUTH_STATE_TTL_MS,
      DEFAULT_AUTH_CONFIG.oauthStateTtlMs,
    ),
    pairingTtlMs: parsePositiveIntEnv(
      env.AUTH_PAIRING_TTL_MS,
      DEFAULT_AUTH_CONFIG.pairingTtlMs,
    ),
    pairingMaxPollAttempts: DEFAULT_AUTH_CONFIG.pairingMaxPollAttempts,
    pairingPollIntervalMs: DEFAULT_AUTH_CONFIG.pairingPollIntervalMs,
  };
}
