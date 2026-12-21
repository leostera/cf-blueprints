/**
 * Sharded KeystoneDB authentication engine.
 *
 * Key layout in the `"auth"` KeystoneDB table:
 * - `["user", userId]`                      -> AuthUserRecord
 * - `["by_email", email]`                   -> `{ userId }`
 * - `["handle", handle]`                    -> `{ userId, claimedAt }` (CAS-unique)
 * - `["by_provider", provider, subject]`    -> `{ userId }`
 * - `["otp", email]`                        -> `{ email, codeHash, createdAt, lastSentAt, expiresAt, attempts }`
 * - `["session", tokenHash]`                -> `{ tokenHash, userId, createdAt, expiresAt, revokedAt, deviceName }`
 * - `["user_sessions", userId, tokenHash]`  -> `{ tokenHash, createdAt, expiresAt }`
 * - `["oauth_state", stateHash]`            -> `{ stateHash, provider, redirectUri, codeChallenge, createdAt, expiresAt }`
 * - `["pairing", codeHash]`                 -> `{ codeHash, secretHash, deviceName, status, userId, createdAt, expiresAt, attempts, decidedAt }`
 * - `["pairing_by_secret", secretHash]`     -> `{ codeHash }`
 * - `["user_pairings", userId, codeHash]`   -> `{ codeHash }`
 *
 * Security invariant: plaintext OTP codes, session tokens, OAuth state/verifiers,
 * and device pairing codes/secrets are NEVER written to KeystoneDB — only SHA-256 hashes.
 */

import {
  constantTimeEqual,
  generateNumericOtp,
  generatePairingCode,
  hashOAuthState,
  hashOtpCode,
  hashPairingCode,
  hashPairingSecret,
  hashSessionToken,
  normalizePairingCode,
  randomToken,
} from "./crypto.js";
import { computePkceChallenge, generatePkcePair } from "./oauth.js";
import {
  DEFAULT_AUTH_CONFIG,
  isJsonObject,
  parseDeviceName,
  parseHandle,
  parseNonEmptySecret,
  parseNormalizedEmail,
  parseOptionalDisplayName,
  parseProviderName,
  parseRedirectUri,
  parseRequiredDeviceName,
  parseTimestampMs,
  parseUserId,
  type ApprovePairingInput,
  type ApprovePairingResult,
  type AuthConfig,
  type AuthProviderLink,
  type AuthServiceApi,
  type AuthStats,
  type AuthUserRecord,
  type AuthUserSummary,
  type ClaimHandleInput,
  type ClaimHandleResult,
  type CompleteOAuthInput,
  type CompleteOAuthResult,
  type CreatePairingInput,
  type CreatePairingResult,
  type DeleteUserInput,
  type DeleteUserResult,
  type GetUserInput,
  type IssuedSession,
  type JsonValue,
  type KeystoneTableLike,
  type PollPairingInput,
  type PollPairingResult,
  type RevokeAllSessionsInput,
  type RevokeAllSessionsResult,
  type RevokeSessionInput,
  type RevokeSessionResult,
  type StartEmailChallengeInput,
  type StartEmailChallengeResult,
  type StartOAuthInput,
  type StartOAuthResult,
  type TupleKey,
  type VerifyEmailChallengeInput,
  type VerifyEmailChallengeResult,
  type VerifySessionInput,
  type VerifySessionResult,
} from "./types.js";

export const AUTH_TABLE = "auth";

const MAX_PAIRING_CODE_GENERATION_ATTEMPTS = 4;

type PairingStatus = "pending" | "approved" | "denied" | "redeemed";

interface StoredOtpRecord {
  readonly email: string;
  readonly codeHash: string;
  readonly createdAt: number;
  readonly lastSentAt: number;
  readonly expiresAt: number;
  readonly attempts: number;
}

interface StoredSessionRecord {
  readonly tokenHash: string;
  readonly userId: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly revokedAt: number | null;
  readonly deviceName: string | null;
}

interface StoredOAuthStateRecord {
  readonly stateHash: string;
  readonly provider: string;
  readonly redirectUri: string;
  readonly codeChallenge: string;
  readonly createdAt: number;
  readonly expiresAt: number;
}

interface StoredPairingRecord {
  readonly codeHash: string;
  readonly secretHash: string;
  readonly deviceName: string;
  readonly status: PairingStatus;
  readonly userId: string | null;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly attempts: number;
  readonly decidedAt: number | null;
}

function userKey(userId: string): TupleKey {
  return ["user", userId];
}

function emailIndexKey(email: string): TupleKey {
  return ["by_email", email];
}

function handleKey(handle: string): TupleKey {
  return ["handle", handle];
}

function providerIndexKey(provider: string, subject: string): TupleKey {
  return ["by_provider", provider, subject];
}

function otpKey(email: string): TupleKey {
  return ["otp", email];
}

function sessionKey(tokenHash: string): TupleKey {
  return ["session", tokenHash];
}

function userSessionKey(userId: string, tokenHash: string): TupleKey {
  return ["user_sessions", userId, tokenHash];
}

function userRevokedSessionKey(userId: string, tokenHash: string): TupleKey {
  return ["user_revoked_sessions", userId, tokenHash];
}

function oauthStateKey(stateHash: string): TupleKey {
  return ["oauth_state", stateHash];
}

function pairingKey(codeHash: string): TupleKey {
  return ["pairing", codeHash];
}

function pairingBySecretKey(secretHash: string): TupleKey {
  return ["pairing_by_secret", secretHash];
}

function userPairingKey(userId: string, codeHash: string): TupleKey {
  return ["user_pairings", userId, codeHash];
}

function encodeUser(user: AuthUserRecord): JsonValue {
  return {
    id: user.id,
    email: user.email,
    handle: user.handle,
    name: user.name,
    providers: user.providers.map((p) => ({ provider: p.provider, subject: p.subject })),
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
  };
}

function decodeUser(value: JsonValue | undefined): AuthUserRecord | null {
  if (!isJsonObject(value)) return null;
  const id = value["id"];
  if (typeof id !== "string" || id.length === 0) return null;
  const emailRaw = value["email"];
  const handleRaw = value["handle"];
  const nameRaw = value["name"];
  const createdAtRaw = value["createdAt"];
  const updatedAtRaw = value["updatedAt"];
  const providersRaw = value["providers"];
  const providers: AuthProviderLink[] = [];
  if (Array.isArray(providersRaw)) {
    for (const item of providersRaw) {
      if (
        isJsonObject(item) &&
        typeof item["provider"] === "string" &&
        typeof item["subject"] === "string"
      ) {
        providers.push({ provider: item["provider"], subject: item["subject"] });
      }
    }
  }
  return {
    id,
    email: typeof emailRaw === "string" ? emailRaw : null,
    handle: typeof handleRaw === "string" ? handleRaw : null,
    name: typeof nameRaw === "string" ? nameRaw : null,
    providers,
    createdAt: typeof createdAtRaw === "number" ? createdAtRaw : 0,
    updatedAt: typeof updatedAtRaw === "number" ? updatedAtRaw : 0,
  };
}

function decodeUserIdRef(value: JsonValue | undefined): string | null {
  if (!isJsonObject(value)) return null;
  const userId = value["userId"];
  return typeof userId === "string" && userId.length > 0 ? userId : null;
}

function encodeOtp(record: StoredOtpRecord): JsonValue {
  return {
    email: record.email,
    codeHash: record.codeHash,
    createdAt: record.createdAt,
    lastSentAt: record.lastSentAt,
    expiresAt: record.expiresAt,
    attempts: record.attempts,
  };
}

function decodeOtp(value: JsonValue | undefined): StoredOtpRecord | null {
  if (!isJsonObject(value)) return null;
  const email = value["email"];
  const codeHash = value["codeHash"];
  const createdAt = value["createdAt"];
  const lastSentAt = value["lastSentAt"];
  const expiresAt = value["expiresAt"];
  const attempts = value["attempts"];
  if (
    typeof email !== "string" ||
    typeof codeHash !== "string" ||
    typeof createdAt !== "number" ||
    typeof lastSentAt !== "number" ||
    typeof expiresAt !== "number" ||
    typeof attempts !== "number"
  ) {
    return null;
  }
  return { email, codeHash, createdAt, lastSentAt, expiresAt, attempts };
}

function encodeSession(record: StoredSessionRecord): JsonValue {
  return {
    tokenHash: record.tokenHash,
    userId: record.userId,
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
    revokedAt: record.revokedAt,
    deviceName: record.deviceName,
  };
}

function decodeSession(value: JsonValue | undefined): StoredSessionRecord | null {
  if (!isJsonObject(value)) return null;
  const tokenHash = value["tokenHash"];
  const userId = value["userId"];
  const createdAt = value["createdAt"];
  const expiresAt = value["expiresAt"];
  const revokedAt = value["revokedAt"];
  const deviceName = value["deviceName"];
  if (
    typeof tokenHash !== "string" ||
    typeof userId !== "string" ||
    typeof createdAt !== "number" ||
    typeof expiresAt !== "number"
  ) {
    return null;
  }
  return {
    tokenHash,
    userId,
    createdAt,
    expiresAt,
    revokedAt: typeof revokedAt === "number" ? revokedAt : null,
    deviceName: typeof deviceName === "string" ? deviceName : null,
  };
}

function encodeOAuthState(record: StoredOAuthStateRecord): JsonValue {
  return {
    stateHash: record.stateHash,
    provider: record.provider,
    redirectUri: record.redirectUri,
    codeChallenge: record.codeChallenge,
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
  };
}

function decodeOAuthState(value: JsonValue | undefined): StoredOAuthStateRecord | null {
  if (!isJsonObject(value)) return null;
  const stateHash = value["stateHash"];
  const provider = value["provider"];
  const redirectUri = value["redirectUri"];
  const codeChallenge = value["codeChallenge"];
  const createdAt = value["createdAt"];
  const expiresAt = value["expiresAt"];
  if (
    typeof stateHash !== "string" ||
    typeof provider !== "string" ||
    typeof redirectUri !== "string" ||
    typeof codeChallenge !== "string" ||
    typeof createdAt !== "number" ||
    typeof expiresAt !== "number"
  ) {
    return null;
  }
  return { stateHash, provider, redirectUri, codeChallenge, createdAt, expiresAt };
}

function encodePairing(record: StoredPairingRecord): JsonValue {
  return {
    codeHash: record.codeHash,
    secretHash: record.secretHash,
    deviceName: record.deviceName,
    status: record.status,
    userId: record.userId,
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
    attempts: record.attempts,
    decidedAt: record.decidedAt,
  };
}

function decodePairing(value: JsonValue | undefined): StoredPairingRecord | null {
  if (!isJsonObject(value)) return null;
  const codeHash = value["codeHash"];
  const secretHash = value["secretHash"];
  const deviceName = value["deviceName"];
  const status = value["status"];
  const userId = value["userId"];
  const createdAt = value["createdAt"];
  const expiresAt = value["expiresAt"];
  const attempts = value["attempts"];
  const decidedAt = value["decidedAt"];
  if (
    typeof codeHash !== "string" ||
    typeof secretHash !== "string" ||
    typeof deviceName !== "string" ||
    (status !== "pending" &&
      status !== "approved" &&
      status !== "denied" &&
      status !== "redeemed") ||
    typeof createdAt !== "number" ||
    typeof expiresAt !== "number" ||
    typeof attempts !== "number"
  ) {
    return null;
  }
  return {
    codeHash,
    secretHash,
    deviceName,
    status,
    userId: typeof userId === "string" ? userId : null,
    createdAt,
    expiresAt,
    attempts,
    decidedAt: typeof decidedAt === "number" ? decidedAt : null,
  };
}

export interface AuthEngineOptions {
  readonly config?: Partial<AuthConfig>;
  readonly generateUserId?: () => string;
}

export function createAuthEngine(
  table: KeystoneTableLike,
  options: AuthEngineOptions = {},
): AuthServiceApi {
  const config: AuthConfig = {
    ...DEFAULT_AUTH_CONFIG,
    ...options.config,
  };
  const nextUserId = options.generateUserId ?? (() => `usr_${randomToken(12)}`);

  async function readUserById(userId: string): Promise<AuthUserRecord | null> {
    const res = await table.get(userKey(userId));
    if (!res.found) return null;
    return decodeUser(res.value);
  }

  async function readUserByEmail(email: string): Promise<AuthUserRecord | null> {
    const idx = await table.get(emailIndexKey(email));
    if (!idx.found) return null;
    const userId = decodeUserIdRef(idx.value);
    if (userId === null) return null;
    return readUserById(userId);
  }

  async function readUserByHandle(handle: string): Promise<AuthUserRecord | null> {
    const idx = await table.get(handleKey(handle));
    if (!idx.found) return null;
    const userId = decodeUserIdRef(idx.value);
    if (userId === null) return null;
    return readUserById(userId);
  }

  async function issueSession(
    userId: string,
    nowMs: number,
    deviceName: string | null,
  ): Promise<IssuedSession> {
    const token = randomToken(32);
    const tokenHash = await hashSessionToken(token);
    const expiresAt = nowMs + config.sessionTtlMs;
    const stored: StoredSessionRecord = {
      tokenHash,
      userId,
      createdAt: nowMs,
      expiresAt,
      revokedAt: null,
      deviceName,
    };
    await Promise.all([
      table.put(sessionKey(tokenHash), encodeSession(stored)),
      table.put(userSessionKey(userId, tokenHash), {
        tokenHash,
        createdAt: nowMs,
        expiresAt,
      }),
    ]);
    return {
      token,
      tokenHash,
      userId,
      createdAt: nowMs,
      expiresAt,
      deviceName,
    };
  }

  async function upsertUserByEmail(
    email: string,
    nowMs: number,
    preloadedUser: AuthUserRecord | null | undefined = undefined,
  ): Promise<{ readonly user: AuthUserRecord; readonly isNewUser: boolean }> {
    const existing =
      preloadedUser !== undefined ? preloadedUser : await readUserByEmail(email);
    if (existing !== null) {
      const updated: AuthUserRecord = { ...existing, updatedAt: nowMs };
      await table.put(userKey(existing.id), encodeUser(updated));
      return { user: updated, isNewUser: false };
    }

    const candidateId = nextUserId();
    const reserve = await table.put(
      emailIndexKey(email),
      { userId: candidateId },
      { ifAbsent: true },
    );

    if (!reserve.swapped) {
      const ownerId = decodeUserIdRef(reserve.previous);
      if (ownerId !== null) {
        const owner = await readUserById(ownerId);
        if (owner !== null) {
          return { user: owner, isNewUser: false };
        }
        // Repair dangling index pointing to an erased/incomplete user record.
        const repaired: AuthUserRecord = {
          id: ownerId,
          email,
          handle: null,
          name: null,
          providers: [],
          createdAt: nowMs,
          updatedAt: nowMs,
        };
        await table.put(userKey(ownerId), encodeUser(repaired));
        return { user: repaired, isNewUser: true };
      }
    }

    const created: AuthUserRecord = {
      id: candidateId,
      email,
      handle: null,
      name: null,
      providers: [],
      createdAt: nowMs,
      updatedAt: nowMs,
    };
    await table.put(userKey(candidateId), encodeUser(created));
    return { user: created, isNewUser: true };
  }

  async function cleanupPairingKeys(
    codeHash: string,
    secretHash: string,
    userId: string | null,
  ): Promise<void> {
    const deletes: Promise<unknown>[] = [
      table.rm(pairingKey(codeHash)),
      table.rm(pairingBySecretKey(secretHash)),
    ];
    if (userId !== null) {
      deletes.push(table.rm(userPairingKey(userId, codeHash)));
    }
    await Promise.all(deletes);
  }

  return {
    async startEmailChallenge(input: StartEmailChallengeInput): Promise<StartEmailChallengeResult> {
      const email = parseNormalizedEmail(input.email);
      const nowMs = parseTimestampMs(input.nowMs);

      const existingRes = await table.get(otpKey(email));
      if (existingRes.found) {
        const existing = decodeOtp(existingRes.value);
        if (existing !== null && existing.expiresAt > nowMs) {
          const elapsed = nowMs - existing.lastSentAt;
          if (elapsed < config.otpCooldownMs) {
            const retryAfterMs = Math.max(
              1,
              Math.min(config.otpCooldownMs, config.otpCooldownMs - elapsed),
            );
            return {
              sent: false,
              reason: "cooldown",
              email,
              retryAfterMs,
              expiresAt: existing.expiresAt,
            };
          }
        }
      }

      const code = generateNumericOtp();
      const codeHash = await hashOtpCode(email, code);
      const expiresAt = nowMs + config.otpTtlMs;
      const stored: StoredOtpRecord = {
        email,
        codeHash,
        createdAt: nowMs,
        lastSentAt: nowMs,
        expiresAt,
        attempts: 0,
      };
      await table.put(otpKey(email), encodeOtp(stored));

      return {
        sent: true,
        email,
        code,
        expiresAt,
      };
    },

    async verifyEmailChallenge(
      input: VerifyEmailChallengeInput,
    ): Promise<VerifyEmailChallengeResult> {
      const email = parseNormalizedEmail(input.email);
      if (typeof input.code !== "string") {
        throw new RangeError("code must be a string");
      }
      const trimmedCode = input.code.trim();
      const deviceName = parseDeviceName(input.deviceName);
      const nowMs = parseTimestampMs(input.nowMs);

      const existingRes = await table.get(otpKey(email));
      if (!existingRes.found) {
        return { verified: false, reason: "not_found" };
      }
      const challenge = decodeOtp(existingRes.value);
      if (challenge === null) {
        await table.rm(otpKey(email));
        return { verified: false, reason: "not_found" };
      }

      if (nowMs >= challenge.expiresAt) {
        await table.rm(otpKey(email));
        return { verified: false, reason: "expired" };
      }

      if (challenge.attempts >= config.otpMaxAttempts) {
        await table.rm(otpKey(email));
        return { verified: false, reason: "max_attempts", attemptsRemaining: 0 };
      }

      const candidateHash = await hashOtpCode(email, trimmedCode);
      const matches = constantTimeEqual(candidateHash, challenge.codeHash);

      if (!matches) {
        const nextAttempts = challenge.attempts + 1;
        if (nextAttempts >= config.otpMaxAttempts) {
          await table.rm(otpKey(email));
          return { verified: false, reason: "max_attempts", attemptsRemaining: 0 };
        }
        const updated: StoredOtpRecord = {
          ...challenge,
          attempts: nextAttempts,
        };
        await table.put(
          otpKey(email),
          encodeOtp(updated),
          existingRes.version !== undefined
            ? { expectedVersion: existingRes.version }
            : undefined,
        );
        return {
          verified: false,
          reason: "invalid_code",
          attemptsRemaining: config.otpMaxAttempts - nextAttempts,
        };
      }

      // Pre-read user before consuming the single-use OTP so transient read faults
      // never leave the OTP deleted while failing to complete sign-in.
      const preloadedUser = await readUserByEmail(email);

      // Single-use atomic consumption via CAS version check.
      const consumed = await table.rm(
        otpKey(email),
        existingRes.version !== undefined
          ? { expectedVersion: existingRes.version }
          : { ifExists: true },
      );
      if (!consumed.deleted) {
        return { verified: false, reason: "not_found" };
      }

      const { user, isNewUser } = await upsertUserByEmail(email, nowMs, preloadedUser);
      const session = await issueSession(user.id, nowMs, deviceName);
      return {
        verified: true,
        user,
        isNewUser,
        session,
      };
    },

    async claimHandle(input: ClaimHandleInput): Promise<ClaimHandleResult> {
      const userId = parseUserId(input.userId);
      const handle = parseHandle(input.handle);
      const nowMs = parseTimestampMs(input.nowMs);

      const user = await readUserById(userId);
      if (user === null) {
        return { claimed: false, reason: "user_not_found" };
      }
      if (user.handle === handle) {
        return { claimed: true, user };
      }

      const previousHandle = user.handle;
      // Pre-read old handle ownership before mutating so transient read faults never
      // leave an orphaned previous handle index.
      const oldHandleOwned =
        previousHandle !== null && previousHandle !== handle
          ? await table
              .get(handleKey(previousHandle))
              .then((idx) => idx.found && decodeUserIdRef(idx.value) === userId)
          : false;

      const reserve = await table.put(
        handleKey(handle),
        { userId, claimedAt: nowMs },
        { ifAbsent: true },
      );
      if (!reserve.swapped) {
        const currentOwner = decodeUserIdRef(reserve.previous);
        if (currentOwner !== userId) {
          return { claimed: false, reason: "handle_taken" };
        }
      }

      const updatedUser: AuthUserRecord = {
        ...user,
        handle,
        updatedAt: nowMs,
      };
      const writes: Promise<unknown>[] = [table.put(userKey(userId), encodeUser(updatedUser))];
      if (oldHandleOwned && previousHandle !== null) {
        writes.push(table.rm(handleKey(previousHandle)));
      }
      await Promise.all(writes);

      return { claimed: true, user: updatedUser };
    },

    async startOAuth(input: StartOAuthInput): Promise<StartOAuthResult> {
      const provider = parseProviderName(input.provider);
      const redirectUri = parseRedirectUri(input.redirectUri);
      const nowMs = parseTimestampMs(input.nowMs);

      const state = randomToken(32);
      const stateHash = await hashOAuthState(state);
      const pkce = await generatePkcePair();
      const expiresAt = nowMs + config.oauthStateTtlMs;

      const stored: StoredOAuthStateRecord = {
        stateHash,
        provider,
        redirectUri,
        codeChallenge: pkce.codeChallenge,
        createdAt: nowMs,
        expiresAt,
      };
      await table.put(oauthStateKey(stateHash), encodeOAuthState(stored));

      return {
        state,
        codeVerifier: pkce.codeVerifier,
        codeChallenge: pkce.codeChallenge,
        codeChallengeMethod: "S256",
        provider,
        redirectUri,
        expiresAt,
      };
    },

    async completeOAuth(input: CompleteOAuthInput): Promise<CompleteOAuthResult> {
      const state = parseNonEmptySecret(input.state, "state");
      const codeVerifier = parseNonEmptySecret(input.codeVerifier, "codeVerifier");
      const provider = parseProviderName(input.providerUser.provider);
      const subject = parseNonEmptySecret(input.providerUser.subject, "providerUser.subject");
      const normalizedEmail =
        input.providerUser.email !== undefined && input.providerUser.email !== null
          ? parseNormalizedEmail(input.providerUser.email)
          : null;
      const displayName = parseOptionalDisplayName(input.providerUser.name);
      const deviceName = parseDeviceName(input.deviceName);
      const nowMs = parseTimestampMs(input.nowMs);

      const stateHash = await hashOAuthState(state);
      const stateRes = await table.get(oauthStateKey(stateHash));
      if (!stateRes.found) {
        return { completed: false, reason: "invalid_state" };
      }
      const storedState = decodeOAuthState(stateRes.value);
      if (storedState === null) {
        await table.rm(oauthStateKey(stateHash));
        return { completed: false, reason: "invalid_state" };
      }

      if (nowMs >= storedState.expiresAt) {
        await table.rm(oauthStateKey(stateHash));
        return { completed: false, reason: "expired" };
      }

      if (storedState.provider !== provider) {
        return { completed: false, reason: "provider_mismatch" };
      }

      let computedChallenge: string;
      try {
        computedChallenge = await computePkceChallenge(codeVerifier);
      } catch {
        return { completed: false, reason: "pkce_mismatch" };
      }
      if (!constantTimeEqual(computedChallenge, storedState.codeChallenge)) {
        return { completed: false, reason: "pkce_mismatch" };
      }

      // Pre-read existing user by (provider, subject) or email BEFORE consuming the
      // single-use OAuth state so transient read faults never drop an OAuth login.
      let user: AuthUserRecord | null = null;
      let isNewUser = false;

      const providerRef = await table.get(providerIndexKey(provider, subject));
      if (providerRef.found) {
        const linkedUserId = decodeUserIdRef(providerRef.value);
        if (linkedUserId !== null) {
          user = await readUserById(linkedUserId);
        }
      }

      if (user === null && normalizedEmail !== null) {
        user = await readUserByEmail(normalizedEmail);
      }

      // Single-use atomic consumption via CAS version check.
      const consumed = await table.rm(
        oauthStateKey(stateHash),
        stateRes.version !== undefined
          ? { expectedVersion: stateRes.version }
          : { ifExists: true },
      );
      if (!consumed.deleted) {
        return { completed: false, reason: "invalid_state" };
      }

      if (user !== null) {
        const alreadyLinked = user.providers.some(
          (p) => p.provider === provider && p.subject === subject,
        );
        const nextProviders: readonly AuthProviderLink[] = alreadyLinked
          ? user.providers
          : [...user.providers, { provider, subject }];
        const updated: AuthUserRecord = {
          ...user,
          email: user.email ?? normalizedEmail,
          name: user.name ?? displayName,
          providers: nextProviders,
          updatedAt: nowMs,
        };
        const writes: Promise<unknown>[] = [
          table.put(userKey(updated.id), encodeUser(updated)),
          table.put(providerIndexKey(provider, subject), { userId: updated.id }),
        ];
        if (updated.email !== null && user.email === null) {
          writes.push(table.put(emailIndexKey(updated.email), { userId: updated.id }));
        }
        await Promise.all(writes);
        user = updated;
      } else {
        isNewUser = true;
        const userId = nextUserId();
        const created: AuthUserRecord = {
          id: userId,
          email: normalizedEmail,
          handle: null,
          name: displayName,
          providers: [{ provider, subject }],
          createdAt: nowMs,
          updatedAt: nowMs,
        };
        const writes: Promise<unknown>[] = [
          table.put(userKey(userId), encodeUser(created)),
          table.put(providerIndexKey(provider, subject), { userId }),
        ];
        if (normalizedEmail !== null) {
          writes.push(
            table.put(emailIndexKey(normalizedEmail), { userId }, { ifAbsent: true }),
          );
        }
        await Promise.all(writes);
        user = created;
      }

      const session = await issueSession(user.id, nowMs, deviceName);
      return {
        completed: true,
        user,
        isNewUser,
        redirectUri: storedState.redirectUri,
        session,
      };
    },

    async verifySession(input: VerifySessionInput): Promise<VerifySessionResult> {
      const token = parseNonEmptySecret(input.token, "token");
      const nowMs = parseTimestampMs(input.nowMs);
      const tokenHash = await hashSessionToken(token);

      const sessionRes = await table.get(sessionKey(tokenHash));
      if (!sessionRes.found) {
        return { valid: false, reason: "not_found" };
      }
      const session = decodeSession(sessionRes.value);
      if (session === null) {
        return { valid: false, reason: "not_found" };
      }
      if (session.revokedAt !== null) {
        return { valid: false, reason: "revoked" };
      }
      if (nowMs >= session.expiresAt) {
        return { valid: false, reason: "expired" };
      }

      const user = await readUserById(session.userId);
      if (user === null) {
        return { valid: false, reason: "user_not_found" };
      }

      return {
        valid: true,
        user,
        session: {
          tokenHash: session.tokenHash,
          userId: session.userId,
          createdAt: session.createdAt,
          expiresAt: session.expiresAt,
          deviceName: session.deviceName,
        },
      };
    },

    async revokeSession(input: RevokeSessionInput): Promise<RevokeSessionResult> {
      const token = parseNonEmptySecret(input.token, "token");
      const nowMs = parseTimestampMs(input.nowMs);
      const tokenHash = await hashSessionToken(token);

      const sessionRes = await table.get(sessionKey(tokenHash));
      if (!sessionRes.found) {
        return { revoked: false };
      }
      const session = decodeSession(sessionRes.value);
      if (session === null) {
        await table.rm(sessionKey(tokenHash));
        return { revoked: false };
      }

      const alreadyRevoked = session.revokedAt !== null;
      const revokedRecord: StoredSessionRecord = {
        ...session,
        revokedAt: session.revokedAt ?? nowMs,
      };
      await Promise.all([
        table.put(sessionKey(tokenHash), encodeSession(revokedRecord)),
        table.rm(userSessionKey(session.userId, tokenHash)),
        table.put(userRevokedSessionKey(session.userId, tokenHash), { tokenHash }),
      ]);
      return { revoked: !alreadyRevoked };
    },

    async revokeAllSessions(input: RevokeAllSessionsInput): Promise<RevokeAllSessionsResult> {
      const userId = parseUserId(input.userId);
      const nowMs = parseTimestampMs(input.nowMs);

      const page = await table.scan(["user_sessions", userId], { limit: 1000 });
      const tokenHashes: string[] = [];
      for (const entry of page.entries) {
        if (isJsonObject(entry.value) && typeof entry.value["tokenHash"] === "string") {
          tokenHashes.push(entry.value["tokenHash"]);
        }
      }

      const records = await Promise.all(
        tokenHashes.map(async (tokenHash) => ({
          tokenHash,
          res: await table.get(sessionKey(tokenHash)),
        })),
      );

      let revokedCount = 0;
      const writes: Promise<unknown>[] = [];
      for (const item of records) {
        writes.push(table.rm(userSessionKey(userId, item.tokenHash)));
        if (!item.res.found) continue;
        const decoded = decodeSession(item.res.value);
        if (decoded === null) continue;
        if (decoded.revokedAt === null) {
          revokedCount += 1;
          writes.push(
            table.put(
              sessionKey(item.tokenHash),
              encodeSession({ ...decoded, revokedAt: nowMs }),
            ),
          );
          writes.push(
            table.put(userRevokedSessionKey(userId, item.tokenHash), {
              tokenHash: item.tokenHash,
            }),
          );
        }
      }
      await Promise.all(writes);

      return { userId, revokedCount };
    },

    async createPairing(input: CreatePairingInput): Promise<CreatePairingResult> {
      const deviceName = parseRequiredDeviceName(input.deviceName);
      const nowMs = parseTimestampMs(input.nowMs);
      const expiresAt = nowMs + config.pairingTtlMs;

      const deviceSecret = randomToken(32);
      const secretHash = await hashPairingSecret(deviceSecret);

      for (let attempt = 0; attempt < MAX_PAIRING_CODE_GENERATION_ATTEMPTS; attempt += 1) {
        const userCode = generatePairingCode();
        // semguard: -typescript/no-await-in-loop -- bounded collision retry (max 4) for unique pairing code
        const codeHash = await hashPairingCode(userCode);
        const record: StoredPairingRecord = {
          codeHash,
          secretHash,
          deviceName,
          status: "pending",
          userId: null,
          createdAt: nowMs,
          expiresAt,
          attempts: 0,
          decidedAt: null,
        };
        // semguard: -typescript/no-await-in-loop -- bounded CAS reservation retry (max 4)
        const reserved = await table.put(pairingKey(codeHash), encodePairing(record), {
          ifAbsent: true,
        });
        if (!reserved.swapped) {
          continue;
        }
        // semguard: -typescript/no-await-in-loop -- returns immediately after secondary index write
        await table.put(pairingBySecretKey(secretHash), { codeHash });
        return {
          userCode,
          deviceSecret,
          deviceName,
          expiresAt,
          pollIntervalMs: config.pairingPollIntervalMs,
        };
      }

      throw new Error("Failed to allocate a unique pairing code");
    },

    async approvePairing(input: ApprovePairingInput): Promise<ApprovePairingResult> {
      const normalizedCode = normalizePairingCode(input.userCode);
      const userId = parseUserId(input.userId);
      const decision = input.decision ?? "approve";
      if (decision !== "approve" && decision !== "deny") {
        throw new RangeError('decision must be "approve" or "deny"');
      }
      const nowMs = parseTimestampMs(input.nowMs);

      const user = await readUserById(userId);
      if (user === null) {
        return { ok: false, reason: "user_not_found" };
      }

      const codeHash = await hashPairingCode(normalizedCode);
      const existingRes = await table.get(pairingKey(codeHash));
      if (!existingRes.found) {
        return { ok: false, reason: "not_found" };
      }
      const record = decodePairing(existingRes.value);
      if (record === null) {
        return { ok: false, reason: "not_found" };
      }
      if (nowMs >= record.expiresAt) {
        await cleanupPairingKeys(record.codeHash, record.secretHash, record.userId);
        return { ok: false, reason: "expired" };
      }
      if (record.status !== "pending") {
        return { ok: false, reason: "already_decided" };
      }

      const nextStatus: "approved" | "denied" = decision === "deny" ? "denied" : "approved";
      const updated: StoredPairingRecord = {
        ...record,
        status: nextStatus,
        userId,
        decidedAt: nowMs,
      };
      const swapped = await table.put(
        pairingKey(codeHash),
        encodePairing(updated),
        existingRes.version !== undefined
          ? { expectedVersion: existingRes.version }
          : undefined,
      );
      if (!swapped.swapped) {
        return { ok: false, reason: "already_decided" };
      }

      await table.put(userPairingKey(userId, codeHash), { codeHash });
      return {
        ok: true,
        status: nextStatus,
        deviceName: record.deviceName,
        userId,
      };
    },

    async pollPairing(input: PollPairingInput): Promise<PollPairingResult> {
      const deviceSecret = parseNonEmptySecret(input.deviceSecret, "deviceSecret");
      const nowMs = parseTimestampMs(input.nowMs);
      const secretHash = await hashPairingSecret(deviceSecret);

      const idx = await table.get(pairingBySecretKey(secretHash));
      if (!idx.found || !isJsonObject(idx.value) || typeof idx.value["codeHash"] !== "string") {
        return { status: "not_found" };
      }
      const codeHash = idx.value["codeHash"];

      const pairingRes = await table.get(pairingKey(codeHash));
      if (!pairingRes.found) {
        await table.rm(pairingBySecretKey(secretHash));
        return { status: "not_found" };
      }
      const record = decodePairing(pairingRes.value);
      if (record === null) {
        await cleanupPairingKeys(codeHash, secretHash, null);
        return { status: "not_found" };
      }

      if (nowMs >= record.expiresAt) {
        await cleanupPairingKeys(record.codeHash, record.secretHash, record.userId);
        return { status: "expired" };
      }

      if (record.status === "redeemed") {
        await cleanupPairingKeys(record.codeHash, record.secretHash, record.userId);
        return { status: "expired" };
      }

      if (record.status === "denied") {
        await cleanupPairingKeys(record.codeHash, record.secretHash, record.userId);
        return { status: "denied" };
      }

      if (record.attempts >= config.pairingMaxPollAttempts) {
        await cleanupPairingKeys(record.codeHash, record.secretHash, record.userId);
        return { status: "max_attempts" };
      }

      if (record.status === "pending") {
        const nextAttempts = record.attempts + 1;
        if (nextAttempts >= config.pairingMaxPollAttempts) {
          await cleanupPairingKeys(record.codeHash, record.secretHash, record.userId);
          return { status: "max_attempts" };
        }
        await table.put(
          pairingKey(codeHash),
          encodePairing({ ...record, attempts: nextAttempts }),
          pairingRes.version !== undefined
            ? { expectedVersion: pairingRes.version }
            : undefined,
        );
        return {
          status: "pending",
          attemptsRemaining: config.pairingMaxPollAttempts - nextAttempts,
          expiresAt: record.expiresAt,
        };
      }

      // status === "approved": pre-read user BEFORE transitioning to "redeemed" so
      // transient read faults never consume an approved pairing without issuing a session.
      if (record.userId === null) {
        await cleanupPairingKeys(record.codeHash, record.secretHash, null);
        return { status: "denied" };
      }

      const user = await readUserById(record.userId);
      if (user === null) {
        await cleanupPairingKeys(record.codeHash, record.secretHash, record.userId);
        return { status: "denied" };
      }

      const redeemed = await table.put(
        pairingKey(codeHash),
        encodePairing({ ...record, status: "redeemed" }),
        pairingRes.version !== undefined
          ? { expectedVersion: pairingRes.version }
          : undefined,
      );
      if (!redeemed.swapped) {
        return { status: "expired" };
      }

      await cleanupPairingKeys(record.codeHash, record.secretHash, record.userId);
      const session = await issueSession(user.id, nowMs, record.deviceName);
      return {
        status: "approved",
        user,
        session,
      };
    },

    async deleteUser(input: DeleteUserInput): Promise<DeleteUserResult> {
      const userId = parseUserId(input.userId);
      const user = await readUserById(userId);
      if (user === null) {
        return { deleted: false, userId, sessionsRevoked: 0 };
      }

      // Perform ALL reads before issuing ANY deletes so a transient read fault never
      // deletes ["user", userId] prematurely and orphans sessions/pairings/handles on retry.
      const [sessionPage, revokedSessionPage, pairingPage, emailIdx, hIdx, providerChecks] =
        await Promise.all([
          table.scan(["user_sessions", userId], { limit: 1000 }),
          table.scan(["user_revoked_sessions", userId], { limit: 1000 }),
          table.scan(["user_pairings", userId], { limit: 1000 }),
          user.email !== null ? table.get(emailIndexKey(user.email)) : Promise.resolve(null),
          user.handle !== null ? table.get(handleKey(user.handle)) : Promise.resolve(null),
          Promise.all(
            user.providers.map(async (link) => ({
              link,
              idx: await table.get(providerIndexKey(link.provider, link.subject)),
            })),
          ),
        ]);

      const pairingReads = await Promise.all(
        pairingPage.entries
          .filter(
            (
              entry,
            ): entry is { readonly key: TupleKey; readonly value: { readonly [k: string]: JsonValue } } =>
              isJsonObject(entry.value) && typeof entry.value["codeHash"] === "string",
          )
          .map(async (entry) => {
            const codeHash = String(entry.value["codeHash"]);
            return { codeHash, res: await table.get(pairingKey(codeHash)) };
          }),
      );

      // Delete all secondary indexes and owned secrets first; delete ["user", userId] last
      // so any retry remains idempotent until full GDPR erasure completes.
      const secondaryDeletes: Promise<unknown>[] = [];

      if (user.email !== null) {
        if (emailIdx !== null && emailIdx.found && decodeUserIdRef(emailIdx.value) === userId) {
          secondaryDeletes.push(table.rm(emailIndexKey(user.email)));
        }
        secondaryDeletes.push(table.rm(otpKey(user.email)));
      }

      if (user.handle !== null) {
        if (hIdx !== null && hIdx.found && decodeUserIdRef(hIdx.value) === userId) {
          secondaryDeletes.push(table.rm(handleKey(user.handle)));
        }
      }

      for (const item of providerChecks) {
        if (item.idx.found && decodeUserIdRef(item.idx.value) === userId) {
          secondaryDeletes.push(table.rm(providerIndexKey(item.link.provider, item.link.subject)));
        }
      }

      let sessionsRevoked = 0;
      for (const entry of sessionPage.entries) {
        if (isJsonObject(entry.value) && typeof entry.value["tokenHash"] === "string") {
          const tokenHash = entry.value["tokenHash"];
          sessionsRevoked += 1;
          secondaryDeletes.push(table.rm(sessionKey(tokenHash)));
          secondaryDeletes.push(table.rm(userSessionKey(userId, tokenHash)));
        }
      }

      for (const entry of revokedSessionPage.entries) {
        if (isJsonObject(entry.value) && typeof entry.value["tokenHash"] === "string") {
          const tokenHash = entry.value["tokenHash"];
          secondaryDeletes.push(table.rm(sessionKey(tokenHash)));
          secondaryDeletes.push(table.rm(userRevokedSessionKey(userId, tokenHash)));
        }
      }

      for (const item of pairingReads) {
        secondaryDeletes.push(table.rm(userPairingKey(userId, item.codeHash)));
        secondaryDeletes.push(table.rm(pairingKey(item.codeHash)));
        if (item.res.found) {
          const decoded = decodePairing(item.res.value);
          if (decoded !== null) {
            secondaryDeletes.push(table.rm(pairingBySecretKey(decoded.secretHash)));
          }
        }
      }

      await Promise.all(secondaryDeletes);
      await table.rm(userKey(userId));

      return {
        deleted: true,
        userId,
        sessionsRevoked,
      };
    },

    async getUser(input: GetUserInput): Promise<AuthUserSummary | null> {
      let user: AuthUserRecord | null = null;
      if (input.userId !== undefined) {
        user = await readUserById(parseUserId(input.userId));
      } else if (input.email !== undefined) {
        user = await readUserByEmail(parseNormalizedEmail(input.email));
      } else if (input.handle !== undefined) {
        user = await readUserByHandle(parseHandle(input.handle));
      } else {
        throw new RangeError("getUser requires one of userId, email, or handle");
      }

      if (user === null) return null;
      const sessionsRes = await table.count(["user_sessions", user.id]);
      return {
        user,
        activeSessionCount: sessionsRes.count,
      };
    },

    async getStats(rawNowMs?: number): Promise<AuthStats> {
      const nowMs = parseTimestampMs(rawNowMs);
      const [usersCount, userSessionsPage, otpPage, pairingPage, keystoneStats] = await Promise.all(
        [
          table.count(["user"]),
          table.scan(["user_sessions"], { limit: 1000 }),
          table.scan(["otp"], { limit: 1000 }),
          table.scan(["pairing"], { limit: 1000 }),
          table.stats ? table.stats() : Promise.resolve(undefined),
        ],
      );

      let activeSessions = 0;
      for (const entry of userSessionsPage.entries) {
        if (
          isJsonObject(entry.value) &&
          typeof entry.value["expiresAt"] === "number" &&
          entry.value["expiresAt"] > nowMs
        ) {
          activeSessions += 1;
        }
      }

      let pendingChallenges = 0;
      for (const entry of otpPage.entries) {
        const otp = decodeOtp(entry.value);
        if (otp !== null && otp.expiresAt > nowMs && otp.attempts < config.otpMaxAttempts) {
          pendingChallenges += 1;
        }
      }

      let pendingPairings = 0;
      for (const entry of pairingPage.entries) {
        const pairing = decodePairing(entry.value);
        if (pairing !== null && pairing.status === "pending" && pairing.expiresAt > nowMs) {
          pendingPairings += 1;
        }
      }

      return {
        totalUsers: usersCount.count,
        activeSessions,
        pendingChallenges,
        pendingPairings,
        ...(keystoneStats === undefined
          ? {}
          : {
              keystone: {
                shardCount: keystoneStats.routeCount,
                totalRows: keystoneStats.totalRows,
                totalLiveBytes: keystoneStats.totalLiveBytes,
                totalRps: keystoneStats.totalRps,
              },
            }),
      };
    },
  };
}
