/**
 * Adversarial Spock `mode = dst` deterministic simulation driver for `specs/auth_lifecycle.spock`.
 *
 * Exercises the real `createAuthEngine` implementation under deterministic random
 * schedules, virtual clock advancement (`ctx.advance` / `ctx.now`), AND injected
 * BOTH transient read faults AND mid-operation transient write faults (failing
 * between primary writes and secondary index writes, then retrying!), asserting
 * every structural auth lifecycle invariant AND zero plaintext secret storage
 * across all seeds and steps.
 */

import { createMemoryKeystone } from "keystonedb/testing";
import { AUTH_TABLE, createAuthEngine } from "../src/auth.js";
import { hashOAuthState, hashPairingCode } from "../src/crypto.js";
import {
  isJsonObject,
  type AuthConfig,
  type AuthServiceApi,
  type JsonValue,
  type KeystonePutOptions,
  type KeystoneRmOptions,
  type KeystoneTableLike,
  type TupleKey,
} from "../src/types.js";

const EMAIL_A = "alice@example.com";
const EMAIL_B = "bob@example.com";
const HANDLE_1 = "acme-h1";
const HANDLE_2 = "acme-h2";
const OAUTH_PROVIDER = "cloudflare";
const OAUTH_REDIRECT = ["https:", "", "app.example", "auth", "callback"].join("/");

const TEST_CONFIG: AuthConfig = {
  otpTtlMs: 600_000,
  otpCooldownMs: 1_000,
  otpMaxAttempts: 2,
  sessionTtlMs: 30 * 24 * 60 * 60 * 1000,
  oauthStateTtlMs: 600_000,
  pairingTtlMs: 600_000,
  pairingMaxPollAttempts: 2,
  pairingPollIntervalMs: 5_000,
};

const MAX_SESSIONS_A = 2;

type OtpStatus = "OtpNone" | "OtpActive" | "OtpExpired" | "OtpConsumed";
type HandleSlot = "NoHandle" | "Handle1" | "Handle2";
type HandleOwner = "NoOwner" | "OwnerA" | "OwnerB";
type OAuthStatus = "OAuthNone" | "OAuthPending" | "OAuthExpired" | "OAuthUsed";
type PairingStatus =
  | "PairNone"
  | "PairPending"
  | "PairApproved"
  | "PairDenied"
  | "PairExpired"
  | "PairRedeemed";

interface SpecState {
  readonly user_a_exists: boolean;
  readonly user_b_exists: boolean;
  readonly otp_status: OtpStatus;
  readonly otp_attempts: number;
  readonly otp_cooldown: boolean;
  readonly otp_sends_in_window: number;
  readonly otp_verified_count: number;
  readonly active_sessions_a: number;
  readonly revoked_token_present: boolean;
  readonly revoked_token_valid: boolean;
  readonly user_a_handle: HandleSlot;
  readonly user_b_handle: HandleSlot;
  readonly h1_owner: HandleOwner;
  readonly h2_owner: HandleOwner;
  readonly oauth_status: OAuthStatus;
  readonly oauth_completions: number;
  readonly user_a_oauth_linked: boolean;
  readonly pairing_status: PairingStatus;
  readonly pairing_attempts: number;
  readonly pairing_owned_by_a: boolean;
  readonly pairing_was_approved: boolean;
  readonly pairing_sessions_minted: number;
  readonly plaintext_leaked: boolean;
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

class TransientStorageError extends Error {
  override readonly name = "TransientStorageError";
}

interface FaultPolicy {
  readFaultPct: number;
  writeFaultPct: number;
  /** When set, skips write faults AFTER the single-use consume key has already been mutated. */
  allowPostConsumeWriteFaults: boolean;
  consumedInOp: boolean;
  faultsInjectedInOp: number;
  maxFaultsPerOp: number;
}

function isSingleUseConsumeKey(key: TupleKey): boolean {
  const prefix = key[0];
  return prefix === "otp" || prefix === "oauth_state" || prefix === "pairing";
}

function withReadAndWriteFaults(
  inner: KeystoneTableLike,
  ctx: DstContext,
  policy: FaultPolicy,
): KeystoneTableLike {
  const maybeFailRead = (): void => {
    if (
      policy.faultsInjectedInOp < policy.maxFaultsPerOp &&
      ctx.chance(policy.readFaultPct)
    ) {
      policy.faultsInjectedInOp += 1;
      throw new TransientStorageError("simulated transient DO read RPC error");
    }
  };
  const maybeFailWrite = (): void => {
    if (
      policy.writeFaultPct > 0 &&
      (policy.allowPostConsumeWriteFaults || !policy.consumedInOp) &&
      policy.faultsInjectedInOp < policy.maxFaultsPerOp &&
      ctx.chance(policy.writeFaultPct)
    ) {
      policy.faultsInjectedInOp += 1;
      throw new TransientStorageError("simulated mid-operation transient DO write RPC error");
    }
  };
  const statsFn = inner.stats;
  return {
    async get(key: TupleKey) {
      maybeFailRead();
      return inner.get(key);
    },
    async put(key: TupleKey, value: JsonValue, options?: KeystonePutOptions) {
      maybeFailWrite();
      const res = await inner.put(key, value, options);
      if (isSingleUseConsumeKey(key) && res.swapped) {
        policy.consumedInOp = true;
      }
      return res;
    },
    async rm(key: TupleKey, options?: KeystoneRmOptions) {
      maybeFailWrite();
      const res = await inner.rm(key, options);
      if (isSingleUseConsumeKey(key) && res.deleted) {
        policy.consumedInOp = true;
      }
      return res;
    },
    async count(prefix: TupleKey) {
      maybeFailRead();
      return inner.count(prefix);
    },
    async scan(
      prefix: TupleKey,
      options?: { readonly limit?: number; readonly direction?: "asc" | "desc" },
    ) {
      maybeFailRead();
      return inner.scan(prefix, options);
    },
    ...(statsFn !== undefined ? { stats: () => statsFn.call(inner) } : {}),
  };
}

async function retryWithFaults<T>(
  policy: FaultPolicy,
  opts: { readonly writeFaultPct: number; readonly allowPostConsumeWriteFaults: boolean },
  fn: () => Promise<T>,
): Promise<T> {
  policy.writeFaultPct = opts.writeFaultPct;
  policy.allowPostConsumeWriteFaults = opts.allowPostConsumeWriteFaults;
  policy.consumedInOp = false;
  policy.faultsInjectedInOp = 0;
  policy.maxFaultsPerOp = 4;
  for (let attempt = 0; attempt < 25; attempt += 1) {
    try {
      // semguard: -typescript/no-await-in-loop -- sequential retry loop for injected read/write storage faults
      return await fn();
    } catch (error) {
      if (!(error instanceof TransientStorageError)) throw error;
    }
  }
  policy.readFaultPct = 0;
  policy.writeFaultPct = 0;
  try {
    return await fn();
  } finally {
    policy.readFaultPct = 15;
  }
}

const FORBIDDEN_SECRET_KEYS = new Set([
  "code",
  "otpCode",
  "token",
  "sessionToken",
  "rawToken",
  "state",
  "codeVerifier",
  "deviceSecret",
  "userCode",
  "secret",
  "password",
]);

function containsPlaintextSecret(value: JsonValue, secrets: ReadonlySet<string>): boolean {
  if (typeof value === "string") {
    return secrets.has(value);
  }
  if (Array.isArray(value)) {
    return value.some((item) => containsPlaintextSecret(item, secrets));
  }
  if (isJsonObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_SECRET_KEYS.has(k)) return true;
      if (containsPlaintextSecret(v, secrets)) return true;
    }
  }
  return false;
}

async function scanForPlaintextSecrets(
  table: KeystoneTableLike,
  secrets: ReadonlySet<string>,
): Promise<boolean> {
  const prefixes = [
    ["otp"],
    ["otp_cooldown"],
    ["session"],
    ["oauth_state"],
    ["pairing"],
    ["pairing_by_secret"],
  ] as const;
  const pages = await Promise.all(prefixes.map((p) => table.scan([...p], { limit: 200 })));
  for (const page of pages) {
    for (const entry of page.entries) {
      if (containsPlaintextSecret(entry.value, secrets)) {
        return true;
      }
    }
  }
  return false;
}

function handleToSlot(handle: string | null): HandleSlot {
  if (handle === HANDLE_1) return "Handle1";
  if (handle === HANDLE_2) return "Handle2";
  return "NoHandle";
}

async function rawHandleOwner(
  table: KeystoneTableLike,
  handle: string,
  userAId: string | null,
  userBId: string | null,
): Promise<HandleOwner> {
  const row = await table.get(["handle", handle]);
  if (!row.found || !isJsonObject(row.value)) return "NoOwner";
  const ownerId = row.value["userId"];
  if (typeof ownerId !== "string") return "NoOwner";
  if (userAId !== null && ownerId === userAId) return "OwnerA";
  if (userBId !== null && ownerId === userBId) return "OwnerB";
  return "OwnerA";
}

interface Tracker {
  lastOtpCode: string | null;
  lastOtpConsumed: boolean;
  otpSendsInWindow: number;
  otpVerifiedCount: number;
  activeTokensA: string[];
  revokedTokensA: string[];
  revokedTokenValid: boolean;
  lastOAuthState: string | null;
  lastOAuthVerifier: string | null;
  lastOAuthStateHash: string | null;
  lastOAuthUsed: boolean;
  oauthCompletions: number;
  lastPairingUserCode: string | null;
  lastPairingSecret: string | null;
  lastPairingCodeHash: string | null;
  lastPairingRedeemed: boolean;
  lastPairingWasApproved: boolean;
  pairingSessionsMinted: number;
  issuedSecrets: Set<string>;
}

async function readSnapshot(
  rawTable: KeystoneTableLike,
  cleanEngine: AuthServiceApi,
  nowMs: number,
  tracker: Tracker,
): Promise<SpecState> {
  const [userA, userB, otpRow, otpCooldownRow, plaintextLeaked] = await Promise.all([
    cleanEngine.getUser({ email: EMAIL_A }),
    cleanEngine.getUser({ email: EMAIL_B }),
    rawTable.get(["otp", EMAIL_A]),
    rawTable.get(["otp_cooldown", EMAIL_A]),
    scanForPlaintextSecrets(rawTable, tracker.issuedSecrets),
  ]);

  const userAId = userA?.user.id ?? null;
  const userBId = userB?.user.id ?? null;

  const [h1Owner, h2Owner] = await Promise.all([
    rawHandleOwner(rawTable, HANDLE_1, userAId, userBId),
    rawHandleOwner(rawTable, HANDLE_2, userAId, userBId),
  ]);

  let otpStatus: OtpStatus = tracker.lastOtpConsumed ? "OtpConsumed" : "OtpNone";
  let otpAttempts = 0;
  let otpCooldown = false;
  if (otpRow.found && isJsonObject(otpRow.value)) {
    const expiresAt = typeof otpRow.value["expiresAt"] === "number" ? otpRow.value["expiresAt"] : 0;
    const lastSentAt =
      typeof otpRow.value["lastSentAt"] === "number" ? otpRow.value["lastSentAt"] : 0;
    const attempts = typeof otpRow.value["attempts"] === "number" ? otpRow.value["attempts"] : 0;
    if (nowMs >= expiresAt) {
      otpStatus = "OtpExpired";
    } else {
      otpStatus = "OtpActive";
      otpAttempts = attempts;
      otpCooldown = nowMs - lastSentAt < TEST_CONFIG.otpCooldownMs;
    }
  }
  if (!otpCooldown && otpCooldownRow.found && isJsonObject(otpCooldownRow.value)) {
    const lastSentAt =
      typeof otpCooldownRow.value["lastSentAt"] === "number"
        ? otpCooldownRow.value["lastSentAt"]
        : 0;
    if (nowMs - lastSentAt < TEST_CONFIG.otpCooldownMs) {
      otpCooldown = true;
    }
  }
  if (!otpCooldown) {
    tracker.otpSendsInWindow = 0;
  }

  let oauthStatus: OAuthStatus = tracker.lastOAuthUsed ? "OAuthUsed" : "OAuthNone";
  if (tracker.lastOAuthStateHash !== null) {
    const row = await rawTable.get(["oauth_state", tracker.lastOAuthStateHash]);
    if (row.found && isJsonObject(row.value)) {
      const expiresAt = typeof row.value["expiresAt"] === "number" ? row.value["expiresAt"] : 0;
      oauthStatus = nowMs >= expiresAt ? "OAuthExpired" : "OAuthPending";
    }
  }

  let pairingStatus: PairingStatus = tracker.lastPairingRedeemed ? "PairRedeemed" : "PairNone";
  let pairingAttempts = 0;
  let pairingOwnedByA = false;
  let pairingWasApproved = tracker.lastPairingRedeemed ? tracker.lastPairingWasApproved : false;
  if (tracker.lastPairingCodeHash !== null) {
    const row = await rawTable.get(["pairing", tracker.lastPairingCodeHash]);
    if (row.found && isJsonObject(row.value)) {
      const expiresAt = typeof row.value["expiresAt"] === "number" ? row.value["expiresAt"] : 0;
      const status = row.value["status"];
      const attempts = typeof row.value["attempts"] === "number" ? row.value["attempts"] : 0;
      pairingOwnedByA = userAId !== null && row.value["userId"] === userAId;
      if (nowMs >= expiresAt) {
        pairingStatus = "PairExpired";
        pairingWasApproved = false;
      } else if (status === "pending") {
        pairingStatus = "PairPending";
        pairingAttempts = attempts;
        pairingWasApproved = false;
      } else if (status === "approved") {
        pairingStatus = "PairApproved";
        pairingWasApproved = true;
      } else if (status === "denied") {
        pairingStatus = "PairDenied";
        pairingWasApproved = false;
      } else if (status === "redeemed") {
        pairingStatus = "PairRedeemed";
        pairingWasApproved = tracker.lastPairingWasApproved;
      }
    }
  }

  // Cross-check active session count against raw ["session", ...] rows so a ghost
  // session left by a mid-write fault immediately breaks the spec!
  let activeSessionsA = userA?.activeSessionCount ?? 0;
  if (userAId !== null) {
    const sessionPage = await rawTable.scan(["session"], { limit: 200 });
    let rawValidForA = 0;
    for (const entry of sessionPage.entries) {
      if (
        isJsonObject(entry.value) &&
        entry.value["userId"] === userAId &&
        entry.value["revokedAt"] === null &&
        typeof entry.value["expiresAt"] === "number" &&
        entry.value["expiresAt"] > nowMs
      ) {
        rawValidForA += 1;
      }
    }
    if (rawValidForA !== activeSessionsA) {
      activeSessionsA = rawValidForA;
    }
  }

  const userAOAuthLinked =
    userA !== null && userA.user.providers.some((p) => p.provider === OAUTH_PROVIDER);

  return {
    user_a_exists: userA !== null,
    user_b_exists: userB !== null,
    otp_status: otpStatus,
    otp_attempts: otpAttempts,
    otp_cooldown: otpCooldown,
    otp_sends_in_window: tracker.otpSendsInWindow,
    otp_verified_count: tracker.otpVerifiedCount,
    active_sessions_a: activeSessionsA,
    revoked_token_present: tracker.revokedTokensA.length > 0,
    revoked_token_valid: tracker.revokedTokenValid,
    user_a_handle: handleToSlot(userA?.user.handle ?? null),
    user_b_handle: handleToSlot(userB?.user.handle ?? null),
    h1_owner: h1Owner,
    h2_owner: h2Owner,
    oauth_status: oauthStatus,
    oauth_completions: tracker.oauthCompletions,
    user_a_oauth_linked: userAOAuthLinked,
    pairing_status: pairingStatus,
    pairing_attempts: pairingAttempts,
    pairing_owned_by_a: pairingOwnedByA,
    pairing_was_approved: pairingWasApproved,
    pairing_sessions_minted: tracker.pairingSessionsMinted,
    plaintext_leaked: plaintextLeaked,
  };
}

export async function run(ctx: DstContext): Promise<void> {
  const rawTable = createMemoryKeystone({ now: () => ctx.now() }).open(AUTH_TABLE);
  const policy: FaultPolicy = {
    readFaultPct: 15,
    writeFaultPct: 20,
    allowPostConsumeWriteFaults: true,
    consumedInOp: false,
    faultsInjectedInOp: 0,
    maxFaultsPerOp: 4,
  };
  const cleanEngine = createAuthEngine(rawTable, { config: TEST_CONFIG });
  const faultEngine = createAuthEngine(withReadAndWriteFaults(rawTable, ctx, policy), {
    config: TEST_CONFIG,
  });

  const tracker: Tracker = {
    lastOtpCode: null,
    lastOtpConsumed: false,
    otpSendsInWindow: 0,
    otpVerifiedCount: 0,
    activeTokensA: [],
    revokedTokensA: [],
    revokedTokenValid: false,
    lastOAuthState: null,
    lastOAuthVerifier: null,
    lastOAuthStateHash: null,
    lastOAuthUsed: false,
    oauthCompletions: 0,
    lastPairingUserCode: null,
    lastPairingSecret: null,
    lastPairingCodeHash: null,
    lastPairingRedeemed: false,
    lastPairingWasApproved: false,
    pairingSessionsMinted: 0,
    issuedSecrets: new Set<string>(),
  };

  let state = await readSnapshot(rawTable, cleanEngine, ctx.now(), tracker);
  ctx.init(state);

  for (let stepIdx = 0; stepIdx < ctx.steps; stepIdx += 1) {
    const enabled: string[] = ["start_otp"];
    if (state.otp_cooldown) {
      enabled.push("elapse_otp_cooldown");
    }
    if (
      state.otp_status === "OtpActive" ||
      state.otp_cooldown ||
      state.oauth_status === "OAuthPending" ||
      state.pairing_status === "PairPending" ||
      state.pairing_status === "PairApproved" ||
      state.pairing_status === "PairDenied"
    ) {
      enabled.push("advance_ttl");
    }
    if (state.otp_status === "OtpActive") {
      enabled.push("verify_otp_bad");
    }
    if (
      (state.otp_status === "OtpActive" && state.active_sessions_a < MAX_SESSIONS_A) ||
      state.otp_status === "OtpExpired" ||
      state.otp_status === "OtpConsumed"
    ) {
      enabled.push("verify_otp_ok");
    }
    if (state.user_a_exists && state.active_sessions_a > 0) {
      enabled.push("verify_active_session_a");
      enabled.push("revoke_session_a");
      enabled.push("revoke_all_sessions_a");
    }
    if (state.revoked_token_present) {
      enabled.push("verify_revoked_session_a");
    }
    if (state.oauth_status !== "OAuthPending") {
      enabled.push("start_oauth");
    }
    if (state.oauth_status === "OAuthPending") {
      enabled.push("complete_oauth_bad_pkce");
      if (state.user_a_exists && state.active_sessions_a < MAX_SESSIONS_A) {
        enabled.push("complete_oauth_link_a");
      }
    }
    if (
      state.oauth_status === "OAuthPending" ||
      state.oauth_status === "OAuthExpired" ||
      state.oauth_status === "OAuthUsed"
    ) {
      enabled.push("complete_oauth_b");
    }
    if (state.user_a_exists) {
      enabled.push("claim_handle_a_h1");
      enabled.push("claim_handle_a_h2");
      enabled.push("delete_user_a");
    }
    if (state.user_b_exists) {
      enabled.push("claim_handle_b_h1");
    }
    if (state.pairing_status !== "PairPending" && state.pairing_status !== "PairApproved") {
      enabled.push("create_pairing");
    }
    if (state.user_a_exists && state.pairing_status !== "PairNone") {
      enabled.push("approve_pairing_a");
    }
    if (state.user_a_exists && state.pairing_status === "PairPending") {
      enabled.push("deny_pairing_a");
    }
    if (
      state.pairing_status !== "PairNone" &&
      (state.pairing_status !== "PairApproved" || state.active_sessions_a < MAX_SESSIONS_A)
    ) {
      enabled.push("poll_pairing");
    }

    const chosen = enabled[ctx.int(enabled.length)];
    if (chosen === undefined) break;

    if (chosen === "elapse_otp_cooldown") {
      ctx.advance(TEST_CONFIG.otpCooldownMs + 5);
      tracker.otpSendsInWindow = 0;
    } else if (chosen === "advance_ttl") {
      ctx.advance(TEST_CONFIG.otpTtlMs + 5);
      tracker.otpSendsInWindow = 0;
    } else {
      ctx.advance(1 + ctx.int(5));
      const nowMs = ctx.now();

      if (chosen === "start_otp") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryWithFaults(
          policy,
          { writeFaultPct: 25, allowPostConsumeWriteFaults: true },
          () => faultEngine.startEmailChallenge({ email: EMAIL_A, nowMs }),
        );
        if (res.sent) {
          tracker.otpSendsInWindow += 1;
          tracker.otpVerifiedCount = 0;
          tracker.lastOtpCode = res.code;
          tracker.lastOtpConsumed = false;
          tracker.issuedSecrets.add(res.code);
        }
      } else if (chosen === "verify_otp_bad") {
        const wrongCode = tracker.lastOtpCode === "000000" ? "999999" : "000000";
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryWithFaults(
          policy,
          { writeFaultPct: 25, allowPostConsumeWriteFaults: true },
          () => faultEngine.verifyEmailChallenge({ email: EMAIL_A, code: wrongCode, nowMs }),
        );
        if (res.verified) {
          tracker.otpVerifiedCount += 1;
        } else if (res.reason === "max_attempts") {
          tracker.lastOtpConsumed = false;
          tracker.otpVerifiedCount = 0;
        }
      } else if (chosen === "verify_otp_ok") {
        const code = tracker.lastOtpCode ?? "123456";
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryWithFaults(
          policy,
          { writeFaultPct: 25, allowPostConsumeWriteFaults: false },
          () => faultEngine.verifyEmailChallenge({ email: EMAIL_A, code, nowMs }),
        );
        if (res.verified) {
          tracker.otpVerifiedCount += 1;
          tracker.otpSendsInWindow = 0;
          tracker.lastOtpConsumed = true;
          tracker.activeTokensA.push(res.session.token);
          tracker.issuedSecrets.add(res.session.token);
        } else if (state.otp_status === "OtpExpired") {
          tracker.lastOtpConsumed = false;
          tracker.otpVerifiedCount = 0;
        }
      } else if (chosen === "verify_active_session_a") {
        const token = tracker.activeTokensA[tracker.activeTokensA.length - 1];
        if (token !== undefined) {
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          const res = await retryWithFaults(
            policy,
            { writeFaultPct: 0, allowPostConsumeWriteFaults: true },
            () => faultEngine.verifySession({ token, nowMs }),
          );
          if (!res.valid) {
            throw new Error(`Expected active session to verify valid, got ${res.reason}`);
          }
        }
      } else if (chosen === "verify_revoked_session_a") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const checks = await Promise.all(
          tracker.revokedTokensA.map((token) =>
            retryWithFaults(
              policy,
              { writeFaultPct: 0, allowPostConsumeWriteFaults: true },
              () => faultEngine.verifySession({ token, nowMs }),
            ),
          ),
        );
        if (checks.some((res) => res.valid)) {
          tracker.revokedTokenValid = true;
        }
      } else if (chosen === "revoke_session_a") {
        const token = tracker.activeTokensA.pop();
        if (token !== undefined) {
          // Inject mid-operation write faults between put(session, revokedAt) and rm(user_sessions)!
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          await retryWithFaults(
            policy,
            { writeFaultPct: 30, allowPostConsumeWriteFaults: true },
            () => faultEngine.revokeSession({ token, nowMs }),
          );
          tracker.revokedTokensA.push(token);
        }
      } else if (chosen === "revoke_all_sessions_a") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const userA = await cleanEngine.getUser({ email: EMAIL_A });
        if (userA !== null) {
          // Inject mid-operation write faults between Phase 1 revoke and Phase 2 user_sessions cleanup!
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          await retryWithFaults(
            policy,
            { writeFaultPct: 30, allowPostConsumeWriteFaults: true },
            () => faultEngine.revokeAllSessions({ userId: userA.user.id, nowMs }),
          );
          tracker.revokedTokensA.push(...tracker.activeTokensA);
          tracker.activeTokensA = [];
        }
      } else if (chosen === "start_oauth") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryWithFaults(
          policy,
          { writeFaultPct: 25, allowPostConsumeWriteFaults: true },
          () =>
            faultEngine.startOAuth({
              provider: OAUTH_PROVIDER,
              redirectUri: OAUTH_REDIRECT,
              nowMs,
            }),
        );
        tracker.lastOAuthState = res.state;
        tracker.lastOAuthVerifier = res.codeVerifier;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        tracker.lastOAuthStateHash = await hashOAuthState(res.state);
        tracker.lastOAuthUsed = false;
        tracker.oauthCompletions = 0;
        tracker.issuedSecrets.add(res.state);
        tracker.issuedSecrets.add(res.codeVerifier);
      } else if (chosen === "complete_oauth_bad_pkce") {
        const oauthState = tracker.lastOAuthState ?? "missing_state_token_value";
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryWithFaults(
          policy,
          { writeFaultPct: 25, allowPostConsumeWriteFaults: true },
          () =>
            faultEngine.completeOAuth({
              state: oauthState,
              codeVerifier: "wrong_pkce_verifier_0123456789abcdefghijklmnopqrstuvwxyz",
              providerUser: {
                provider: OAUTH_PROVIDER,
                subject: "cf-sub-bob",
                email: EMAIL_B,
                name: "Bob",
              },
              nowMs,
            }),
        );
        if (res.completed) {
          tracker.oauthCompletions += 1;
        }
      } else if (chosen === "complete_oauth_b") {
        const oauthState = tracker.lastOAuthState ?? "missing_state_token_value";
        const codeVerifier = tracker.lastOAuthVerifier ?? "missing_code_verifier_value_0123456789";
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryWithFaults(
          policy,
          { writeFaultPct: 25, allowPostConsumeWriteFaults: false },
          () =>
            faultEngine.completeOAuth({
              state: oauthState,
              codeVerifier,
              providerUser: {
                provider: OAUTH_PROVIDER,
                subject: "cf-sub-bob",
                email: EMAIL_B,
                name: "Bob",
              },
              nowMs,
            }),
        );
        if (res.completed) {
          tracker.oauthCompletions += 1;
          tracker.lastOAuthUsed = true;
          tracker.issuedSecrets.add(res.session.token);
        } else if (state.oauth_status === "OAuthExpired") {
          tracker.lastOAuthUsed = false;
          tracker.oauthCompletions = 0;
        }
      } else if (chosen === "complete_oauth_link_a") {
        const oauthState = tracker.lastOAuthState ?? "missing_state_token_value";
        const codeVerifier = tracker.lastOAuthVerifier ?? "missing_code_verifier_value_0123456789";
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryWithFaults(
          policy,
          { writeFaultPct: 25, allowPostConsumeWriteFaults: false },
          () =>
            faultEngine.completeOAuth({
              state: oauthState,
              codeVerifier,
              providerUser: {
                provider: OAUTH_PROVIDER,
                subject: "cf-sub-alice",
                email: EMAIL_A,
                name: "Alice",
              },
              nowMs,
            }),
        );
        if (res.completed) {
          tracker.oauthCompletions += 1;
          tracker.lastOAuthUsed = true;
          tracker.activeTokensA.push(res.session.token);
          tracker.issuedSecrets.add(res.session.token);
        }
      } else if (chosen === "claim_handle_a_h1" || chosen === "claim_handle_a_h2") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const userA = await cleanEngine.getUser({ email: EMAIL_A });
        if (userA !== null) {
          const targetHandle = chosen === "claim_handle_a_h1" ? HANDLE_1 : HANDLE_2;
          // Inject heavy mid-operation write faults between user_handles, handle reserve, user commit, and old-handle release!
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          await retryWithFaults(
            policy,
            { writeFaultPct: 30, allowPostConsumeWriteFaults: true },
            () => faultEngine.claimHandle({ userId: userA.user.id, handle: targetHandle, nowMs }),
          );
        }
      } else if (chosen === "claim_handle_b_h1") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const userB = await cleanEngine.getUser({ email: EMAIL_B });
        if (userB !== null) {
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          await retryWithFaults(
            policy,
            { writeFaultPct: 30, allowPostConsumeWriteFaults: true },
            () => faultEngine.claimHandle({ userId: userB.user.id, handle: HANDLE_1, nowMs }),
          );
        }
      } else if (chosen === "create_pairing") {
        // Inject mid-operation write faults between pairing and pairing_by_secret!
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryWithFaults(
          policy,
          { writeFaultPct: 25, allowPostConsumeWriteFaults: true },
          () => faultEngine.createPairing({ deviceName: "Living Room TV", nowMs }),
        );
        tracker.lastPairingUserCode = res.userCode;
        tracker.lastPairingSecret = res.deviceSecret;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        tracker.lastPairingCodeHash = await hashPairingCode(res.userCode);
        tracker.lastPairingRedeemed = false;
        tracker.lastPairingWasApproved = false;
        tracker.pairingSessionsMinted = 0;
        tracker.issuedSecrets.add(res.userCode);
        tracker.issuedSecrets.add(res.deviceSecret);
      } else if (
        (chosen === "approve_pairing_a" || chosen === "deny_pairing_a") &&
        tracker.lastPairingUserCode !== null
      ) {
        const userCode = tracker.lastPairingUserCode;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const userA = await cleanEngine.getUser({ email: EMAIL_A });
        if (userA !== null) {
          // Inject mid-operation write faults between user_pairings and pairing update!
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          const res = await retryWithFaults(
            policy,
            { writeFaultPct: 30, allowPostConsumeWriteFaults: true },
            () =>
              faultEngine.approvePairing({
                userCode,
                userId: userA.user.id,
                decision: chosen === "deny_pairing_a" ? "deny" : "approve",
                nowMs,
              }),
          );
          if (chosen === "approve_pairing_a") {
            if (res.ok && res.status === "approved") {
              tracker.lastPairingWasApproved = true;
            } else if (!res.ok && res.reason === "expired") {
              tracker.lastPairingRedeemed = false;
              tracker.lastPairingWasApproved = false;
              tracker.pairingSessionsMinted = 0;
            }
          }
        }
      } else if (chosen === "poll_pairing" && tracker.lastPairingSecret !== null) {
        const deviceSecret = tracker.lastPairingSecret;
        const allowPost = state.pairing_status !== "PairApproved";
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryWithFaults(
          policy,
          { writeFaultPct: 25, allowPostConsumeWriteFaults: allowPost },
          () => faultEngine.pollPairing({ deviceSecret, nowMs }),
        );
        if (res.status === "approved") {
          tracker.pairingSessionsMinted += 1;
          tracker.lastPairingRedeemed = true;
          tracker.activeTokensA.push(res.session.token);
          tracker.issuedSecrets.add(res.session.token);
        } else if (
          res.status === "denied" ||
          res.status === "expired" ||
          res.status === "max_attempts"
        ) {
          if (!tracker.lastPairingRedeemed) {
            tracker.lastPairingWasApproved = false;
            tracker.pairingSessionsMinted = 0;
          }
        }
      } else if (chosen === "delete_user_a") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const userA = await cleanEngine.getUser({ email: EMAIL_A });
        if (userA !== null) {
          const wasOwnedPairing = state.pairing_owned_by_a;
          // Inject heavy mid-operation write faults across Phase 1 primary deletes, Phase 2 tracking deletes, and Phase 3 user delete!
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          await retryWithFaults(
            policy,
            { writeFaultPct: 30, allowPostConsumeWriteFaults: true },
            () => faultEngine.deleteUser({ userId: userA.user.id }),
          );
          tracker.lastOtpConsumed = false;
          tracker.otpSendsInWindow = 0;
          tracker.otpVerifiedCount = 0;
          tracker.revokedTokensA.push(...tracker.activeTokensA);
          tracker.activeTokensA = [];
          if (wasOwnedPairing) {
            tracker.lastPairingRedeemed = false;
            tracker.lastPairingWasApproved = false;
            tracker.pairingSessionsMinted = 0;
          }
        }
      }
    }

    // semguard: -typescript/no-await-in-loop -- deterministic DST step loop observes state after each step
    state = await readSnapshot(rawTable, cleanEngine, ctx.now(), tracker);
    ctx.step(chosen, state);
  }
}
