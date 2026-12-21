/**
 * Spock `mode = dst` deterministic simulation driver for `specs/auth_lifecycle.spock`.
 *
 * Exercises the real `createAuthEngine` implementation under deterministic random
 * schedules, virtual clock advancement (`ctx.advance` / `ctx.now`), AND injected
 * transient KeystoneDB read faults, asserting every auth lifecycle invariant AND
 * zero plaintext secret storage across all seeds and steps.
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
const SHARED_HANDLE = "acme-dev";
const OAUTH_PROVIDER = "cloudflare";
const OAUTH_REDIRECT = ["https:", "", "app.example", "auth", "callback"].join("/");

const TEST_CONFIG: AuthConfig = {
  otpTtlMs: 600_000,
  otpCooldownMs: 1_000,
  otpMaxAttempts: 2,
  sessionTtlMs: 30 * 24 * 60 * 60 * 1000,
  oauthStateTtlMs: 600_000,
  pairingTtlMs: 600_000,
  pairingMaxPollAttempts: 120,
  pairingPollIntervalMs: 5_000,
};

type OtpStatus = "OtpNone" | "OtpActive" | "OtpExpired" | "OtpConsumed";
type SessionStatus = "SessNone" | "SessActive" | "SessRevoked";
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
  readonly session_a: SessionStatus;
  readonly handle_owner: HandleOwner;
  readonly oauth_status: OAuthStatus;
  readonly pairing_status: PairingStatus;
  readonly pairing_owned_by_a: boolean;
  readonly otp_violated: boolean;
  readonly session_violated: boolean;
  readonly handle_violated: boolean;
  readonly oauth_violated: boolean;
  readonly pairing_violated: boolean;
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

function withTransientReadFaults(
  inner: KeystoneTableLike,
  ctx: DstContext,
): KeystoneTableLike {
  const maybeFail = (): void => {
    if (ctx.chance(15)) {
      throw new TransientStorageError("simulated transient DO RPC error");
    }
  };
  const statsFn = inner.stats;
  return {
    async get(key: TupleKey) {
      maybeFail();
      return inner.get(key);
    },
    async put(key: TupleKey, value: JsonValue, options?: KeystonePutOptions) {
      return inner.put(key, value, options);
    },
    async rm(key: TupleKey, options?: KeystoneRmOptions) {
      return inner.rm(key, options);
    },
    async count(prefix: TupleKey) {
      maybeFail();
      return inner.count(prefix);
    },
    async scan(
      prefix: TupleKey,
      options?: { readonly limit?: number; readonly direction?: "asc" | "desc" },
    ) {
      maybeFail();
      return inner.scan(prefix, options);
    },
    ...(statsFn !== undefined ? { stats: () => statsFn.call(inner) } : {}),
  };
}

async function retryTransient<T>(fn: () => Promise<T>): Promise<T> {
  for (let attempt = 0; attempt < 25; attempt += 1) {
    try {
      // semguard: -typescript/no-await-in-loop -- sequential retry loop for injected transient storage faults
      return await fn();
    } catch (error) {
      if (!(error instanceof TransientStorageError)) throw error;
    }
  }
  return fn();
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
  const prefixes = [["otp"], ["session"], ["oauth_state"], ["pairing"], ["pairing_by_secret"]] as const;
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

interface Tracker {
  lastOtpCode: string | null;
  lastOtpConsumed: boolean;
  lastSessionTokenA: string | null;
  lastOAuthState: string | null;
  lastOAuthVerifier: string | null;
  lastOAuthStateHash: string | null;
  lastOAuthUsed: boolean;
  lastPairingUserCode: string | null;
  lastPairingSecret: string | null;
  lastPairingCodeHash: string | null;
  lastPairingRedeemed: boolean;
  issuedSecrets: Set<string>;
  otpViolated: boolean;
  sessionViolated: boolean;
  handleViolated: boolean;
  oauthViolated: boolean;
  pairingViolated: boolean;
}

async function readSnapshot(
  rawTable: KeystoneTableLike,
  cleanEngine: AuthServiceApi,
  nowMs: number,
  tracker: Tracker,
): Promise<SpecState> {
  const [userA, userB, handleUser, otpRow, plaintextLeaked] = await Promise.all([
    cleanEngine.getUser({ email: EMAIL_A }),
    cleanEngine.getUser({ email: EMAIL_B }),
    cleanEngine.getUser({ handle: SHARED_HANDLE }),
    rawTable.get(["otp", EMAIL_A]),
    scanForPlaintextSecrets(rawTable, tracker.issuedSecrets),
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

  let sessionA: SessionStatus = "SessNone";
  if (tracker.lastSessionTokenA !== null) {
    const verified = await cleanEngine.verifySession({ token: tracker.lastSessionTokenA, nowMs });
    sessionA = verified.valid ? "SessActive" : "SessRevoked";
  }

  let handleOwner: HandleOwner = "NoOwner";
  if (handleUser !== null) {
    if (handleUser.user.email === EMAIL_A) handleOwner = "OwnerA";
    else if (handleUser.user.email === EMAIL_B) handleOwner = "OwnerB";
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
  let pairingOwnedByA = false;
  if (tracker.lastPairingCodeHash !== null) {
    const row = await rawTable.get(["pairing", tracker.lastPairingCodeHash]);
    if (row.found && isJsonObject(row.value)) {
      const expiresAt = typeof row.value["expiresAt"] === "number" ? row.value["expiresAt"] : 0;
      const status = row.value["status"];
      pairingOwnedByA = userA !== null && row.value["userId"] === userA.user.id;
      if (nowMs >= expiresAt) {
        pairingStatus = "PairExpired";
      } else if (status === "pending") {
        pairingStatus = "PairPending";
      } else if (status === "approved") {
        pairingStatus = "PairApproved";
      } else if (status === "denied") {
        pairingStatus = "PairDenied";
      } else if (status === "redeemed") {
        pairingStatus = "PairRedeemed";
      }
    }
  }

  return {
    user_a_exists: userA !== null,
    user_b_exists: userB !== null,
    otp_status: otpStatus,
    otp_attempts: otpAttempts,
    otp_cooldown: otpCooldown,
    session_a: sessionA,
    handle_owner: handleOwner,
    oauth_status: oauthStatus,
    pairing_status: pairingStatus,
    pairing_owned_by_a: pairingOwnedByA,
    otp_violated: tracker.otpViolated,
    session_violated: tracker.sessionViolated,
    handle_violated: tracker.handleViolated,
    oauth_violated: tracker.oauthViolated,
    pairing_violated: tracker.pairingViolated,
    plaintext_leaked: plaintextLeaked,
  };
}

export async function run(ctx: DstContext): Promise<void> {
  const rawTable = createMemoryKeystone({ now: () => ctx.now() }).open(AUTH_TABLE);
  const cleanEngine = createAuthEngine(rawTable, { config: TEST_CONFIG });
  const faultEngine = createAuthEngine(withTransientReadFaults(rawTable, ctx), {
    config: TEST_CONFIG,
  });

  const tracker: Tracker = {
    lastOtpCode: null,
    lastOtpConsumed: false,
    lastSessionTokenA: null,
    lastOAuthState: null,
    lastOAuthVerifier: null,
    lastOAuthStateHash: null,
    lastOAuthUsed: false,
    lastPairingUserCode: null,
    lastPairingSecret: null,
    lastPairingCodeHash: null,
    lastPairingRedeemed: false,
    issuedSecrets: new Set<string>(),
    otpViolated: false,
    sessionViolated: false,
    handleViolated: false,
    oauthViolated: false,
    pairingViolated: false,
  };

  let state = await readSnapshot(rawTable, cleanEngine, ctx.now(), tracker);
  ctx.init(state);

  for (let stepIdx = 0; stepIdx < ctx.steps; stepIdx += 1) {
    const enabled: string[] = ["start_otp"];
    if (state.otp_status === "OtpActive" && state.otp_cooldown) {
      enabled.push("elapse_otp_cooldown");
    }
    if (
      state.otp_status === "OtpActive" ||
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
      state.otp_status === "OtpActive" ||
      state.otp_status === "OtpExpired" ||
      state.otp_status === "OtpConsumed"
    ) {
      enabled.push("verify_otp_ok");
    }
    if (state.session_a !== "SessNone") {
      enabled.push("verify_session_a");
    }
    if (state.session_a === "SessActive") {
      enabled.push("revoke_session_a");
    }
    if (state.oauth_status !== "OAuthPending") {
      enabled.push("start_oauth_b");
    }
    if (
      state.oauth_status === "OAuthPending" ||
      state.oauth_status === "OAuthExpired" ||
      state.oauth_status === "OAuthUsed"
    ) {
      enabled.push("complete_oauth_b");
    }
    if (state.user_a_exists) {
      enabled.push("claim_handle_a");
      enabled.push("delete_user_a");
    }
    if (state.user_b_exists) {
      enabled.push("claim_handle_b");
    }
    if (state.pairing_status !== "PairPending" && state.pairing_status !== "PairApproved") {
      enabled.push("create_pairing");
    }
    if (state.user_a_exists && state.pairing_status === "PairPending") {
      enabled.push("approve_pairing_a");
      enabled.push("deny_pairing_a");
    }
    if (state.pairing_status !== "PairNone") {
      enabled.push("poll_pairing");
    }

    const chosen = enabled[ctx.int(enabled.length)];
    if (chosen === undefined) break;

    if (chosen === "elapse_otp_cooldown") {
      ctx.advance(TEST_CONFIG.otpCooldownMs + 5);
    } else if (chosen === "advance_ttl") {
      ctx.advance(TEST_CONFIG.otpTtlMs + 5);
    } else {
      ctx.advance(1 + ctx.int(5));
      const nowMs = ctx.now();
      if (chosen === "start_otp") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
          faultEngine.startEmailChallenge({ email: EMAIL_A, nowMs }),
        );
        if (res.sent) {
          if (state.otp_status === "OtpActive" && state.otp_cooldown) {
            tracker.otpViolated = true;
          }
          tracker.lastOtpCode = res.code;
          tracker.lastOtpConsumed = false;
          tracker.issuedSecrets.add(res.code);
        }
      } else if (chosen === "verify_otp_bad") {
        const wrongCode = tracker.lastOtpCode === "000000" ? "999999" : "000000";
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
          faultEngine.verifyEmailChallenge({ email: EMAIL_A, code: wrongCode, nowMs }),
        );
        if (res.verified) {
          tracker.otpViolated = true;
        }
      } else if (chosen === "verify_otp_ok") {
        const code = tracker.lastOtpCode ?? "123456";
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
          faultEngine.verifyEmailChallenge({ email: EMAIL_A, code, nowMs }),
        );
        if (res.verified) {
          if (state.otp_status !== "OtpActive") {
            tracker.otpViolated = true;
          }
          tracker.lastOtpConsumed = true;
          tracker.lastSessionTokenA = res.session.token;
          tracker.issuedSecrets.add(res.session.token);
        } else if (state.otp_status === "OtpExpired") {
          tracker.lastOtpConsumed = false;
        }
      } else if (chosen === "verify_session_a" && tracker.lastSessionTokenA !== null) {
        const token = tracker.lastSessionTokenA;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() => faultEngine.verifySession({ token, nowMs }));
        if (state.session_a === "SessRevoked" && res.valid) {
          tracker.sessionViolated = true;
        }
      } else if (chosen === "revoke_session_a" && tracker.lastSessionTokenA !== null) {
        const token = tracker.lastSessionTokenA;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(() => faultEngine.revokeSession({ token, nowMs }));
      } else if (chosen === "start_oauth_b") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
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
        tracker.issuedSecrets.add(res.state);
        tracker.issuedSecrets.add(res.codeVerifier);
      } else if (chosen === "complete_oauth_b") {
        const oauthState = tracker.lastOAuthState ?? "missing_state_token_value";
        const codeVerifier = tracker.lastOAuthVerifier ?? "missing_code_verifier_value_0123456789";
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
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
          if (state.oauth_status !== "OAuthPending") {
            tracker.oauthViolated = true;
          }
          tracker.lastOAuthUsed = true;
          tracker.issuedSecrets.add(res.session.token);
        } else if (state.oauth_status === "OAuthExpired") {
          tracker.lastOAuthUsed = false;
        }
      } else if (chosen === "claim_handle_a") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const userA = await cleanEngine.getUser({ email: EMAIL_A });
        if (userA !== null) {
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          const res = await retryTransient(() =>
            faultEngine.claimHandle({ userId: userA.user.id, handle: SHARED_HANDLE, nowMs }),
          );
          if (state.handle_owner === "OwnerB" && res.claimed) {
            tracker.handleViolated = true;
          }
        }
      } else if (chosen === "claim_handle_b") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const userB = await cleanEngine.getUser({ email: EMAIL_B });
        if (userB !== null) {
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          const res = await retryTransient(() =>
            faultEngine.claimHandle({ userId: userB.user.id, handle: SHARED_HANDLE, nowMs }),
          );
          if (state.handle_owner === "OwnerA" && res.claimed) {
            tracker.handleViolated = true;
          }
        }
      } else if (chosen === "create_pairing") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
          faultEngine.createPairing({ deviceName: "Living Room TV", nowMs }),
        );
        tracker.lastPairingUserCode = res.userCode;
        tracker.lastPairingSecret = res.deviceSecret;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        tracker.lastPairingCodeHash = await hashPairingCode(res.userCode);
        tracker.lastPairingRedeemed = false;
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
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          await retryTransient(() =>
            faultEngine.approvePairing({
              userCode,
              userId: userA.user.id,
              decision: chosen === "deny_pairing_a" ? "deny" : "approve",
              nowMs,
            }),
          );
        }
      } else if (chosen === "poll_pairing" && tracker.lastPairingSecret !== null) {
        const deviceSecret = tracker.lastPairingSecret;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
          faultEngine.pollPairing({ deviceSecret, nowMs }),
        );
        if (res.status === "approved") {
          if (state.pairing_status !== "PairApproved") {
            tracker.pairingViolated = true;
          }
          tracker.lastPairingRedeemed = true;
          tracker.issuedSecrets.add(res.session.token);
        } else if (
          state.pairing_status === "PairDenied" ||
          state.pairing_status === "PairExpired"
        ) {
          tracker.lastPairingRedeemed = false;
        }
      } else if (chosen === "delete_user_a") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const userA = await cleanEngine.getUser({ email: EMAIL_A });
        if (userA !== null) {
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
          await retryTransient(() => faultEngine.deleteUser({ userId: userA.user.id }));
          tracker.lastOtpConsumed = false;
        }
      }
    }

    // semguard: -typescript/no-await-in-loop -- deterministic DST step loop observes state after each step
    state = await readSnapshot(rawTable, cleanEngine, ctx.now(), tracker);
    ctx.step(chosen, state);
  }
}
