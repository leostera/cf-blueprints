#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/auth_lifecycle.spock`.
 *
 * Drives the real `createAuthEngine` implementation over KeystoneDB's in-memory
 * engine (`createMemoryKeystone`) and verifies all structural lifecycle invariants
 * (OTP lockout/cooldown/single-use, session revocation vs new sessions, two-handle
 * bijection/release, OAuth PKCE/linking, pairing approval/lockout/single-redeem,
 * GDPR erasure + re-signup, and zero plaintext secret persistence) after every step.
 */

import { createInterface } from "node:readline";
import { createMemoryKeystone } from "keystonedb/testing";
import { AUTH_TABLE, createAuthEngine } from "../src/auth.js";
import { hashOAuthState, hashPairingCode } from "../src/crypto.js";
import {
  isJsonObject,
  isPlainRecord,
  type AuthConfig,
  type AuthServiceApi,
  type JsonValue,
  type KeystoneTableLike,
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
  // Any leaked handle pointing to a deleted/unknown user surfaces as OwnerA mismatch
  return "OwnerA";
}

let nowMs = Date.UTC(2026, 6, 10, 12, 0, 0);
let table: KeystoneTableLike = createMemoryKeystone({ now: () => nowMs }).open(AUTH_TABLE);
let engine: AuthServiceApi = createAuthEngine(table, { config: TEST_CONFIG });

let lastOtpCode: string | null = null;
let lastOtpConsumed = false;
let otpSendsInWindow = 0;
let otpVerifiedCount = 0;

let activeTokensA: string[] = [];
let revokedTokensA: string[] = [];
let revokedTokenValid = false;

let lastOAuthState: string | null = null;
let lastOAuthVerifier: string | null = null;
let lastOAuthStateHash: string | null = null;
let lastOAuthUsed = false;
let oauthCompletions = 0;

let lastPairingUserCode: string | null = null;
let lastPairingSecret: string | null = null;
let lastPairingCodeHash: string | null = null;
let lastPairingRedeemed = false;
let lastPairingWasApproved = false;
let pairingSessionsMinted = 0;

let issuedSecrets = new Set<string>();

async function observeState(): Promise<SpecState> {
  const [userA, userB, otpRow, otpCooldownRow, plaintextLeaked] = await Promise.all([
    engine.getUser({ email: EMAIL_A }),
    engine.getUser({ email: EMAIL_B }),
    table.get(["otp", EMAIL_A]),
    table.get(["otp_cooldown", EMAIL_A]),
    scanForPlaintextSecrets(table, issuedSecrets),
  ]);

  const userAId = userA?.user.id ?? null;
  const userBId = userB?.user.id ?? null;

  const [h1Owner, h2Owner] = await Promise.all([
    rawHandleOwner(table, HANDLE_1, userAId, userBId),
    rawHandleOwner(table, HANDLE_2, userAId, userBId),
  ]);

  let otpStatus: OtpStatus = lastOtpConsumed ? "OtpConsumed" : "OtpNone";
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
    otpSendsInWindow = 0;
  }

  let oauthStatus: OAuthStatus = lastOAuthUsed ? "OAuthUsed" : "OAuthNone";
  if (lastOAuthStateHash !== null) {
    const row = await table.get(["oauth_state", lastOAuthStateHash]);
    if (row.found && isJsonObject(row.value)) {
      const expiresAt = typeof row.value["expiresAt"] === "number" ? row.value["expiresAt"] : 0;
      oauthStatus = nowMs >= expiresAt ? "OAuthExpired" : "OAuthPending";
    }
  }

  let pairingStatus: PairingStatus = lastPairingRedeemed ? "PairRedeemed" : "PairNone";
  let pairingAttempts = 0;
  let pairingOwnedByA = false;
  let pairingWasApproved = lastPairingRedeemed ? lastPairingWasApproved : false;
  if (lastPairingCodeHash !== null) {
    const row = await table.get(["pairing", lastPairingCodeHash]);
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
        pairingWasApproved = lastPairingWasApproved;
      }
    }
  }

  // Cross-check real active session count directly against raw ["session", ...] rows for Alice
  // so any un-revocable ghost session would immediately surface as a mismatch!
  let activeSessionsA = userA?.activeSessionCount ?? 0;
  if (userAId !== null) {
    const sessionPage = await table.scan(["session"], { limit: 200 });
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
    otp_sends_in_window: otpSendsInWindow,
    otp_verified_count: otpVerifiedCount,
    active_sessions_a: activeSessionsA,
    revoked_token_present: revokedTokensA.length > 0,
    revoked_token_valid: revokedTokenValid,
    user_a_handle: handleToSlot(userA?.user.handle ?? null),
    user_b_handle: handleToSlot(userB?.user.handle ?? null),
    h1_owner: h1Owner,
    h2_owner: h2Owner,
    oauth_status: oauthStatus,
    oauth_completions: oauthCompletions,
    user_a_oauth_linked: userAOAuthLinked,
    pairing_status: pairingStatus,
    pairing_attempts: pairingAttempts,
    pairing_owned_by_a: pairingOwnedByA,
    pairing_was_approved: pairingWasApproved,
    pairing_sessions_minted: pairingSessionsMinted,
    plaintext_leaked: plaintextLeaked,
  };
}

async function reset(): Promise<SpecState> {
  nowMs = Date.UTC(2026, 6, 10, 12, 0, 0);
  table = createMemoryKeystone({ now: () => nowMs }).open(AUTH_TABLE);
  engine = createAuthEngine(table, { config: TEST_CONFIG });
  lastOtpCode = null;
  lastOtpConsumed = false;
  otpSendsInWindow = 0;
  otpVerifiedCount = 0;
  activeTokensA = [];
  revokedTokensA = [];
  revokedTokenValid = false;
  lastOAuthState = null;
  lastOAuthVerifier = null;
  lastOAuthStateHash = null;
  lastOAuthUsed = false;
  oauthCompletions = 0;
  lastPairingUserCode = null;
  lastPairingSecret = null;
  lastPairingCodeHash = null;
  lastPairingRedeemed = false;
  lastPairingWasApproved = false;
  pairingSessionsMinted = 0;
  issuedSecrets = new Set<string>();
  return observeState();
}

function stripQualifier(action: string): string {
  const idx = action.lastIndexOf("::");
  return idx >= 0 ? action.slice(idx + 2) : action;
}

async function step(rawAction: string): Promise<SpecState> {
  const action = stripQualifier(rawAction);
  const before = await observeState();

  switch (action) {
    case "start_otp": {
      const res = await engine.startEmailChallenge({ email: EMAIL_A, nowMs });
      if (res.sent) {
        otpSendsInWindow += 1;
        otpVerifiedCount = 0;
        lastOtpCode = res.code;
        lastOtpConsumed = false;
        issuedSecrets.add(res.code);
      }
      break;
    }
    case "elapse_otp_cooldown": {
      nowMs += TEST_CONFIG.otpCooldownMs + 5;
      otpSendsInWindow = 0;
      break;
    }
    case "advance_ttl": {
      nowMs += TEST_CONFIG.otpTtlMs + 5;
      otpSendsInWindow = 0;
      break;
    }
    case "verify_otp_bad": {
      const wrongCode = lastOtpCode === "000000" ? "999999" : "000000";
      const res = await engine.verifyEmailChallenge({ email: EMAIL_A, code: wrongCode, nowMs });
      if (res.verified) {
        otpVerifiedCount += 1;
      } else if (res.reason === "max_attempts") {
        lastOtpConsumed = false;
        otpVerifiedCount = 0;
      }
      break;
    }
    case "verify_otp_ok": {
      const code = lastOtpCode ?? "123456";
      const res = await engine.verifyEmailChallenge({ email: EMAIL_A, code, nowMs });
      if (res.verified) {
        otpVerifiedCount += 1;
        otpSendsInWindow = 0;
        lastOtpConsumed = true;
        activeTokensA.push(res.session.token);
        issuedSecrets.add(res.session.token);
      } else if (before.otp_status === "OtpExpired") {
        lastOtpConsumed = false;
        otpVerifiedCount = 0;
      }
      break;
    }
    case "verify_active_session_a": {
      const token = activeTokensA[activeTokensA.length - 1];
      if (token !== undefined) {
        const res = await engine.verifySession({ token, nowMs });
        if (!res.valid) {
          throw new Error(`Expected active session to verify valid, got ${res.reason}`);
        }
      }
      break;
    }
    case "verify_revoked_session_a": {
      const checks = await Promise.all(
        revokedTokensA.map((token) => engine.verifySession({ token, nowMs })),
      );
      if (checks.some((res) => res.valid)) {
        revokedTokenValid = true;
      }
      break;
    }
    case "revoke_session_a": {
      const token = activeTokensA.pop();
      if (token !== undefined) {
        await engine.revokeSession({ token, nowMs });
        revokedTokensA.push(token);
      }
      break;
    }
    case "revoke_all_sessions_a": {
      const userA = await engine.getUser({ email: EMAIL_A });
      if (userA !== null) {
        await engine.revokeAllSessions({ userId: userA.user.id, nowMs });
        revokedTokensA.push(...activeTokensA);
        activeTokensA = [];
      }
      break;
    }
    case "start_oauth": {
      const res = await engine.startOAuth({
        provider: OAUTH_PROVIDER,
        redirectUri: OAUTH_REDIRECT,
        nowMs,
      });
      lastOAuthState = res.state;
      lastOAuthVerifier = res.codeVerifier;
      lastOAuthStateHash = await hashOAuthState(res.state);
      lastOAuthUsed = false;
      oauthCompletions = 0;
      issuedSecrets.add(res.state);
      issuedSecrets.add(res.codeVerifier);
      break;
    }
    case "complete_oauth_bad_pkce": {
      const state = lastOAuthState ?? "missing_state_token_value";
      const wrongVerifier = "wrong_pkce_verifier_0123456789abcdefghijklmnopqrstuvwxyz";
      const res = await engine.completeOAuth({
        state,
        codeVerifier: wrongVerifier,
        providerUser: {
          provider: OAUTH_PROVIDER,
          subject: "cf-sub-bob",
          email: EMAIL_B,
          name: "Bob",
        },
        nowMs,
      });
      if (res.completed) {
        oauthCompletions += 1;
      }
      break;
    }
    case "complete_oauth_b": {
      const state = lastOAuthState ?? "missing_state_token_value";
      const codeVerifier = lastOAuthVerifier ?? "missing_code_verifier_value_0123456789";
      const res = await engine.completeOAuth({
        state,
        codeVerifier,
        providerUser: {
          provider: OAUTH_PROVIDER,
          subject: "cf-sub-bob",
          email: EMAIL_B,
          name: "Bob",
        },
        nowMs,
      });
      if (res.completed) {
        oauthCompletions += 1;
        lastOAuthUsed = true;
        issuedSecrets.add(res.session.token);
      } else if (before.oauth_status === "OAuthExpired") {
        lastOAuthUsed = false;
        oauthCompletions = 0;
      }
      break;
    }
    case "complete_oauth_link_a": {
      const state = lastOAuthState ?? "missing_state_token_value";
      const codeVerifier = lastOAuthVerifier ?? "missing_code_verifier_value_0123456789";
      const res = await engine.completeOAuth({
        state,
        codeVerifier,
        providerUser: {
          provider: OAUTH_PROVIDER,
          subject: "cf-sub-alice",
          email: EMAIL_A,
          name: "Alice",
        },
        nowMs,
      });
      if (res.completed) {
        oauthCompletions += 1;
        lastOAuthUsed = true;
        activeTokensA.push(res.session.token);
        issuedSecrets.add(res.session.token);
      }
      break;
    }
    case "claim_handle_a_h1": {
      const userA = await engine.getUser({ email: EMAIL_A });
      if (userA !== null) {
        await engine.claimHandle({ userId: userA.user.id, handle: HANDLE_1, nowMs });
      }
      break;
    }
    case "claim_handle_a_h2": {
      const userA = await engine.getUser({ email: EMAIL_A });
      if (userA !== null) {
        await engine.claimHandle({ userId: userA.user.id, handle: HANDLE_2, nowMs });
      }
      break;
    }
    case "claim_handle_b_h1": {
      const userB = await engine.getUser({ email: EMAIL_B });
      if (userB !== null) {
        await engine.claimHandle({ userId: userB.user.id, handle: HANDLE_1, nowMs });
      }
      break;
    }
    case "create_pairing": {
      const res = await engine.createPairing({ deviceName: "Living Room TV", nowMs });
      lastPairingUserCode = res.userCode;
      lastPairingSecret = res.deviceSecret;
      lastPairingCodeHash = await hashPairingCode(res.userCode);
      lastPairingRedeemed = false;
      lastPairingWasApproved = false;
      pairingSessionsMinted = 0;
      issuedSecrets.add(res.userCode);
      issuedSecrets.add(res.deviceSecret);
      break;
    }
    case "approve_pairing_a": {
      const userA = await engine.getUser({ email: EMAIL_A });
      if (userA !== null && lastPairingUserCode !== null) {
        const res = await engine.approvePairing({
          userCode: lastPairingUserCode,
          userId: userA.user.id,
          decision: "approve",
          nowMs,
        });
        if (res.ok && res.status === "approved") {
          lastPairingWasApproved = true;
        } else if (!res.ok && res.reason === "expired") {
          lastPairingRedeemed = false;
          lastPairingWasApproved = false;
          pairingSessionsMinted = 0;
        }
      }
      break;
    }
    case "deny_pairing_a": {
      const userA = await engine.getUser({ email: EMAIL_A });
      if (userA !== null && lastPairingUserCode !== null) {
        await engine.approvePairing({
          userCode: lastPairingUserCode,
          userId: userA.user.id,
          decision: "deny",
          nowMs,
        });
      }
      break;
    }
    case "poll_pairing": {
      if (lastPairingSecret !== null) {
        const res = await engine.pollPairing({ deviceSecret: lastPairingSecret, nowMs });
        if (res.status === "approved") {
          pairingSessionsMinted += 1;
          lastPairingRedeemed = true;
          activeTokensA.push(res.session.token);
          issuedSecrets.add(res.session.token);
        } else if (
          res.status === "denied" ||
          res.status === "expired" ||
          res.status === "max_attempts"
        ) {
          if (!lastPairingRedeemed) {
            lastPairingWasApproved = false;
            pairingSessionsMinted = 0;
          }
        }
      }
      break;
    }
    case "delete_user_a": {
      const userA = await engine.getUser({ email: EMAIL_A });
      if (userA !== null) {
        const wasOwnedPairing = before.pairing_owned_by_a;
        await engine.deleteUser({ userId: userA.user.id });
        lastOtpConsumed = false;
        otpSendsInWindow = 0;
        otpVerifiedCount = 0;
        revokedTokensA.push(...activeTokensA);
        activeTokensA = [];
        if (wasOwnedPairing) {
          lastPairingRedeemed = false;
          lastPairingWasApproved = false;
          pairingSessionsMinted = 0;
        }
      }
      break;
    }
    default:
      throw new Error(`Unknown action: ${rawAction}`);
  }

  return observeState();
}

function writeLine(payload: unknown): Promise<void> {
  return new Promise((resolve, reject) => {
    process.stdout.write(`${JSON.stringify(payload)}\n`, (err) => {
      if (err !== undefined && err !== null) reject(err);
      else resolve();
    });
  });
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
try {
  for await (const rawLine of rl) {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0) continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
      await writeLine({ error: `invalid JSON: ${message}` });
      continue;
    }

    if (!isPlainRecord(parsed)) {
      // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
      await writeLine({ error: "expected JSON object" });
      continue;
    }

    const op = parsed["op"];
    if (op === "quit") {
      break;
    }

    try {
      if (op === "reset") {
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        await writeLine({ state: await reset() });
      } else if (op === "step") {
        const action = parsed["action"];
        if (typeof action !== "string" || action.length === 0) {
          // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
          await writeLine({ error: "missing action string" });
          continue;
        }
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        const next = await step(action);
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        await writeLine({ state: next });
      } else {
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        await writeLine({ error: `unknown op: ${String(op)}` });
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
      await writeLine({ error: message });
    }
  }
} finally {
  rl.close();
}
