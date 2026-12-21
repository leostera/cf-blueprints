#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/auth_lifecycle.spock`.
 *
 * Drives the real `createAuthEngine` implementation over KeystoneDB's in-memory
 * engine (`createMemoryKeystone`) and verifies all lifecycle invariants plus
 * zero plaintext secret persistence after every single step.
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

let nowMs = Date.UTC(2026, 6, 10, 12, 0, 0);
let table: KeystoneTableLike = createMemoryKeystone({ now: () => nowMs }).open(AUTH_TABLE);
let engine: AuthServiceApi = createAuthEngine(table, { config: TEST_CONFIG });

let lastOtpCode: string | null = null;
let lastOtpConsumed = false;
let lastSessionTokenA: string | null = null;
let lastOAuthState: string | null = null;
let lastOAuthVerifier: string | null = null;
let lastOAuthStateHash: string | null = null;
let lastOAuthUsed = false;
let lastPairingUserCode: string | null = null;
let lastPairingSecret: string | null = null;
let lastPairingCodeHash: string | null = null;
let lastPairingRedeemed = false;

let issuedSecrets = new Set<string>();
let otpViolated = false;
let sessionViolated = false;
let handleViolated = false;
let oauthViolated = false;
let pairingViolated = false;

async function observeState(): Promise<SpecState> {
  const [userA, userB, handleUser, otpRow, plaintextLeaked] = await Promise.all([
    engine.getUser({ email: EMAIL_A }),
    engine.getUser({ email: EMAIL_B }),
    engine.getUser({ handle: SHARED_HANDLE }),
    table.get(["otp", EMAIL_A]),
    scanForPlaintextSecrets(table, issuedSecrets),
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

  let sessionA: SessionStatus = "SessNone";
  if (lastSessionTokenA !== null) {
    const verified = await engine.verifySession({ token: lastSessionTokenA, nowMs });
    sessionA = verified.valid ? "SessActive" : "SessRevoked";
  }

  let handleOwner: HandleOwner = "NoOwner";
  if (handleUser !== null) {
    if (handleUser.user.email === EMAIL_A) handleOwner = "OwnerA";
    else if (handleUser.user.email === EMAIL_B) handleOwner = "OwnerB";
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
  let pairingOwnedByA = false;
  if (lastPairingCodeHash !== null) {
    const row = await table.get(["pairing", lastPairingCodeHash]);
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
    otp_violated: otpViolated,
    session_violated: sessionViolated,
    handle_violated: handleViolated,
    oauth_violated: oauthViolated,
    pairing_violated: pairingViolated,
    plaintext_leaked: plaintextLeaked,
  };
}

async function reset(): Promise<SpecState> {
  nowMs = Date.UTC(2026, 6, 10, 12, 0, 0);
  table = createMemoryKeystone({ now: () => nowMs }).open(AUTH_TABLE);
  engine = createAuthEngine(table, { config: TEST_CONFIG });
  lastOtpCode = null;
  lastOtpConsumed = false;
  lastSessionTokenA = null;
  lastOAuthState = null;
  lastOAuthVerifier = null;
  lastOAuthStateHash = null;
  lastOAuthUsed = false;
  lastPairingUserCode = null;
  lastPairingSecret = null;
  lastPairingCodeHash = null;
  lastPairingRedeemed = false;
  issuedSecrets = new Set<string>();
  otpViolated = false;
  sessionViolated = false;
  handleViolated = false;
  oauthViolated = false;
  pairingViolated = false;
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
        if (before.otp_status === "OtpActive" && before.otp_cooldown) {
          otpViolated = true;
        }
        lastOtpCode = res.code;
        lastOtpConsumed = false;
        issuedSecrets.add(res.code);
      }
      break;
    }
    case "elapse_otp_cooldown": {
      nowMs += TEST_CONFIG.otpCooldownMs + 5;
      break;
    }
    case "advance_ttl": {
      nowMs += TEST_CONFIG.otpTtlMs + 5;
      break;
    }
    case "verify_otp_bad": {
      const wrongCode = lastOtpCode === "000000" ? "999999" : "000000";
      const res = await engine.verifyEmailChallenge({ email: EMAIL_A, code: wrongCode, nowMs });
      if (res.verified) {
        otpViolated = true;
      }
      break;
    }
    case "verify_otp_ok": {
      const code = lastOtpCode ?? "123456";
      const res = await engine.verifyEmailChallenge({ email: EMAIL_A, code, nowMs });
      if (res.verified) {
        if (before.otp_status !== "OtpActive") {
          otpViolated = true;
        }
        lastOtpConsumed = true;
        lastSessionTokenA = res.session.token;
        issuedSecrets.add(res.session.token);
      } else if (before.otp_status === "OtpExpired") {
        lastOtpConsumed = false;
      }
      break;
    }
    case "verify_session_a": {
      if (lastSessionTokenA !== null) {
        const res = await engine.verifySession({ token: lastSessionTokenA, nowMs });
        if (before.session_a === "SessRevoked" && res.valid) {
          sessionViolated = true;
        }
      }
      break;
    }
    case "revoke_session_a": {
      if (lastSessionTokenA !== null) {
        await engine.revokeSession({ token: lastSessionTokenA, nowMs });
      }
      break;
    }
    case "start_oauth_b": {
      const res = await engine.startOAuth({
        provider: OAUTH_PROVIDER,
        redirectUri: OAUTH_REDIRECT,
        nowMs,
      });
      lastOAuthState = res.state;
      lastOAuthVerifier = res.codeVerifier;
      lastOAuthStateHash = await hashOAuthState(res.state);
      lastOAuthUsed = false;
      issuedSecrets.add(res.state);
      issuedSecrets.add(res.codeVerifier);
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
        if (before.oauth_status !== "OAuthPending") {
          oauthViolated = true;
        }
        lastOAuthUsed = true;
        issuedSecrets.add(res.session.token);
      } else if (before.oauth_status === "OAuthExpired") {
        lastOAuthUsed = false;
      }
      break;
    }
    case "claim_handle_a": {
      const userA = await engine.getUser({ email: EMAIL_A });
      if (userA !== null) {
        const res = await engine.claimHandle({
          userId: userA.user.id,
          handle: SHARED_HANDLE,
          nowMs,
        });
        if (before.handle_owner === "OwnerB" && res.claimed) {
          handleViolated = true;
        }
      }
      break;
    }
    case "claim_handle_b": {
      const userB = await engine.getUser({ email: EMAIL_B });
      if (userB !== null) {
        const res = await engine.claimHandle({
          userId: userB.user.id,
          handle: SHARED_HANDLE,
          nowMs,
        });
        if (before.handle_owner === "OwnerA" && res.claimed) {
          handleViolated = true;
        }
      }
      break;
    }
    case "create_pairing": {
      const res = await engine.createPairing({ deviceName: "Living Room TV", nowMs });
      lastPairingUserCode = res.userCode;
      lastPairingSecret = res.deviceSecret;
      lastPairingCodeHash = await hashPairingCode(res.userCode);
      lastPairingRedeemed = false;
      issuedSecrets.add(res.userCode);
      issuedSecrets.add(res.deviceSecret);
      break;
    }
    case "approve_pairing_a": {
      const userA = await engine.getUser({ email: EMAIL_A });
      if (userA !== null && lastPairingUserCode !== null) {
        await engine.approvePairing({
          userCode: lastPairingUserCode,
          userId: userA.user.id,
          decision: "approve",
          nowMs,
        });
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
          if (before.pairing_status !== "PairApproved") {
            pairingViolated = true;
          }
          lastPairingRedeemed = true;
          issuedSecrets.add(res.session.token);
        } else if (before.pairing_status === "PairDenied" || before.pairing_status === "PairExpired") {
          lastPairingRedeemed = false;
        }
      }
      break;
    }
    case "delete_user_a": {
      const userA = await engine.getUser({ email: EMAIL_A });
      if (userA !== null) {
        await engine.deleteUser({ userId: userA.user.id });
        lastOtpConsumed = false;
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
