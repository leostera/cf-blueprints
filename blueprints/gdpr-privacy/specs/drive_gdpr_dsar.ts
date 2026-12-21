#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/gdpr_dsar.spock`.
 *
 * Drives the real `createGdprEngine` implementation backed by an in-memory
 * KeystoneDB table (`createMemoryKeystone`) over line-delimited JSON stdio,
 * reading ALL structural counts directly from storage (no ghost-flag shortcuts).
 */

import { createInterface } from "node:readline";
import { createMemoryKeystone } from "keystonedb/client";
import { createGdprEngine, GDPR_TABLE } from "../src/gdpr.js";
import { findForbiddenExportKeys } from "../src/sanitize.js";
import {
  hashSubjectId,
  isPlainRecord,
  type GdprServiceApi,
  type KeystoneTableLike,
} from "../src/types.js";

const SUBJECT_ID = "user:alice@example.com";
const PURPOSE = "marketing_email";
const ERASURE_REQUEST_ID = "dsar_erasure_spec_1";
const TARGETS = ["auth", "waitlist"] as const;
const BASE_TIME_MS = Date.UTC(2026, 6, 1, 12, 0, 0);

type SpecErasureStatus = "Absent" | "Pending" | "InProgress" | "Completed";
type SpecTargetStatus = "TargetPending" | "TargetErased";

interface SpecState {
  readonly consent_version: number;
  readonly high_water_version: number;
  readonly consent_rows: number;
  readonly consent_log_rows: number;
  readonly erasure_status: SpecErasureStatus;
  readonly target_auth: SpecTargetStatus;
  readonly target_waitlist: SpecTargetStatus;
  readonly reconsented_after_erasure: boolean;
  readonly receipt_count: number;
  readonly receipt_pii_fields: number;
  readonly active_erasures: number;
  readonly exports_completed: number;
  readonly secret_fields_emitted: number;
  readonly idx_pending: number;
  readonly idx_in_progress: number;
  readonly idx_completed: number;
  readonly total_requests: number;
}

interface Harness {
  table: KeystoneTableLike;
  engine: GdprServiceApi;
  nowMs: number;
  exportSeq: number;
  concurrentSeq: number;
  highWaterVersion: number;
  reconsentedAfterErasure: boolean;
  secretFieldsEmitted: number;
}

function createHarness(): Harness {
  const table = createMemoryKeystone().open(GDPR_TABLE);
  const engine = createGdprEngine(table);
  return {
    table,
    engine,
    nowMs: BASE_TIME_MS,
    exportSeq: 0,
    concurrentSeq: 0,
    highWaterVersion: 0,
    reconsentedAfterErasure: false,
    secretFieldsEmitted: 0,
  };
}

let h = createHarness();
const subjectHash = await hashSubjectId(SUBJECT_ID);

function countReceiptPiiFields(receipt: unknown): number {
  if (!isPlainRecord(receipt)) return 0;
  const forbiddenPiiKeys = new Set([
    "email",
    "name",
    "fullName",
    "subjectId",
    "phone",
    "address",
    "ipAddress",
    "username",
  ]);
  let count = 0;
  for (const [k, v] of Object.entries(receipt)) {
    if (forbiddenPiiKeys.has(k)) count += 1;
    else if (typeof v === "string" && v.includes("alice@example.com")) count += 1;
  }
  return count;
}

async function snapshot(): Promise<SpecState> {
  const [
    consentsRes,
    consentLogCount,
    detail,
    stats,
    pendingList,
    inProgressList,
    completedList,
    allRequests,
  ] = await Promise.all([
    h.engine.getConsents({ subjectId: SUBJECT_ID }),
    h.table.count(["consent_log", subjectHash]),
    h.engine.getRequest({ requestId: ERASURE_REQUEST_ID }),
    h.engine.getStats(),
    h.engine.listRequests({ status: "pending", limit: 200 }),
    h.engine.listRequests({ status: "in_progress", limit: 200 }),
    h.engine.listRequests({ status: "completed", limit: 200 }),
    h.engine.listRequests({ limit: 200 }),
  ]);

  const marketing = consentsRes.consents.find((c) => c.purpose === PURPOSE);
  const consentVersion = marketing?.policyVersion ?? 0;
  const consentRows = consentsRes.consents.length;
  const consentLogRows = consentLogCount.count;

  // Verify stored eventCount agrees with actual immutable consent_log count.
  if (marketing !== undefined && marketing.eventCount !== consentLogRows) {
    throw new Error(
      `Consent eventCount (${marketing.eventCount}) disagreed with consent_log rows (${consentLogRows})`,
    );
  }

  let erasureStatus: SpecErasureStatus = "Absent";
  if (detail !== null) {
    if (detail.request.status === "pending") erasureStatus = "Pending";
    else if (detail.request.status === "in_progress") erasureStatus = "InProgress";
    else erasureStatus = "Completed";
  }

  const authTarget = detail?.targets.find((t) => t.target === "auth");
  const waitlistTarget = detail?.targets.find((t) => t.target === "waitlist");
  const targetAuth: SpecTargetStatus =
    authTarget?.status === "erased" ? "TargetErased" : "TargetPending";
  const targetWaitlist: SpecTargetStatus =
    waitlistTarget?.status === "erased" ? "TargetErased" : "TargetPending";

  const receiptCount = stats.totalReceipts;
  const receiptPiiFields =
    detail?.receipt !== null && detail?.receipt !== undefined
      ? countReceiptPiiFields(detail.receipt)
      : 0;

  if (detail?.receipt !== null && detail?.receipt !== undefined) {
    const verified = await h.engine.verifyReceipt({ receiptId: detail.receipt.receiptId });
    if (!verified.valid) {
      throw new Error(`Receipt verification failed: ${JSON.stringify(verified)}`);
    }
  }

  // Verify secondary status indexes are mutually disjoint.
  const pendingIds = new Set(pendingList.map((r) => r.requestId));
  const inProgressIds = new Set(inProgressList.map((r) => r.requestId));
  const completedIds = new Set(completedList.map((r) => r.requestId));
  for (const id of pendingIds) {
    if (inProgressIds.has(id) || completedIds.has(id)) {
      throw new Error(`Non-disjoint secondary status index for request ${id}`);
    }
  }
  for (const id of inProgressIds) {
    if (completedIds.has(id)) {
      throw new Error(`Non-disjoint secondary status index for request ${id}`);
    }
  }

  let activeErasures = 0;
  let exportsCompleted = 0;
  for (const req of allRequests) {
    if (req.kind === "erasure" && req.status !== "completed" && req.subjectHash === subjectHash) {
      activeErasures += 1;
    }
    if (req.kind === "export" && req.status === "completed") {
      exportsCompleted += 1;
    }
  }

  return {
    consent_version: consentVersion,
    high_water_version: h.highWaterVersion,
    consent_rows: consentRows,
    consent_log_rows: consentLogRows,
    erasure_status: erasureStatus,
    target_auth: targetAuth,
    target_waitlist: targetWaitlist,
    reconsented_after_erasure: h.reconsentedAfterErasure,
    receipt_count: receiptCount,
    receipt_pii_fields: receiptPiiFields,
    active_erasures: activeErasures,
    exports_completed: exportsCompleted,
    secret_fields_emitted: h.secretFieldsEmitted,
    idx_pending: stats.pendingRequests,
    idx_in_progress: stats.inProgressRequests,
    idx_completed: stats.completedRequests,
    total_requests: stats.totalRequests,
  };
}

async function runRecordConsent(version: number): Promise<SpecState> {
  h.nowMs += 10;
  const before = await snapshot();
  try {
    await h.engine.recordConsent({
      subjectId: SUBJECT_ID,
      purpose: PURPOSE,
      policyVersion: version,
      granted: version % 2 === 1,
      nowMs: h.nowMs,
    });
    if (version > h.highWaterVersion) {
      h.highWaterVersion = version;
    }
    if (before.erasure_status === "Completed") {
      h.reconsentedAfterErasure = true;
    }
  } catch (error) {
    if (!(error instanceof RangeError) || version >= before.consent_version) {
      throw error;
    }
  }
  return snapshot();
}

async function runExportData(): Promise<SpecState> {
  h.nowMs += 10;
  h.exportSeq += 1;
  // Build adversarial payload including own `__proto__`, mixed-case/hyphenated secret keys,
  // passphrase/bearer/jwt, and allowedFields attempting to smuggle secrets.
  const adversarialAccount: Record<string, unknown> = {
    email: "alice@example.com",
    passwordHash: "scrypt$secret",
    apiKey: "sk_live_12345",
    "api-key": "sk_dash",
    "X-Api-Key": "sk_header",
    "set-cookie": "sid=evil",
    authToken: "tok_auth",
    refresh_token: "rt_123",
    sessionHash: "deadbeef",
    encryptedPayload: "aes256gcm:...",
    private_key: "-----BEGIN PRIVATE KEY-----",
    passphrase: "correct horse battery staple",
    bearer: "Bearer abc",
    jwt: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
    signingSecret: "whsec_123",
    constructor: { polluted: true },
    nested: [
      {
        displayName: "Alice",
        clientSecret: "cs_999",
        credentialId: "cred_1",
      },
    ],
  };
  Object.defineProperty(adversarialAccount, "__proto__", {
    value: { polluted: true },
    enumerable: true,
    configurable: true,
    writable: true,
  });

  const exported = await h.engine.buildPortableExport({
    subjectId: SUBJECT_ID,
    requestId: `dsar_export_spec_${h.exportSeq}`,
    nowMs: h.nowMs,
    allowedFields: {
      account: ["email", "nested", "apiKey", "passphrase", "jwt", "bearer", "__proto__", "constructor"],
    },
    sources: {
      account: adversarialAccount,
      waitlist: {
        status: "admitted",
        sessionToken: "sess_abc",
      },
    },
  });
  h.secretFieldsEmitted += findForbiddenExportKeys(exported).length;
  return snapshot();
}

function stripQualifier(action: string): string {
  const idx = action.lastIndexOf("::");
  return idx >= 0 ? action.slice(idx + 2) : action;
}

async function handleAction(rawAction: string): Promise<SpecState> {
  switch (stripQualifier(rawAction)) {
    case "record_consent_v1":
      return runRecordConsent(1);
    case "record_consent_v2":
      return runRecordConsent(2);
    case "record_consent_v3":
      return runRecordConsent(3);
    case "export_data":
      return runExportData();
    case "start_erasure": {
      h.nowMs += 10;
      await h.engine.startErasure({
        subjectId: SUBJECT_ID,
        targets: TARGETS,
        requestId: ERASURE_REQUEST_ID,
        nowMs: h.nowMs,
      });
      return snapshot();
    }
    case "start_concurrent_erasure": {
      h.nowMs += 10;
      h.concurrentSeq += 1;
      try {
        await h.engine.startErasure({
          subjectId: SUBJECT_ID,
          targets: ["auth"],
          requestId: `dsar_erasure_concurrent_${h.concurrentSeq}`,
          nowMs: h.nowMs,
        });
      } catch (error) {
        if (!(error instanceof RangeError)) {
          throw error;
        }
      }
      return snapshot();
    }
    case "erase_target_auth":
    case "erase_target_waitlist": {
      h.nowMs += 10;
      const target = stripQualifier(rawAction) === "erase_target_auth" ? "auth" : "waitlist";
      await h.engine.recordTargetErased({
        requestId: ERASURE_REQUEST_ID,
        target,
        nowMs: h.nowMs,
      });
      return snapshot();
    }
    case "complete_erasure": {
      h.nowMs += 10;
      const before = await snapshot();
      const allErased =
        before.target_auth === "TargetErased" && before.target_waitlist === "TargetErased";
      try {
        const res = await h.engine.completeErasure({
          requestId: ERASURE_REQUEST_ID,
          nowMs: h.nowMs,
        });
        if (!res.alreadyCompleted) {
          h.highWaterVersion = 0;
          h.reconsentedAfterErasure = false;
        }
      } catch (error) {
        if (!(error instanceof RangeError) || allErased) {
          throw error;
        }
      }
      return snapshot();
    }
    default:
      throw new Error(`Unknown action: ${rawAction}`);
  }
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
        h = createHarness();
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        const state = await snapshot();
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        await writeLine({ state });
      } else if (op === "step") {
        const action = parsed["action"];
        if (typeof action !== "string" || action.length === 0) {
          // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
          await writeLine({ error: "missing action string" });
          continue;
        }
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        const state = await handleAction(action);
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        await writeLine({ state });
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
