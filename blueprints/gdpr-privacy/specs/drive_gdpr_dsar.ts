#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/gdpr_dsar.spock`.
 *
 * Drives the real `createGdprEngine` implementation backed by an in-memory
 * KeystoneDB table (`createMemoryKeystone`) over line-delimited JSON stdio.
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
  readonly consent_rows: number;
  readonly erasure_status: SpecErasureStatus;
  readonly target_auth: SpecTargetStatus;
  readonly target_waitlist: SpecTargetStatus;
  readonly receipt_issued: boolean;
  readonly receipt_has_pii: boolean;
  readonly export_performed: boolean;
  readonly consent_downgraded: boolean;
  readonly premature_completion: boolean;
  readonly export_leaked_secret: boolean;
  readonly retry_regressed: boolean;
  readonly index_consistent: boolean;
}

interface Harness {
  table: KeystoneTableLike;
  engine: GdprServiceApi;
  nowMs: number;
  exportSeq: number;
  exportPerformed: boolean;
  consentDowngraded: boolean;
  prematureCompletion: boolean;
  exportLeakedSecret: boolean;
  retryRegressed: boolean;
}

function createHarness(): Harness {
  const table = createMemoryKeystone().open(GDPR_TABLE);
  const engine = createGdprEngine(table);
  return {
    table,
    engine,
    nowMs: BASE_TIME_MS,
    exportSeq: 0,
    exportPerformed: false,
    consentDowngraded: false,
    prematureCompletion: false,
    exportLeakedSecret: false,
    retryRegressed: false,
  };
}

let h = createHarness();
const subjectHash = await hashSubjectId(SUBJECT_ID);

function receiptContainsPii(receipt: unknown): boolean {
  if (!isPlainRecord(receipt)) return false;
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
  for (const [k, v] of Object.entries(receipt)) {
    if (forbiddenPiiKeys.has(k)) return true;
    if (typeof v === "string" && v.includes("alice@example.com")) return true;
  }
  return false;
}

async function snapshot(): Promise<SpecState> {
  const [consentsRes, consentLogCount, detail, stats, pendingList, inProgressList, completedList] =
    await Promise.all([
      h.engine.getConsents({ subjectId: SUBJECT_ID }),
      h.table.count(["consent_log", subjectHash]),
      h.engine.getRequest({ requestId: ERASURE_REQUEST_ID }),
      h.engine.getStats(),
      h.engine.listRequests({ status: "pending", limit: 100 }),
      h.engine.listRequests({ status: "in_progress", limit: 100 }),
      h.engine.listRequests({ status: "completed", limit: 100 }),
    ]);

  const marketing = consentsRes.consents.find((c) => c.purpose === PURPOSE);
  const consentVersion = marketing?.policyVersion ?? 0;
  const consentRows = consentsRes.consents.length > 0 ? 1 : 0;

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

  const receiptIssued = detail?.receipt !== null && detail?.receipt !== undefined;
  const receiptHasPii =
    (detail?.receipt !== null && detail?.receipt !== undefined
      ? receiptContainsPii(detail.receipt)
      : false) ||
    (erasureStatus === "Completed" && consentLogCount.count > 0);

  // Verify secondary status indexes are mutually disjoint and agree with stats.
  const pendingIds = new Set(pendingList.map((r) => r.requestId));
  const inProgressIds = new Set(inProgressList.map((r) => r.requestId));
  const completedIds = new Set(completedList.map((r) => r.requestId));
  let disjoint = true;
  for (const id of pendingIds) {
    if (inProgressIds.has(id) || completedIds.has(id)) disjoint = false;
  }
  for (const id of inProgressIds) {
    if (completedIds.has(id)) disjoint = false;
  }

  let receiptValid = true;
  if (detail?.receipt !== null && detail?.receipt !== undefined) {
    const verified = await h.engine.verifyReceipt({ receiptId: detail.receipt.receiptId });
    receiptValid = verified.valid;
  }

  const indexConsistent =
    disjoint &&
    receiptValid &&
    stats.pendingRequests === pendingList.length &&
    stats.inProgressRequests === inProgressList.length &&
    stats.completedRequests === completedList.length &&
    stats.totalRequests ===
      stats.pendingRequests + stats.inProgressRequests + stats.completedRequests;

  return {
    consent_version: consentVersion,
    consent_rows: consentRows,
    erasure_status: erasureStatus,
    target_auth: targetAuth,
    target_waitlist: targetWaitlist,
    receipt_issued: receiptIssued,
    receipt_has_pii: receiptHasPii,
    export_performed: h.exportPerformed,
    consent_downgraded: h.consentDowngraded,
    premature_completion: h.prematureCompletion,
    export_leaked_secret: h.exportLeakedSecret,
    retry_regressed: h.retryRegressed,
    index_consistent: indexConsistent,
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
    if (version < before.consent_version) {
      h.consentDowngraded = true;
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
  const exported = await h.engine.buildPortableExport({
    subjectId: SUBJECT_ID,
    requestId: `dsar_export_spec_${h.exportSeq}`,
    nowMs: h.nowMs,
    sources: {
      account: {
        email: "alice@example.com",
        passwordHash: "scrypt$secret",
        apiKey: "sk_live_12345",
        nested: {
          accessToken: "tok_secret",
          clientSecret: "cs_999",
          authCookie: "sid=xyz",
          authorization: "Bearer abc",
          encryptedPayload: "aes256gcm:...",
          credentialId: "cred_1",
          displayName: "Alice",
        },
      },
      waitlist: {
        status: "admitted",
        sessionToken: "sess_abc",
      },
    },
  });
  h.exportPerformed = true;
  if (findForbiddenExportKeys(exported).length > 0) {
    h.exportLeakedSecret = true;
  }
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
      const before = await snapshot();
      await h.engine.startErasure({
        subjectId: SUBJECT_ID,
        targets: TARGETS,
        requestId: ERASURE_REQUEST_ID,
        nowMs: h.nowMs,
      });
      const after = await snapshot();
      if (before.erasure_status === "Completed" && after.erasure_status !== "Completed") {
        h.retryRegressed = true;
      }
      return after;
    }
    case "erase_target_auth":
    case "erase_target_waitlist": {
      h.nowMs += 10;
      const target = stripQualifier(rawAction) === "erase_target_auth" ? "auth" : "waitlist";
      const before = await snapshot();
      await h.engine.recordTargetErased({
        requestId: ERASURE_REQUEST_ID,
        target,
        nowMs: h.nowMs,
      });
      const after = await snapshot();
      if (before.erasure_status === "Completed" && after.erasure_status !== "Completed") {
        h.retryRegressed = true;
      }
      return after;
    }
    case "complete_erasure": {
      h.nowMs += 10;
      const before = await snapshot();
      const allErased =
        before.target_auth === "TargetErased" && before.target_waitlist === "TargetErased";
      try {
        await h.engine.completeErasure({
          requestId: ERASURE_REQUEST_ID,
          nowMs: h.nowMs,
        });
        if (!allErased) {
          h.prematureCompletion = true;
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
