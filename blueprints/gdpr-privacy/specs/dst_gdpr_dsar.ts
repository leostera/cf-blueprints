/**
 * Deterministic Simulation Testing (`mode = dst`) driver for `specs/gdpr_dsar.spock`.
 *
 * Adversarially drives the real `createGdprEngine` with:
 * - Deterministic PRNG (`ctx.int`, `ctx.chance`)
 * - Deterministic virtual clock (`ctx.now`, `ctx.advance`) PLUS simulated clock jitter/rollovers
 * - Injected transient READ faults AND mid-operation transient WRITE faults (including
 *   failing AFTER the primary write and BEFORE secondary index / purge / receipt writes,
 *   then retrying!) to prove crash-resumability, idempotency, exact `consentsRemoved`
 *   preservation, post-erasure consent preservation, and secondary-index convergence.
 * - Adversarial Art. 20 export inputs (circular refs, `__proto__`/`constructor`,
 *   mixed-case/hyphenated secrets, `passphrase`/`bearer`/`jwt`, and `allowedFields` smuggling).
 */

import { createMemoryKeystone } from "keystonedb/client";
import { createGdprEngine, GDPR_TABLE } from "../src/gdpr.js";
import { findForbiddenExportKeys } from "../src/sanitize.js";
import {
  hashSubjectId,
  isPlainRecord,
  type GdprServiceApi,
  type JsonValue,
  type KeystoneTableLike,
  type TupleKey,
} from "../src/types.js";

const SUBJECT_ID = "user:alice@example.com";
const PURPOSE = "marketing_email";
const ERASURE_REQUEST_ID = "dsar_erasure_dst_1";
const TARGETS = ["auth", "waitlist"] as const;
const MAX_CONSENT_LOG = 4;
const MAX_EXPORTS = 3;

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

/**
 * Injects deterministic transient read AND mid-operation write faults into KeystoneDB:
 * - Pre-write faults (operation fails before persisting)
 * - Post-write faults (key IS persisted, then caller receives a transient RPC error —
 *   directly exercising partial-write recovery between primary rows, consent_log,
 *   erasure_purge, receipt, and secondary indexes!)
 */
function withAdversarialStorageFaults(
  inner: KeystoneTableLike,
  ctx: DstContext,
): KeystoneTableLike {
  const maybeFailRead = (): void => {
    if (ctx.chance(12)) {
      throw new TransientStorageError("simulated transient DO read fault");
    }
  };
  const maybeFailPreWrite = (): void => {
    if (ctx.chance(10)) {
      throw new TransientStorageError("simulated transient DO pre-write fault");
    }
  };
  const maybeFailPostWrite = (): void => {
    if (ctx.chance(8)) {
      throw new TransientStorageError("simulated transient DO post-write ack loss");
    }
  };
  const statsFn = inner.stats;
  return {
    async get(key: TupleKey) {
      maybeFailRead();
      return inner.get(key);
    },
    async put(key: TupleKey, value: JsonValue) {
      maybeFailPreWrite();
      const res = await inner.put(key, value);
      maybeFailPostWrite();
      return res;
    },
    async rm(key: TupleKey) {
      maybeFailPreWrite();
      const res = await inner.rm(key);
      maybeFailPostWrite();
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

async function retryTransient<T>(fn: () => Promise<T>): Promise<T> {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    try {
      // semguard: -typescript/no-await-in-loop -- sequential retry loop for injected transient storage faults
      return await fn();
    } catch (error) {
      if (!(error instanceof TransientStorageError)) throw error;
    }
  }
  return fn();
}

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

interface Tracker {
  highWaterVersion: number;
  reconsentedAfterErasure: boolean;
  secretFieldsEmitted: number;
  consentsBeforeCompletion: number | null;
}

async function readSnapshot(
  rawTable: KeystoneTableLike,
  cleanEngine: GdprServiceApi,
  subjectHash: string,
  tracker: Tracker,
): Promise<SpecState> {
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
    cleanEngine.getConsents({ subjectId: SUBJECT_ID }),
    rawTable.count(["consent_log", subjectHash]),
    cleanEngine.getRequest({ requestId: ERASURE_REQUEST_ID }),
    cleanEngine.getStats(),
    cleanEngine.listRequests({ status: "pending", limit: 200 }),
    cleanEngine.listRequests({ status: "in_progress", limit: 200 }),
    cleanEngine.listRequests({ status: "completed", limit: 200 }),
    cleanEngine.listRequests({ limit: 200 }),
  ]);

  const marketing = consentsRes.consents.find((c) => c.purpose === PURPOSE);
  const consentVersion = marketing?.policyVersion ?? 0;
  const consentRows = consentsRes.consents.length;
  const consentLogRows = consentLogCount.count;

  if (marketing !== undefined && marketing.eventCount !== consentLogRows) {
    throw new Error(
      `DST mismatch: consent.eventCount=${marketing.eventCount} != consent_log=${consentLogRows}`,
    );
  }
  if (marketing !== undefined && marketing.updatedAt < marketing.createdAt) {
    throw new Error(
      `DST mismatch: consent.updatedAt (${marketing.updatedAt}) < createdAt (${marketing.createdAt})`,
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
    const verified = await cleanEngine.verifyReceipt({ receiptId: detail.receipt.receiptId });
    if (!verified.valid) {
      throw new Error(`DST receipt verification failed: ${JSON.stringify(verified)}`);
    }
    if (detail.receipt.completedAt < detail.receipt.requestedAt) {
      throw new Error(
        `DST receipt completedAt (${detail.receipt.completedAt}) < requestedAt (${detail.receipt.requestedAt})`,
      );
    }
    if (
      tracker.consentsBeforeCompletion !== null &&
      detail.receipt.consentsRemoved !== tracker.consentsBeforeCompletion
    ) {
      throw new Error(
        `DST receipt consentsRemoved (${detail.receipt.consentsRemoved}) != expected (${tracker.consentsBeforeCompletion}) after mid-purge fault recovery`,
      );
    }
  }

  // Verify secondary status indexes are strictly disjoint and match stats counts.
  const pendingIds = new Set(pendingList.map((r) => r.requestId));
  const inProgressIds = new Set(inProgressList.map((r) => r.requestId));
  const completedIds = new Set(completedList.map((r) => r.requestId));
  for (const id of pendingIds) {
    if (inProgressIds.has(id) || completedIds.has(id)) {
      throw new Error(`DST non-disjoint status index for ${id}`);
    }
  }
  for (const id of inProgressIds) {
    if (completedIds.has(id)) {
      throw new Error(`DST non-disjoint status index for ${id}`);
    }
  }
  if (
    stats.pendingRequests !== pendingList.length ||
    stats.inProgressRequests !== inProgressList.length ||
    stats.completedRequests !== completedList.length
  ) {
    throw new Error(
      `DST stats/index count mismatch: stats=${JSON.stringify(stats)} lists=[${pendingList.length},${inProgressList.length},${completedList.length}]`,
    );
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
    high_water_version: tracker.highWaterVersion,
    consent_rows: consentRows,
    consent_log_rows: consentLogRows,
    erasure_status: erasureStatus,
    target_auth: targetAuth,
    target_waitlist: targetWaitlist,
    reconsented_after_erasure: tracker.reconsentedAfterErasure,
    receipt_count: receiptCount,
    receipt_pii_fields: receiptPiiFields,
    active_erasures: activeErasures,
    exports_completed: exportsCompleted,
    secret_fields_emitted: tracker.secretFieldsEmitted,
    idx_pending: stats.pendingRequests,
    idx_in_progress: stats.inProgressRequests,
    idx_completed: stats.completedRequests,
    total_requests: stats.totalRequests,
  };
}

export async function run(ctx: DstContext): Promise<void> {
  const rawTable = createMemoryKeystone({ now: () => ctx.now() }).open(GDPR_TABLE);
  const cleanEngine = createGdprEngine(rawTable);
  const faultEngine = createGdprEngine(withAdversarialStorageFaults(rawTable, ctx));
  const subjectHash = await hashSubjectId(SUBJECT_ID);

  const tracker: Tracker = {
    highWaterVersion: 0,
    reconsentedAfterErasure: false,
    secretFieldsEmitted: 0,
    consentsBeforeCompletion: null,
  };

  let state = await readSnapshot(rawTable, cleanEngine, subjectHash, tracker);
  ctx.init(state);

  let exportSeq = 0;
  let concurrentSeq = 0;

  for (let stepIdx = 0; stepIdx < ctx.steps; stepIdx += 1) {
    const enabled: string[] = ["start_erasure"];
    if (state.exports_completed < MAX_EXPORTS) {
      enabled.push("export_data");
    }
    if (state.consent_log_rows < MAX_CONSENT_LOG) {
      enabled.push("record_consent_v1", "record_consent_v2", "record_consent_v3");
    }
    if (state.erasure_status === "Pending" || state.erasure_status === "InProgress") {
      enabled.push("start_concurrent_erasure");
    }
    if (state.erasure_status !== "Absent") {
      enabled.push("erase_target_auth", "erase_target_waitlist", "complete_erasure");
    }

    const chosen = enabled[ctx.int(enabled.length)];
    if (chosen === undefined) break;

    // Advance virtual clock deterministically, with occasional large jump (clock rollover)
    // or backward clock-skew jitter on erasure/consent calls (while keeping consent timestamps distinct).
    ctx.advance(ctx.chance(10) ? 86_400_000 : 10 + ctx.int(50));
    const skewedMs = ctx.chance(15) ? Math.max(0, ctx.now() - 500) : ctx.now();

    if (
      chosen === "record_consent_v1" ||
      chosen === "record_consent_v2" ||
      chosen === "record_consent_v3"
    ) {
      const version =
        chosen === "record_consent_v1" ? 1 : chosen === "record_consent_v2" ? 2 : 3;
      const prevVersion = state.consent_version;
      const prevStatus = state.erasure_status;
      // Use unique virtual timestamp per step so new consent events are never coalesced as exact retries.
      const consentNowMs = ctx.now();
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(() =>
          faultEngine.recordConsent({
            subjectId: SUBJECT_ID,
            purpose: PURPOSE,
            policyVersion: version,
            granted: version % 2 === 1,
            nowMs: consentNowMs,
          }),
        );
        if (version > tracker.highWaterVersion) {
          tracker.highWaterVersion = version;
        }
        if (prevStatus === "Completed") {
          tracker.reconsentedAfterErasure = true;
        }
      } catch (error) {
        if (!(error instanceof RangeError) || version >= prevVersion) {
          throw error;
        }
      }
    } else if (chosen === "export_data") {
      exportSeq += 1;
      const exportId = `dsar_export_dst_${exportSeq}`;
      const cyclic: Record<string, unknown> = {
        email: "alice@example.com",
        password: "hunter2",
        "pass-phrase": "secret phrase",
        passphrase: "another secret",
        bearer: "Bearer xyz",
        jwt: "a.b.c",
        "X-Api-Key": "sk_test",
        "set-cookie": "sid=1",
        private_key: "pem",
        signingSecret: "whsec",
        tokens: [{ refresh_token: "rt_123", label: "laptop" }],
        headers: { authorization: "Bearer secret", cookie: "a=b" },
        encryptedPayload: "ciphertext",
        sessionHash: "abc123",
        constructor: { x: 1 },
      };
      cyclic["self"] = cyclic;
      Object.defineProperty(cyclic, "__proto__", {
        value: { polluted: true },
        enumerable: true,
        configurable: true,
        writable: true,
      });

      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
      const exported = await retryTransient(() =>
        faultEngine.buildPortableExport({
          subjectId: SUBJECT_ID,
          requestId: exportId,
          nowMs: skewedMs,
          allowedFields: {
            account: ["email", "tokens", "self", "passphrase", "jwt", "bearer", "__proto__"],
          },
          sources: {
            account: cyclic,
          },
        }),
      );
      tracker.secretFieldsEmitted += findForbiddenExportKeys(exported).length;
    } else if (chosen === "start_erasure") {
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
      await retryTransient(() =>
        faultEngine.startErasure({
          subjectId: SUBJECT_ID,
          targets: TARGETS,
          requestId: ERASURE_REQUEST_ID,
          nowMs: skewedMs,
        }),
      );
    } else if (chosen === "start_concurrent_erasure") {
      concurrentSeq += 1;
      const dupId = `dsar_erasure_concurrent_dst_${concurrentSeq}`;
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(() =>
          faultEngine.startErasure({
            subjectId: SUBJECT_ID,
            targets: ["auth"],
            requestId: dupId,
            nowMs: skewedMs,
          }),
        );
      } catch (error) {
        if (!(error instanceof RangeError)) {
          throw error;
        }
      }
    } else if (chosen === "erase_target_auth" || chosen === "erase_target_waitlist") {
      const target = chosen === "erase_target_auth" ? "auth" : "waitlist";
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
      await retryTransient(() =>
        faultEngine.recordTargetErased({
          requestId: ERASURE_REQUEST_ID,
          target,
          nowMs: skewedMs,
        }),
      );
    } else if (chosen === "complete_erasure") {
      const allErased =
        state.target_auth === "TargetErased" && state.target_waitlist === "TargetErased";
      const wasCompleted = state.erasure_status === "Completed";
      if (allErased && !wasCompleted) {
        tracker.consentsBeforeCompletion = state.consent_rows;
      }
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
          faultEngine.completeErasure({
            requestId: ERASURE_REQUEST_ID,
            nowMs: skewedMs,
          }),
        );
        if (!wasCompleted && res.request.status === "completed") {
          tracker.highWaterVersion = 0;
          tracker.reconsentedAfterErasure = false;
        }
      } catch (error) {
        if (!(error instanceof RangeError) || allErased) {
          throw error;
        }
      }
    }

    // semguard: -typescript/no-await-in-loop -- deterministic DST step loop observes state after each step
    state = await readSnapshot(rawTable, cleanEngine, subjectHash, tracker);
    ctx.step(chosen, state);
  }
}
