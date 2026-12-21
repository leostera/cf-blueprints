/**
 * Deterministic Simulation Testing (`mode = dst`) driver for `specs/gdpr_dsar.spock`.
 *
 * Drives the real `createGdprEngine` with:
 * - Deterministic PRNG (`ctx.int`, `ctx.chance`)
 * - Deterministic virtual clock (`ctx.now`, `ctx.advance`)
 * - Injected transient read AND write storage faults (simulating Durable Object RPC
 *   failures and mid-operation crashes during erasure/consent writes) to verify
 *   crash-resumability, idempotent retries, secret-free exports, zero-PII erasure,
 *   and secondary index convergence.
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
 * Injects deterministic transient read AND write faults into KeystoneDB operations,
 * simulating DO RPC errors and mid-flight partial-write crashes.
 */
function withTransientStorageFaults(
  inner: KeystoneTableLike,
  ctx: DstContext,
): KeystoneTableLike {
  const maybeFailRead = (): void => {
    if (ctx.chance(12)) {
      throw new TransientStorageError("simulated transient DO read fault");
    }
  };
  const maybeFailWrite = (): void => {
    if (ctx.chance(10)) {
      throw new TransientStorageError("simulated transient DO write fault");
    }
  };
  const statsFn = inner.stats;
  return {
    async get(key: TupleKey) {
      maybeFailRead();
      return inner.get(key);
    },
    async put(key: TupleKey, value: JsonValue) {
      maybeFailWrite();
      return inner.put(key, value);
    },
    async rm(key: TupleKey) {
      maybeFailWrite();
      return inner.rm(key);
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
  for (let attempt = 0; attempt < 30; attempt += 1) {
    try {
      // semguard: -typescript/no-await-in-loop -- sequential retry loop for injected transient storage faults
      return await fn();
    } catch (error) {
      if (!(error instanceof TransientStorageError)) throw error;
    }
  }
  return fn();
}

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

interface Flags {
  exportPerformed: boolean;
  consentDowngraded: boolean;
  prematureCompletion: boolean;
  exportLeakedSecret: boolean;
  retryRegressed: boolean;
}

async function readSnapshot(
  rawTable: KeystoneTableLike,
  cleanEngine: GdprServiceApi,
  subjectHash: string,
  flags: Flags,
): Promise<SpecState> {
  const [consentsRes, consentLogCount, detail, stats, pendingList, inProgressList, completedList] =
    await Promise.all([
      cleanEngine.getConsents({ subjectId: SUBJECT_ID }),
      rawTable.count(["consent_log", subjectHash]),
      cleanEngine.getRequest({ requestId: ERASURE_REQUEST_ID }),
      cleanEngine.getStats(),
      cleanEngine.listRequests({ status: "pending", limit: 200 }),
      cleanEngine.listRequests({ status: "in_progress", limit: 200 }),
      cleanEngine.listRequests({ status: "completed", limit: 200 }),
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
    const verified = await cleanEngine.verifyReceipt({ receiptId: detail.receipt.receiptId });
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
    export_performed: flags.exportPerformed,
    consent_downgraded: flags.consentDowngraded,
    premature_completion: flags.prematureCompletion,
    export_leaked_secret: flags.exportLeakedSecret,
    retry_regressed: flags.retryRegressed,
    index_consistent: indexConsistent,
  };
}

export async function run(ctx: DstContext): Promise<void> {
  const rawTable = createMemoryKeystone({ now: () => ctx.now() }).open(GDPR_TABLE);
  const cleanEngine = createGdprEngine(rawTable);
  const faultEngine = createGdprEngine(withTransientStorageFaults(rawTable, ctx));
  const subjectHash = await hashSubjectId(SUBJECT_ID);

  const flags: Flags = {
    exportPerformed: false,
    consentDowngraded: false,
    prematureCompletion: false,
    exportLeakedSecret: false,
    retryRegressed: false,
  };

  let state = await readSnapshot(rawTable, cleanEngine, subjectHash, flags);
  ctx.init(state);

  let exportSeq = 0;

  for (let stepIdx = 0; stepIdx < ctx.steps; stepIdx += 1) {
    const enabled: string[] = ["export_data", "start_erasure"];
    if (state.erasure_status !== "Completed") {
      enabled.push("record_consent_v1", "record_consent_v2", "record_consent_v3");
    }
    if (state.erasure_status !== "Absent") {
      enabled.push("erase_target_auth", "erase_target_waitlist", "complete_erasure");
    }

    const chosen = enabled[ctx.int(enabled.length)];
    if (chosen === undefined) break;

    ctx.advance(10 + ctx.int(50));
    const nowMs = ctx.now();

    if (
      chosen === "record_consent_v1" ||
      chosen === "record_consent_v2" ||
      chosen === "record_consent_v3"
    ) {
      const version =
        chosen === "record_consent_v1" ? 1 : chosen === "record_consent_v2" ? 2 : 3;
      const prevVersion = state.consent_version;
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(() =>
          faultEngine.recordConsent({
            subjectId: SUBJECT_ID,
            purpose: PURPOSE,
            policyVersion: version,
            granted: version % 2 === 1,
            nowMs,
          }),
        );
        if (version < prevVersion) {
          flags.consentDowngraded = true;
        }
      } catch (error) {
        if (!(error instanceof RangeError) || version >= prevVersion) {
          throw error;
        }
      }
    } else if (chosen === "export_data") {
      exportSeq += 1;
      const exportId = `dsar_export_dst_${exportSeq}`;
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
      const exported = await retryTransient(() =>
        faultEngine.buildPortableExport({
          subjectId: SUBJECT_ID,
          requestId: exportId,
          nowMs,
          sources: {
            account: {
              email: "alice@example.com",
              password: "hunter2",
              secretKey: "sk_test",
              tokens: [{ refreshToken: "rt_123", label: "laptop" }],
              headers: { authorization: "Bearer secret", cookie: "a=b" },
              encryptedData: "ciphertext",
              credentialHash: "abc123",
            },
          },
        }),
      );
      flags.exportPerformed = true;
      if (findForbiddenExportKeys(exported).length > 0) {
        flags.exportLeakedSecret = true;
      }
    } else if (chosen === "start_erasure") {
      const prevStatus = state.erasure_status;
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
      const started = await retryTransient(() =>
        faultEngine.startErasure({
          subjectId: SUBJECT_ID,
          targets: TARGETS,
          requestId: ERASURE_REQUEST_ID,
          nowMs,
        }),
      );
      if (prevStatus === "Completed" && started.request.status !== "completed") {
        flags.retryRegressed = true;
      }
    } else if (chosen === "erase_target_auth" || chosen === "erase_target_waitlist") {
      const target = chosen === "erase_target_auth" ? "auth" : "waitlist";
      const prevStatus = state.erasure_status;
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
      const res = await retryTransient(() =>
        faultEngine.recordTargetErased({
          requestId: ERASURE_REQUEST_ID,
          target,
          nowMs,
        }),
      );
      if (prevStatus === "Completed" && res.request.status !== "completed") {
        flags.retryRegressed = true;
      }
    } else if (chosen === "complete_erasure") {
      const allErased =
        state.target_auth === "TargetErased" && state.target_waitlist === "TargetErased";
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(() =>
          faultEngine.completeErasure({
            requestId: ERASURE_REQUEST_ID,
            nowMs,
          }),
        );
        if (!allErased) {
          flags.prematureCompletion = true;
        }
      } catch (error) {
        if (!(error instanceof RangeError) || allErased) {
          throw error;
        }
      }
    }

    // semguard: -typescript/no-await-in-loop -- deterministic DST step loop observes state after each step
    state = await readSnapshot(rawTable, cleanEngine, subjectHash, flags);
    ctx.step(chosen, state);
  }
}
