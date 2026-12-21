/**
 * GDPR Privacy & DSAR engine backed by embedded KeystoneDB (self-splitting SQLite DO shards).
 *
 * Key layout in the `"gdpr"` KeystoneDB table:
 * - `["consent", subjectHash, purpose]`              -> ConsentRecord (latest versioned consent)
 * - `["consent_log", subjectHash, ts, eventId]`      -> ConsentEventRecord (immutable audit log)
 * - `["dsar", requestId]`                            -> DsarRequestRecord (export / erasure metadata; zero raw PII)
 * - `["dsar_by_subject", subjectHash, requestId]`    -> `{ requestId, kind, status, createdAt }`
 * - `["dsar_by_status", status, createdAt, requestId]` -> `{ requestId, kind }`
 * - `["erasure_target", requestId, targetName]`      -> ErasureTargetRecord (per-service progress)
 * - `["receipt", receiptId]`                         -> ErasureReceiptRecord (non-PII compliance proof)
 */

import {
  computeExportChecksum,
  findForbiddenExportKeys,
  sanitizeExportSources,
} from "./sanitize.js";
import {
  hashSubjectId,
  isJsonObject,
  parseDsarStatus,
  parseLimit,
  parseListOrder,
  parsePolicyVersion,
  parsePurpose,
  parseReceiptId,
  parseRequestId,
  parseTargetName,
  parseTargets,
  parseTimestampMs,
  sha256Hex,
  type BuildPortableExportInput,
  type CompleteErasureInput,
  type CompleteErasureResult,
  type ConsentEventRecord,
  type ConsentRecord,
  type DsarRequestDetail,
  type DsarRequestKind,
  type DsarRequestRecord,
  type DsarRequestStatus,
  type ErasureReceiptRecord,
  type ErasureTargetRecord,
  type ErasureTargetStatus,
  type ExportedConsentSummary,
  type GdprServiceApi,
  type GdprStats,
  type GetConsentsInput,
  type GetConsentsResult,
  type GetRequestInput,
  type JsonValue,
  type KeystoneTableLike,
  type ListRequestsInput,
  type PortableDataExport,
  type RecordConsentInput,
  type RecordConsentResult,
  type RecordTargetErasedInput,
  type RecordTargetErasedResult,
  type StartErasureInput,
  type StartErasureResult,
  type TupleKey,
  type VerifyReceiptInput,
  type VerifyReceiptResult,
} from "./types.js";

export const GDPR_TABLE = "gdpr";

const EXPORT_NOTICE =
  "Secrets, credentials, tokens, hashes, keys, cookies, and encrypted fields are stripped from this export for security.";

function consentKey(subjectHash: string, purpose: string): TupleKey {
  return ["consent", subjectHash, purpose];
}

function consentLogKey(subjectHash: string, recordedAt: number, eventId: string): TupleKey {
  return ["consent_log", subjectHash, recordedAt, eventId];
}

function dsarKey(requestId: string): TupleKey {
  return ["dsar", requestId];
}

function dsarBySubjectKey(subjectHash: string, requestId: string): TupleKey {
  return ["dsar_by_subject", subjectHash, requestId];
}

function dsarByStatusKey(
  status: DsarRequestStatus,
  createdAt: number,
  requestId: string,
): TupleKey {
  return ["dsar_by_status", status, createdAt, requestId];
}

function erasureTargetKey(requestId: string, target: string): TupleKey {
  return ["erasure_target", requestId, target];
}

function erasurePurgeKey(requestId: string): TupleKey {
  return ["erasure_purge", requestId];
}

function receiptKey(receiptId: string): TupleKey {
  return ["receipt", receiptId];
}

interface StoredConsentRecord extends ConsentRecord {
  readonly lastEventId?: string;
}

interface ErasurePurgeMeta {
  readonly consentsRemoved: number;
  readonly completedAt: number;
}

function toPublicConsent(record: StoredConsentRecord): ConsentRecord {
  return {
    subjectHash: record.subjectHash,
    purpose: record.purpose,
    policyVersion: record.policyVersion,
    granted: record.granted,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    eventCount: record.eventCount,
  };
}

function receiptIdForRequest(requestId: string): string {
  return `rcpt_${requestId}`;
}

function generateId(prefix: string, nowMs: number): string {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return `${prefix}_${nowMs}_${hex}`;
}

function toJsonConsent(record: StoredConsentRecord): JsonValue {
  return {
    subjectHash: record.subjectHash,
    purpose: record.purpose,
    policyVersion: record.policyVersion,
    granted: record.granted,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    eventCount: record.eventCount,
    ...(record.lastEventId === undefined ? {} : { lastEventId: record.lastEventId }),
  };
}

function decodeConsent(value: JsonValue | undefined): StoredConsentRecord | null {
  if (!isJsonObject(value)) return null;
  const subjectHash = value["subjectHash"];
  const purpose = value["purpose"];
  const policyVersion = value["policyVersion"];
  const granted = value["granted"];
  const createdAt = value["createdAt"];
  const updatedAt = value["updatedAt"];
  const eventCount = value["eventCount"];
  const lastEventId = value["lastEventId"];
  if (
    typeof subjectHash !== "string" ||
    typeof purpose !== "string" ||
    typeof policyVersion !== "number" ||
    typeof granted !== "boolean"
  ) {
    return null;
  }
  return {
    subjectHash,
    purpose,
    policyVersion,
    granted,
    createdAt: typeof createdAt === "number" ? createdAt : 0,
    updatedAt: typeof updatedAt === "number" ? updatedAt : 0,
    eventCount: typeof eventCount === "number" ? eventCount : 1,
    ...(typeof lastEventId === "string" ? { lastEventId } : {}),
  };
}

function decodeErasurePurgeMeta(value: JsonValue | undefined): ErasurePurgeMeta | null {
  if (!isJsonObject(value)) return null;
  const consentsRemoved = value["consentsRemoved"];
  const completedAt = value["completedAt"];
  if (typeof consentsRemoved !== "number" || typeof completedAt !== "number") {
    return null;
  }
  return { consentsRemoved, completedAt };
}

function toJsonConsentEvent(event: ConsentEventRecord): JsonValue {
  return {
    eventId: event.eventId,
    subjectHash: event.subjectHash,
    purpose: event.purpose,
    policyVersion: event.policyVersion,
    granted: event.granted,
    recordedAt: event.recordedAt,
  };
}

function toJsonDsarRequest(record: DsarRequestRecord): JsonValue {
  return {
    requestId: record.requestId,
    kind: record.kind,
    subjectHash: record.subjectHash,
    status: record.status,
    targets: [...record.targets],
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    completedAt: record.completedAt,
    receiptId: record.receiptId,
    exportChecksum: record.exportChecksum,
  };
}

function decodeStringArray(raw: JsonValue | undefined): readonly string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item === "string") out.push(item);
  }
  return out;
}

function decodeDsarRequest(value: JsonValue | undefined): DsarRequestRecord | null {
  if (!isJsonObject(value)) return null;
  const requestId = value["requestId"];
  const kindRaw = value["kind"];
  const subjectHash = value["subjectHash"];
  const statusRaw = value["status"];
  if (
    typeof requestId !== "string" ||
    (kindRaw !== "export" && kindRaw !== "erasure") ||
    typeof subjectHash !== "string" ||
    (statusRaw !== "pending" && statusRaw !== "in_progress" && statusRaw !== "completed")
  ) {
    return null;
  }
  const createdAt = value["createdAt"];
  const updatedAt = value["updatedAt"];
  const completedAt = value["completedAt"];
  const receiptId = value["receiptId"];
  const exportChecksum = value["exportChecksum"];

  return {
    requestId,
    kind: kindRaw,
    subjectHash,
    status: statusRaw,
    targets: decodeStringArray(value["targets"]),
    createdAt: typeof createdAt === "number" ? createdAt : 0,
    updatedAt: typeof updatedAt === "number" ? updatedAt : 0,
    completedAt: typeof completedAt === "number" ? completedAt : null,
    receiptId: typeof receiptId === "string" ? receiptId : null,
    exportChecksum: typeof exportChecksum === "string" ? exportChecksum : null,
  };
}

function toJsonErasureTarget(record: ErasureTargetRecord): JsonValue {
  return {
    requestId: record.requestId,
    target: record.target,
    status: record.status,
    updatedAt: record.updatedAt,
    erasedAt: record.erasedAt,
  };
}

function decodeErasureTarget(value: JsonValue | undefined): ErasureTargetRecord | null {
  if (!isJsonObject(value)) return null;
  const requestId = value["requestId"];
  const target = value["target"];
  const statusRaw = value["status"];
  if (
    typeof requestId !== "string" ||
    typeof target !== "string" ||
    (statusRaw !== "pending" && statusRaw !== "erased")
  ) {
    return null;
  }
  const updatedAt = value["updatedAt"];
  const erasedAt = value["erasedAt"];
  return {
    requestId,
    target,
    status: statusRaw,
    updatedAt: typeof updatedAt === "number" ? updatedAt : 0,
    erasedAt: typeof erasedAt === "number" ? erasedAt : null,
  };
}

function toJsonReceipt(record: ErasureReceiptRecord): JsonValue {
  return {
    receiptId: record.receiptId,
    requestId: record.requestId,
    subjectHash: record.subjectHash,
    requestedAt: record.requestedAt,
    completedAt: record.completedAt,
    erasedTargets: [...record.erasedTargets],
    consentsRemoved: record.consentsRemoved,
  };
}

function decodeReceipt(value: JsonValue | undefined): ErasureReceiptRecord | null {
  if (!isJsonObject(value)) return null;
  const receiptId = value["receiptId"];
  const requestId = value["requestId"];
  const subjectHash = value["subjectHash"];
  const requestedAt = value["requestedAt"];
  const completedAt = value["completedAt"];
  const consentsRemoved = value["consentsRemoved"];
  if (
    typeof receiptId !== "string" ||
    typeof requestId !== "string" ||
    typeof subjectHash !== "string" ||
    typeof requestedAt !== "number" ||
    typeof completedAt !== "number"
  ) {
    return null;
  }
  return {
    receiptId,
    requestId,
    subjectHash,
    requestedAt,
    completedAt,
    erasedTargets: decodeStringArray(value["erasedTargets"]),
    consentsRemoved: typeof consentsRemoved === "number" ? consentsRemoved : 0,
  };
}

function decodeIndexRequestId(value: JsonValue): string | null {
  if (!isJsonObject(value)) return null;
  const requestId = value["requestId"];
  return typeof requestId === "string" ? requestId : null;
}

function targetsEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  return a.every((item, idx) => item === b[idx]);
}

async function readDsarRequest(
  table: KeystoneTableLike,
  requestId: string,
): Promise<DsarRequestRecord | null> {
  const res = await table.get(dsarKey(requestId));
  if (!res.found) return null;
  return decodeDsarRequest(res.value);
}

async function readReceipt(
  table: KeystoneTableLike,
  receiptId: string,
): Promise<ErasureReceiptRecord | null> {
  const res = await table.get(receiptKey(receiptId));
  if (!res.found) return null;
  return decodeReceipt(res.value);
}

async function readErasureTargets(
  table: KeystoneTableLike,
  requestId: string,
  expectedTargets: readonly string[],
): Promise<readonly ErasureTargetRecord[]> {
  const rows = await Promise.all(
    expectedTargets.map((target) => table.get(erasureTargetKey(requestId, target))),
  );
  const out: ErasureTargetRecord[] = [];
  for (let i = 0; i < expectedTargets.length; i += 1) {
    const targetName = expectedTargets[i];
    const row = rows[i];
    if (targetName === undefined) continue;
    const decoded = row !== undefined && row.found ? decodeErasureTarget(row.value) : null;
    if (decoded !== null) {
      out.push(decoded);
    } else {
      out.push({
        requestId,
        target: targetName,
        status: "pending",
        updatedAt: 0,
        erasedAt: null,
      });
    }
  }
  return out;
}

async function removeAllByPrefix(table: KeystoneTableLike, prefix: TupleKey): Promise<number> {
  let removed = 0;
  for (let round = 0; round < 200; round += 1) {
    // semguard: -typescript/no-await-in-loop -- bounded pagination loop deleting all rows under a prefix
    const scanned = await table.scan(prefix, { limit: 500, direction: "asc" });
    if (scanned.entries.length === 0) break;
    // semguard: -typescript/no-await-in-loop -- delete current page before fetching next page
    await Promise.all(scanned.entries.map((entry) => table.rm(entry.key)));
    removed += scanned.entries.length;
    if (scanned.cursor === null && scanned.entries.length < 500) break;
  }
  const remaining = await table.count(prefix);
  if (remaining.count > 0) {
    throw new Error(
      `Failed to purge all rows under prefix ${JSON.stringify(prefix)}: ${remaining.count} remaining`,
    );
  }
  return removed;
}

async function findActiveErasureForSubject(
  table: KeystoneTableLike,
  subjectHash: string,
  excludeRequestId: string,
): Promise<string | null> {
  const subjectRows = await table.scan(["dsar_by_subject", subjectHash], {
    limit: 1000,
    direction: "asc",
  });
  const candidateIds: string[] = [];
  for (const entry of subjectRows.entries) {
    if (!isJsonObject(entry.value)) continue;
    const reqId = entry.value["requestId"];
    const kind = entry.value["kind"];
    if (typeof reqId === "string" && reqId !== excludeRequestId && kind === "erasure") {
      candidateIds.push(reqId);
    }
  }
  if (candidateIds.length === 0) return null;
  const primaryRows = await Promise.all(candidateIds.map((id) => readDsarRequest(table, id)));
  for (const row of primaryRows) {
    if (row !== null && row.kind === "erasure" && row.status !== "completed") {
      return row.requestId;
    }
  }
  return null;
}

async function repairStatusIndexes(
  table: KeystoneTableLike,
  record: DsarRequestRecord,
): Promise<void> {
  const ops: Array<Promise<unknown>> = [
    table.put(dsarBySubjectKey(record.subjectHash, record.requestId), {
      requestId: record.requestId,
      kind: record.kind,
      status: record.status,
      createdAt: record.createdAt,
    }),
    table.put(dsarByStatusKey(record.status, record.createdAt, record.requestId), {
      requestId: record.requestId,
      kind: record.kind,
    }),
  ];
  if (record.status !== "pending") {
    ops.push(table.rm(dsarByStatusKey("pending", record.createdAt, record.requestId)));
  }
  if (record.status !== "in_progress") {
    ops.push(table.rm(dsarByStatusKey("in_progress", record.createdAt, record.requestId)));
  }
  await Promise.all(ops);
}

export function createGdprEngine(table: KeystoneTableLike): GdprServiceApi {
  return {
    async recordConsent(input: RecordConsentInput): Promise<RecordConsentResult> {
      const subjectHash = await hashSubjectId(input.subjectId);
      const purpose = parsePurpose(input.purpose);
      const policyVersion = parsePolicyVersion(input.policyVersion);
      if (typeof input.granted !== "boolean") {
        throw new RangeError("granted must be a boolean");
      }
      const nowMs = parseTimestampMs(input.nowMs);

      const existingRes = await table.get(consentKey(subjectHash, purpose));
      const existing = existingRes.found ? decodeConsent(existingRes.value) : null;

      // Consent version monotonicity invariant: never regress to an older policy version.
      if (existing !== null && policyVersion < existing.policyVersion) {
        throw new RangeError(
          `Cannot downgrade consent policyVersion for "${purpose}" from ${existing.policyVersion} to ${policyVersion}`,
        );
      }

      const eventSeed = `${subjectHash}:${purpose}:${policyVersion}:${input.granted ? "1" : "0"}:${nowMs}`;
      const eventId = `ce_${(await sha256Hex(eventSeed)).slice(0, 16)}`;

      const event: ConsentEventRecord = {
        eventId,
        subjectHash,
        purpose,
        policyVersion,
        granted: input.granted,
        recordedAt: nowMs,
      };

      // Idempotent exact-event retry: do not double-count `eventCount` when the exact same event is retried.
      if (existing !== null && existing.lastEventId === eventId) {
        await table.put(consentLogKey(subjectHash, nowMs, eventId), toJsonConsentEvent(event));
        return { consent: toPublicConsent(existing), event };
      }

      const consent: StoredConsentRecord = {
        subjectHash,
        purpose,
        policyVersion,
        granted: input.granted,
        createdAt: existing?.createdAt ?? nowMs,
        updatedAt: existing === null ? nowMs : Math.max(existing.updatedAt, nowMs),
        eventCount: (existing?.eventCount ?? 0) + 1,
        lastEventId: eventId,
      };

      // Write immutable audit log FIRST so a mid-write crash before `consent` never inflates `eventCount`.
      await table.put(consentLogKey(subjectHash, nowMs, eventId), toJsonConsentEvent(event));
      await table.put(consentKey(subjectHash, purpose), toJsonConsent(consent));

      return { consent: toPublicConsent(consent), event };
    },

    async getConsents(input: GetConsentsInput): Promise<GetConsentsResult> {
      const subjectHash = await hashSubjectId(input.subjectId);
      const [scanned, logCount] = await Promise.all([
        table.scan(["consent", subjectHash], {
          limit: 1000,
          direction: "asc",
        }),
        table.count(["consent_log", subjectHash]),
      ]);
      const consents: ConsentRecord[] = [];
      for (const entry of scanned.entries) {
        const decoded = decodeConsent(entry.value);
        if (decoded !== null) consents.push(toPublicConsent(decoded));
      }
      return { subjectHash, consents, historyCount: logCount.count };
    },

    async buildPortableExport(input: BuildPortableExportInput): Promise<PortableDataExport> {
      const subjectHash = await hashSubjectId(input.subjectId);
      const nowMs = parseTimestampMs(input.nowMs);
      const requestId =
        input.requestId === undefined
          ? generateId("dsar_export", nowMs)
          : parseRequestId(input.requestId);

      // Guard against clobbering an existing erasure or another subject's requestId.
      const existing = await readDsarRequest(table, requestId);
      if (
        existing !== null &&
        (existing.kind !== "export" || existing.subjectHash !== subjectHash)
      ) {
        throw new RangeError(
          `DSAR requestId "${requestId}" already exists with different parameters`,
        );
      }

      const sanitized = sanitizeExportSources(input.sources, input.allowedFields);
      const consentsRes = await table.scan(["consent", subjectHash], {
        limit: 1000,
        direction: "asc",
      });

      const consents: ExportedConsentSummary[] = [];
      for (const entry of consentsRes.entries) {
        const decoded = decodeConsent(entry.value);
        if (decoded === null) continue;
        consents.push({
          purpose: decoded.purpose,
          policyVersion: decoded.policyVersion,
          granted: decoded.granted,
          createdAt: new Date(decoded.createdAt).toISOString(),
          updatedAt: new Date(decoded.updatedAt).toISOString(),
        });
      }

      const createdAt = existing?.createdAt ?? nowMs;
      const exportedAt = new Date(nowMs).toISOString();
      const checksumPayload: JsonValue = {
        schemaVersion: 1,
        requestId,
        exportedAt,
        notice: EXPORT_NOTICE,
        consents: consents.map((c) => ({
          purpose: c.purpose,
          policyVersion: c.policyVersion,
          granted: c.granted,
          createdAt: c.createdAt,
          updatedAt: c.updatedAt,
        })),
        sources: sanitized.sources,
      };

      // Defense in depth: assert the export payload has zero secret-matching keys.
      const forbidden = findForbiddenExportKeys(checksumPayload);
      if (forbidden.length > 0) {
        throw new Error(`Export sanitizer invariant violated at: ${forbidden.join(", ")}`);
      }

      const checksum = await computeExportChecksum(checksumPayload);

      const record: DsarRequestRecord = {
        requestId,
        kind: "export",
        subjectHash,
        status: "completed",
        targets: sanitized.sourceNames,
        createdAt,
        updatedAt: Math.max(createdAt, nowMs),
        completedAt: Math.max(createdAt, nowMs),
        receiptId: null,
        exportChecksum: checksum,
      };

      // Write primary record BEFORE secondary indexes so retries preserve `createdAt` cleanly.
      await table.put(dsarKey(requestId), toJsonDsarRequest(record));
      await repairStatusIndexes(table, record);

      return {
        schemaVersion: 1,
        requestId,
        exportedAt,
        notice: EXPORT_NOTICE,
        consents,
        sources: sanitized.sources,
        redactedFieldCount: sanitized.redactedFieldCount,
        checksum,
      };
    },

    async startErasure(input: StartErasureInput): Promise<StartErasureResult> {
      const subjectHash = await hashSubjectId(input.subjectId);
      const targets = parseTargets(input.targets);
      const nowMs = parseTimestampMs(input.nowMs);
      const requestId =
        input.requestId === undefined
          ? generateId("dsar_erasure", nowMs)
          : parseRequestId(input.requestId);

      // Mutual-exclusion invariant: at most one active (pending / in_progress) erasure per subject.
      const conflictingActiveId = await findActiveErasureForSubject(
        table,
        subjectHash,
        requestId,
      );
      if (conflictingActiveId !== null) {
        throw new RangeError(
          `Subject already has an active erasure request: "${conflictingActiveId}"`,
        );
      }

      const existing = await readDsarRequest(table, requestId);
      if (existing !== null) {
        if (
          existing.kind !== "erasure" ||
          existing.subjectHash !== subjectHash ||
          !targetsEqual(existing.targets, targets)
        ) {
          throw new RangeError(
            `Erasure requestId "${requestId}" already exists with different parameters`,
          );
        }
        // Crash-resumable idempotency: ensure all target rows and indexes exist without resetting erased targets.
        const existingTargets = await Promise.all(
          targets.map((target) => table.get(erasureTargetKey(requestId, target))),
        );
        const targetRecords: ErasureTargetRecord[] = [];
        const targetRepairWrites: Array<Promise<unknown>> = [];
        for (let i = 0; i < targets.length; i += 1) {
          const targetName = targets[i];
          const row = existingTargets[i];
          if (targetName === undefined) continue;
          const decoded = row !== undefined && row.found ? decodeErasureTarget(row.value) : null;
          if (decoded !== null) {
            targetRecords.push(decoded);
          } else {
            const pendingRow: ErasureTargetRecord = {
              requestId,
              target: targetName,
              status: "pending",
              updatedAt: existing.createdAt,
              erasedAt: null,
            };
            targetRecords.push(pendingRow);
            targetRepairWrites.push(
              table.put(erasureTargetKey(requestId, targetName), toJsonErasureTarget(pendingRow)),
            );
          }
        }
        if (targetRepairWrites.length > 0) {
          await Promise.all(targetRepairWrites);
        }
        await repairStatusIndexes(table, existing);
        return { request: existing, targets: targetRecords, alreadyExists: true };
      }

      // Check if partial target rows already exist from a prior crashed attempt before `dsar` was written.
      const existingTargetRows = await Promise.all(
        targets.map((target) => table.get(erasureTargetKey(requestId, target))),
      );

      const targetRecords: ErasureTargetRecord[] = [];
      const targetWrites: Array<Promise<unknown>> = [];
      let anyErased = false;
      for (let i = 0; i < targets.length; i += 1) {
        const targetName = targets[i];
        const row = existingTargetRows[i];
        if (targetName === undefined) continue;
        const decoded = row !== undefined && row.found ? decodeErasureTarget(row.value) : null;
        if (decoded !== null) {
          if (decoded.status === "erased") anyErased = true;
          targetRecords.push(decoded);
        } else {
          const pendingRow: ErasureTargetRecord = {
            requestId,
            target: targetName,
            status: "pending",
            updatedAt: nowMs,
            erasedAt: null,
          };
          targetRecords.push(pendingRow);
          targetWrites.push(
            table.put(erasureTargetKey(requestId, targetName), toJsonErasureTarget(pendingRow)),
          );
        }
      }

      const initialStatus: DsarRequestStatus = anyErased ? "in_progress" : "pending";
      const record: DsarRequestRecord = {
        requestId,
        kind: "erasure",
        subjectHash,
        status: initialStatus,
        targets,
        createdAt: nowMs,
        updatedAt: nowMs,
        completedAt: null,
        receiptId: null,
        exportChecksum: null,
      };

      // Write targets -> primary DSAR record -> secondary indexes in strict dependency order.
      if (targetWrites.length > 0) {
        await Promise.all(targetWrites);
      }
      await table.put(dsarKey(requestId), toJsonDsarRequest(record));
      await repairStatusIndexes(table, record);

      return { request: record, targets: targetRecords, alreadyExists: false };
    },

    async recordTargetErased(input: RecordTargetErasedInput): Promise<RecordTargetErasedResult> {
      const requestId = parseRequestId(input.requestId);
      const target = parseTargetName(input.target);
      const nowMs = parseTimestampMs(input.nowMs);

      const existing = await readDsarRequest(table, requestId);
      if (existing === null || existing.kind !== "erasure") {
        throw new RangeError(`Unknown erasure requestId: ${JSON.stringify(requestId)}`);
      }
      if (!existing.targets.includes(target)) {
        throw new RangeError(
          `Target "${target}" is not registered on erasure request "${requestId}"`,
        );
      }

      const existingTargetRes = await table.get(erasureTargetKey(requestId, target));
      const existingTarget = existingTargetRes.found
        ? decodeErasureTarget(existingTargetRes.value)
        : null;

      // Idempotency invariant: once completed, a retry never regresses status back to in_progress.
      if (existing.status === "completed") {
        await repairStatusIndexes(table, existing);
        const targetRecord: ErasureTargetRecord =
          existingTarget !== null && existingTarget.status === "erased"
            ? existingTarget
            : {
                requestId,
                target,
                status: "erased",
                updatedAt: existing.completedAt ?? nowMs,
                erasedAt: existing.completedAt ?? nowMs,
              };
        return {
          request: existing,
          target: targetRecord,
          remainingTargets: [],
          allTargetsErased: true,
        };
      }

      const targetRecord: ErasureTargetRecord =
        existingTarget !== null && existingTarget.status === "erased"
          ? existingTarget
          : {
              requestId,
              target,
              status: "erased",
              updatedAt: nowMs,
              erasedAt: nowMs,
            };

      const nextRequest: DsarRequestRecord = {
        ...existing,
        status: "in_progress",
        updatedAt: Math.max(existing.updatedAt, nowMs),
      };

      // Write target row -> primary DSAR record -> secondary indexes in strict dependency order.
      await table.put(erasureTargetKey(requestId, target), toJsonErasureTarget(targetRecord));
      await table.put(dsarKey(requestId), toJsonDsarRequest(nextRequest));
      await repairStatusIndexes(table, nextRequest);

      const allTargets = await readErasureTargets(table, requestId, existing.targets);
      const remainingTargets = allTargets
        .filter((row) => row.status !== "erased")
        .map((row) => row.target);

      return {
        request: nextRequest,
        target: targetRecord,
        remainingTargets,
        allTargetsErased: remainingTargets.length === 0,
      };
    },

    async completeErasure(input: CompleteErasureInput): Promise<CompleteErasureResult> {
      const requestId = parseRequestId(input.requestId);
      const nowMs = parseTimestampMs(input.nowMs);

      const existing = await readDsarRequest(table, requestId);
      if (existing === null || existing.kind !== "erasure") {
        throw new RangeError(`Unknown erasure requestId: ${JSON.stringify(requestId)}`);
      }

      const receiptId = existing.receiptId ?? receiptIdForRequest(requestId);
      const existingReceipt = await readReceipt(table, receiptId);

      // Idempotent post-completion retry: repair secondary indexes ONLY — never wipe consents
      // recorded by the subject AFTER this erasure already completed.
      if (existing.status === "completed" && existingReceipt !== null) {
        await Promise.all([
          repairStatusIndexes(table, existing),
          table.rm(erasurePurgeKey(requestId)),
        ]);
        return {
          request: existing,
          receipt: existingReceipt,
          alreadyCompleted: true,
        };
      }

      // Completeness invariant: EVERY target must be erased before completion is allowed.
      const allTargets = await readErasureTargets(table, requestId, existing.targets);
      const pendingTargets = allTargets
        .filter((row) => row.status !== "erased")
        .map((row) => row.target);
      if (pendingTargets.length > 0) {
        throw new RangeError(
          `Cannot complete erasure "${requestId}": targets still pending: ${pendingTargets.join(", ")}`,
        );
      }

      // Phase 1: Durable pre-purge snapshot so a crash mid-purge preserves `consentsRemoved` & `completedAt`.
      let purgeMeta: ErasurePurgeMeta | null = null;
      if (existingReceipt === null) {
        const metaRes = await table.get(erasurePurgeKey(requestId));
        purgeMeta = metaRes.found ? decodeErasurePurgeMeta(metaRes.value) : null;
        if (purgeMeta === null) {
          const initialConsents = await table.count(["consent", existing.subjectHash]);
          purgeMeta = {
            consentsRemoved: initialConsents.count,
            completedAt: Math.max(existing.createdAt, existing.updatedAt, nowMs),
          };
          await table.put(erasurePurgeKey(requestId), {
            consentsRemoved: purgeMeta.consentsRemoved,
            completedAt: purgeMeta.completedAt,
          });
        }
      }

      // Phase 2: Zero-PII invariant — purge ALL consent & consent_log rows (including late consents
      // written while erasure was pending/in_progress) and verify zero rows remain.
      const [consentsDeleted] = await Promise.all([
        removeAllByPrefix(table, ["consent", existing.subjectHash]),
        removeAllByPrefix(table, ["consent_log", existing.subjectHash]),
      ]);

      const completedAt =
        existingReceipt?.completedAt ??
        existing.completedAt ??
        purgeMeta?.completedAt ??
        Math.max(existing.createdAt, existing.updatedAt, nowMs);

      const consentsRemoved =
        existingReceipt !== null
          ? existingReceipt.consentsRemoved
          : Math.max(purgeMeta?.consentsRemoved ?? 0, consentsDeleted);

      // Phase 3: Immutable non-PII deletion receipt (SHA-256 subjectHash + timestamps + erased targets only).
      const receipt: ErasureReceiptRecord =
        existingReceipt !== null
          ? existingReceipt
          : {
              receiptId,
              requestId,
              subjectHash: existing.subjectHash,
              requestedAt: existing.createdAt,
              completedAt,
              erasedTargets: [...existing.targets],
              consentsRemoved,
            };

      const completedRequest: DsarRequestRecord = {
        ...existing,
        status: "completed",
        updatedAt: completedAt,
        completedAt,
        receiptId,
      };

      // Write receipt -> primary DSAR record -> secondary indexes + purge-meta cleanup.
      await table.put(receiptKey(receiptId), toJsonReceipt(receipt));
      await table.put(dsarKey(requestId), toJsonDsarRequest(completedRequest));
      await Promise.all([
        repairStatusIndexes(table, completedRequest),
        table.rm(erasurePurgeKey(requestId)),
      ]);

      return {
        request: completedRequest,
        receipt,
        alreadyCompleted: false,
      };
    },

    async getRequest(input: GetRequestInput): Promise<DsarRequestDetail | null> {
      const requestId = parseRequestId(input.requestId);
      const request = await readDsarRequest(table, requestId);
      if (request === null) return null;

      const [targets, receipt] = await Promise.all([
        request.kind === "erasure"
          ? readErasureTargets(table, requestId, request.targets)
          : Promise.resolve<readonly ErasureTargetRecord[]>([]),
        request.receiptId !== null
          ? readReceipt(table, request.receiptId)
          : Promise.resolve<ErasureReceiptRecord | null>(null),
      ]);

      return { request, targets, receipt };
    },

    async listRequests(input: ListRequestsInput = {}): Promise<readonly DsarRequestRecord[]> {
      const limit = parseLimit(input.limit);
      const status = input.status === undefined ? undefined : parseDsarStatus(input.status);
      const order =
        input.order === undefined
          ? status === undefined
            ? "desc"
            : "asc"
          : parseListOrder(input.order);

      if (status !== undefined) {
        const scanned = await table.scan(["dsar_by_status", status], {
          limit,
          direction: order,
        });
        const requestIds: string[] = [];
        for (const entry of scanned.entries) {
          const id = decodeIndexRequestId(entry.value);
          if (id !== null) requestIds.push(id);
        }
        const rows = await Promise.all(requestIds.map((id) => readDsarRequest(table, id)));
        const out: DsarRequestRecord[] = [];
        for (const row of rows) {
          if (row !== null && row.status === status) out.push(row);
        }
        return out;
      }

      const [pendingScan, inProgressScan, completedScan] = await Promise.all([
        table.scan(["dsar_by_status", "pending"], { limit, direction: order }),
        table.scan(["dsar_by_status", "in_progress"], { limit, direction: order }),
        table.scan(["dsar_by_status", "completed"], { limit, direction: order }),
      ]);

      const seenIds = new Set<string>();
      for (const scan of [pendingScan, inProgressScan, completedScan]) {
        for (const entry of scan.entries) {
          const id = decodeIndexRequestId(entry.value);
          if (id !== null) seenIds.add(id);
        }
      }

      const rows = await Promise.all([...seenIds].map((id) => readDsarRequest(table, id)));
      const records: DsarRequestRecord[] = [];
      for (const row of rows) {
        if (row !== null) records.push(row);
      }

      records.sort((a, b) =>
        order === "asc"
          ? a.createdAt - b.createdAt || a.requestId.localeCompare(b.requestId)
          : b.createdAt - a.createdAt || b.requestId.localeCompare(a.requestId),
      );

      return records.slice(0, limit);
    },

    async verifyReceipt(input: VerifyReceiptInput): Promise<VerifyReceiptResult> {
      const receiptId = parseReceiptId(input.receiptId);
      const receipt = await readReceipt(table, receiptId);
      if (receipt === null) {
        return { valid: false, receipt: null, reason: "not_found" };
      }
      const request = await readDsarRequest(table, receipt.requestId);
      if (request === null) {
        return { valid: false, receipt, reason: "request_missing" };
      }
      if (request.status !== "completed" || request.receiptId !== receipt.receiptId) {
        return { valid: false, receipt, reason: "request_incomplete" };
      }
      if (request.subjectHash !== receipt.subjectHash) {
        return { valid: false, receipt, reason: "hash_mismatch" };
      }
      return { valid: true, receipt };
    },

    async getStats(): Promise<GdprStats> {
      const [
        pendingRes,
        inProgressRes,
        completedRes,
        totalReqRes,
        receiptRes,
        consentRes,
        keystoneStats,
      ] = await Promise.all([
        table.count(["dsar_by_status", "pending"]),
        table.count(["dsar_by_status", "in_progress"]),
        table.count(["dsar_by_status", "completed"]),
        table.count(["dsar"]),
        table.count(["receipt"]),
        table.count(["consent"]),
        table.stats ? table.stats() : Promise.resolve(undefined),
      ]);

      return {
        pendingRequests: pendingRes.count,
        inProgressRequests: inProgressRes.count,
        completedRequests: completedRes.count,
        totalRequests: totalReqRes.count,
        totalReceipts: receiptRes.count,
        activeConsents: consentRes.count,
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

export type { DsarRequestKind };
