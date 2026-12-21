/**
 * Embedded KeystoneDB Admin Console storage engine.
 *
 * Tuple key layout in table `admin_console`:
 * - `["audit", createdAt, id]`   -> append-only operator audit log (never updated or deleted)
 * - `["saved_query", id]`        -> saved read-only Analytics SQL query
 * - `["unit", slug]`             -> connected unit metadata
 */

import { parseReadOnlySql } from "./sql.js";
import {
  isJsonObject,
  isPlainRecord,
  parseAction,
  parseActorEmail,
  parseAuditResult,
  parseBindingName,
  parseDetail,
  parseEntityId,
  parseLimit,
  parseListOrder,
  parseName,
  parseNormalizedEmail,
  parseSummary,
  parseTarget,
  parseTimestampMs,
  parseUnitSlug,
  type AdminCapabilities,
  type AdminConsoleServiceApi,
  type AdminOverview,
  type AuditEventRecord,
  type DeleteSavedQueryInput,
  type DeleteSavedQueryResult,
  type JsonValue,
  type KeystoneTableLike,
  type ListAuditEventsInput,
  type ListSavedQueriesInput,
  type RecordAuditEventInput,
  type RegisteredUnitRecord,
  type RegisterUnitInput,
  type SavedQueryRecord,
  type SaveQueryInput,
  type TupleKey,
  type UnregisterUnitInput,
  type UnregisterUnitResult,
} from "./types.js";

export const ADMIN_TABLE = "admin_console";

function auditKey(createdAt: number, id: string): TupleKey {
  return ["audit", createdAt, id];
}

function auditIdKey(id: string): TupleKey {
  return ["audit_id", id];
}

function isPutSwapResult(value: unknown): value is { readonly swapped: boolean } {
  return isPlainRecord(value) && typeof value["swapped"] === "boolean";
}

function savedQueryKey(id: string): TupleKey {
  return ["saved_query", id];
}

function unitKey(slug: string): TupleKey {
  return ["unit", slug];
}

function generateId(prefix: string): string {
  return `${prefix}_${crypto.randomUUID().replaceAll("-", "")}`;
}

function toJsonAudit(record: AuditEventRecord): JsonValue {
  return {
    id: record.id,
    actorEmail: record.actorEmail,
    action: record.action,
    target: record.target,
    result: record.result,
    detail: record.detail,
    createdAt: record.createdAt,
  };
}

function decodeAudit(value: JsonValue | undefined): AuditEventRecord | null {
  if (!isJsonObject(value)) return null;
  const id = value["id"];
  const actorEmail = value["actorEmail"];
  const action = value["action"];
  const target = value["target"];
  const result = value["result"];
  const createdAt = value["createdAt"];
  if (
    typeof id !== "string" ||
    typeof actorEmail !== "string" ||
    typeof action !== "string" ||
    typeof target !== "string" ||
    (result !== "ok" && result !== "denied" && result !== "error") ||
    typeof createdAt !== "number"
  ) {
    return null;
  }
  const detailRaw = value["detail"];
  return {
    id,
    actorEmail,
    action,
    target,
    result,
    detail: isJsonObject(detailRaw) ? detailRaw : null,
    createdAt,
  };
}

function toJsonSavedQuery(record: SavedQueryRecord): JsonValue {
  return {
    id: record.id,
    name: record.name,
    sql: record.sql,
    createdBy: record.createdBy,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
}

function decodeSavedQuery(value: JsonValue | undefined): SavedQueryRecord | null {
  if (!isJsonObject(value)) return null;
  const id = value["id"];
  const name = value["name"];
  const sql = value["sql"];
  const createdBy = value["createdBy"];
  const createdAt = value["createdAt"];
  const updatedAt = value["updatedAt"];
  if (
    typeof id !== "string" ||
    typeof name !== "string" ||
    typeof sql !== "string" ||
    typeof createdBy !== "string" ||
    typeof createdAt !== "number" ||
    typeof updatedAt !== "number"
  ) {
    return null;
  }
  return { id, name, sql, createdBy, createdAt, updatedAt };
}

function toJsonUnit(record: RegisteredUnitRecord): JsonValue {
  return {
    slug: record.slug,
    name: record.name,
    category: record.category,
    bindingName: record.bindingName,
    summary: record.summary,
    registeredBy: record.registeredBy,
    registeredAt: record.registeredAt,
    updatedAt: record.updatedAt,
  };
}

function decodeUnit(value: JsonValue | undefined): RegisteredUnitRecord | null {
  if (!isJsonObject(value)) return null;
  const slug = value["slug"];
  const name = value["name"];
  const category = value["category"];
  const bindingName = value["bindingName"];
  const summary = value["summary"];
  const registeredBy = value["registeredBy"];
  const registeredAt = value["registeredAt"];
  const updatedAt = value["updatedAt"];
  if (
    typeof slug !== "string" ||
    typeof name !== "string" ||
    typeof category !== "string" ||
    (bindingName !== null && typeof bindingName !== "string") ||
    typeof summary !== "string" ||
    typeof registeredBy !== "string" ||
    typeof registeredAt !== "number" ||
    typeof updatedAt !== "number"
  ) {
    return null;
  }
  return {
    slug,
    name,
    category,
    bindingName,
    summary,
    registeredBy,
    registeredAt,
    updatedAt,
  };
}

export interface AdminConsoleEngineOptions {
  readonly capabilities?: AdminCapabilities;
  readonly generateId?: (prefix: string) => string;
}

export async function recordAuditEventReliable(
  admin: AdminConsoleServiceApi,
  input: RecordAuditEventInput,
  maxAttempts = 3,
): Promise<AuditEventRecord> {
  const actorEmail = parseNormalizedEmail(input.actorEmail);
  const action = parseAction(input.action);
  const target = parseTarget(input.target);
  const result = parseAuditResult(input.result);
  const detail = parseDetail(input.detail);
  const stableId = input.id !== undefined ? parseEntityId(input.id, "id") : generateId("aud");
  const stableNowMs = parseTimestampMs(input.nowMs);
  const stableInput: RecordAuditEventInput = {
    actorEmail,
    action,
    target,
    result,
    detail,
    id: stableId,
    nowMs: stableNowMs,
  };

  let lastError: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      // semguard: -typescript/no-await-in-loop -- bounded idempotent retry for proxied mutation audit durability
      return await admin.recordAuditEvent(stableInput);
    } catch (error) {
      if (error instanceof RangeError) {
        if (attempt > 1 && /already exists/i.test(error.message)) {
          return {
            id: stableId,
            actorEmail,
            action,
            target,
            result,
            detail,
            createdAt: stableNowMs,
          };
        }
        throw error;
      }
      lastError = error;
    }
  }
  throw lastError;
}

export function createAdminConsoleEngine(
  table: KeystoneTableLike,
  options: AdminConsoleEngineOptions = {},
): AdminConsoleServiceApi {
  const nextId = options.generateId ?? generateId;
  const capabilities: AdminCapabilities = options.capabilities ?? {
    waitlistBound: false,
    analyticsBound: false,
  };

  async function appendAuditRecord(record: AuditEventRecord): Promise<AuditEventRecord> {
    const idKey = auditIdKey(record.id);
    const key = auditKey(record.createdAt, record.id);

    // Enforce global audit ID uniqueness across all timestamps (including same-ms and cross-ms).
    const existingIdRes = await table.get(idKey);
    if (existingIdRes.found) {
      const reservedCreatedAt =
        isJsonObject(existingIdRes.value) && typeof existingIdRes.value["createdAt"] === "number"
          ? existingIdRes.value["createdAt"]
          : null;
      if (reservedCreatedAt !== record.createdAt) {
        throw new RangeError("Audit event already exists (audit log is strictly append-only)");
      }
      const existingAudit = await table.get(key);
      if (existingAudit.found) {
        throw new RangeError("Audit event already exists (audit log is strictly append-only)");
      }
    } else {
      const reserveRes = await table.put(
        idKey,
        { id: record.id, createdAt: record.createdAt },
        { ifAbsent: true },
      );
      if (isPutSwapResult(reserveRes) && !reserveRes.swapped) {
        throw new RangeError("Audit event already exists (audit log is strictly append-only)");
      }
    }

    const existing = await table.get(key);
    if (existing.found) {
      throw new RangeError("Audit event already exists (audit log is strictly append-only)");
    }

    const putRes = await table.put(key, toJsonAudit(record), { ifAbsent: true });
    if (isPutSwapResult(putRes) && !putRes.swapped) {
      throw new RangeError("Audit event already exists (audit log is strictly append-only)");
    }
    return record;
  }

  async function appendAuditEvent(input: RecordAuditEventInput): Promise<AuditEventRecord> {
    const actorEmail = parseNormalizedEmail(input.actorEmail);
    const action = parseAction(input.action);
    const target = parseTarget(input.target);
    const result = parseAuditResult(input.result);
    const detail = parseDetail(input.detail);
    const createdAt = parseTimestampMs(input.nowMs);
    const id = input.id !== undefined ? parseEntityId(input.id, "id") : nextId("aud");

    const record: AuditEventRecord = {
      id,
      actorEmail,
      action,
      target,
      result,
      detail,
      createdAt,
    };
    return appendAuditRecord(record);
  }

  return {
    recordAuditEvent(input: RecordAuditEventInput): Promise<AuditEventRecord> {
      return appendAuditEvent(input);
    },

    async listAuditEvents(input?: ListAuditEventsInput): Promise<readonly AuditEventRecord[]> {
      const limit = parseLimit(input?.limit, 100);
      const direction = input?.order === undefined ? "desc" : parseListOrder(input.order);
      const page = await table.scan(["audit"], { limit, direction });
      const out: AuditEventRecord[] = [];
      for (const entry of page.entries) {
        const decoded = decodeAudit(entry.value);
        if (decoded !== null) out.push(decoded);
      }
      return out;
    },

    async saveQuery(input: SaveQueryInput): Promise<SavedQueryRecord> {
      const name = parseName(input.name, "name");
      const validatedSql = parseReadOnlySql(input.sql);
      const actorEmail = parseActorEmail(input.actorEmail);
      const nowMs = parseTimestampMs(input.nowMs);
      const id = input.id !== undefined ? parseEntityId(input.id, "id") : nextId("qry");

      // Perform reads before writes so transient read errors never leave partial writes.
      const existingRes = await table.get(savedQueryKey(id));
      const existing = existingRes.found ? decodeSavedQuery(existingRes.value) : null;

      const record: SavedQueryRecord = {
        id,
        name,
        sql: validatedSql,
        createdBy: existing?.createdBy ?? actorEmail,
        createdAt: existing?.createdAt ?? nowMs,
        updatedAt: nowMs,
      };

      const auditId = nextId("aud");
      const auditRecord: AuditEventRecord = {
        id: auditId,
        actorEmail,
        action: existing !== null ? "query.update" : "query.save",
        target: id,
        result: "ok",
        detail: { name },
        createdAt: nowMs,
      };

      // Write-ahead audit: durably persist the audit record BEFORE mutating state so
      // mid-operation write faults can never leave an unlogged mutation.
      await appendAuditRecord(auditRecord);
      await table.put(savedQueryKey(id), toJsonSavedQuery(record));
      return record;
    },

    async listSavedQueries(input?: ListSavedQueriesInput): Promise<readonly SavedQueryRecord[]> {
      const limit = parseLimit(input?.limit, 200);
      const page = await table.scan(["saved_query"], { limit, direction: "asc" });
      const out: SavedQueryRecord[] = [];
      for (const entry of page.entries) {
        const decoded = decodeSavedQuery(entry.value);
        if (decoded !== null) out.push(decoded);
      }
      return out;
    },

    async deleteSavedQuery(input: DeleteSavedQueryInput): Promise<DeleteSavedQueryResult> {
      const id = parseEntityId(input.id, "id");
      const actorEmail = parseActorEmail(input.actorEmail);
      const nowMs = parseTimestampMs(input.nowMs);

      const existingRes = await table.get(savedQueryKey(id));
      if (!existingRes.found) {
        return { deleted: false, id };
      }

      const auditId = nextId("aud");
      const auditRecord: AuditEventRecord = {
        id: auditId,
        actorEmail,
        action: "query.delete",
        target: id,
        result: "ok",
        detail: null,
        createdAt: nowMs,
      };

      // Write-ahead audit: durably persist the audit record BEFORE removing the query so
      // a mid-operation fault on rm() still leaves the query retryable and never loses the audit.
      await appendAuditRecord(auditRecord);
      await table.rm(savedQueryKey(id));
      return { deleted: true, id };
    },

    async registerUnit(input: RegisterUnitInput): Promise<RegisteredUnitRecord> {
      const slug = parseUnitSlug(input.slug);
      const name = parseName(input.name, "name");
      const category =
        input.category === undefined ? "ops" : parseName(input.category, "category").toLowerCase();
      const bindingName = parseBindingName(input.bindingName);
      const summary = parseSummary(input.summary);
      const actorEmail = parseActorEmail(input.actorEmail);
      const nowMs = parseTimestampMs(input.nowMs);

      const existingRes = await table.get(unitKey(slug));
      const existing = existingRes.found ? decodeUnit(existingRes.value) : null;

      const record: RegisteredUnitRecord = {
        slug,
        name,
        category,
        bindingName,
        summary,
        registeredBy: existing?.registeredBy ?? actorEmail,
        registeredAt: existing?.registeredAt ?? nowMs,
        updatedAt: nowMs,
      };

      const auditId = nextId("aud");
      const auditRecord: AuditEventRecord = {
        id: auditId,
        actorEmail,
        action: existing !== null ? "unit.update" : "unit.register",
        target: slug,
        result: "ok",
        detail: { name, bindingName },
        createdAt: nowMs,
      };

      // Write-ahead audit: durably persist the audit record BEFORE mutating unit registry.
      await appendAuditRecord(auditRecord);
      await table.put(unitKey(slug), toJsonUnit(record));
      return record;
    },

    async listUnits(input?: { readonly limit?: number }): Promise<readonly RegisteredUnitRecord[]> {
      const limit = parseLimit(input?.limit, 100);
      const page = await table.scan(["unit"], { limit, direction: "asc" });
      const out: RegisteredUnitRecord[] = [];
      for (const entry of page.entries) {
        const decoded = decodeUnit(entry.value);
        if (decoded !== null) out.push(decoded);
      }
      return out;
    },

    async unregisterUnit(input: UnregisterUnitInput): Promise<UnregisterUnitResult> {
      const slug = parseUnitSlug(input.slug);
      const actorEmail = parseActorEmail(input.actorEmail);
      const nowMs = parseTimestampMs(input.nowMs);

      const existingRes = await table.get(unitKey(slug));
      if (!existingRes.found) {
        return { deleted: false, slug };
      }

      const auditId = nextId("aud");
      const auditRecord: AuditEventRecord = {
        id: auditId,
        actorEmail,
        action: "unit.unregister",
        target: slug,
        result: "ok",
        detail: null,
        createdAt: nowMs,
      };

      // Write-ahead audit: durably persist the audit record BEFORE removing the unit.
      await appendAuditRecord(auditRecord);
      await table.rm(unitKey(slug));
      return { deleted: true, slug };
    },

    async getOverview(rawNowMs?: number): Promise<AdminOverview> {
      const generatedAt = parseTimestampMs(rawNowMs);
      const [auditCountRes, savedQueryCountRes, unitCountRes, unitsPage, tableStats] =
        await Promise.all([
          table.count(["audit"]),
          table.count(["saved_query"]),
          table.count(["unit"]),
          table.scan(["unit"], { limit: 100, direction: "asc" }),
          table.stats ? table.stats().catch(() => undefined) : Promise.resolve(undefined),
        ]);

      const units: RegisteredUnitRecord[] = [];
      for (const entry of unitsPage.entries) {
        const decoded = decodeUnit(entry.value);
        if (decoded !== null) units.push(decoded);
      }

      return {
        auditCount: auditCountRes.count,
        savedQueryCount: savedQueryCountRes.count,
        registeredUnitCount: unitCountRes.count,
        units,
        capabilities,
        generatedAt,
        ...(tableStats !== undefined
          ? {
              keystone: {
                shardCount: tableStats.routeCount,
                totalRows: tableStats.totalRows,
                totalLiveBytes: tableStats.totalLiveBytes,
                totalRps: tableStats.totalRps,
              },
            }
          : {}),
      };
    },
  };
}
