#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/admin_audit.spock`.
 *
 * Drives the real `createAdminConsoleEngine` against an in-memory KeystoneDB table
 * wrapped with a controllable mid-operation write-fault injector, verifying:
 * - Write-ahead audit ordering across mid-operation state-write faults
 * - Append-only audit monotonicity & immutability (same-ms and cross-ms ID tamper rejection)
 * - Same-millisecond multi-event audit coexistence
 * - Strict read-only SQL enforcement on saved queries
 * - Exact saved_query and unit prefix count agreement
 */

import { createInterface } from "node:readline";
import { createMemoryKeystone } from "keystonedb/client";
import { ADMIN_TABLE, createAdminConsoleEngine } from "../src/console.js";
import { validateReadOnlySql } from "../src/sql.js";
import {
  isPlainRecord,
  type AdminConsoleServiceApi,
  type AuditEventRecord,
  type JsonValue,
  type KeystoneTableLike,
  type TupleKey,
} from "../src/types.js";

const ACTOR_EMAIL = "ops@example.com";
const QUERY_A_ID = "query-a";
const QUERY_B_ID = "query-b";
const UNIT_SLUG = "waitlist";
const BASE_TIME_MS = Date.UTC(2026, 6, 15, 10, 0, 0);

interface SpecState {
  readonly query_a: boolean;
  readonly query_b: boolean;
  readonly query_a_safe: boolean;
  readonly query_b_safe: boolean;
  readonly unit_waitlist: boolean;
  readonly saved_count: number;
  readonly unit_count: number;
  readonly audit_count: number;
  readonly audit_high_water: number;
  readonly verified_audit_entries: number;
  readonly mutations_applied: number;
  readonly faults_injected: number;
}

class InjectedStateWriteFault extends Error {
  override readonly name = "InjectedStateWriteFault";
}

interface Harness {
  readonly engine: AdminConsoleServiceApi;
  failNextStateWrite: boolean;
  nowMs: number;
  stepCount: number;
  auditHighWater: number;
  seenAudits: Map<string, string>;
  mutationsApplied: number;
  faultsInjected: number;
}

function serializeAudit(e: AuditEventRecord): string {
  return JSON.stringify([e.id, e.actorEmail, e.action, e.target, e.result, e.createdAt]);
}

function createHarness(): Harness {
  const rawTable = createMemoryKeystone().open(ADMIN_TABLE);
  let seq = 0;
  const faultFlag = { failNextStateWrite: false };

  const wrappedTable: KeystoneTableLike = {
    get: (key: TupleKey) => rawTable.get(key),
    put: async (key: TupleKey, value: JsonValue, options?: { readonly ifAbsent?: true }) => {
      if (faultFlag.failNextStateWrite && (key[0] === "saved_query" || key[0] === "unit")) {
        faultFlag.failNextStateWrite = false;
        throw new InjectedStateWriteFault("simulated mid-operation state write fault");
      }
      return rawTable.put(key, value, options);
    },
    rm: async (key: TupleKey) => {
      if (faultFlag.failNextStateWrite && (key[0] === "saved_query" || key[0] === "unit")) {
        faultFlag.failNextStateWrite = false;
        throw new InjectedStateWriteFault("simulated mid-operation state rm fault");
      }
      return rawTable.rm(key);
    },
    count: (prefix: TupleKey) => rawTable.count(prefix),
    scan: (prefix: TupleKey, options) => rawTable.scan(prefix, options),
  };

  const engine = createAdminConsoleEngine(wrappedTable, {
    generateId: (prefix) => {
      seq += 1;
      return `${prefix}_${seq}`;
    },
  });

  return {
    engine,
    get failNextStateWrite() {
      return faultFlag.failNextStateWrite;
    },
    set failNextStateWrite(v: boolean) {
      faultFlag.failNextStateWrite = v;
    },
    nowMs: BASE_TIME_MS,
    stepCount: 0,
    auditHighWater: 0,
    seenAudits: new Map(),
    mutationsApplied: 0,
    faultsInjected: 0,
  };
}

let h = createHarness();

async function snapshot(): Promise<SpecState> {
  const [overview, queries, units, audits] = await Promise.all([
    h.engine.getOverview(h.nowMs),
    h.engine.listSavedQueries({ limit: 100 }),
    h.engine.listUnits({ limit: 100 }),
    h.engine.listAuditEvents({ limit: 1000, order: "asc" }),
  ]);

  if (audits.length > h.auditHighWater) {
    h.auditHighWater = audits.length;
  }

  let verifiedCount = 0;
  const seenIdsThisSnap = new Set<string>();
  for (const ev of audits) {
    const serialized = serializeAudit(ev);
    if (seenIdsThisSnap.has(ev.id)) {
      // Duplicate audit ID detected -> fails verified_audit_entries == audit_count!
      continue;
    }
    seenIdsThisSnap.add(ev.id);
    const prev = h.seenAudits.get(ev.id);
    if (prev === undefined) {
      h.seenAudits.set(ev.id, serialized);
      verifiedCount += 1;
    } else if (prev === serialized) {
      verifiedCount += 1;
    }
  }
  if (overview.auditCount !== audits.length) {
    verifiedCount = Math.max(0, verifiedCount - 1);
  }

  const queryById = new Map(queries.map((q) => [q.id, q]));
  const queryA = queryById.get(QUERY_A_ID);
  const queryB = queryById.get(QUERY_B_ID);
  const unitSlugs = new Set(units.map((u) => u.slug));

  return {
    query_a: queryA !== undefined,
    query_b: queryB !== undefined,
    query_a_safe: queryA === undefined ? true : validateReadOnlySql(queryA.sql).ok,
    query_b_safe: queryB === undefined ? true : validateReadOnlySql(queryB.sql).ok,
    unit_waitlist: unitSlugs.has(UNIT_SLUG),
    saved_count: overview.savedQueryCount,
    unit_count: overview.registeredUnitCount,
    audit_count: audits.length,
    audit_high_water: h.auditHighWater,
    verified_audit_entries: verifiedCount,
    mutations_applied: h.mutationsApplied,
    faults_injected: h.faultsInjected,
  };
}

function stripQualifier(action: string): string {
  const idx = action.lastIndexOf("::");
  return idx >= 0 ? action.slice(idx + 2) : action;
}

async function handleAction(rawAction: string): Promise<SpecState> {
  h.stepCount += 1;
  // Exercise same-millisecond multi-event audit writes on every 3rd step.
  if (h.stepCount % 3 !== 0) {
    h.nowMs += 100;
  }

  switch (stripQualifier(rawAction)) {
    case "save_query_a": {
      await h.engine.saveQuery({
        id: QUERY_A_ID,
        name: "Events 24h",
        sql: "SELECT blob1, SUM(double1) AS total FROM events WHERE blob2 = 'a--b;c' GROUP BY blob1 LIMIT 20",
        actorEmail: ACTOR_EMAIL,
        nowMs: h.nowMs,
      });
      h.mutationsApplied += 1;
      return snapshot();
    }
    case "save_query_b": {
      await h.engine.saveQuery({
        id: QUERY_B_ID,
        name: "Errors 1h",
        sql: "SELECT timestamp, blob2 FROM events WHERE blob5 = 'error' LIMIT 50 OFFSET 10",
        actorEmail: ACTOR_EMAIL,
        nowMs: h.nowMs,
      });
      h.mutationsApplied += 1;
      return snapshot();
    }
    case "delete_query_a": {
      const res = await h.engine.deleteSavedQuery({
        id: QUERY_A_ID,
        actorEmail: ACTOR_EMAIL,
        nowMs: h.nowMs,
      });
      if (res.deleted) h.mutationsApplied += 1;
      return snapshot();
    }
    case "attempt_save_write_sql": {
      const badPayloads = [
        "DROP TABLE events",
        "WITH x AS (DELETE FROM events) SELECT * FROM x",
        "SELECT * FROM events LIMIT 10, 50000",
        "SELECT * FROM events LIMIT 0x1000",
        "SELECT * FROM events FORMAT JSON",
      ];
      const badSql = badPayloads[h.stepCount % badPayloads.length] ?? "DROP TABLE events";
      try {
        await h.engine.saveQuery({
          id: QUERY_B_ID,
          name: "Forbidden Write",
          sql: badSql,
          actorEmail: ACTOR_EMAIL,
          nowMs: h.nowMs,
        });
        h.mutationsApplied += 1;
      } catch (err) {
        if (!(err instanceof RangeError)) throw err;
      }
      return snapshot();
    }
    case "register_unit": {
      await h.engine.registerUnit({
        slug: UNIT_SLUG,
        name: "Waitlist",
        category: "growth",
        bindingName: "WAITLIST",
        summary: "Signup gate",
        actorEmail: ACTOR_EMAIL,
        nowMs: h.nowMs,
      });
      h.mutationsApplied += 1;
      return snapshot();
    }
    case "unregister_unit": {
      const res = await h.engine.unregisterUnit({
        slug: UNIT_SLUG,
        actorEmail: ACTOR_EMAIL,
        nowMs: h.nowMs,
      });
      if (res.deleted) h.mutationsApplied += 1;
      return snapshot();
    }
    case "record_waitlist_mutation": {
      await h.engine.recordAuditEvent({
        actorEmail: ACTOR_EMAIL,
        action: "waitlist.promote",
        target: "waitlist",
        result: "ok",
        detail: { promotedCount: 1 },
        nowMs: h.nowMs,
      });
      h.mutationsApplied += 1;
      return snapshot();
    }
    case "fault_partial_write": {
      // Inject a real mid-operation fault on the state write AFTER write-ahead audit commits.
      h.failNextStateWrite = true;
      try {
        await h.engine.saveQuery({
          id: QUERY_A_ID,
          name: "Faulted Save",
          sql: "SELECT blob1 FROM events LIMIT 10",
          actorEmail: ACTOR_EMAIL,
          nowMs: h.nowMs,
        });
        h.mutationsApplied += 1;
      } catch (err) {
        if (!(err instanceof InjectedStateWriteFault)) throw err;
        h.faultsInjected += 1;
      } finally {
        h.failNextStateWrite = false;
      }
      return snapshot();
    }
    case "attempt_audit_tamper": {
      // Attempt to overwrite an existing audit entry at BOTH same-ms and different-ms must fail closed.
      const existing = await h.engine.listAuditEvents({ limit: 1, order: "asc" });
      const first = existing[0];
      if (first !== undefined) {
        const tamperTs = h.stepCount % 2 === 0 ? first.createdAt : first.createdAt + 5000;
        try {
          await h.engine.recordAuditEvent({
            id: first.id,
            actorEmail: "attacker@example.com",
            action: "tampered",
            target: "audit",
            result: "ok",
            nowMs: tamperTs,
          });
        } catch (err) {
          if (!(err instanceof RangeError)) throw err;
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
