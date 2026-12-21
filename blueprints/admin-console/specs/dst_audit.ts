/**
 * Spock `mode = dst` deterministic simulation harness for `specs/admin_audit.spock`.
 *
 * Runs inside Spock's deterministic Bun runner with virtual clock advancement
 * (including same-millisecond event ties and multi-hour rollovers), seeded PRNG,
 * AND BOTH transient read faults AND mid-operation transient write faults
 * (audit-id write fault, audit write fault, and state put/rm fault AFTER audit write),
 * verifying write-ahead audit durability, retry safety, and strict append-only immutability.
 */

import { createMemoryKeystone } from "keystonedb/client";
import { ADMIN_TABLE, createAdminConsoleEngine } from "../src/console.js";
import { validateReadOnlySql } from "../src/sql.js";
import type {
  AdminConsoleServiceApi,
  AuditEventRecord,
  JsonValue,
  KeystoneTableLike,
  TupleKey,
} from "../src/types.js";

const ACTOR_EMAIL = "ops@example.com";
const QUERY_A_ID = "query-a";
const QUERY_B_ID = "query-b";
const UNIT_SLUG = "waitlist";

const FORBIDDEN_SQL_PAYLOADS = [
  "DROP TABLE events",
  "DELETE FROM events",
  "INSERT INTO events VALUES (1)",
  "UPDATE events SET blob1 = 'pwn'",
  "ALTER TABLE events DROP COLUMN blob1",
  "ATTACH DATABASE ':memory:' AS aux",
  "PRAGMA user_version = 99",
  "VACUUM",
  "WITH x AS (DELETE FROM events) SELECT * FROM x",
  "SELECT blob1 FROM events UNION SELECT secret FROM other_table LIMIT 10",
  "SELECT * FROM events LIMIT 10, 50000",
  "SELECT * FROM events LIMIT 0x1000",
  "SELECT * FROM events LIMIT 1e6",
  "SELECT * FROM events LIMIT 1000 OFFSET 999999999",
  "SELECT * FROM events FORMAT JSON",
  "SELECT 1; DELETE FROM events",
  "SELECT 1\u0000 FROM events",
] as const;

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

class TransientReadOrPreAuditFault extends Error {
  override readonly name = "TransientReadOrPreAuditFault";
}

class MidOperationStateWriteFault extends Error {
  override readonly name = "MidOperationStateWriteFault";
}

interface FaultController {
  forceNextStateWriteFault: boolean;
  allowRandomMidOpWriteFault: boolean;
}

function withReadAndWriteFaults(
  inner: KeystoneTableLike,
  ctx: DstContext,
  controller: FaultController,
): KeystoneTableLike {
  const maybeFailRead = (): void => {
    if (ctx.chance(15)) {
      throw new TransientReadOrPreAuditFault("simulated transient DO RPC read error");
    }
  };
  const statsFn = inner.stats;
  return {
    async get(key: TupleKey) {
      maybeFailRead();
      return inner.get(key);
    },
    async put(key: TupleKey, value: JsonValue, options?: { readonly ifAbsent?: true }) {
      const prefix = key[0];
      if (prefix === "audit_id" || prefix === "audit") {
        // Pre-state transient write fault (audit not committed yet -> clean retry).
        if (!controller.forceNextStateWriteFault && ctx.chance(12)) {
          throw new TransientReadOrPreAuditFault("simulated transient audit write fault");
        }
        return inner.put(key, value, options);
      }
      if (prefix === "saved_query" || prefix === "unit") {
        // Mid-operation write fault AFTER write-ahead audit already committed!
        if (controller.forceNextStateWriteFault) {
          controller.forceNextStateWriteFault = false;
          throw new MidOperationStateWriteFault("forced mid-operation state put fault");
        }
        if (controller.allowRandomMidOpWriteFault && ctx.chance(10)) {
          throw new MidOperationStateWriteFault("random mid-operation state put fault");
        }
      }
      return inner.put(key, value, options);
    },
    async rm(key: TupleKey) {
      const prefix = key[0];
      if (prefix === "saved_query" || prefix === "unit") {
        if (controller.forceNextStateWriteFault) {
          controller.forceNextStateWriteFault = false;
          throw new MidOperationStateWriteFault("forced mid-operation state rm fault");
        }
        if (controller.allowRandomMidOpWriteFault && ctx.chance(10)) {
          throw new MidOperationStateWriteFault("random mid-operation state rm fault");
        }
      }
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

async function retryPreAuditFaults<T>(fn: () => Promise<T>): Promise<T> {
  for (let attempt = 0; attempt < 25; attempt += 1) {
    try {
      // semguard: -typescript/no-await-in-loop -- sequential retry loop for transient read/pre-audit faults
      return await fn();
    } catch (error) {
      if (!(error instanceof TransientReadOrPreAuditFault)) throw error;
    }
  }
  return fn();
}

function serializeAudit(e: AuditEventRecord): string {
  return JSON.stringify([e.id, e.actorEmail, e.action, e.target, e.result, e.createdAt]);
}

async function readSnapshot(
  engine: AdminConsoleServiceApi,
  nowMs: number,
  tracker: {
    auditHighWater: number;
    seenAudits: Map<string, string>;
    mutationsApplied: number;
    faultsInjected: number;
  },
): Promise<SpecState> {
  const [overview, queries, units, audits] = await Promise.all([
    engine.getOverview(nowMs),
    engine.listSavedQueries({ limit: 100 }),
    engine.listUnits({ limit: 100 }),
    engine.listAuditEvents({ limit: 1000, order: "asc" }),
  ]);

  if (audits.length > tracker.auditHighWater) {
    tracker.auditHighWater = audits.length;
  }

  let verifiedCount = 0;
  const seenIds = new Set<string>();
  for (const ev of audits) {
    const serialized = serializeAudit(ev);
    if (seenIds.has(ev.id)) {
      continue;
    }
    seenIds.add(ev.id);
    const prev = tracker.seenAudits.get(ev.id);
    if (prev === undefined) {
      tracker.seenAudits.set(ev.id, serialized);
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
    audit_high_water: tracker.auditHighWater,
    verified_audit_entries: verifiedCount,
    mutations_applied: tracker.mutationsApplied,
    faults_injected: tracker.faultsInjected,
  };
}

export async function run(ctx: DstContext): Promise<void> {
  const rawTable = createMemoryKeystone({ now: () => ctx.now() }).open(ADMIN_TABLE);
  let seq = 0;
  const nextId = (prefix: string): string => {
    seq += 1;
    return `${prefix}_${ctx.seed}_${seq}`;
  };

  const faultCtrl: FaultController = {
    forceNextStateWriteFault: false,
    allowRandomMidOpWriteFault: false,
  };

  const cleanEngine = createAdminConsoleEngine(rawTable, { generateId: nextId });
  const faultEngine = createAdminConsoleEngine(
    withReadAndWriteFaults(rawTable, ctx, faultCtrl),
    { generateId: nextId },
  );

  const tracker = {
    auditHighWater: 0,
    seenAudits: new Map<string, string>(),
    mutationsApplied: 0,
    faultsInjected: 0,
  };

  let state = await readSnapshot(cleanEngine, ctx.now(), tracker);
  ctx.init(state);

  for (let stepIdx = 0; stepIdx < ctx.steps; stepIdx += 1) {
    const enabled: string[] = [];
    if (state.audit_count < 64) {
      enabled.push(
        "save_query_a",
        "save_query_b",
        "delete_query_a",
        "attempt_save_write_sql",
        "register_unit",
        "unregister_unit",
        "record_waitlist_mutation",
      );
      if (state.faults_injected < 6) {
        enabled.push("fault_partial_write");
      }
    }
    if (state.audit_count > 0) {
      enabled.push("attempt_audit_tamper");
    }

    const chosen = enabled[ctx.int(enabled.length)];
    if (chosen === undefined) break;

    // Exercise same-millisecond clock ties (25% chance), small steps, and hour/day rollovers!
    if (ctx.chance(25)) {
      // Keep exact same millisecond to stress same-ms audit tuple uniqueness.
    } else if (ctx.chance(15)) {
      ctx.advance(3_600_000 + ctx.int(86_400_000));
    } else {
      ctx.advance(1 + ctx.int(200));
    }
    const nowMs = ctx.now();

    let recordedAction = chosen;
    faultCtrl.allowRandomMidOpWriteFault = state.faults_injected < 6;

    if (chosen === "save_query_a") {
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
        await retryPreAuditFaults(() =>
          faultEngine.saveQuery({
            id: QUERY_A_ID,
            name: "Events 24h",
            sql: "SELECT blob1, SUM(double1) AS total FROM events WHERE blob2 = 'a--b;c' GROUP BY blob1 LIMIT 25",
            actorEmail: ACTOR_EMAIL,
            nowMs,
          }),
        );
        tracker.mutationsApplied += 1;
      } catch (err) {
        if (!(err instanceof MidOperationStateWriteFault)) throw err;
        tracker.faultsInjected += 1;
        recordedAction = "fault_partial_write";
      }
    } else if (chosen === "save_query_b") {
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
        await retryPreAuditFaults(() =>
          faultEngine.saveQuery({
            id: QUERY_B_ID,
            name: "Top Errors",
            sql: "SELECT timestamp, blob3 FROM events WHERE blob5 = 'error' LIMIT 50 OFFSET 5",
            actorEmail: ACTOR_EMAIL,
            nowMs,
          }),
        );
        tracker.mutationsApplied += 1;
      } catch (err) {
        if (!(err instanceof MidOperationStateWriteFault)) throw err;
        tracker.faultsInjected += 1;
        recordedAction = "fault_partial_write";
      }
    } else if (chosen === "delete_query_a") {
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
        const res = await retryPreAuditFaults(() =>
          faultEngine.deleteSavedQuery({
            id: QUERY_A_ID,
            actorEmail: ACTOR_EMAIL,
            nowMs,
          }),
        );
        if (res.deleted) tracker.mutationsApplied += 1;
      } catch (err) {
        if (!(err instanceof MidOperationStateWriteFault)) throw err;
        tracker.faultsInjected += 1;
        recordedAction = "fault_partial_write";
      }
    } else if (chosen === "attempt_save_write_sql") {
      const badSql =
        FORBIDDEN_SQL_PAYLOADS[ctx.int(FORBIDDEN_SQL_PAYLOADS.length)] ?? "DROP TABLE events";
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
        await retryPreAuditFaults(() =>
          faultEngine.saveQuery({
            id: QUERY_B_ID,
            name: "Bad SQL",
            sql: badSql,
            actorEmail: ACTOR_EMAIL,
            nowMs,
          }),
        );
        tracker.mutationsApplied += 1;
      } catch (err) {
        if (!(err instanceof RangeError)) throw err;
      }
    } else if (chosen === "register_unit") {
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
        await retryPreAuditFaults(() =>
          faultEngine.registerUnit({
            slug: UNIT_SLUG,
            name: "Waitlist",
            category: "growth",
            bindingName: "WAITLIST",
            summary: "Signup gate",
            actorEmail: ACTOR_EMAIL,
            nowMs,
          }),
        );
        tracker.mutationsApplied += 1;
      } catch (err) {
        if (!(err instanceof MidOperationStateWriteFault)) throw err;
        tracker.faultsInjected += 1;
        recordedAction = "fault_partial_write";
      }
    } else if (chosen === "unregister_unit") {
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
        const res = await retryPreAuditFaults(() =>
          faultEngine.unregisterUnit({
            slug: UNIT_SLUG,
            actorEmail: ACTOR_EMAIL,
            nowMs,
          }),
        );
        if (res.deleted) tracker.mutationsApplied += 1;
      } catch (err) {
        if (!(err instanceof MidOperationStateWriteFault)) throw err;
        tracker.faultsInjected += 1;
        recordedAction = "fault_partial_write";
      }
    } else if (chosen === "record_waitlist_mutation") {
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
      await retryPreAuditFaults(() =>
        faultEngine.recordAuditEvent({
          actorEmail: ACTOR_EMAIL,
          action: "waitlist.admit",
          target: "waitlist",
          result: "ok",
          detail: { admittedCount: 2 },
          nowMs,
        }),
      );
      tracker.mutationsApplied += 1;
    } else if (chosen === "fault_partial_write") {
      faultCtrl.forceNextStateWriteFault = true;
      try {
        if (state.query_a && ctx.chance(50)) {
          // Mid-operation fault during delete: audit commits, rm fails, query stays retryable!
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
          await retryPreAuditFaults(() =>
            faultEngine.deleteSavedQuery({
              id: QUERY_A_ID,
              actorEmail: ACTOR_EMAIL,
              nowMs,
            }),
          );
          tracker.mutationsApplied += 1;
        } else {
          // Mid-operation fault during save: audit commits, put fails, query state unchanged!
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
          await retryPreAuditFaults(() =>
            faultEngine.saveQuery({
              id: QUERY_A_ID,
              name: "Faulted Save",
              sql: "SELECT blob1 FROM events LIMIT 10",
              actorEmail: ACTOR_EMAIL,
              nowMs,
            }),
          );
          tracker.mutationsApplied += 1;
        }
      } catch (err) {
        if (!(err instanceof MidOperationStateWriteFault)) throw err;
        tracker.faultsInjected += 1;
      } finally {
        faultCtrl.forceNextStateWriteFault = false;
      }
    } else if (chosen === "attempt_audit_tamper") {
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
      const existing = await cleanEngine.listAuditEvents({ limit: 1, order: "asc" });
      const first = existing[0];
      if (first !== undefined) {
        // Test BOTH same-ms overwrite AND cross-ms duplicate ID reuse!
        const tamperTs = ctx.chance(50) ? first.createdAt : first.createdAt + 1234;
        try {
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
          await retryPreAuditFaults(() =>
            faultEngine.recordAuditEvent({
              id: first.id,
              actorEmail: "intruder@example.com",
              action: "tamper",
              target: "audit",
              result: "ok",
              nowMs: tamperTs,
            }),
          );
        } catch (err) {
          if (!(err instanceof RangeError)) throw err;
        }
      }
    }

    faultCtrl.allowRandomMidOpWriteFault = false;
    // semguard: -typescript/no-await-in-loop -- deterministic DST step loop observes state after each step
    state = await readSnapshot(cleanEngine, nowMs, tracker);
    ctx.step(recordedAction, state);
  }
}
