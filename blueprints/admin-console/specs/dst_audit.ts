/**
 * Spock `mode = dst` deterministic simulation harness for `specs/admin_audit.spock`.
 *
 * Runs inside Spock's deterministic Bun runner with virtual clock advancement (`ctx.advance`),
 * seeded PRNG (`ctx.int`, `ctx.chance`), and transient KeystoneDB storage fault injection
 * verifying retry safety and strict append-only audit log monotonicity & immutability.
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
  "ATTACH DATABASE ':memory:' AS x",
  "PRAGMA user_version = 99",
  "SELECT 1; DELETE FROM events",
] as const;

interface SpecState {
  readonly query_a: boolean;
  readonly query_b: boolean;
  readonly unit_waitlist: boolean;
  readonly saved_count: number;
  readonly audit_count: number;
  readonly mutation_unlogged: boolean;
  readonly audit_shrunk_or_mutated: boolean;
  readonly unsafe_sql_saved: boolean;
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

function withTransientReadFaults(
  inner: KeystoneTableLike,
  ctx: DstContext,
): KeystoneTableLike {
  const maybeFail = (): void => {
    if (ctx.chance(18)) {
      throw new TransientStorageError("simulated transient DO RPC read error");
    }
  };
  const statsFn = inner.stats;
  return {
    async get(key: TupleKey) {
      maybeFail();
      return inner.get(key);
    },
    async put(key: TupleKey, value: JsonValue) {
      return inner.put(key, value);
    },
    async rm(key: TupleKey) {
      return inner.rm(key);
    },
    async count(prefix: TupleKey) {
      maybeFail();
      return inner.count(prefix);
    },
    async scan(
      prefix: TupleKey,
      options?: { readonly limit?: number; readonly direction?: "asc" | "desc" },
    ) {
      maybeFail();
      return inner.scan(prefix, options);
    },
    ...(statsFn !== undefined ? { stats: () => statsFn.call(inner) } : {}),
  };
}

async function retryTransient<T>(fn: () => Promise<T>): Promise<T> {
  for (let attempt = 0; attempt < 25; attempt += 1) {
    try {
      // semguard: -typescript/no-await-in-loop -- sequential retry loop for injected transient storage faults
      return await fn();
    } catch (error) {
      if (!(error instanceof TransientStorageError)) throw error;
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
    prevAuditCount: number;
    seenAudits: Map<string, string>;
    mutationUnlogged: boolean;
    auditShrunkOrMutated: boolean;
    unsafeSqlSaved: boolean;
  },
  expectedAuditDelta: number,
): Promise<SpecState> {
  const [overview, queries, units, audits] = await Promise.all([
    engine.getOverview(nowMs),
    engine.listSavedQueries({ limit: 100 }),
    engine.listUnits({ limit: 100 }),
    engine.listAuditEvents({ limit: 1000, order: "asc" }),
  ]);

  if (audits.length < tracker.prevAuditCount || overview.auditCount !== audits.length) {
    tracker.auditShrunkOrMutated = true;
  }
  if (audits.length !== tracker.prevAuditCount + expectedAuditDelta) {
    tracker.mutationUnlogged = true;
  }

  const currentMap = new Map<string, string>();
  for (const ev of audits) {
    currentMap.set(ev.id, serializeAudit(ev));
  }
  for (const [id, prevSerialized] of tracker.seenAudits) {
    if (currentMap.get(id) !== prevSerialized) {
      tracker.auditShrunkOrMutated = true;
    }
  }
  for (const [id, serialized] of currentMap) {
    tracker.seenAudits.set(id, serialized);
  }
  tracker.prevAuditCount = audits.length;

  for (const q of queries) {
    if (!validateReadOnlySql(q.sql).ok) {
      tracker.unsafeSqlSaved = true;
    }
  }

  const queryIds = new Set(queries.map((q) => q.id));
  const unitSlugs = new Set(units.map((u) => u.slug));

  return {
    query_a: queryIds.has(QUERY_A_ID),
    query_b: queryIds.has(QUERY_B_ID),
    unit_waitlist: unitSlugs.has(UNIT_SLUG),
    saved_count: queries.length,
    audit_count: audits.length,
    mutation_unlogged: tracker.mutationUnlogged,
    audit_shrunk_or_mutated: tracker.auditShrunkOrMutated,
    unsafe_sql_saved: tracker.unsafeSqlSaved,
  };
}

export async function run(ctx: DstContext): Promise<void> {
  const rawTable = createMemoryKeystone({ now: () => ctx.now() }).open(ADMIN_TABLE);
  let seq = 0;
  const nextId = (prefix: string): string => {
    seq += 1;
    return `${prefix}_${ctx.seed}_${seq}`;
  };

  const cleanEngine = createAdminConsoleEngine(rawTable, { generateId: nextId });
  const faultEngine = createAdminConsoleEngine(withTransientReadFaults(rawTable, ctx), {
    generateId: nextId,
  });

  const tracker = {
    prevAuditCount: 0,
    seenAudits: new Map<string, string>(),
    mutationUnlogged: false,
    auditShrunkOrMutated: false,
    unsafeSqlSaved: false,
  };

  let state = await readSnapshot(cleanEngine, ctx.now(), tracker, 0);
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
    }
    if (state.audit_count > 0) {
      enabled.push("attempt_audit_tamper");
    }

    const chosen = enabled[ctx.int(enabled.length)];
    if (chosen === undefined) break;

    ctx.advance(10 + ctx.int(200));
    const nowMs = ctx.now();
    let expectedDelta = 0;

    if (chosen === "save_query_a") {
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
      await retryTransient(() =>
        faultEngine.saveQuery({
          id: QUERY_A_ID,
          name: "Events 24h",
          sql: "SELECT blob1, SUM(double1) AS total FROM events GROUP BY blob1 LIMIT 25",
          actorEmail: ACTOR_EMAIL,
          nowMs,
        }),
      );
      expectedDelta = 1;
    } else if (chosen === "save_query_b") {
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
      await retryTransient(() =>
        faultEngine.saveQuery({
          id: QUERY_B_ID,
          name: "Top Errors",
          sql: "SELECT timestamp, blob3 FROM events WHERE blob5 = 'error' LIMIT 50",
          actorEmail: ACTOR_EMAIL,
          nowMs,
        }),
      );
      expectedDelta = 1;
    } else if (chosen === "delete_query_a") {
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
      const res = await retryTransient(() =>
        faultEngine.deleteSavedQuery({
          id: QUERY_A_ID,
          actorEmail: ACTOR_EMAIL,
          nowMs,
        }),
      );
      expectedDelta = res.deleted ? 1 : 0;
    } else if (chosen === "attempt_save_write_sql") {
      const badSql = FORBIDDEN_SQL_PAYLOADS[ctx.int(FORBIDDEN_SQL_PAYLOADS.length)] ?? "DROP TABLE events";
      let rejected = false;
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
        await retryTransient(() =>
          faultEngine.saveQuery({
            id: QUERY_B_ID,
            name: "Bad SQL",
            sql: badSql,
            actorEmail: ACTOR_EMAIL,
            nowMs,
          }),
        );
      } catch (err) {
        if (err instanceof RangeError) rejected = true;
        else throw err;
      }
      if (!rejected) {
        tracker.unsafeSqlSaved = true;
      }
      expectedDelta = 0;
    } else if (chosen === "register_unit") {
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
      await retryTransient(() =>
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
      expectedDelta = 1;
    } else if (chosen === "unregister_unit") {
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
      const res = await retryTransient(() =>
        faultEngine.unregisterUnit({
          slug: UNIT_SLUG,
          actorEmail: ACTOR_EMAIL,
          nowMs,
        }),
      );
      expectedDelta = res.deleted ? 1 : 0;
    } else if (chosen === "record_waitlist_mutation") {
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
      await retryTransient(() =>
        faultEngine.recordAuditEvent({
          actorEmail: ACTOR_EMAIL,
          action: "waitlist.admit",
          target: "waitlist",
          result: "ok",
          detail: { admittedCount: 2 },
          nowMs,
        }),
      );
      expectedDelta = 1;
    } else if (chosen === "attempt_audit_tamper") {
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
      const existing = await cleanEngine.listAuditEvents({ limit: 1, order: "asc" });
      const first = existing[0];
      if (first !== undefined) {
        let refused = false;
        try {
          // semguard: -typescript/no-await-in-loop -- deterministic DST step loop
          await retryTransient(() =>
            faultEngine.recordAuditEvent({
              id: first.id,
              actorEmail: "intruder@example.com",
              action: "tamper",
              target: "audit",
              result: "ok",
              nowMs: first.createdAt,
            }),
          );
        } catch (err) {
          if (err instanceof RangeError) refused = true;
          else throw err;
        }
        if (!refused) {
          tracker.auditShrunkOrMutated = true;
        }
      }
      expectedDelta = 0;
    }

    // semguard: -typescript/no-await-in-loop -- deterministic DST step loop observes state after each step
    state = await readSnapshot(cleanEngine, nowMs, tracker, expectedDelta);
    ctx.step(chosen, state);
  }
}
