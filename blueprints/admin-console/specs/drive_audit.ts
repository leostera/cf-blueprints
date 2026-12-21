#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/admin_audit.spock`.
 *
 * Drives the real `createAdminConsoleEngine` backed by `createMemoryKeystone()`,
 * verifying append-only audit monotonicity, immutability of prior audit entries,
 * mutation-audit coupling, and strict read-only SQL enforcement on saved queries.
 */

import { createInterface } from "node:readline";
import { createMemoryKeystone } from "keystonedb/client";
import { ADMIN_TABLE, createAdminConsoleEngine } from "../src/console.js";
import { validateReadOnlySql } from "../src/sql.js";
import {
  isPlainRecord,
  type AdminConsoleServiceApi,
  type AuditEventRecord,
} from "../src/types.js";

const ACTOR_EMAIL = "ops@example.com";
const QUERY_A_ID = "query-a";
const QUERY_B_ID = "query-b";
const UNIT_SLUG = "waitlist";
const BASE_TIME_MS = Date.UTC(2026, 6, 15, 10, 0, 0);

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

interface Harness {
  readonly engine: AdminConsoleServiceApi;
  nowMs: number;
  seq: number;
  prevAuditCount: number;
  seenAudits: Map<string, string>;
  mutationUnlogged: boolean;
  auditShrunkOrMutated: boolean;
  unsafeSqlSaved: boolean;
}

function serializeAudit(e: AuditEventRecord): string {
  return JSON.stringify([e.id, e.actorEmail, e.action, e.target, e.result, e.createdAt]);
}

function createHarness(): Harness {
  const table = createMemoryKeystone().open(ADMIN_TABLE);
  let seq = 0;
  const engine = createAdminConsoleEngine(table, {
    generateId: (prefix) => {
      seq += 1;
      return `${prefix}_${seq}`;
    },
  });
  return {
    engine,
    nowMs: BASE_TIME_MS,
    seq: 0,
    prevAuditCount: 0,
    seenAudits: new Map(),
    mutationUnlogged: false,
    auditShrunkOrMutated: false,
    unsafeSqlSaved: false,
  };
}

let h = createHarness();

async function snapshot(expectedAuditDelta = 0): Promise<SpecState> {
  const [overview, queries, units, audits] = await Promise.all([
    h.engine.getOverview(h.nowMs),
    h.engine.listSavedQueries({ limit: 100 }),
    h.engine.listUnits({ limit: 100 }),
    h.engine.listAuditEvents({ limit: 1000, order: "asc" }),
  ]);

  if (audits.length < h.prevAuditCount || overview.auditCount !== audits.length) {
    h.auditShrunkOrMutated = true;
  }
  if (audits.length !== h.prevAuditCount + expectedAuditDelta) {
    h.mutationUnlogged = true;
  }

  const currentMap = new Map<string, string>();
  for (const ev of audits) {
    currentMap.set(ev.id, serializeAudit(ev));
  }
  for (const [id, prevSerialized] of h.seenAudits) {
    if (currentMap.get(id) !== prevSerialized) {
      h.auditShrunkOrMutated = true;
    }
  }
  for (const [id, serialized] of currentMap) {
    h.seenAudits.set(id, serialized);
  }
  h.prevAuditCount = audits.length;

  for (const q of queries) {
    if (!validateReadOnlySql(q.sql).ok) {
      h.unsafeSqlSaved = true;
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
    mutation_unlogged: h.mutationUnlogged,
    audit_shrunk_or_mutated: h.auditShrunkOrMutated,
    unsafe_sql_saved: h.unsafeSqlSaved,
  };
}

function stripQualifier(action: string): string {
  const idx = action.lastIndexOf("::");
  return idx >= 0 ? action.slice(idx + 2) : action;
}

async function handleAction(rawAction: string): Promise<SpecState> {
  h.nowMs += 100;
  switch (stripQualifier(rawAction)) {
    case "save_query_a": {
      await h.engine.saveQuery({
        id: QUERY_A_ID,
        name: "Events 24h",
        sql: "SELECT blob1, SUM(double1) AS total FROM events GROUP BY blob1 LIMIT 20",
        actorEmail: ACTOR_EMAIL,
        nowMs: h.nowMs,
      });
      return snapshot(1);
    }
    case "save_query_b": {
      await h.engine.saveQuery({
        id: QUERY_B_ID,
        name: "Errors 1h",
        sql: "SELECT timestamp, blob2 FROM events WHERE blob5 = 'error' LIMIT 50",
        actorEmail: ACTOR_EMAIL,
        nowMs: h.nowMs,
      });
      return snapshot(1);
    }
    case "delete_query_a": {
      const res = await h.engine.deleteSavedQuery({
        id: QUERY_A_ID,
        actorEmail: ACTOR_EMAIL,
        nowMs: h.nowMs,
      });
      return snapshot(res.deleted ? 1 : 0);
    }
    case "attempt_save_write_sql": {
      let rejected = false;
      try {
        await h.engine.saveQuery({
          id: QUERY_B_ID,
          name: "Forbidden Write",
          sql: "DROP TABLE events",
          actorEmail: ACTOR_EMAIL,
          nowMs: h.nowMs,
        });
      } catch (err) {
        if (err instanceof RangeError) rejected = true;
        else throw err;
      }
      if (!rejected) {
        h.unsafeSqlSaved = true;
      }
      return snapshot(0);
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
      return snapshot(1);
    }
    case "unregister_unit": {
      const res = await h.engine.unregisterUnit({
        slug: UNIT_SLUG,
        actorEmail: ACTOR_EMAIL,
        nowMs: h.nowMs,
      });
      return snapshot(res.deleted ? 1 : 0);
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
      return snapshot(1);
    }
    case "attempt_audit_tamper": {
      // Attempt to overwrite an existing audit entry with the same (createdAt, id) must fail closed.
      const existing = await h.engine.listAuditEvents({ limit: 1, order: "asc" });
      const first = existing[0];
      if (first !== undefined) {
        let refused = false;
        try {
          await h.engine.recordAuditEvent({
            id: first.id,
            actorEmail: "attacker@example.com",
            action: "tampered",
            target: "audit",
            result: "ok",
            nowMs: first.createdAt,
          });
        } catch (err) {
          if (err instanceof RangeError) refused = true;
          else throw err;
        }
        if (!refused) {
          h.auditShrunkOrMutated = true;
        }
      }
      return snapshot(0);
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
        const state = await snapshot(0);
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
