#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/waitlist_admission.spock`.
 *
 * Drives the real `createWaitlistEngine` TypeScript implementation backed by an
 * in-memory KeystoneDB table (`createMemoryKeystone`) over line-delimited JSON stdio,
 * auditing raw primary records and every secondary index table on every step.
 */

import { createInterface } from "node:readline";
import { createMemoryKeystone } from "keystonedb/client";
import {
  hourBucketForMs,
  isPlainRecord,
  type KeystoneTableLike,
  type WaitlistLeadRecord,
  type WaitlistServiceApi,
} from "../src/types.js";
import { createWaitlistEngine, WAITLIST_TABLE } from "../src/waitlist.js";

const EMAIL_A = "alice@example.com";
const EMAIL_B = "bob@example.com";
const EMAIL_C = "carol@example.com";
const BASE_TIME_MS = Date.UTC(2026, 6, 1, 12, 0, 0);
const ONE_HOUR_MS = 3_600_000;
const INITIAL_POLICY = { signupsEnabled: true, totalCap: 2, hourlyCap: 1 } as const;

type SpecLeadStatus = "Absent" | "Waitlisted" | "Admitted";
type SpecAdmitKind = "None" | "Gated" | "Override";

interface SpecState {
  readonly signups_enabled: boolean;
  readonly total_cap: number;
  readonly hourly_cap: number;
  readonly admitted_total: number;
  readonly waitlisted_total: number;
  readonly admitted_hour: number;
  readonly lead_a: SpecLeadStatus;
  readonly lead_b: SpecLeadStatus;
  readonly lead_c: SpecLeadStatus;
  readonly in_hour_a: boolean;
  readonly in_hour_b: boolean;
  readonly in_hour_c: boolean;
  readonly ever_admitted_a: boolean;
  readonly ever_admitted_b: boolean;
  readonly ever_admitted_c: boolean;
  readonly email_count_a: number;
  readonly email_count_b: number;
  readonly email_count_c: number;
  readonly promoted_via_fifo_b: boolean;
  readonly promoted_via_fifo_c: boolean;
  readonly last_admit_kind: SpecAdmitKind;
}

interface Harness {
  table: KeystoneTableLike;
  engine: WaitlistServiceApi;
  nowMs: number;
  everAdmittedA: boolean;
  everAdmittedB: boolean;
  everAdmittedC: boolean;
  emailCountA: number;
  emailCountB: number;
  emailCountC: number;
  promotedViaFifoB: boolean;
  promotedViaFifoC: boolean;
  lastAdmitKind: SpecAdmitKind;
}

function createHarness(): Harness {
  const table = createMemoryKeystone().open(WAITLIST_TABLE);
  const engine = createWaitlistEngine(table, { envDefaults: INITIAL_POLICY });
  return {
    table,
    engine,
    nowMs: BASE_TIME_MS,
    everAdmittedA: false,
    everAdmittedB: false,
    everAdmittedC: false,
    emailCountA: 0,
    emailCountB: 0,
    emailCountC: 0,
    promotedViaFifoB: false,
    promotedViaFifoC: false,
    lastAdmitKind: "None",
  };
}

let h = createHarness();

function toSpecStatus(status: "admitted" | "waitlisted" | undefined): SpecLeadStatus {
  if (status === "admitted") return "Admitted";
  if (status === "waitlisted") return "Waitlisted";
  return "Absent";
}

function assertStrictFifoOrder(leads: readonly WaitlistLeadRecord[]): void {
  for (let i = 1; i < leads.length; i += 1) {
    const prev = leads[i - 1];
    const curr = leads[i];
    if (prev === undefined || curr === undefined) continue;
    const valid =
      prev.createdAt < curr.createdAt ||
      (prev.createdAt === curr.createdAt && prev.email < curr.email);
    if (!valid) {
      throw new Error(
        `Waitlisted FIFO ordering violated: (${prev.createdAt}, ${prev.email}) before (${curr.createdAt}, ${curr.email})`,
      );
    }
  }
}

async function assertRawIndexIntegrity(
  table: KeystoneTableLike,
  nowMs: number,
  admittedLeads: readonly WaitlistLeadRecord[],
  waitlistedLeads: readonly WaitlistLeadRecord[],
): Promise<void> {
  const bucket = hourBucketForMs(nowMs);
  const [rawLeads, rawAdmittedIdx, rawWaitlistedIdx, rawCreatedIdx, rawHourIdx] =
    await Promise.all([
      table.scan(["lead"], { limit: 100 }),
      table.scan(["by_status", "admitted"], { limit: 100 }),
      table.scan(["by_status", "waitlisted"], { limit: 100 }),
      table.scan(["by_created"], { limit: 100 }),
      table.scan(["hour", bucket], { limit: 100 }),
    ]);

  if (rawAdmittedIdx.entries.length !== admittedLeads.length) {
    throw new Error(
      `by_status/admitted orphan mismatch: raw=${rawAdmittedIdx.entries.length} list=${admittedLeads.length}`,
    );
  }
  if (rawWaitlistedIdx.entries.length !== waitlistedLeads.length) {
    throw new Error(
      `by_status/waitlisted orphan mismatch: raw=${rawWaitlistedIdx.entries.length} list=${waitlistedLeads.length}`,
    );
  }
  if (rawCreatedIdx.entries.length !== rawLeads.entries.length) {
    throw new Error(
      `by_created orphan mismatch: rawCreated=${rawCreatedIdx.entries.length} rawLeads=${rawLeads.entries.length}`,
    );
  }
  if (rawLeads.entries.length !== admittedLeads.length + waitlistedLeads.length) {
    throw new Error(
      `primary/status partition mismatch: leads=${rawLeads.entries.length} admitted=${admittedLeads.length} waitlisted=${waitlistedLeads.length}`,
    );
  }

  const expectedHourEmails = new Set(
    admittedLeads
      .filter((l) => l.admittedAt !== null && hourBucketForMs(l.admittedAt) === bucket)
      .map((l) => l.email),
  );
  if (rawHourIdx.entries.length !== expectedHourEmails.size) {
    throw new Error(
      `hour bucket mismatch for ${bucket}: raw=${rawHourIdx.entries.length} expected=${expectedHourEmails.size}`,
    );
  }

  assertStrictFifoOrder(waitlistedLeads);
}

async function snapshot(): Promise<SpecState> {
  const [stats, allLeads, admittedLeads, waitlistedLeads] = await Promise.all([
    h.engine.getStats(h.nowMs),
    h.engine.listLeads({ limit: 100 }),
    h.engine.listLeads({ status: "admitted", limit: 100 }),
    h.engine.listLeads({ status: "waitlisted", limit: 100 }),
  ]);

  await assertRawIndexIntegrity(h.table, h.nowMs, admittedLeads, waitlistedLeads);

  const byEmail = new Map(allLeads.map((lead) => [lead.email, lead]));
  const leadA = byEmail.get(EMAIL_A);
  const leadB = byEmail.get(EMAIL_B);
  const leadC = byEmail.get(EMAIL_C);

  const currentHourBucket = hourBucketForMs(h.nowMs);
  const inHour = (lead: WaitlistLeadRecord | undefined): boolean =>
    lead !== undefined &&
    lead.status === "admitted" &&
    lead.admittedAt !== null &&
    hourBucketForMs(lead.admittedAt) === currentHourBucket;

  return {
    signups_enabled: stats.policy.signupsEnabled,
    total_cap: stats.policy.totalCap,
    hourly_cap: stats.policy.hourlyCap,
    admitted_total: stats.totalAdmitted,
    waitlisted_total: stats.totalWaitlisted,
    admitted_hour: stats.currentHourAdmitted,
    lead_a: toSpecStatus(leadA?.status),
    lead_b: toSpecStatus(leadB?.status),
    lead_c: toSpecStatus(leadC?.status),
    in_hour_a: inHour(leadA),
    in_hour_b: inHour(leadB),
    in_hour_c: inHour(leadC),
    ever_admitted_a: h.everAdmittedA,
    ever_admitted_b: h.everAdmittedB,
    ever_admitted_c: h.everAdmittedC,
    email_count_a: h.emailCountA,
    email_count_b: h.emailCountB,
    email_count_c: h.emailCountC,
    promoted_via_fifo_b: h.promotedViaFifoB,
    promoted_via_fifo_c: h.promotedViaFifoC,
    last_admit_kind: h.lastAdmitKind,
  };
}

async function runSignup(email: string): Promise<SpecState> {
  h.nowMs += 10;
  const res = await h.engine.evaluateSignup({ email, source: "drive", nowMs: h.nowMs });

  if (res.admitted) {
    if (email === EMAIL_A) h.everAdmittedA = true;
    else if (email === EMAIL_B) h.everAdmittedB = true;
    else if (email === EMAIL_C) h.everAdmittedC = true;
    h.lastAdmitKind = res.alreadyAdmitted ? "None" : "Gated";
  } else {
    if (res.sendWaitlistEmail) {
      if (email === EMAIL_A) h.emailCountA += 1;
      else if (email === EMAIL_B) h.emailCountB += 1;
      else if (email === EMAIL_C) h.emailCountC += 1;
    }
    h.lastAdmitKind = "None";
  }

  return snapshot();
}

async function runPromote(respectCaps: boolean): Promise<SpecState> {
  h.nowMs += 10;
  const res = await h.engine.promoteNext({ count: 1, respectCaps, nowMs: h.nowMs });
  const promoted = res.promoted[0];
  if (promoted !== undefined) {
    if (promoted.email === EMAIL_A) h.everAdmittedA = true;
    else if (promoted.email === EMAIL_B) {
      h.everAdmittedB = true;
      h.promotedViaFifoB = true;
    } else if (promoted.email === EMAIL_C) {
      h.everAdmittedC = true;
      h.promotedViaFifoC = true;
    }
    h.lastAdmitKind = respectCaps ? "Gated" : "Override";
  } else {
    h.lastAdmitKind = "None";
  }
  return snapshot();
}

function stripQualifier(action: string): string {
  const idx = action.lastIndexOf("::");
  return idx >= 0 ? action.slice(idx + 2) : action;
}

async function handleAction(rawAction: string): Promise<SpecState> {
  switch (stripQualifier(rawAction)) {
    case "toggle_signups": {
      const current = await h.engine.getPolicy();
      await h.engine.setPolicy({ signupsEnabled: !current.signupsEnabled });
      h.lastAdmitKind = "None";
      return snapshot();
    }
    case "lower_caps": {
      await h.engine.setPolicy({ totalCap: 1, hourlyCap: 0 });
      h.lastAdmitKind = "None";
      return snapshot();
    }
    case "restore_caps": {
      await h.engine.setPolicy({
        totalCap: INITIAL_POLICY.totalCap,
        hourlyCap: INITIAL_POLICY.hourlyCap,
      });
      h.lastAdmitKind = "None";
      return snapshot();
    }
    case "next_hour": {
      h.nowMs = Math.floor(h.nowMs / ONE_HOUR_MS + 1) * ONE_HOUR_MS + 100;
      h.lastAdmitKind = "None";
      return snapshot();
    }
    case "signup_a":
      return runSignup(EMAIL_A);
    case "signup_b":
      return runSignup(EMAIL_B);
    case "signup_c":
      return runSignup(EMAIL_C);
    case "promote_one":
      return runPromote(false);
    case "promote_capped":
      return runPromote(true);
    case "admit_c": {
      h.nowMs += 10;
      await h.engine.admitEmails([EMAIL_C], h.nowMs);
      h.everAdmittedC = true;
      h.lastAdmitKind = "Override";
      return snapshot();
    }
    case "delete_c": {
      await h.engine.deleteLead(EMAIL_C);
      h.everAdmittedC = false;
      h.emailCountC = 0;
      h.promotedViaFifoC = false;
      h.lastAdmitKind = "None";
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
