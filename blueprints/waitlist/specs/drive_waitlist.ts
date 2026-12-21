#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/waitlist_admission.spock`.
 *
 * Drives the real `createWaitlistEngine` TypeScript implementation backed by an
 * in-memory KeystoneDB table (`createMemoryKeystone`) over line-delimited JSON stdio.
 */

import { createInterface } from "node:readline";
import { createMemoryKeystone } from "keystonedb/client";
import { hourBucketForMs, isPlainRecord, type WaitlistServiceApi } from "../src/types.js";
import { createWaitlistEngine, WAITLIST_TABLE } from "../src/waitlist.js";

const EMAIL_A = "alice@example.com";
const EMAIL_B = "bob@example.com";
const EMAIL_C = "carol@example.com";
const BASE_TIME_MS = Date.UTC(2026, 6, 1, 12, 0, 0);
const ONE_HOUR_MS = 3_600_000;
const INITIAL_POLICY = { signupsEnabled: true, totalCap: 2, hourlyCap: 1 } as const;

type SpecLeadStatus = "Absent" | "Waitlisted" | "Admitted";

interface SpecState {
  readonly signups_enabled: boolean;
  readonly admitted_total: number;
  readonly waitlisted_total: number;
  readonly admitted_hour: number;
  readonly lead_a: SpecLeadStatus;
  readonly lead_b: SpecLeadStatus;
  readonly lead_c: SpecLeadStatus;
  readonly c_admitted_this_hour: boolean;
  readonly email_sent_a: boolean;
  readonly email_sent_b: boolean;
  readonly downgraded_admitted: boolean;
  readonly cap_violated: boolean;
  readonly fifo_violated: boolean;
  readonly duplicate_email_sent: boolean;
  readonly index_consistent: boolean;
}

interface Harness {
  engine: WaitlistServiceApi;
  nowMs: number;
  emailSentCountA: number;
  emailSentCountB: number;
  downgradedAdmitted: boolean;
  capViolated: boolean;
  fifoViolated: boolean;
  duplicateEmailSent: boolean;
}

function createHarness(): Harness {
  const table = createMemoryKeystone().open(WAITLIST_TABLE);
  const engine = createWaitlistEngine(table, { envDefaults: INITIAL_POLICY });
  return {
    engine,
    nowMs: BASE_TIME_MS,
    emailSentCountA: 0,
    emailSentCountB: 0,
    downgradedAdmitted: false,
    capViolated: false,
    fifoViolated: false,
    duplicateEmailSent: false,
  };
}

let h = createHarness();

function toSpecStatus(status: "admitted" | "waitlisted" | undefined): SpecLeadStatus {
  if (status === "admitted") return "Admitted";
  if (status === "waitlisted") return "Waitlisted";
  return "Absent";
}

async function snapshot(): Promise<SpecState> {
  const [stats, allLeads, admittedLeads, waitlistedLeads] = await Promise.all([
    h.engine.getStats(h.nowMs),
    h.engine.listLeads({ limit: 100 }),
    h.engine.listLeads({ status: "admitted", limit: 100 }),
    h.engine.listLeads({ status: "waitlisted", limit: 100 }),
  ]);

  const byEmail = new Map(allLeads.map((lead) => [lead.email, lead]));
  const leadA = byEmail.get(EMAIL_A);
  const leadB = byEmail.get(EMAIL_B);
  const leadC = byEmail.get(EMAIL_C);

  // Verify live secondary index consistency against primary records.
  const admittedEmails = new Set(admittedLeads.map((l) => l.email));
  const waitlistedEmails = new Set(waitlistedLeads.map((l) => l.email));
  let disjoint = true;
  for (const email of admittedEmails) {
    if (waitlistedEmails.has(email)) disjoint = false;
  }
  const waitlistedSortedAsc = waitlistedLeads.every(
    (lead, idx) => idx === 0 || (waitlistedLeads[idx - 1]?.createdAt ?? 0) <= lead.createdAt,
  );
  const indexConsistent =
    disjoint &&
    waitlistedSortedAsc &&
    stats.totalAdmitted === admittedLeads.length &&
    stats.totalWaitlisted === waitlistedLeads.length &&
    allLeads.length === stats.totalAdmitted + stats.totalWaitlisted;

  const currentHourBucket = hourBucketForMs(h.nowMs);
  const cAdmittedThisHour =
    leadC !== undefined &&
    leadC.status === "admitted" &&
    leadC.admittedAt !== null &&
    hourBucketForMs(leadC.admittedAt) === currentHourBucket;

  return {
    signups_enabled: stats.policy.signupsEnabled,
    admitted_total: stats.totalAdmitted,
    waitlisted_total: stats.totalWaitlisted,
    admitted_hour: stats.currentHourAdmitted,
    lead_a: toSpecStatus(leadA?.status),
    lead_b: toSpecStatus(leadB?.status),
    lead_c: toSpecStatus(leadC?.status),
    c_admitted_this_hour: cAdmittedThisHour,
    email_sent_a: h.emailSentCountA > 0,
    email_sent_b: h.emailSentCountB > 0,
    downgraded_admitted: h.downgradedAdmitted,
    cap_violated: h.capViolated,
    fifo_violated: h.fifoViolated,
    duplicate_email_sent: h.duplicateEmailSent,
    index_consistent: indexConsistent,
  };
}

async function runSignup(email: string): Promise<SpecState> {
  h.nowMs += 10;
  const before = await snapshot();
  const prevStatus =
    email === EMAIL_A ? before.lead_a : email === EMAIL_B ? before.lead_b : before.lead_c;
  const canAdmitBefore =
    before.signups_enabled &&
    before.admitted_total < INITIAL_POLICY.totalCap &&
    before.admitted_hour < INITIAL_POLICY.hourlyCap;

  const res = await h.engine.evaluateSignup({ email, source: "dst", nowMs: h.nowMs });

  if (prevStatus === "Admitted" && !res.admitted) {
    h.downgradedAdmitted = true;
  }
  if (prevStatus !== "Admitted" && res.admitted && !canAdmitBefore) {
    h.capViolated = true;
  }
  if (res.waitlisted && res.sendWaitlistEmail) {
    if (email === EMAIL_A) {
      h.emailSentCountA += 1;
      if (h.emailSentCountA > 1) h.duplicateEmailSent = true;
    } else if (email === EMAIL_B) {
      h.emailSentCountB += 1;
      if (h.emailSentCountB > 1) h.duplicateEmailSent = true;
    }
  }

  return snapshot();
}

async function runPromoteOne(): Promise<SpecState> {
  h.nowMs += 10;
  const beforeWaitlisted = await h.engine.listLeads({ status: "waitlisted", limit: 100 });
  const expectedOldest = beforeWaitlisted[0]?.email;

  const res = await h.engine.promoteNext({ count: 1, nowMs: h.nowMs });
  const promotedEmail = res.promoted[0]?.email;
  if (expectedOldest !== undefined && promotedEmail !== expectedOldest) {
    h.fifoViolated = true;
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
      return snapshot();
    }
    case "next_hour": {
      // Advance strictly to the start of the next UTC hour bucket.
      h.nowMs = Math.floor(h.nowMs / ONE_HOUR_MS + 1) * ONE_HOUR_MS + 100;
      return snapshot();
    }
    case "signup_a":
      return runSignup(EMAIL_A);
    case "signup_b":
      return runSignup(EMAIL_B);
    case "signup_c":
      return runSignup(EMAIL_C);
    case "promote_one":
      return runPromoteOne();
    case "admit_c": {
      h.nowMs += 10;
      await h.engine.admitEmails([EMAIL_C], h.nowMs);
      return snapshot();
    }
    case "delete_c": {
      await h.engine.deleteLead(EMAIL_C);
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
