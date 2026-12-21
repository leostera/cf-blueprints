#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/billing_ledger.spock`.
 *
 * Drives the real `createUsageBillingEngine` TypeScript implementation backed by an
 * in-memory KeystoneDB table (`createMemoryKeystone`) over line-delimited JSON stdio.
 */

import { createInterface } from "node:readline";
import { createMemoryKeystone } from "keystonedb/client";
import { BILLING_TABLE, createUsageBillingEngine } from "../src/billing.js";
import { computeStripeWebhookSignature } from "../src/stripe.js";
import {
  isJsonObject,
  isPlainRecord,
  type KeystoneTableLike,
  type UsageBillingServiceApi,
} from "../src/types.js";

const ACCOUNT_ID = "acct_drive_1";
const MONTHLY_CAP = 5;
const GRANT_KEY = "grant-k1";
const WEBHOOK_SECRET = "whsec_drive_test_secret";
const STRIPE_EVENT_ID = "evt_dst_1";
const RES_A = "res-a";
const RES_B = "res-b";
const BASE_TIME_MS = Date.UTC(2026, 5, 1, 12, 0, 0);

type SpecResStatus = "Absent" | "Open" | "Committed" | "Released";

interface SpecState {
  readonly balance: number;
  readonly reserved: number;
  readonly month_spent: number;
  readonly ledger_sum: number;
  readonly res_a: SpecResStatus;
  readonly res_b: SpecResStatus;
  readonly grant_k1_applied: boolean;
  readonly stripe_evt1_applied: boolean;
  readonly double_credited: boolean;
  readonly cap_violated: boolean;
  readonly finality_violated: boolean;
  readonly overdrawn: boolean;
}

interface Harness {
  table: KeystoneTableLike;
  engine: UsageBillingServiceApi;
  nowMs: number;
  monthIndex: number;
  grantK1Applied: boolean;
  stripeEvt1Applied: boolean;
  doubleCredited: boolean;
  capViolated: boolean;
  finalityViolated: boolean;
  overdrawn: boolean;
}

async function createHarness(): Promise<Harness> {
  const table = createMemoryKeystone().open(BILLING_TABLE);
  const engine = createUsageBillingEngine(table);
  await engine.setLimits({
    accountId: ACCOUNT_ID,
    monthlyCapCredits: MONTHLY_CAP,
    nowMs: BASE_TIME_MS,
  });
  return {
    table,
    engine,
    nowMs: BASE_TIME_MS,
    monthIndex: 0,
    grantK1Applied: false,
    stripeEvt1Applied: false,
    doubleCredited: false,
    capViolated: false,
    finalityViolated: false,
    overdrawn: false,
  };
}

let h: Harness = await createHarness();

async function readReservationStatus(
  table: KeystoneTableLike,
  reservationId: string,
): Promise<SpecResStatus> {
  const row = await table.get(["reservation", ACCOUNT_ID, reservationId]);
  if (!row.found || !isJsonObject(row.value)) return "Absent";
  const status = row.value["status"];
  if (status === "open") return "Open";
  if (status === "committed") return "Committed";
  if (status === "released") return "Released";
  return "Absent";
}

async function snapshot(): Promise<SpecState> {
  const [summary, ledger, resA, resB] = await Promise.all([
    h.engine.getSummary({ accountId: ACCOUNT_ID, nowMs: h.nowMs }),
    h.engine.listLedger({ accountId: ACCOUNT_ID, limit: 1000, order: "asc" }),
    readReservationStatus(h.table, RES_A),
    readReservationStatus(h.table, RES_B),
  ]);

  let ledgerSum = 0;
  for (const entry of ledger) {
    ledgerSum += entry.deltaCredits;
  }

  return {
    balance: summary.balanceCredits,
    reserved: summary.reservedCredits,
    month_spent: summary.monthlySpentCredits,
    ledger_sum: ledgerSum,
    res_a: resA,
    res_b: resB,
    grant_k1_applied: h.grantK1Applied,
    stripe_evt1_applied: h.stripeEvt1Applied,
    double_credited: h.doubleCredited,
    cap_violated: h.capViolated,
    finality_violated: h.finalityViolated,
    overdrawn: h.overdrawn,
  };
}

function stripQualifier(action: string): string {
  const idx = action.lastIndexOf("::");
  return idx >= 0 ? action.slice(idx + 2) : action;
}

async function handleAction(rawAction: string): Promise<SpecState> {
  h.nowMs += 100;
  const action = stripQualifier(rawAction);

  switch (action) {
    case "grant_k1": {
      const before = await h.engine.getSummary({ accountId: ACCOUNT_ID, nowMs: h.nowMs });
      const res = await h.engine.grantCredits({
        accountId: ACCOUNT_ID,
        credits: 5,
        reason: "drive-grant",
        idempotencyKey: GRANT_KEY,
        nowMs: h.nowMs,
      });
      if (h.grantK1Applied && (res.granted || res.balanceCredits !== before.balanceCredits)) {
        h.doubleCredited = true;
      }
      h.grantK1Applied = true;
      return snapshot();
    }
    case "webhook_evt1": {
      const before = await h.engine.getSummary({ accountId: ACCOUNT_ID, nowMs: h.nowMs });
      const payload = JSON.stringify({
        id: STRIPE_EVENT_ID,
        type: "checkout.session.completed",
        data: {
          object: {
            customer: "cus_drive_1",
            client_reference_id: ACCOUNT_ID,
            metadata: {
              account_id: ACCOUNT_ID,
              plan_id: "pack_custom",
              credits: "4",
            },
          },
        },
      });
      const sig = await computeStripeWebhookSignature(
        payload,
        WEBHOOK_SECRET,
        Math.floor(h.nowMs / 1000),
      );
      const res = await h.engine.processStripeWebhook({
        rawBody: payload,
        signatureHeader: sig,
        webhookSecret: WEBHOOK_SECRET,
        nowMs: h.nowMs,
      });
      if (!res.ok) {
        throw new Error(`Unexpected webhook error: ${res.error}`);
      }
      const after = await h.engine.getSummary({ accountId: ACCOUNT_ID, nowMs: h.nowMs });
      if (h.stripeEvt1Applied && (res.creditsGranted > 0 || after.balanceCredits !== before.balanceCredits)) {
        h.doubleCredited = true;
      }
      h.stripeEvt1Applied = true;
      return snapshot();
    }
    case "reserve_a":
    case "reserve_b": {
      const reservationId = action === "reserve_a" ? RES_A : RES_B;
      const credits = action === "reserve_a" ? 4 : 3;
      const beforeStatus = await readReservationStatus(h.table, reservationId);
      const before = await h.engine.getSummary({ accountId: ACCOUNT_ID, nowMs: h.nowMs });
      const res = await h.engine.reserveCredits({
        accountId: ACCOUNT_ID,
        credits,
        reservationId,
        nowMs: h.nowMs,
      });
      if ((beforeStatus === "Committed" || beforeStatus === "Released") && res.ok) {
        h.finalityViolated = true;
      }
      if (beforeStatus === "Absent" && res.ok) {
        if (before.availableCredits < credits) h.overdrawn = true;
        if (before.monthlySpentCredits + before.reservedCredits + credits > MONTHLY_CAP) {
          h.capViolated = true;
        }
      }
      return snapshot();
    }
    case "commit_a_full":
    case "commit_a_partial":
    case "commit_b_full": {
      const reservationId = action === "commit_b_full" ? RES_B : RES_A;
      const actualCredits = action === "commit_a_partial" ? 2 : action === "commit_a_full" ? 4 : 3;
      const beforeStatus = await readReservationStatus(h.table, reservationId);
      const before = await h.engine.getSummary({ accountId: ACCOUNT_ID, nowMs: h.nowMs });
      const res = await h.engine.commitReservation({
        accountId: ACCOUNT_ID,
        reservationId,
        actualCredits,
        nowMs: h.nowMs,
      });
      const after = await h.engine.getSummary({ accountId: ACCOUNT_ID, nowMs: h.nowMs });
      if (beforeStatus === "Released" && res.ok) {
        h.finalityViolated = true;
      }
      if (beforeStatus === "Committed" && after.balanceCredits !== before.balanceCredits) {
        h.finalityViolated = true;
      }
      return snapshot();
    }
    case "release_a":
    case "release_b": {
      const reservationId = action === "release_a" ? RES_A : RES_B;
      const beforeStatus = await readReservationStatus(h.table, reservationId);
      const before = await h.engine.getSummary({ accountId: ACCOUNT_ID, nowMs: h.nowMs });
      const res = await h.engine.releaseReservation({
        accountId: ACCOUNT_ID,
        reservationId,
        nowMs: h.nowMs,
      });
      const after = await h.engine.getSummary({ accountId: ACCOUNT_ID, nowMs: h.nowMs });
      if (beforeStatus === "Committed" && (res.ok || after.reservedCredits !== before.reservedCredits)) {
        h.finalityViolated = true;
      }
      return snapshot();
    }
    case "next_month": {
      h.monthIndex += 1;
      h.nowMs = Date.UTC(2026, 5 + h.monthIndex, 1, 12, 0, 0);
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
        // semguard: -typescript/no-await-in-loop -- JSON-stdio RPC protocol processes one request line at a time
        h = await createHarness();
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
