#!/usr/bin/env bun
/**
 * Closed-loop Spock `mode = drive` driver for `specs/billing_ledger.spock`.
 *
 * Drives the real `createUsageBillingEngine` TypeScript implementation backed by an
 * in-memory KeystoneDB table (`createMemoryKeystone`) over line-delimited JSON stdio.
 * All state observations are read directly from KeystoneDB (zero ghost flags).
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
const INITIAL_CAP = 5;
const LOWERED_CAP = 2;
const GRANT_KEY = "grant-k1";
const WEBHOOK_SECRET = "whsec_drive_test_secret";
const STRIPE_EVENT_ID = "evt_dst_1";
const SUB_CHECKOUT_EVENT_ID = "evt_sub_checkout_1";
const SUB_INVOICE_EVENT_ID = "evt_sub_invoice_1";
const SUB_INVOICE_ID = "in_sub_1";
const RES_A = "res-a";
const RES_B = "res-b";
const BASE_TIME_MS = Date.UTC(2026, 5, 1, 12, 0, 0);

type SpecResStatus = "Absent" | "Open" | "Committed" | "Released";

interface SpecState {
  readonly balance: number;
  readonly reserved: number;
  readonly month_spent: number;
  readonly monthly_cap: number;
  readonly month_effective_cap: number;
  readonly ledger_sum: number;
  readonly res_a: SpecResStatus;
  readonly res_a_committed: number;
  readonly res_a_commit_entries: number;
  readonly res_b: SpecResStatus;
  readonly res_b_committed: number;
  readonly res_b_commit_entries: number;
  readonly grant_k1_applied: boolean;
  readonly grant_k1_entries: number;
  readonly stripe_evt1_applied: boolean;
  readonly stripe_evt1_entries: number;
  readonly sub_invoice_applied: boolean;
  readonly sub_invoice_entries: number;
}

interface Harness {
  table: KeystoneTableLike;
  engine: UsageBillingServiceApi;
  nowMs: number;
  monthIndex: number;
  monthEffectiveCap: number;
}

async function createHarness(): Promise<Harness> {
  const table = createMemoryKeystone().open(BILLING_TABLE);
  const engine = createUsageBillingEngine(table);
  await engine.setLimits({
    accountId: ACCOUNT_ID,
    monthlyCapCredits: INITIAL_CAP,
    nowMs: BASE_TIME_MS,
  });
  return {
    table,
    engine,
    nowMs: BASE_TIME_MS,
    monthIndex: 0,
    monthEffectiveCap: INITIAL_CAP,
  };
}

let h: Harness = await createHarness();

async function readReservationInfo(
  table: KeystoneTableLike,
  reservationId: string,
): Promise<{ readonly status: SpecResStatus; readonly committed: number }> {
  const row = await table.get(["reservation", ACCOUNT_ID, reservationId]);
  if (!row.found || !isJsonObject(row.value)) {
    return { status: "Absent", committed: 0 };
  }
  const status = row.value["status"];
  const committedRaw = row.value["committedCredits"];
  const committed =
    typeof committedRaw === "number" && Number.isSafeInteger(committedRaw) ? committedRaw : 0;
  if (status === "open") return { status: "Open", committed: 0 };
  if (status === "committed") return { status: "Committed", committed };
  if (status === "released") return { status: "Released", committed: 0 };
  return { status: "Absent", committed: 0 };
}

async function snapshot(): Promise<SpecState> {
  const [summary, ledger, resA, resB, grantRow, evtRow, subIdemRow] = await Promise.all([
    h.engine.getSummary({ accountId: ACCOUNT_ID, nowMs: h.nowMs }),
    h.engine.listLedger({ accountId: ACCOUNT_ID, limit: 1000, order: "asc" }),
    readReservationInfo(h.table, RES_A),
    readReservationInfo(h.table, RES_B),
    h.table.get(["idempotency", ACCOUNT_ID, GRANT_KEY]),
    h.table.get(["stripe_event", STRIPE_EVENT_ID]),
    h.table.get(["idempotency", ACCOUNT_ID, `stripe:invoice:${SUB_INVOICE_ID}`]),
  ]);

  let ledgerSum = 0;
  let resACommitEntries = 0;
  let resBCommitEntries = 0;
  let grantK1Entries = 0;
  let stripeEvt1Entries = 0;
  let subInvoiceEntries = 0;
  for (const entry of ledger) {
    ledgerSum += entry.deltaCredits;
    if (entry.kind === "usage_commit" && entry.reservationId === RES_A) resACommitEntries += 1;
    if (entry.kind === "usage_commit" && entry.reservationId === RES_B) resBCommitEntries += 1;
    if (entry.idempotencyKey === GRANT_KEY) grantK1Entries += 1;
    if (entry.stripeEventId === STRIPE_EVENT_ID) stripeEvt1Entries += 1;
    if (entry.idempotencyKey === `stripe:invoice:${SUB_INVOICE_ID}`) subInvoiceEntries += 1;
  }

  return {
    balance: summary.balanceCredits,
    reserved: summary.reservedCredits,
    month_spent: summary.monthlySpentCredits,
    monthly_cap: summary.monthlyCapCredits ?? INITIAL_CAP,
    month_effective_cap: h.monthEffectiveCap,
    ledger_sum: ledgerSum,
    res_a: resA.status,
    res_a_committed: resA.committed,
    res_a_commit_entries: resACommitEntries,
    res_b: resB.status,
    res_b_committed: resB.committed,
    res_b_commit_entries: resBCommitEntries,
    grant_k1_applied: grantRow.found,
    grant_k1_entries: grantK1Entries,
    stripe_evt1_applied: evtRow.found,
    stripe_evt1_entries: stripeEvt1Entries,
    sub_invoice_applied: subIdemRow.found,
    sub_invoice_entries: subInvoiceEntries,
  };
}

function stripQualifier(action: string): string {
  const idx = action.lastIndexOf("::");
  return idx >= 0 ? action.slice(idx + 2) : action;
}

async function sendWebhook(payload: string): Promise<void> {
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
}

async function handleAction(rawAction: string): Promise<SpecState> {
  h.nowMs += 100;
  const action = stripQualifier(rawAction);

  switch (action) {
    case "grant_k1": {
      await h.engine.grantCredits({
        accountId: ACCOUNT_ID,
        credits: 5,
        reason: "drive-grant",
        idempotencyKey: GRANT_KEY,
        nowMs: h.nowMs,
      });
      return snapshot();
    }
    case "webhook_evt1": {
      const payload = JSON.stringify({
        id: STRIPE_EVENT_ID,
        type: "checkout.session.completed",
        data: {
          object: {
            payment_status: "paid",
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
      await sendWebhook(payload);
      return snapshot();
    }
    case "webhook_sub_checkout": {
      const payload = JSON.stringify({
        id: SUB_CHECKOUT_EVENT_ID,
        type: "checkout.session.completed",
        data: {
          object: {
            mode: "subscription",
            payment_status: "paid",
            customer: "cus_drive_1",
            subscription: "sub_drive_1",
            invoice: SUB_INVOICE_ID,
            client_reference_id: ACCOUNT_ID,
            metadata: {
              account_id: ACCOUNT_ID,
              plan_id: "sub_studio_monthly",
              credits: "3",
            },
          },
        },
      });
      await sendWebhook(payload);
      return snapshot();
    }
    case "webhook_sub_invoice": {
      const payload = JSON.stringify({
        id: SUB_INVOICE_EVENT_ID,
        type: "invoice.paid",
        data: {
          object: {
            id: SUB_INVOICE_ID,
            status: "paid",
            paid: true,
            customer: "cus_drive_1",
            subscription: "sub_drive_1",
            parent: {
              subscription_details: {
                subscription: "sub_drive_1",
                metadata: {
                  account_id: ACCOUNT_ID,
                  plan_id: "sub_studio_monthly",
                  credits: "3",
                },
              },
            },
          },
        },
      });
      await sendWebhook(payload);
      return snapshot();
    }
    case "reserve_a":
    case "reserve_b": {
      const reservationId = action === "reserve_a" ? RES_A : RES_B;
      const credits = action === "reserve_a" ? 4 : 3;
      await h.engine.reserveCredits({
        accountId: ACCOUNT_ID,
        credits,
        reservationId,
        nowMs: h.nowMs,
      });
      return snapshot();
    }
    case "commit_a_full":
    case "commit_a_partial":
    case "commit_a_zero":
    case "commit_b_full": {
      const reservationId = action === "commit_b_full" ? RES_B : RES_A;
      const actualCredits =
        action === "commit_a_zero"
          ? 0
          : action === "commit_a_partial"
            ? 2
            : action === "commit_a_full"
              ? 4
              : 3;
      await h.engine.commitReservation({
        accountId: ACCOUNT_ID,
        reservationId,
        actualCredits,
        nowMs: h.nowMs,
      });
      return snapshot();
    }
    case "release_a":
    case "release_b": {
      const reservationId = action === "release_a" ? RES_A : RES_B;
      await h.engine.releaseReservation({
        accountId: ACCOUNT_ID,
        reservationId,
        nowMs: h.nowMs,
      });
      return snapshot();
    }
    case "lower_cap":
    case "restore_cap": {
      const targetCap = action === "lower_cap" ? LOWERED_CAP : INITIAL_CAP;
      const summary = await h.engine.setLimits({
        accountId: ACCOUNT_ID,
        monthlyCapCredits: targetCap,
        nowMs: h.nowMs,
      });
      h.monthEffectiveCap = Math.max(
        targetCap,
        summary.monthlySpentCredits + summary.reservedCredits,
      );
      return snapshot();
    }
    case "next_month": {
      h.monthIndex += 1;
      h.nowMs = Date.UTC(2026, 5 + h.monthIndex, 1, 12, 0, 0);
      const summary = await h.engine.getSummary({ accountId: ACCOUNT_ID, nowMs: h.nowMs });
      h.monthEffectiveCap = Math.max(
        summary.monthlyCapCredits ?? INITIAL_CAP,
        summary.reservedCredits,
      );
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
