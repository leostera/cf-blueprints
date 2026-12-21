/**
 * Spock `mode = dst` deterministic simulation harness for `specs/billing_ledger.spock`.
 *
 * Runs inside Spock's deterministic Bun runner with virtual `Date.now()` (`ctx.advance`),
 * seeded PRNG (`ctx.int`, `ctx.chance`), and injected transient KeystoneDB storage read faults
 * with caller retry recovery.
 */

import { createMemoryKeystone } from "keystonedb/client";
import { BILLING_TABLE, createUsageBillingEngine } from "../src/billing.js";
import { computeStripeWebhookSignature } from "../src/stripe.js";
import {
  isJsonObject,
  type JsonValue,
  type KeystoneTableLike,
  type TupleKey,
  type UsageBillingServiceApi,
} from "../src/types.js";

const ACCOUNT_ID = "acct_dst_1";
const MONTHLY_CAP = 5;
const GRANT_KEY = "grant-k1";
const WEBHOOK_SECRET = "whsec_dst_test_secret";
const STRIPE_EVENT_ID = "evt_dst_1";
const RES_A = "res-a";
const RES_B = "res-b";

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
    if (ctx.chance(15)) {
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
    async scan(prefix: TupleKey, options?: { readonly limit?: number; readonly direction?: "asc" | "desc" }) {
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

async function readSnapshot(
  table: KeystoneTableLike,
  engine: UsageBillingServiceApi,
  nowMs: number,
  flags: {
    grantK1Applied: boolean;
    stripeEvt1Applied: boolean;
    doubleCredited: boolean;
    capViolated: boolean;
    finalityViolated: boolean;
    overdrawn: boolean;
  },
): Promise<SpecState> {
  const [summary, ledger, resA, resB] = await Promise.all([
    engine.getSummary({ accountId: ACCOUNT_ID, nowMs }),
    engine.listLedger({ accountId: ACCOUNT_ID, limit: 1000, order: "asc" }),
    readReservationStatus(table, RES_A),
    readReservationStatus(table, RES_B),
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
    grant_k1_applied: flags.grantK1Applied,
    stripe_evt1_applied: flags.stripeEvt1Applied,
    double_credited: flags.doubleCredited,
    cap_violated: flags.capViolated,
    finality_violated: flags.finalityViolated,
    overdrawn: flags.overdrawn,
  };
}

function msUntilNextUtcMonth(nowMs: number): number {
  const d = new Date(nowMs);
  const nextMonthStart = Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1, 0, 0, 1);
  return Math.max(1000, nextMonthStart - nowMs);
}

export async function run(ctx: DstContext): Promise<void> {
  const rawTable = createMemoryKeystone({ now: () => ctx.now() }).open(BILLING_TABLE);
  const cleanEngine = createUsageBillingEngine(rawTable);
  const faultEngine = createUsageBillingEngine(withTransientReadFaults(rawTable, ctx));

  await cleanEngine.setLimits({
    accountId: ACCOUNT_ID,
    monthlyCapCredits: MONTHLY_CAP,
    nowMs: ctx.now(),
  });

  const flags = {
    grantK1Applied: false,
    stripeEvt1Applied: false,
    doubleCredited: false,
    capViolated: false,
    finalityViolated: false,
    overdrawn: false,
  };

  let state = await readSnapshot(rawTable, cleanEngine, ctx.now(), flags);
  ctx.init(state);

  for (let stepIdx = 0; stepIdx < ctx.steps; stepIdx += 1) {
    const enabled: string[] = ["grant_k1", "webhook_evt1", "reserve_a", "reserve_b"];
    if (state.res_a !== "Absent") {
      enabled.push("commit_a_full", "release_a");
    }
    if (state.res_a === "Open") {
      enabled.push("commit_a_partial");
    }
    if (state.res_b !== "Absent") {
      enabled.push("commit_b_full", "release_b");
    }
    if (state.month_spent > 0) {
      enabled.push("next_month");
    }

    const chosen = enabled[ctx.int(enabled.length)];
    if (chosen === undefined) break;

    if (chosen === "next_month") {
      ctx.advance(msUntilNextUtcMonth(ctx.now()));
    } else {
      ctx.advance(100 + ctx.int(500));
      const nowMs = ctx.now();

      if (chosen === "grant_k1") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
          faultEngine.grantCredits({
            accountId: ACCOUNT_ID,
            credits: 5,
            reason: "dst-grant",
            idempotencyKey: GRANT_KEY,
            nowMs,
          }),
        );
        if (flags.grantK1Applied && res.granted) {
          flags.doubleCredited = true;
        }
        flags.grantK1Applied = true;
      } else if (chosen === "webhook_evt1") {
        const payload = JSON.stringify({
          id: STRIPE_EVENT_ID,
          type: "checkout.session.completed",
          data: {
            object: {
              customer: "cus_dst_1",
              client_reference_id: ACCOUNT_ID,
              metadata: {
                account_id: ACCOUNT_ID,
                plan_id: "pack_custom",
                credits: "4",
              },
            },
          },
        });
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const sig = await computeStripeWebhookSignature(
          payload,
          WEBHOOK_SECRET,
          Math.floor(nowMs / 1000),
        );
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
          faultEngine.processStripeWebhook({
            rawBody: payload,
            signatureHeader: sig,
            webhookSecret: WEBHOOK_SECRET,
            nowMs,
          }),
        );
        if (!res.ok) {
          throw new Error(`Unexpected DST webhook failure: ${res.error}`);
        }
        if (flags.stripeEvt1Applied && res.creditsGranted > 0) {
          flags.doubleCredited = true;
        }
        flags.stripeEvt1Applied = true;
      } else if (chosen === "reserve_a" || chosen === "reserve_b") {
        const reservationId = chosen === "reserve_a" ? RES_A : RES_B;
        const credits = chosen === "reserve_a" ? 4 : 3;
        const prevStatus = chosen === "reserve_a" ? state.res_a : state.res_b;
        const prevAvailable = state.balance - state.reserved;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
          faultEngine.reserveCredits({
            accountId: ACCOUNT_ID,
            credits,
            reservationId,
            nowMs,
          }),
        );
        if ((prevStatus === "Committed" || prevStatus === "Released") && res.ok) {
          flags.finalityViolated = true;
        }
        if (prevStatus === "Absent" && res.ok) {
          if (prevAvailable < credits) flags.overdrawn = true;
          if (state.month_spent + state.reserved + credits > MONTHLY_CAP) {
            flags.capViolated = true;
          }
        }
      } else if (
        chosen === "commit_a_full" ||
        chosen === "commit_a_partial" ||
        chosen === "commit_b_full"
      ) {
        const reservationId = chosen === "commit_b_full" ? RES_B : RES_A;
        const actualCredits = chosen === "commit_a_partial" ? 2 : chosen === "commit_a_full" ? 4 : 3;
        const prevStatus = chosen === "commit_b_full" ? state.res_b : state.res_a;
        const prevBalance = state.balance;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
          faultEngine.commitReservation({
            accountId: ACCOUNT_ID,
            reservationId,
            actualCredits,
            nowMs,
          }),
        );
        if (prevStatus === "Released" && res.ok) {
          flags.finalityViolated = true;
        }
        if (prevStatus === "Committed" && res.ok && res.balanceCredits !== prevBalance) {
          flags.finalityViolated = true;
        }
      } else if (chosen === "release_a" || chosen === "release_b") {
        const reservationId = chosen === "release_a" ? RES_A : RES_B;
        const prevStatus = chosen === "release_a" ? state.res_a : state.res_b;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
          faultEngine.releaseReservation({
            accountId: ACCOUNT_ID,
            reservationId,
            nowMs,
          }),
        );
        if (prevStatus === "Committed" && res.ok) {
          flags.finalityViolated = true;
        }
      }
    }

    // semguard: -typescript/no-await-in-loop -- deterministic DST step loop observes state after each step
    state = await readSnapshot(rawTable, cleanEngine, ctx.now(), flags);
    ctx.step(chosen, state);
  }
}
