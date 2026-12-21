/**
 * Spock `mode = dst` deterministic simulation harness for `specs/billing_ledger.spock`.
 *
 * Runs inside Spock's deterministic Bun runner with virtual `Date.now()` (`ctx.advance`),
 * seeded PRNG (`ctx.int`, `ctx.chance`), and injected transient KeystoneDB storage BOTH
 * read AND mid-operation write faults (pre-put AND post-put RPC drop faults between primary
 * account WAL write and secondary ledger/idempotency/reservation/month_usage/stripe_event writes)
 * with caller retry recovery, plus adversarial boundary probes.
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
const INITIAL_CAP = 5;
const LOWERED_CAP = 2;
const GRANT_KEY = "grant-k1";
const WEBHOOK_SECRET = "whsec_dst_test_secret";
const STRIPE_EVENT_ID = "evt_dst_1";
const SUB_CHECKOUT_EVENT_ID = "evt_sub_checkout_1";
const SUB_INVOICE_EVENT_ID = "evt_sub_invoice_1";
const SUB_INVOICE_ID = "in_sub_1";
const RES_A = "res-a";
const RES_B = "res-b";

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

function withTransientReadAndWriteFaults(
  inner: KeystoneTableLike,
  ctx: DstContext,
  faultsActive: () => boolean,
): KeystoneTableLike {
  const maybeFailRead = (): void => {
    if (faultsActive() && ctx.chance(15)) {
      throw new TransientStorageError("simulated transient DO RPC read error");
    }
  };
  const statsFn = inner.stats;
  return {
    async get(key: TupleKey) {
      maybeFailRead();
      return inner.get(key);
    },
    async put(key: TupleKey, value: JsonValue) {
      // Pre-put fault (fails before writing this key — triggers mid-operation split between keys).
      if (faultsActive() && ctx.chance(15)) {
        throw new TransientStorageError("simulated transient DO RPC pre-write error");
      }
      const res = await inner.put(key, value);
      // Post-put fault (write durably committed on shard, then response dropped — forces retry!).
      if (faultsActive() && ctx.chance(15)) {
        throw new TransientStorageError("simulated transient DO RPC post-write timeout");
      }
      return res;
    },
    async rm(key: TupleKey) {
      if (faultsActive() && ctx.chance(10)) {
        throw new TransientStorageError("simulated transient DO RPC rm error");
      }
      return inner.rm(key);
    },
    async count(prefix: TupleKey) {
      maybeFailRead();
      return inner.count(prefix);
    },
    async scan(prefix: TupleKey, options?: { readonly limit?: number; readonly direction?: "asc" | "desc" }) {
      maybeFailRead();
      return inner.scan(prefix, options);
    },
    ...(statsFn !== undefined ? { stats: () => statsFn.call(inner) } : {}),
  };
}

async function retryTransient<T>(
  fn: () => Promise<T>,
  setFaultsActive: (active: boolean) => void,
): Promise<T> {
  setFaultsActive(true);
  for (let attempt = 0; attempt < 50; attempt += 1) {
    try {
      // semguard: -typescript/no-await-in-loop -- sequential retry loop for injected transient storage faults
      return await fn();
    } catch (error) {
      if (!(error instanceof TransientStorageError)) throw error;
    }
  }
  setFaultsActive(false);
  try {
    return await fn();
  } finally {
    setFaultsActive(true);
  }
}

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

async function readSnapshot(
  table: KeystoneTableLike,
  engine: UsageBillingServiceApi,
  nowMs: number,
  monthEffectiveCap: number,
): Promise<SpecState> {
  // getSummary + listLedger call recoverAccount first, guaranteeing WAL flush even if an
  // earlier call failed after committing account WAL and before clearing pendingWrites.
  const summary = await engine.getSummary({ accountId: ACCOUNT_ID, nowMs });
  const [ledger, resA, resB, grantRow, evtRow, subIdemRow] = await Promise.all([
    engine.listLedger({ accountId: ACCOUNT_ID, limit: 1000, order: "asc" }),
    readReservationInfo(table, RES_A),
    readReservationInfo(table, RES_B),
    table.get(["idempotency", ACCOUNT_ID, GRANT_KEY]),
    table.get(["stripe_event", STRIPE_EVENT_ID]),
    table.get(["idempotency", ACCOUNT_ID, `stripe:invoice:${SUB_INVOICE_ID}`]),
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
    month_effective_cap: monthEffectiveCap,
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

function msUntilNextUtcMonth(nowMs: number): number {
  const d = new Date(nowMs);
  const nextMonthStart = Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1, 0, 0, 1);
  return Math.max(1000, nextMonthStart - nowMs);
}

export async function run(ctx: DstContext): Promise<void> {
  const rawTable = createMemoryKeystone({ now: () => ctx.now() }).open(BILLING_TABLE);
  const cleanEngine = createUsageBillingEngine(rawTable);
  let faultsOn = true;
  const faultEngine = createUsageBillingEngine(
    withTransientReadAndWriteFaults(rawTable, ctx, () => faultsOn),
  );
  const setFaults = (active: boolean): void => {
    faultsOn = active;
  };

  await cleanEngine.setLimits({
    accountId: ACCOUNT_ID,
    monthlyCapCredits: INITIAL_CAP,
    nowMs: ctx.now(),
  });

  let monthEffectiveCap = INITIAL_CAP;
  let state = await readSnapshot(rawTable, cleanEngine, ctx.now(), monthEffectiveCap);
  ctx.init(state);

  const runWebhook = async (payload: string, nowMs: number): Promise<void> => {
    const sig = await computeStripeWebhookSignature(
      payload,
      WEBHOOK_SECRET,
      Math.floor(nowMs / 1000),
    );
    const res = await retryTransient(
      () =>
        faultEngine.processStripeWebhook({
          rawBody: payload,
          signatureHeader: sig,
          webhookSecret: WEBHOOK_SECRET,
          nowMs,
        }),
      setFaults,
    );
    if (!res.ok) {
      throw new Error(`Unexpected DST webhook failure: ${res.error}`);
    }
  };

  for (let stepIdx = 0; stepIdx < ctx.steps; stepIdx += 1) {
    // Adversarial boundary probes (must fail cleanly with zero state corruption).
    if (state.res_a === "Open" && ctx.chance(15)) {
      let rejected = false;
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic adversarial boundary check
        await retryTransient(
          () =>
            faultEngine.commitReservation({
              accountId: ACCOUNT_ID,
              reservationId: RES_A,
              actualCredits: 5, // exceeds reserved 4!
              nowMs: ctx.now(),
            }),
          setFaults,
        );
      } catch (err) {
        rejected = err instanceof RangeError;
      }
      if (!rejected) {
        throw new Error("Expected RangeError when actualCredits > reservedCredits");
      }
    }
    if (state.res_a === "Open" && ctx.chance(15)) {
      let rejected = false;
      try {
        // semguard: -typescript/no-await-in-loop -- deterministic adversarial boundary check
        await retryTransient(
          () =>
            faultEngine.reserveCredits({
              accountId: ACCOUNT_ID,
              credits: 2, // conflicts with open reservation of 4!
              reservationId: RES_A,
              nowMs: ctx.now(),
            }),
          setFaults,
        );
      } catch (err) {
        rejected = err instanceof RangeError;
      }
      if (!rejected) {
        throw new Error("Expected RangeError when retrying open reservationId with different amount");
      }
    }

    const enabled: string[] = [
      "grant_k1",
      "webhook_evt1",
      "webhook_sub_checkout",
      "webhook_sub_invoice",
      "reserve_a",
      "reserve_b",
    ];
    if (state.res_a !== "Absent") {
      enabled.push("commit_a_full", "release_a");
    }
    if (state.res_a === "Open") {
      enabled.push("commit_a_partial", "commit_a_zero");
    }
    if (state.res_b !== "Absent") {
      enabled.push("commit_b_full", "release_b");
    }
    if (state.monthly_cap !== LOWERED_CAP) {
      enabled.push("lower_cap");
    }
    if (state.monthly_cap !== INITIAL_CAP) {
      enabled.push("restore_cap");
    }
    if (
      state.month_spent > 0 ||
      state.reserved > 0 ||
      state.month_effective_cap > state.monthly_cap
    ) {
      enabled.push("next_month");
    }

    const chosen = enabled[ctx.int(enabled.length)];
    if (chosen === undefined) break;

    if (chosen === "next_month") {
      ctx.advance(msUntilNextUtcMonth(ctx.now()));
      // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
      const summary = await cleanEngine.getSummary({ accountId: ACCOUNT_ID, nowMs: ctx.now() });
      monthEffectiveCap = Math.max(
        summary.monthlyCapCredits ?? INITIAL_CAP,
        summary.reservedCredits,
      );
    } else {
      ctx.advance(100 + ctx.int(500));
      const nowMs = ctx.now();

      if (chosen === "grant_k1") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(
          () =>
            faultEngine.grantCredits({
              accountId: ACCOUNT_ID,
              credits: 5,
              reason: "dst-grant",
              idempotencyKey: GRANT_KEY,
              nowMs,
            }),
          setFaults,
        );
      } else if (chosen === "webhook_evt1") {
        const payload = JSON.stringify({
          id: STRIPE_EVENT_ID,
          type: "checkout.session.completed",
          data: {
            object: {
              payment_status: "paid",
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
        await runWebhook(payload, nowMs);
      } else if (chosen === "webhook_sub_checkout") {
        const payload = JSON.stringify({
          id: SUB_CHECKOUT_EVENT_ID,
          type: "checkout.session.completed",
          data: {
            object: {
              mode: "subscription",
              payment_status: "paid",
              customer: "cus_dst_1",
              subscription: "sub_dst_1",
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
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await runWebhook(payload, nowMs);
      } else if (chosen === "webhook_sub_invoice") {
        const payload = JSON.stringify({
          id: SUB_INVOICE_EVENT_ID,
          type: "invoice.paid",
          data: {
            object: {
              id: SUB_INVOICE_ID,
              status: "paid",
              paid: true,
              customer: "cus_dst_1",
              subscription: "sub_dst_1",
              parent: {
                subscription_details: {
                  subscription: "sub_dst_1",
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
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await runWebhook(payload, nowMs);
      } else if (chosen === "reserve_a" || chosen === "reserve_b") {
        const reservationId = chosen === "reserve_a" ? RES_A : RES_B;
        const credits = chosen === "reserve_a" ? 4 : 3;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(
          () =>
            faultEngine.reserveCredits({
              accountId: ACCOUNT_ID,
              credits,
              reservationId,
              nowMs,
            }),
          setFaults,
        );
      } else if (
        chosen === "commit_a_full" ||
        chosen === "commit_a_partial" ||
        chosen === "commit_a_zero" ||
        chosen === "commit_b_full"
      ) {
        const reservationId = chosen === "commit_b_full" ? RES_B : RES_A;
        const actualCredits =
          chosen === "commit_a_zero"
            ? 0
            : chosen === "commit_a_partial"
              ? 2
              : chosen === "commit_a_full"
                ? 4
                : 3;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(
          () =>
            faultEngine.commitReservation({
              accountId: ACCOUNT_ID,
              reservationId,
              actualCredits,
              nowMs,
            }),
          setFaults,
        );
      } else if (chosen === "release_a" || chosen === "release_b") {
        const reservationId = chosen === "release_a" ? RES_A : RES_B;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(
          () =>
            faultEngine.releaseReservation({
              accountId: ACCOUNT_ID,
              reservationId,
              nowMs,
            }),
          setFaults,
        );
      } else if (chosen === "lower_cap" || chosen === "restore_cap") {
        const targetCap = chosen === "lower_cap" ? LOWERED_CAP : INITIAL_CAP;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const summary = await retryTransient(
          () =>
            faultEngine.setLimits({
              accountId: ACCOUNT_ID,
              monthlyCapCredits: targetCap,
              nowMs,
            }),
          setFaults,
        );
        monthEffectiveCap = Math.max(
          targetCap,
          summary.monthlySpentCredits + summary.reservedCredits,
        );
      }
    }

    // semguard: -typescript/no-await-in-loop -- deterministic DST step loop observes state after each step
    state = await readSnapshot(rawTable, cleanEngine, ctx.now(), monthEffectiveCap);
    ctx.step(chosen, state);
  }
}
