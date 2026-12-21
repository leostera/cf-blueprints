/**
 * Spock `mode = dst` deterministic simulation harness for `specs/waitlist_admission.spock`.
 *
 * Runs inside Spock's deterministic Bun runner with virtual `Date.now()` (`ctx.advance`),
 * seeded PRNG (`ctx.int`, `ctx.chance`), and BOTH transient read AND mid-operation
 * transient write (`put`/`rm`) fault injection on KeystoneDB storage with retry recovery
 * and full raw secondary-index integrity auditing after every step.
 */

import { createMemoryKeystone } from "keystonedb/client";
import {
  hourBucketForMs,
  type JsonValue,
  type KeystoneTableLike,
  type TupleKey,
  type WaitlistLeadRecord,
  type WaitlistServiceApi,
} from "../src/types.js";
import { createWaitlistEngine, WAITLIST_TABLE } from "../src/waitlist.js";

const EMAIL_A = "alice@example.com";
const EMAIL_B = "bob@example.com";
const EMAIL_C = "carol@example.com";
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

/**
 * Wraps a KeystoneTableLike to inject deterministic transient faults on BOTH
 * reads (`get`, `count`, `scan`) AND mid-operation writes/deletes (`put`, `rm`),
 * simulating Durable Object RPC crashes between primary record and secondary
 * index updates to verify crash/retry healing.
 */
function withTransientReadAndWriteFaults(
  inner: KeystoneTableLike,
  ctx: DstContext,
): KeystoneTableLike {
  const maybeFailRead = (): void => {
    if (ctx.chance(15)) {
      throw new TransientStorageError("simulated transient DO read RPC error");
    }
  };
  const maybeFailWrite = (): void => {
    if (ctx.chance(15)) {
      throw new TransientStorageError("simulated mid-operation transient DO write RPC error");
    }
  };
  const statsFn = inner.stats;
  return {
    async get(key: TupleKey) {
      maybeFailRead();
      return inner.get(key);
    },
    async put(key: TupleKey, value: JsonValue) {
      maybeFailWrite();
      return inner.put(key, value);
    },
    async rm(key: TupleKey) {
      maybeFailWrite();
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

async function retryTransient<T>(ctx: DstContext, fn: () => Promise<T>): Promise<T> {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try {
      // semguard: -typescript/no-await-in-loop -- sequential retry loop for injected transient storage faults
      return await fn();
    } catch (error) {
      if (!(error instanceof TransientStorageError)) throw error;
      // Advance virtual clock slightly on retries (staying inside the current UTC hour)
      // to verify primary-first write ordering preserves createdAt/admittedAt across retry drift.
      if ((ctx.now() + 3) % ONE_HOUR_MS > ctx.now() % ONE_HOUR_MS) {
        ctx.advance(3);
      }
    }
  }
  return fn();
}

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
        `FIFO ordering violated: (${prev.createdAt}, ${prev.email}) before (${curr.createdAt}, ${curr.email})`,
      );
    }
  }
}

async function assertRawIndexIntegrity(
  rawTable: KeystoneTableLike,
  nowMs: number,
  admittedLeads: readonly WaitlistLeadRecord[],
  waitlistedLeads: readonly WaitlistLeadRecord[],
): Promise<void> {
  const bucket = hourBucketForMs(nowMs);
  const [rawLeads, rawAdmittedIdx, rawWaitlistedIdx, rawCreatedIdx, rawHourIdx] =
    await Promise.all([
      rawTable.scan(["lead"], { limit: 100 }),
      rawTable.scan(["by_status", "admitted"], { limit: 100 }),
      rawTable.scan(["by_status", "waitlisted"], { limit: 100 }),
      rawTable.scan(["by_created"], { limit: 100 }),
      rawTable.scan(["hour", bucket], { limit: 100 }),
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

  const admittedSet = new Set(admittedLeads.map((l) => l.email));
  for (const w of waitlistedLeads) {
    if (admittedSet.has(w.email)) {
      throw new Error(`Lead ${w.email} present in both admitted and waitlisted indexes`);
    }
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

interface Tracker {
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

async function readSnapshot(
  rawTable: KeystoneTableLike,
  engine: WaitlistServiceApi,
  nowMs: number,
  tracker: Tracker,
): Promise<SpecState> {
  const [stats, allLeads, admittedLeads, waitlistedLeads] = await Promise.all([
    engine.getStats(nowMs),
    engine.listLeads({ limit: 100 }),
    engine.listLeads({ status: "admitted", limit: 100 }),
    engine.listLeads({ status: "waitlisted", limit: 100 }),
  ]);

  await assertRawIndexIntegrity(rawTable, nowMs, admittedLeads, waitlistedLeads);

  const byEmail = new Map(allLeads.map((lead) => [lead.email, lead]));
  const leadA = byEmail.get(EMAIL_A);
  const leadB = byEmail.get(EMAIL_B);
  const leadC = byEmail.get(EMAIL_C);

  const bucket = hourBucketForMs(nowMs);
  const inHour = (lead: WaitlistLeadRecord | undefined): boolean =>
    lead !== undefined &&
    lead.status === "admitted" &&
    lead.admittedAt !== null &&
    hourBucketForMs(lead.admittedAt) === bucket;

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
    ever_admitted_a: tracker.everAdmittedA,
    ever_admitted_b: tracker.everAdmittedB,
    ever_admitted_c: tracker.everAdmittedC,
    email_count_a: tracker.emailCountA,
    email_count_b: tracker.emailCountB,
    email_count_c: tracker.emailCountC,
    promoted_via_fifo_b: tracker.promotedViaFifoB,
    promoted_via_fifo_c: tracker.promotedViaFifoC,
    last_admit_kind: tracker.lastAdmitKind,
  };
}

export async function run(ctx: DstContext): Promise<void> {
  const rawTable = createMemoryKeystone({ now: () => ctx.now() }).open(WAITLIST_TABLE);
  const cleanEngine = createWaitlistEngine(rawTable, { envDefaults: INITIAL_POLICY });
  const faultEngine = createWaitlistEngine(withTransientReadAndWriteFaults(rawTable, ctx), {
    envDefaults: INITIAL_POLICY,
  });

  const tracker: Tracker = {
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

  let state = await readSnapshot(rawTable, cleanEngine, ctx.now(), tracker);
  ctx.init(state);

  for (let stepIdx = 0; stepIdx < ctx.steps; stepIdx += 1) {
    const enabled: string[] = ["toggle_signups", "signup_a"];
    if (state.total_cap !== 1 || state.hourly_cap !== 0) enabled.push("lower_caps");
    if (
      state.total_cap !== INITIAL_POLICY.totalCap ||
      state.hourly_cap !== INITIAL_POLICY.hourlyCap
    ) {
      enabled.push("restore_caps");
    }
    if (state.admitted_hour > 0) enabled.push("next_hour");
    if (state.lead_a !== "Absent") enabled.push("signup_b");
    if (state.lead_b !== "Absent") enabled.push("signup_c");
    if (
      state.lead_a === "Waitlisted" ||
      state.lead_b === "Waitlisted" ||
      state.lead_c === "Waitlisted"
    ) {
      enabled.push("promote_one");
      enabled.push("promote_capped");
    }
    if (state.lead_b !== "Absent" && state.lead_c !== "Admitted") {
      enabled.push("admit_c");
    }
    if (state.lead_c !== "Absent") {
      enabled.push("delete_c");
    }

    const chosen = enabled[ctx.int(enabled.length)];
    if (chosen === undefined) break;

    if (chosen === "next_hour") {
      const remainder = ONE_HOUR_MS - (ctx.now() % ONE_HOUR_MS);
      ctx.advance(remainder + 100);
      tracker.lastAdmitKind = "None";
    } else {
      ctx.advance(10 + ctx.int(50));
      if (chosen === "toggle_signups") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const current = await retryTransient(ctx, () => faultEngine.getPolicy());
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(ctx, () =>
          faultEngine.setPolicy({ signupsEnabled: !current.signupsEnabled }),
        );
        tracker.lastAdmitKind = "None";
      } else if (chosen === "lower_caps") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(ctx, () => faultEngine.setPolicy({ totalCap: 1, hourlyCap: 0 }));
        tracker.lastAdmitKind = "None";
      } else if (chosen === "restore_caps") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(ctx, () =>
          faultEngine.setPolicy({
            totalCap: INITIAL_POLICY.totalCap,
            hourlyCap: INITIAL_POLICY.hourlyCap,
          }),
        );
        tracker.lastAdmitKind = "None";
      } else if (chosen === "signup_a" || chosen === "signup_b" || chosen === "signup_c") {
        const email =
          chosen === "signup_a" ? EMAIL_A : chosen === "signup_b" ? EMAIL_B : EMAIL_C;
        const prevStatus =
          email === EMAIL_A ? state.lead_a : email === EMAIL_B ? state.lead_b : state.lead_c;

        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(ctx, () =>
          faultEngine.evaluateSignup({ email, source: "dst", nowMs: ctx.now() }),
        );
        if (res.admitted) {
          if (email === EMAIL_A) tracker.everAdmittedA = true;
          else if (email === EMAIL_B) tracker.everAdmittedB = true;
          else if (email === EMAIL_C) tracker.everAdmittedC = true;
          tracker.lastAdmitKind = prevStatus !== "Admitted" ? "Gated" : "None";
        } else {
          if (res.sendWaitlistEmail) {
            if (email === EMAIL_A) tracker.emailCountA += 1;
            else if (email === EMAIL_B) tracker.emailCountB += 1;
            else if (email === EMAIL_C) tracker.emailCountC += 1;
          }
          tracker.lastAdmitKind = "None";
        }
      } else if (chosen === "promote_one" || chosen === "promote_capped") {
        const respectCaps = chosen === "promote_capped";
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(ctx, () =>
          faultEngine.promoteNext({ count: 1, respectCaps, nowMs: ctx.now() }),
        );
        const promoted = res.promoted[0];
        if (promoted !== undefined) {
          if (promoted.email === EMAIL_A) tracker.everAdmittedA = true;
          else if (promoted.email === EMAIL_B) {
            tracker.everAdmittedB = true;
            tracker.promotedViaFifoB = true;
          } else if (promoted.email === EMAIL_C) {
            tracker.everAdmittedC = true;
            tracker.promotedViaFifoC = true;
          }
          tracker.lastAdmitKind = respectCaps ? "Gated" : "Override";
        } else {
          tracker.lastAdmitKind = "None";
        }
      } else if (chosen === "admit_c") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(ctx, () => faultEngine.admitEmails([EMAIL_C], ctx.now()));
        tracker.everAdmittedC = true;
        tracker.lastAdmitKind = "Override";
      } else if (chosen === "delete_c") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(ctx, () => faultEngine.deleteLead(EMAIL_C));
        tracker.everAdmittedC = false;
        tracker.emailCountC = 0;
        tracker.promotedViaFifoC = false;
        tracker.lastAdmitKind = "None";
      }
    }

    // semguard: -typescript/no-await-in-loop -- deterministic DST step loop observes state after each step
    state = await readSnapshot(rawTable, cleanEngine, ctx.now(), tracker);
    ctx.step(chosen, state);
  }
}
