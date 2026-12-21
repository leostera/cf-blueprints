/**
 * Spock `mode = dst` deterministic simulation harness for `specs/waitlist_admission.spock`.
 *
 * Runs inside Spock's deterministic Bun runner with virtual `Date.now()` (`ctx.advance`),
 * seeded PRNG (`ctx.int`, `ctx.chance`), and transient KeystoneDB storage fault injection
 * with retry recovery.
 */

import { createMemoryKeystone } from "keystonedb/client";
import {
  hourBucketForMs,
  type JsonValue,
  type KeystoneTableLike,
  type TupleKey,
  type WaitlistServiceApi,
} from "../src/types.js";
import { createWaitlistEngine, WAITLIST_TABLE } from "../src/waitlist.js";

const EMAIL_A = "alice@example.com";
const EMAIL_B = "bob@example.com";
const EMAIL_C = "carol@example.com";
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
 * Wraps a KeystoneTableLike to inject deterministic transient read faults
 * (simulating Durable Object transient RPC errors) while verifying retry safety.
 */
function withTransientReadFaults(
  inner: KeystoneTableLike,
  ctx: DstContext,
): KeystoneTableLike {
  const maybeFail = (): void => {
    if (ctx.chance(15)) {
      throw new TransientStorageError("simulated transient DO RPC error");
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
  for (let attempt = 0; attempt < 20; attempt += 1) {
    try {
      // semguard: -typescript/no-await-in-loop -- sequential retry loop for injected transient storage faults
      return await fn();
    } catch (error) {
      if (!(error instanceof TransientStorageError)) throw error;
    }
  }
  return fn();
}

function toSpecStatus(status: "admitted" | "waitlisted" | undefined): SpecLeadStatus {
  if (status === "admitted") return "Admitted";
  if (status === "waitlisted") return "Waitlisted";
  return "Absent";
}

async function readSnapshot(
  engine: WaitlistServiceApi,
  nowMs: number,
  flags: {
    emailSentCountA: number;
    emailSentCountB: number;
    downgradedAdmitted: boolean;
    capViolated: boolean;
    fifoViolated: boolean;
    duplicateEmailSent: boolean;
  },
): Promise<SpecState> {
  const [stats, allLeads, admittedLeads, waitlistedLeads] = await Promise.all([
    engine.getStats(nowMs),
    engine.listLeads({ limit: 100 }),
    engine.listLeads({ status: "admitted", limit: 100 }),
    engine.listLeads({ status: "waitlisted", limit: 100 }),
  ]);

  const byEmail = new Map(allLeads.map((lead) => [lead.email, lead]));
  const leadA = byEmail.get(EMAIL_A);
  const leadB = byEmail.get(EMAIL_B);
  const leadC = byEmail.get(EMAIL_C);

  const admittedSet = new Set(admittedLeads.map((l) => l.email));
  const waitlistedSet = new Set(waitlistedLeads.map((l) => l.email));
  let disjoint = true;
  for (const email of admittedSet) {
    if (waitlistedSet.has(email)) disjoint = false;
  }
  const waitlistedFifo = waitlistedLeads.every(
    (lead, idx) => idx === 0 || (waitlistedLeads[idx - 1]?.createdAt ?? 0) <= lead.createdAt,
  );
  const indexConsistent =
    disjoint &&
    waitlistedFifo &&
    stats.totalAdmitted === admittedLeads.length &&
    stats.totalWaitlisted === waitlistedLeads.length &&
    allLeads.length === stats.totalAdmitted + stats.totalWaitlisted;

  const bucket = hourBucketForMs(nowMs);
  const cAdmittedThisHour =
    leadC !== undefined &&
    leadC.status === "admitted" &&
    leadC.admittedAt !== null &&
    hourBucketForMs(leadC.admittedAt) === bucket;

  return {
    signups_enabled: stats.policy.signupsEnabled,
    admitted_total: stats.totalAdmitted,
    waitlisted_total: stats.totalWaitlisted,
    admitted_hour: stats.currentHourAdmitted,
    lead_a: toSpecStatus(leadA?.status),
    lead_b: toSpecStatus(leadB?.status),
    lead_c: toSpecStatus(leadC?.status),
    c_admitted_this_hour: cAdmittedThisHour,
    email_sent_a: flags.emailSentCountA > 0,
    email_sent_b: flags.emailSentCountB > 0,
    downgraded_admitted: flags.downgradedAdmitted,
    cap_violated: flags.capViolated,
    fifo_violated: flags.fifoViolated,
    duplicate_email_sent: flags.duplicateEmailSent,
    index_consistent: indexConsistent,
  };
}

export async function run(ctx: DstContext): Promise<void> {
  const rawTable = createMemoryKeystone({ now: () => ctx.now() }).open(WAITLIST_TABLE);
  const cleanEngine = createWaitlistEngine(rawTable, { envDefaults: INITIAL_POLICY });
  const faultEngine = createWaitlistEngine(withTransientReadFaults(rawTable, ctx), {
    envDefaults: INITIAL_POLICY,
  });

  const flags = {
    emailSentCountA: 0,
    emailSentCountB: 0,
    downgradedAdmitted: false,
    capViolated: false,
    fifoViolated: false,
    duplicateEmailSent: false,
  };

  let state = await readSnapshot(cleanEngine, ctx.now(), flags);
  ctx.init(state);

  for (let stepIdx = 0; stepIdx < ctx.steps; stepIdx += 1) {
    // Build list of currently enabled actions matching the formal spec guards.
    const enabled: string[] = ["toggle_signups", "signup_a"];
    if (state.admitted_hour > 0) enabled.push("next_hour");
    if (state.lead_a !== "Absent") enabled.push("signup_b");
    if (state.lead_b !== "Absent" && state.lead_c === "Absent") enabled.push("signup_c");
    if (
      state.lead_a === "Waitlisted" ||
      state.lead_b === "Waitlisted" ||
      state.lead_c === "Waitlisted"
    ) {
      enabled.push("promote_one");
    }
    if (state.lead_b !== "Absent" && state.lead_c !== "Admitted") {
      enabled.push("admit_c");
    }
    if (state.lead_c !== "Absent") {
      enabled.push("delete_c");
    }

    const chosen = enabled[ctx.int(enabled.length)];
    if (chosen === undefined) break;

    // Advance virtual clock by a small deterministic delta for every action (except next_hour).
    if (chosen === "next_hour") {
      const remainder = ONE_HOUR_MS - (ctx.now() % ONE_HOUR_MS);
      ctx.advance(remainder + 100);
    } else {
      ctx.advance(10 + ctx.int(50));
      const nowMs = ctx.now();
      if (chosen === "toggle_signups") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const current = await retryTransient(() => faultEngine.getPolicy());
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(() =>
          faultEngine.setPolicy({ signupsEnabled: !current.signupsEnabled }),
        );
      } else if (chosen === "signup_a" || chosen === "signup_b" || chosen === "signup_c") {
        const email =
          chosen === "signup_a" ? EMAIL_A : chosen === "signup_b" ? EMAIL_B : EMAIL_C;
        const prevStatus =
          email === EMAIL_A ? state.lead_a : email === EMAIL_B ? state.lead_b : state.lead_c;
        const canAdmitBefore =
          state.signups_enabled &&
          state.admitted_total < INITIAL_POLICY.totalCap &&
          state.admitted_hour < INITIAL_POLICY.hourlyCap;

        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() =>
          faultEngine.evaluateSignup({ email, source: "dst", nowMs }),
        );
        if (prevStatus === "Admitted" && !res.admitted) {
          flags.downgradedAdmitted = true;
        }
        if (prevStatus !== "Admitted" && res.admitted && !canAdmitBefore) {
          flags.capViolated = true;
        }
        if (res.waitlisted && res.sendWaitlistEmail) {
          if (email === EMAIL_A) {
            flags.emailSentCountA += 1;
            if (flags.emailSentCountA > 1) flags.duplicateEmailSent = true;
          } else if (email === EMAIL_B) {
            flags.emailSentCountB += 1;
            if (flags.emailSentCountB > 1) flags.duplicateEmailSent = true;
          }
        }
      } else if (chosen === "promote_one") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const beforeWaitlisted = await cleanEngine.listLeads({ status: "waitlisted", limit: 100 });
        const expectedOldest = beforeWaitlisted[0]?.email;
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        const res = await retryTransient(() => faultEngine.promoteNext({ count: 1, nowMs }));
        if (expectedOldest !== undefined && res.promoted[0]?.email !== expectedOldest) {
          flags.fifoViolated = true;
        }
      } else if (chosen === "admit_c") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(() => faultEngine.admitEmails([EMAIL_C], nowMs));
      } else if (chosen === "delete_c") {
        // semguard: -typescript/no-await-in-loop -- deterministic DST step loop executes actions sequentially
        await retryTransient(() => faultEngine.deleteLead(EMAIL_C));
      }
    }

    // semguard: -typescript/no-await-in-loop -- deterministic DST step loop observes state after each step
    state = await readSnapshot(cleanEngine, ctx.now(), flags);
    ctx.step(chosen, state);
  }
}
