import {
  isJsonObject,
  isPlainRecord,
  type FlagshipEvaluator,
  type JsonValue,
  type KeystoneTableLike,
  type TupleKey,
  type WaitlistPolicy,
  type WaitlistPolicyPatch,
} from "./types.js";

export const FLAG_SIGNUPS_ENABLED = "signups-enabled";
export const FLAG_SIGNUP_TOTAL_CAP = "signup-total-cap";
export const FLAG_SIGNUP_HOURLY_CAP = "signup-hourly-cap";

export const DEFAULT_WAITLIST_POLICY: WaitlistPolicy = {
  signupsEnabled: true,
  totalCap: 1000,
  hourlyCap: 300,
};

export interface PolicyEnvVars {
  readonly WAITLIST_SIGNUPS_ENABLED?: string;
  readonly WAITLIST_TOTAL_CAP?: string;
  readonly WAITLIST_HOURLY_CAP?: string;
}

const POLICY_KEY: TupleKey = ["policy"];

function parseCapNumber(raw: unknown, label: string): number {
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < -1) {
    throw new RangeError(`${label} must be an integer >= -1 (-1 for unlimited)`);
  }
  return raw;
}

function parseEnvBoolean(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined) return fallback;
  const normalized = raw.trim().toLowerCase();
  if (normalized === "true" || normalized === "1") return true;
  if (normalized === "false" || normalized === "0") return false;
  return fallback;
}

function parseEnvCap(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim().length === 0) return fallback;
  const parsed = Number(raw.trim());
  if (!Number.isInteger(parsed) || parsed < -1) return fallback;
  return parsed;
}

/** Parses default policy limits from Worker `env` bindings, falling back to safe defaults. */
export function parsePolicyFromEnv(env: PolicyEnvVars): WaitlistPolicy {
  return {
    signupsEnabled: parseEnvBoolean(
      env.WAITLIST_SIGNUPS_ENABLED,
      DEFAULT_WAITLIST_POLICY.signupsEnabled,
    ),
    totalCap: parseEnvCap(env.WAITLIST_TOTAL_CAP, DEFAULT_WAITLIST_POLICY.totalCap),
    hourlyCap: parseEnvCap(env.WAITLIST_HOURLY_CAP, DEFAULT_WAITLIST_POLICY.hourlyCap),
  };
}

/** Parses a runtime policy patch at an RPC or HTTP boundary. Throws RangeError on invalid fields. */
export function parsePolicyPatch(raw: unknown): WaitlistPolicyPatch {
  if (!isPlainRecord(raw)) {
    throw new RangeError("policy patch must be an object");
  }

  let signupsEnabled: boolean | undefined;
  if (raw["signupsEnabled"] !== undefined) {
    if (typeof raw["signupsEnabled"] !== "boolean") {
      throw new RangeError("signupsEnabled must be a boolean");
    }
    signupsEnabled = raw["signupsEnabled"];
  }

  let totalCap: number | undefined;
  if (raw["totalCap"] !== undefined) {
    totalCap = parseCapNumber(raw["totalCap"], "totalCap");
  }

  let hourlyCap: number | undefined;
  if (raw["hourlyCap"] !== undefined) {
    hourlyCap = parseCapNumber(raw["hourlyCap"], "hourlyCap");
  }

  return {
    ...(signupsEnabled === undefined ? {} : { signupsEnabled }),
    ...(totalCap === undefined ? {} : { totalCap }),
    ...(hourlyCap === undefined ? {} : { hourlyCap }),
  };
}

function decodeStoredPolicy(
  value: JsonValue | undefined,
  fallback: WaitlistPolicy,
): WaitlistPolicy {
  if (!isJsonObject(value)) return fallback;
  const enabledRaw = value["signupsEnabled"];
  const totalRaw = value["totalCap"];
  const hourlyRaw = value["hourlyCap"];
  return {
    signupsEnabled: typeof enabledRaw === "boolean" ? enabledRaw : fallback.signupsEnabled,
    totalCap:
      typeof totalRaw === "number" && Number.isInteger(totalRaw) && totalRaw >= -1
        ? totalRaw
        : fallback.totalCap,
    hourlyCap:
      typeof hourlyRaw === "number" && Number.isInteger(hourlyRaw) && hourlyRaw >= -1
        ? hourlyRaw
        : fallback.hourlyCap,
  };
}

function toJsonPolicy(policy: WaitlistPolicy): JsonValue {
  return {
    signupsEnabled: policy.signupsEnabled,
    totalCap: policy.totalCap,
    hourlyCap: policy.hourlyCap,
  };
}

export function mergePolicy(base: WaitlistPolicy, patch?: WaitlistPolicyPatch): WaitlistPolicy {
  if (patch === undefined) return base;
  return {
    signupsEnabled: patch.signupsEnabled ?? base.signupsEnabled,
    totalCap: patch.totalCap ?? base.totalCap,
    hourlyCap: patch.hourlyCap ?? base.hourlyCap,
  };
}

/** Reads the effective runtime policy stored in KeystoneDB `["policy"]`, overlaid on env defaults. */
export async function readPolicy(
  table: KeystoneTableLike,
  envDefaults: WaitlistPolicy,
): Promise<WaitlistPolicy> {
  const stored = await table.get(POLICY_KEY);
  if (!stored.found) return envDefaults;
  return decodeStoredPolicy(stored.value, envDefaults);
}

/** Updates and persists the runtime policy in KeystoneDB `["policy"]`. */
export async function writePolicy(
  table: KeystoneTableLike,
  envDefaults: WaitlistPolicy,
  patch: WaitlistPolicyPatch,
): Promise<WaitlistPolicy> {
  const validated = parsePolicyPatch(patch);
  const current = await readPolicy(table, envDefaults);
  const next = mergePolicy(current, validated);
  await table.put(POLICY_KEY, toJsonPolicy(next));
  return next;
}

/**
 * Optional Flagship feature-flag hook: overlays live feature flags on top of the base waitlist
 * policy, gracefully falling back to the base policy if flag evaluation fails.
 */
export async function resolvePolicyWithFlags(
  base: WaitlistPolicy,
  flags?: FlagshipEvaluator,
): Promise<WaitlistPolicy> {
  if (flags === undefined) return base;
  const [signupsEnabled, totalCap, hourlyCap] = await Promise.all([
    flags.getBooleanValue(FLAG_SIGNUPS_ENABLED, base.signupsEnabled).catch(() => base.signupsEnabled),
    flags.getNumberValue(FLAG_SIGNUP_TOTAL_CAP, base.totalCap).catch(() => base.totalCap),
    flags.getNumberValue(FLAG_SIGNUP_HOURLY_CAP, base.hourlyCap).catch(() => base.hourlyCap),
  ]);
  return {
    signupsEnabled: Boolean(signupsEnabled),
    totalCap: Number.isFinite(totalCap) && totalCap >= -1 ? Math.floor(totalCap) : base.totalCap,
    hourlyCap: Number.isFinite(hourlyCap) && hourlyCap >= -1 ? Math.floor(hourlyCap) : base.hourlyCap,
  };
}
