import type { JsonValue, TupleKey } from "keystonedb/shared";

export type { JsonValue, TupleKey };

export type WaitlistLeadStatus = "admitted" | "waitlisted";
export type WaitlistDenyReason = "closed" | "total_cap" | "hourly_cap";
export type ListOrder = "asc" | "desc";

export interface WaitlistPolicy {
  readonly signupsEnabled: boolean;
  /** Maximum total admitted leads. `-1` means unlimited; `0` pauses new admissions. */
  readonly totalCap: number;
  /** Maximum admitted leads per UTC hour bucket. `-1` means unlimited; `0` pauses new admissions. */
  readonly hourlyCap: number;
}

export interface WaitlistPolicyPatch {
  readonly signupsEnabled?: boolean;
  readonly totalCap?: number;
  readonly hourlyCap?: number;
}

export interface FlagshipEvaluator {
  getBooleanValue(flagKey: string, defaultValue: boolean): Promise<boolean>;
  getNumberValue(flagKey: string, defaultValue: number): Promise<number>;
}

export interface WaitlistLeadRecord {
  readonly email: string;
  readonly status: WaitlistLeadStatus;
  readonly source: string;
  readonly metadata: Readonly<Record<string, JsonValue>> | null;
  readonly createdAt: number;
  readonly updatedAt: number;
  readonly admittedAt: number | null;
  readonly waitlistEmailSentAt: number | null;
  readonly attempts: number;
}

export interface EvaluateSignupInput {
  readonly email: string;
  readonly source?: string;
  readonly metadata?: Readonly<Record<string, JsonValue>>;
  readonly limits?: WaitlistPolicyPatch;
  readonly nowMs?: number;
}

export type EvaluateSignupResult =
  | {
      readonly admitted: true;
      readonly waitlisted: false;
      readonly sendWaitlistEmail: false;
      readonly alreadyAdmitted: boolean;
      readonly email: string;
      readonly lead: WaitlistLeadRecord;
    }
  | {
      readonly admitted: false;
      readonly waitlisted: true;
      readonly sendWaitlistEmail: boolean;
      readonly reason: WaitlistDenyReason;
      readonly email: string;
      readonly lead: WaitlistLeadRecord;
    };

export interface PromoteNextInput {
  readonly count: number;
  /** When true, respects current `signupsEnabled`, `totalCap`, and `hourlyCap`. Defaults to false (explicit operator promotion). */
  readonly respectCaps?: boolean;
  readonly nowMs?: number;
}

export interface PromoteNextResult {
  readonly promoted: readonly WaitlistLeadRecord[];
  readonly promotedCount: number;
  readonly remainingWaitlisted: number;
  readonly totalAdmitted: number;
}

export interface AdmitEmailsResult {
  readonly admittedCount: number;
  readonly admittedEmails: readonly string[];
  readonly alreadyAdmitted: readonly string[];
  readonly invalidEmails: readonly string[];
}

export interface ListLeadsInput {
  readonly status?: WaitlistLeadStatus;
  readonly limit?: number;
  readonly order?: ListOrder;
}

export interface WaitlistKeystoneMetrics {
  readonly shardCount: number;
  readonly totalRows: number;
  readonly totalLiveBytes: number;
  readonly totalRps: number;
}

export interface WaitlistStats {
  readonly totalAdmitted: number;
  readonly totalWaitlisted: number;
  readonly currentHourAdmitted: number;
  readonly currentHourBucket: string;
  readonly policy: WaitlistPolicy;
  readonly keystone?: WaitlistKeystoneMetrics;
}

export interface DeleteLeadResult {
  readonly deleted: boolean;
  readonly email: string;
}

export interface KeystoneTableLike {
  get(key: TupleKey): Promise<{ readonly found: boolean; readonly value?: JsonValue | undefined }>;
  put(key: TupleKey, value: JsonValue): Promise<unknown>;
  rm(key: TupleKey): Promise<unknown>;
  count(prefix: TupleKey): Promise<{ readonly count: number }>;
  scan(
    prefix: TupleKey,
    options?: { readonly limit?: number; readonly direction?: "asc" | "desc" },
  ): Promise<{
    readonly entries: ReadonlyArray<{ readonly key: TupleKey; readonly value: JsonValue }>;
    readonly cursor: string | null;
  }>;
  stats?(): Promise<{
    readonly routeCount: number;
    readonly totalRows: number;
    readonly totalLiveBytes: number;
    readonly totalRps: number;
  }>;
}

export interface WaitlistServiceApi {
  evaluateSignup(input: EvaluateSignupInput): Promise<EvaluateSignupResult>;
  promoteNext(input: PromoteNextInput): Promise<PromoteNextResult>;
  admitEmails(emails: readonly string[], nowMs?: number): Promise<AdmitEmailsResult>;
  listLeads(input?: ListLeadsInput): Promise<readonly WaitlistLeadRecord[]>;
  getStats(nowMs?: number): Promise<WaitlistStats>;
  deleteLead(email: string): Promise<DeleteLeadResult>;
  getPolicy(): Promise<WaitlistPolicy>;
  setPolicy(patch: WaitlistPolicyPatch): Promise<WaitlistPolicy>;
}

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MAX_EMAIL_LENGTH = 254;
const MAX_SOURCE_LENGTH = 64;
const MAX_LIST_LIMIT = 1000;
const DEFAULT_LIST_LIMIT = 200;
const MAX_TIMESTAMP_MS = Date.UTC(9999, 11, 31, 23, 59, 59, 999);

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isJsonValue(value: unknown): value is JsonValue {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean"
  ) {
    return true;
  }
  if (typeof value === "number") {
    return Number.isFinite(value);
  }
  if (Array.isArray(value)) {
    return value.every((item) => isJsonValue(item));
  }
  if (isPlainRecord(value)) {
    return Object.values(value).every((item) => isJsonValue(item));
  }
  return false;
}

export function isJsonObject(
  value: JsonValue | undefined,
): value is { readonly [key: string]: JsonValue } {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Parses and normalizes an email address (lowercase, trimmed). Throws RangeError on invalid input. */
export function parseNormalizedEmail(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("email must be a string");
  }
  const normalized = raw.trim().toLowerCase();
  if (
    normalized.length === 0 ||
    normalized.length > MAX_EMAIL_LENGTH ||
    !EMAIL_PATTERN.test(normalized)
  ) {
    throw new RangeError(`Invalid email address: ${JSON.stringify(raw)}`);
  }
  return normalized;
}

export function parseSource(raw: unknown): string {
  if (raw === undefined) return "web";
  if (typeof raw !== "string") {
    throw new RangeError("source must be a string");
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_SOURCE_LENGTH) {
    throw new RangeError(`source must be between 1 and ${MAX_SOURCE_LENGTH} characters`);
  }
  return trimmed;
}

export function parseMetadata(
  raw: unknown,
): Readonly<Record<string, JsonValue>> | null {
  if (raw === undefined || raw === null) return null;
  if (!isPlainRecord(raw)) {
    throw new RangeError("metadata must be a JSON object");
  }
  const out: Record<string, JsonValue> = {};
  for (const [key, val] of Object.entries(raw)) {
    if (!isJsonValue(val)) {
      throw new RangeError(`metadata[${JSON.stringify(key)}] must be a valid JSON value`);
    }
    out[key] = val;
  }
  return out;
}

export function parseLeadStatus(raw: unknown): WaitlistLeadStatus {
  if (raw === "admitted" || raw === "waitlisted") {
    return raw;
  }
  throw new RangeError('status must be "admitted" or "waitlisted"');
}

export function parseListOrder(raw: unknown): ListOrder {
  if (raw === "asc" || raw === "desc") {
    return raw;
  }
  throw new RangeError('order must be "asc" or "desc"');
}

export function parseLimit(raw: unknown): number {
  if (raw === undefined) return DEFAULT_LIST_LIMIT;
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 1) {
    throw new RangeError("limit must be a positive number");
  }
  return Math.min(MAX_LIST_LIMIT, Math.floor(raw));
}

export function parsePromoteCount(raw: unknown): number {
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 0 || raw > MAX_LIST_LIMIT) {
    throw new RangeError(`count must be an integer between 0 and ${MAX_LIST_LIMIT}`);
  }
  return raw;
}

export function parseTimestampMs(raw: unknown): number {
  if (raw === undefined) return Date.now();
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0 || raw > MAX_TIMESTAMP_MS) {
    throw new RangeError(
      "nowMs must be a finite epoch millisecond timestamp between 0 and 9999-12-31T23:59:59.999Z",
    );
  }
  return Math.floor(raw);
}

/** UTC hour bucket formatted as `YYYY-MM-DDTHH`. */
export function hourBucketForMs(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 13);
}
