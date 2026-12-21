import type { JsonValue, TupleKey } from "keystonedb/shared";

export type { JsonValue, TupleKey };

export type ListOrder = "asc" | "desc";
export type AuditResultStatus = "ok" | "denied" | "error";

export interface KeystoneTableLike {
  get(key: TupleKey): Promise<{ readonly found: boolean; readonly value?: JsonValue | undefined }>;
  put(
    key: TupleKey,
    value: JsonValue,
    options?: { readonly ifAbsent?: true },
  ): Promise<unknown>;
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

export interface AdminKeystoneMetrics {
  readonly shardCount: number;
  readonly totalRows: number;
  readonly totalLiveBytes: number;
  readonly totalRps: number;
}

export interface AuditEventRecord {
  readonly id: string;
  readonly actorEmail: string;
  readonly action: string;
  readonly target: string;
  readonly result: AuditResultStatus;
  readonly detail: Readonly<Record<string, JsonValue>> | null;
  readonly createdAt: number;
}

export interface RecordAuditEventInput {
  readonly actorEmail: string;
  readonly action: string;
  readonly target: string;
  readonly result: AuditResultStatus;
  readonly detail?: Readonly<Record<string, JsonValue>> | null;
  readonly id?: string;
  readonly nowMs?: number;
}

export interface ListAuditEventsInput {
  readonly limit?: number;
  readonly order?: ListOrder;
}

export interface SavedQueryRecord {
  readonly id: string;
  readonly name: string;
  readonly sql: string;
  readonly createdBy: string;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface SaveQueryInput {
  readonly id?: string;
  readonly name: string;
  readonly sql: string;
  readonly actorEmail?: string;
  readonly nowMs?: number;
}

export interface ListSavedQueriesInput {
  readonly limit?: number;
}

export interface DeleteSavedQueryInput {
  readonly id: string;
  readonly actorEmail?: string;
  readonly nowMs?: number;
}

export interface DeleteSavedQueryResult {
  readonly deleted: boolean;
  readonly id: string;
}

export interface RegisteredUnitRecord {
  readonly slug: string;
  readonly name: string;
  readonly category: string;
  readonly bindingName: string | null;
  readonly summary: string;
  readonly registeredBy: string;
  readonly registeredAt: number;
  readonly updatedAt: number;
}

export interface RegisterUnitInput {
  readonly slug: string;
  readonly name: string;
  readonly category?: string;
  readonly bindingName?: string | null;
  readonly summary?: string;
  readonly actorEmail?: string;
  readonly nowMs?: number;
}

export interface UnregisterUnitInput {
  readonly slug: string;
  readonly actorEmail?: string;
  readonly nowMs?: number;
}

export interface UnregisterUnitResult {
  readonly deleted: boolean;
  readonly slug: string;
}

export interface AdminCapabilities {
  readonly waitlistBound: boolean;
  readonly analyticsBound: boolean;
}

export interface AdminOverview {
  readonly auditCount: number;
  readonly savedQueryCount: number;
  readonly registeredUnitCount: number;
  readonly units: readonly RegisteredUnitRecord[];
  readonly capabilities: AdminCapabilities;
  readonly generatedAt: number;
  readonly keystone?: AdminKeystoneMetrics;
}

export type WaitlistLeadStatus = "admitted" | "waitlisted";

export interface WaitlistPolicyLike {
  readonly signupsEnabled: boolean;
  readonly totalCap: number;
  readonly hourlyCap: number;
}

export interface WaitlistPolicyPatchLike {
  readonly signupsEnabled?: boolean;
  readonly totalCap?: number;
  readonly hourlyCap?: number;
}

export interface WaitlistLeadLike {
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

export interface WaitlistStatsLike {
  readonly totalAdmitted: number;
  readonly totalWaitlisted: number;
  readonly currentHourAdmitted: number;
  readonly currentHourBucket: string;
  readonly policy: WaitlistPolicyLike;
  readonly keystone?: AdminKeystoneMetrics;
}

export interface PromoteNextResultLike {
  readonly promoted: readonly WaitlistLeadLike[];
  readonly promotedCount: number;
  readonly remainingWaitlisted: number;
  readonly totalAdmitted: number;
}

export interface AdmitEmailsResultLike {
  readonly admittedCount: number;
  readonly admittedEmails: readonly string[];
  readonly alreadyAdmitted: readonly string[];
  readonly invalidEmails: readonly string[];
}

export interface DeleteLeadResultLike {
  readonly deleted: boolean;
  readonly email: string;
}

/**
 * Composable RPC interface matching `blueprints/waitlist`'s `Waitlist` WorkerEntrypoint.
 */
export interface WaitlistRpcBinding {
  getStats(nowMs?: number): Promise<WaitlistStatsLike>;
  listLeads(input?: {
    readonly status?: WaitlistLeadStatus;
    readonly limit?: number;
    readonly order?: ListOrder;
  }): Promise<readonly WaitlistLeadLike[]>;
  promoteNext(input: {
    readonly count: number;
    readonly respectCaps?: boolean;
    readonly nowMs?: number;
  }): Promise<PromoteNextResultLike>;
  admitEmails(emails: readonly string[], nowMs?: number): Promise<AdmitEmailsResultLike>;
  deleteLead(email: string): Promise<DeleteLeadResultLike>;
  getPolicy(): Promise<WaitlistPolicyLike>;
  setPolicy(patch: WaitlistPolicyPatchLike): Promise<WaitlistPolicyLike>;
}

export type AnalyticsRow = Readonly<Record<string, string | number | boolean | null>>;

export interface AnalyticsSqlQueryResponse {
  readonly data?: readonly unknown[];
  readonly statistics?: { readonly elapsed_ms?: number };
}

/**
 * Matches Cloudflare Workers Analytics SQL binding (`bindings.analyticsSql()`) or a custom test runner.
 */
export interface AnalyticsSqlBindingLike {
  query(request: { readonly query: string }): Promise<AnalyticsSqlQueryResponse>;
}

export interface SqlQueryResult {
  readonly columns: readonly string[];
  readonly rows: readonly AnalyticsRow[];
  readonly rowCount: number;
  readonly durationMs: number;
  readonly sql: string;
}

export interface AdminConsoleServiceApi {
  recordAuditEvent(input: RecordAuditEventInput): Promise<AuditEventRecord>;
  listAuditEvents(input?: ListAuditEventsInput): Promise<readonly AuditEventRecord[]>;
  saveQuery(input: SaveQueryInput): Promise<SavedQueryRecord>;
  listSavedQueries(input?: ListSavedQueriesInput): Promise<readonly SavedQueryRecord[]>;
  deleteSavedQuery(input: DeleteSavedQueryInput): Promise<DeleteSavedQueryResult>;
  registerUnit(input: RegisterUnitInput): Promise<RegisteredUnitRecord>;
  listUnits(input?: { readonly limit?: number }): Promise<readonly RegisteredUnitRecord[]>;
  unregisterUnit(input: UnregisterUnitInput): Promise<UnregisterUnitResult>;
  getOverview(nowMs?: number): Promise<AdminOverview>;
}

export const DEFAULT_RPC_ACTOR_EMAIL = "rpc@admin.local";

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/;
const SLUG_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const BINDING_PATTERN = /^[A-Z][A-Z0-9_]{0,63}$/;
const MAX_EMAIL_LENGTH = 254;
const MAX_ACTION_LENGTH = 80;
const MAX_TARGET_LENGTH = 254;
const MAX_NAME_LENGTH = 80;
const MAX_SUMMARY_LENGTH = 240;
const MAX_LIST_LIMIT = 1000;
const DEFAULT_LIST_LIMIT = 100;

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isJsonValue(value: unknown): value is JsonValue {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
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

export function parseActorEmail(raw: unknown, fallback = DEFAULT_RPC_ACTOR_EMAIL): string {
  if (raw === undefined) return fallback;
  return parseNormalizedEmail(raw);
}

export function parseEntityId(raw: unknown, label = "id"): string {
  if (typeof raw !== "string") {
    throw new RangeError(`${label} must be a string`);
  }
  const trimmed = raw.trim();
  if (!ID_PATTERN.test(trimmed)) {
    throw new RangeError(
      `${label} must be 1-80 chars starting with alphanumeric (letters, digits, ., _, -)`,
    );
  }
  return trimmed;
}

export function parseUnitSlug(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("slug must be a string");
  }
  const trimmed = raw.trim().toLowerCase();
  if (!SLUG_PATTERN.test(trimmed)) {
    throw new RangeError("slug must be lowercase kebab-case (e.g. waitlist, usage-billing)");
  }
  return trimmed;
}

export function parseBindingName(raw: unknown): string | null {
  if (raw === undefined || raw === null || raw === "") return null;
  if (typeof raw !== "string") {
    throw new RangeError("bindingName must be a string or null");
  }
  const trimmed = raw.trim();
  if (!BINDING_PATTERN.test(trimmed)) {
    throw new RangeError("bindingName must be UPPER_SNAKE_CASE");
  }
  return trimmed;
}

export function parseNonEmptyText(raw: unknown, label: string, maxLength: number): string {
  if (typeof raw !== "string") {
    throw new RangeError(`${label} must be a string`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLength) {
    throw new RangeError(`${label} must be between 1 and ${maxLength} characters`);
  }
  return trimmed;
}

export function parseAction(raw: unknown): string {
  return parseNonEmptyText(raw, "action", MAX_ACTION_LENGTH);
}

export function parseTarget(raw: unknown): string {
  return parseNonEmptyText(raw, "target", MAX_TARGET_LENGTH);
}

export function parseName(raw: unknown, label = "name"): string {
  return parseNonEmptyText(raw, label, MAX_NAME_LENGTH);
}

export function parseSummary(raw: unknown): string {
  if (raw === undefined || raw === null) return "";
  if (typeof raw !== "string") {
    throw new RangeError("summary must be a string");
  }
  const trimmed = raw.trim();
  if (trimmed.length > MAX_SUMMARY_LENGTH) {
    throw new RangeError(`summary must be at most ${MAX_SUMMARY_LENGTH} characters`);
  }
  return trimmed;
}

export function parseAuditResult(raw: unknown): AuditResultStatus {
  if (raw === "ok" || raw === "denied" || raw === "error") {
    return raw;
  }
  throw new RangeError('result must be "ok", "denied", or "error"');
}

export function parseDetail(raw: unknown): Readonly<Record<string, JsonValue>> | null {
  if (raw === undefined || raw === null) return null;
  if (!isPlainRecord(raw)) {
    throw new RangeError("detail must be a JSON object or null");
  }
  const out: Record<string, JsonValue> = {};
  for (const [key, val] of Object.entries(raw)) {
    if (!isJsonValue(val)) {
      throw new RangeError(`detail[${JSON.stringify(key)}] must be a valid JSON value`);
    }
    out[key] = val;
  }
  return out;
}

export function parseListOrder(raw: unknown): ListOrder {
  if (raw === "asc" || raw === "desc") {
    return raw;
  }
  throw new RangeError('order must be "asc" or "desc"');
}

export function parseLimit(raw: unknown, defaultLimit = DEFAULT_LIST_LIMIT): number {
  if (raw === undefined) return defaultLimit;
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 1) {
    throw new RangeError("limit must be a positive number");
  }
  return Math.min(MAX_LIST_LIMIT, Math.floor(raw));
}

export function parseTimestampMs(raw: unknown): number {
  if (raw === undefined) return Date.now();
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0) {
    throw new RangeError("nowMs must be a non-negative finite epoch millisecond timestamp");
  }
  return Math.floor(raw);
}

export function parseLeadStatus(raw: unknown): WaitlistLeadStatus {
  if (raw === "admitted" || raw === "waitlisted") {
    return raw;
  }
  throw new RangeError('status must be "admitted" or "waitlisted"');
}

export function parsePromoteCount(raw: unknown): number {
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 0 || raw > MAX_LIST_LIMIT) {
    throw new RangeError(`count must be an integer between 0 and ${MAX_LIST_LIMIT}`);
  }
  return raw;
}

export function parseWaitlistPolicyPatch(raw: unknown): WaitlistPolicyPatchLike {
  if (!isPlainRecord(raw)) {
    throw new RangeError("policy patch must be a JSON object");
  }
  const patch: { signupsEnabled?: boolean; totalCap?: number; hourlyCap?: number } = {};
  if (raw["signupsEnabled"] !== undefined) {
    if (typeof raw["signupsEnabled"] !== "boolean") {
      throw new RangeError("signupsEnabled must be a boolean");
    }
    patch.signupsEnabled = raw["signupsEnabled"];
  }
  if (raw["totalCap"] !== undefined) {
    const cap = raw["totalCap"];
    if (typeof cap !== "number" || !Number.isInteger(cap) || cap < -1) {
      throw new RangeError("totalCap must be an integer >= -1");
    }
    patch.totalCap = cap;
  }
  if (raw["hourlyCap"] !== undefined) {
    const cap = raw["hourlyCap"];
    if (typeof cap !== "number" || !Number.isInteger(cap) || cap < -1) {
      throw new RangeError("hourlyCap must be an integer >= -1");
    }
    patch.hourlyCap = cap;
  }
  if (
    patch.signupsEnabled === undefined &&
    patch.totalCap === undefined &&
    patch.hourlyCap === undefined
  ) {
    throw new RangeError("policy patch must include signupsEnabled, totalCap, or hourlyCap");
  }
  return patch;
}
