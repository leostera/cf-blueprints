import type { JsonValue, TupleKey } from "keystonedb/shared";

export type { JsonValue, TupleKey };

export type DsarRequestKind = "export" | "erasure";
export type DsarRequestStatus = "pending" | "in_progress" | "completed";
export type ErasureTargetStatus = "pending" | "erased";
export type ListOrder = "asc" | "desc";

export interface ConsentRecord {
  readonly subjectHash: string;
  readonly purpose: string;
  readonly policyVersion: number;
  readonly granted: boolean;
  readonly createdAt: number;
  readonly updatedAt: number;
  readonly eventCount: number;
}

export interface ConsentEventRecord {
  readonly eventId: string;
  readonly subjectHash: string;
  readonly purpose: string;
  readonly policyVersion: number;
  readonly granted: boolean;
  readonly recordedAt: number;
}

export interface RecordConsentInput {
  readonly subjectId: string;
  readonly purpose: string;
  readonly policyVersion: number;
  readonly granted: boolean;
  readonly nowMs?: number;
}

export interface RecordConsentResult {
  readonly consent: ConsentRecord;
  readonly event: ConsentEventRecord;
}

export interface GetConsentsInput {
  readonly subjectId: string;
}

export interface GetConsentsResult {
  readonly subjectHash: string;
  readonly consents: readonly ConsentRecord[];
  readonly historyCount: number;
}

export interface ExportedConsentSummary {
  readonly purpose: string;
  readonly policyVersion: number;
  readonly granted: boolean;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface BuildPortableExportInput {
  readonly subjectId: string;
  readonly sources: Readonly<Record<string, unknown>>;
  /** Optional per-source field allowlist. Secret keys are ALWAYS stripped even if listed here. */
  readonly allowedFields?: Readonly<Record<string, readonly string[]>>;
  readonly requestId?: string;
  readonly nowMs?: number;
}

export interface PortableDataExport {
  readonly schemaVersion: 1;
  readonly requestId: string;
  readonly exportedAt: string;
  readonly notice: string;
  readonly consents: readonly ExportedConsentSummary[];
  readonly sources: Readonly<Record<string, JsonValue>>;
  readonly redactedFieldCount: number;
  readonly checksum: string;
}

export interface DsarRequestRecord {
  readonly requestId: string;
  readonly kind: DsarRequestKind;
  readonly subjectHash: string;
  readonly status: DsarRequestStatus;
  readonly targets: readonly string[];
  readonly createdAt: number;
  readonly updatedAt: number;
  readonly completedAt: number | null;
  readonly receiptId: string | null;
  readonly exportChecksum: string | null;
}

export interface ErasureTargetRecord {
  readonly requestId: string;
  readonly target: string;
  readonly status: ErasureTargetStatus;
  readonly updatedAt: number;
  readonly erasedAt: number | null;
}

/**
 * Permanent non-PII erasure receipt stored after GDPR Art. 17 completion.
 * Contains ONLY the SHA-256 subject hash, timestamps, erased target names,
 * and aggregate counts — zero email, name, or raw subject identifier.
 */
export interface ErasureReceiptRecord {
  readonly receiptId: string;
  readonly requestId: string;
  readonly subjectHash: string;
  readonly requestedAt: number;
  readonly completedAt: number;
  readonly erasedTargets: readonly string[];
  readonly consentsRemoved: number;
}

export interface StartErasureInput {
  readonly subjectId: string;
  readonly targets: readonly string[];
  readonly requestId?: string;
  readonly nowMs?: number;
}

export interface StartErasureResult {
  readonly request: DsarRequestRecord;
  readonly targets: readonly ErasureTargetRecord[];
  readonly alreadyExists: boolean;
}

export interface RecordTargetErasedInput {
  readonly requestId: string;
  readonly target: string;
  readonly nowMs?: number;
}

export interface RecordTargetErasedResult {
  readonly request: DsarRequestRecord;
  readonly target: ErasureTargetRecord;
  readonly remainingTargets: readonly string[];
  readonly allTargetsErased: boolean;
}

export interface CompleteErasureInput {
  readonly requestId: string;
  readonly nowMs?: number;
}

export interface CompleteErasureResult {
  readonly request: DsarRequestRecord;
  readonly receipt: ErasureReceiptRecord;
  readonly alreadyCompleted: boolean;
}

export interface GetRequestInput {
  readonly requestId: string;
}

export interface DsarRequestDetail {
  readonly request: DsarRequestRecord;
  readonly targets: readonly ErasureTargetRecord[];
  readonly receipt: ErasureReceiptRecord | null;
}

export interface ListRequestsInput {
  readonly status?: DsarRequestStatus;
  readonly limit?: number;
  readonly order?: ListOrder;
}

export interface VerifyReceiptInput {
  readonly receiptId: string;
}

export interface VerifyReceiptResult {
  readonly valid: boolean;
  readonly receipt: ErasureReceiptRecord | null;
  readonly reason?: "not_found" | "request_missing" | "request_incomplete" | "hash_mismatch";
}

export interface GdprKeystoneMetrics {
  readonly shardCount: number;
  readonly totalRows: number;
  readonly totalLiveBytes: number;
  readonly totalRps: number;
}

export interface GdprStats {
  readonly pendingRequests: number;
  readonly inProgressRequests: number;
  readonly completedRequests: number;
  readonly totalRequests: number;
  readonly totalReceipts: number;
  readonly activeConsents: number;
  readonly keystone?: GdprKeystoneMetrics;
}

export interface PrivacyNoticeNavLink {
  readonly label: string;
  readonly href: string;
}

export interface PrivacyNoticeDataCategory {
  readonly title: string;
  readonly basis: string;
  readonly description: string;
}

export interface PrivacyNoticeSubProcessor {
  readonly name: string;
  readonly purpose: string;
}

export interface PrivacyNoticeRetentionItem {
  readonly category: string;
  readonly policy: string;
}

export interface PrivacyNoticeConfig {
  readonly serviceName?: string;
  readonly controllerName?: string;
  readonly contactEmail?: string;
  readonly domains?: readonly string[];
  readonly updatedDate?: string;
  readonly summary?: string;
  readonly homeUrl?: string;
  readonly footerTagline?: string;
  readonly navLinks?: readonly PrivacyNoticeNavLink[];
  readonly dataCategories?: readonly PrivacyNoticeDataCategory[];
  readonly subProcessors?: readonly PrivacyNoticeSubProcessor[];
  readonly retentionItems?: readonly PrivacyNoticeRetentionItem[];
  readonly exportPath?: string;
  readonly erasurePath?: string;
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

export interface GdprServiceApi {
  recordConsent(input: RecordConsentInput): Promise<RecordConsentResult>;
  getConsents(input: GetConsentsInput): Promise<GetConsentsResult>;
  buildPortableExport(input: BuildPortableExportInput): Promise<PortableDataExport>;
  startErasure(input: StartErasureInput): Promise<StartErasureResult>;
  recordTargetErased(input: RecordTargetErasedInput): Promise<RecordTargetErasedResult>;
  completeErasure(input: CompleteErasureInput): Promise<CompleteErasureResult>;
  getRequest(input: GetRequestInput): Promise<DsarRequestDetail | null>;
  listRequests(input?: ListRequestsInput): Promise<readonly DsarRequestRecord[]>;
  verifyReceipt(input: VerifyReceiptInput): Promise<VerifyReceiptResult>;
  getStats(): Promise<GdprStats>;
}

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const IDENTIFIER_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;
const TARGET_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const PURPOSE_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MAX_EMAIL_LENGTH = 254;
const MAX_SUBJECT_LENGTH = 256;
const MAX_LIST_LIMIT = 1000;
const DEFAULT_LIST_LIMIT = 200;
const MAX_TARGETS = 64;

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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

export function parseSubjectId(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("subjectId must be a non-empty string");
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_SUBJECT_LENGTH) {
    throw new RangeError(`subjectId must be between 1 and ${MAX_SUBJECT_LENGTH} characters`);
  }
  return trimmed;
}

export function parsePurpose(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("purpose must be a string");
  }
  const normalized = raw.trim().toLowerCase();
  if (!PURPOSE_PATTERN.test(normalized)) {
    throw new RangeError(
      `purpose must match ${PURPOSE_PATTERN.source}, got ${JSON.stringify(raw)}`,
    );
  }
  return normalized;
}

export function parsePolicyVersion(raw: unknown): number {
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 1 || raw > 1_000_000) {
    throw new RangeError("policyVersion must be a positive integer");
  }
  return raw;
}

export function parseTargetName(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("target must be a string");
  }
  const normalized = raw.trim().toLowerCase();
  if (!TARGET_PATTERN.test(normalized)) {
    throw new RangeError(`Invalid erasure target name: ${JSON.stringify(raw)}`);
  }
  return normalized;
}

export function parseTargets(raw: unknown): readonly string[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new RangeError("targets must be a non-empty array of target names");
  }
  if (raw.length > MAX_TARGETS) {
    throw new RangeError(`targets cannot exceed ${MAX_TARGETS} entries`);
  }
  const unique = new Set<string>();
  for (const item of raw) {
    unique.add(parseTargetName(item));
  }
  return [...unique].sort((a, b) => a.localeCompare(b));
}

export function parseRequestId(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("requestId must be a string");
  }
  const trimmed = raw.trim();
  if (!IDENTIFIER_PATTERN.test(trimmed)) {
    throw new RangeError(`Invalid requestId: ${JSON.stringify(raw)}`);
  }
  return trimmed;
}

export function parseReceiptId(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("receiptId must be a string");
  }
  const trimmed = raw.trim();
  if (!IDENTIFIER_PATTERN.test(trimmed)) {
    throw new RangeError(`Invalid receiptId: ${JSON.stringify(raw)}`);
  }
  return trimmed;
}

export function parseDsarStatus(raw: unknown): DsarRequestStatus {
  if (raw === "pending" || raw === "in_progress" || raw === "completed") {
    return raw;
  }
  throw new RangeError('status must be "pending", "in_progress", or "completed"');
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

export function parseTimestampMs(raw: unknown): number {
  if (raw === undefined) return Date.now();
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0) {
    throw new RangeError("nowMs must be a non-negative finite epoch millisecond timestamp");
  }
  return Math.floor(raw);
}

const HEX_TABLE: readonly string[] = Array.from({ length: 256 }, (_, i) =>
  i.toString(16).padStart(2, "0"),
);

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digest);
  let out = "";
  for (const byte of view) {
    out += HEX_TABLE[byte] ?? "00";
  }
  return out;
}

/** Computes a deterministic, non-reversible SHA-256 hex hash of a normalized subject identifier. */
export async function hashSubjectId(rawSubjectId: string): Promise<string> {
  const normalized = parseSubjectId(rawSubjectId);
  return sha256Hex(`gdpr-subject:v1:${normalized}`);
}
