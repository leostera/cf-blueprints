import type { JsonValue, TupleKey } from "keystonedb/shared";

export type { JsonValue, TupleKey };

export type ListOrder = "asc" | "desc";
export type SubscriptionStatus = "none" | "active" | "past_due" | "canceled";
export type ReservationStatus = "open" | "committed" | "released";
export type LedgerEntryKind = "grant" | "stripe_purchase" | "usage_commit";

export interface AutoTopUpConfig {
  readonly enabled: boolean;
  readonly thresholdCredits: number;
  readonly topUpCredits: number;
}

export interface AccountBillingRecord {
  readonly accountId: string;
  readonly balanceCredits: number;
  readonly reservedCredits: number;
  readonly monthlyCapCredits: number | null;
  readonly autoTopUp: AutoTopUpConfig | null;
  readonly planId: string;
  readonly stripeCustomerId: string | null;
  readonly stripeSubscriptionId: string | null;
  readonly subscriptionStatus: SubscriptionStatus;
  readonly nextSeq: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface LedgerEntryRecord {
  readonly entryId: string;
  readonly accountId: string;
  readonly seq: number;
  readonly kind: LedgerEntryKind;
  readonly deltaCredits: number;
  readonly balanceAfterCredits: number;
  readonly reason: string;
  readonly idempotencyKey: string | null;
  readonly reservationId: string | null;
  readonly stripeEventId: string | null;
  readonly createdAt: number;
}

export interface ReservationRecord {
  readonly reservationId: string;
  readonly accountId: string;
  readonly reservedCredits: number;
  readonly committedCredits: number | null;
  readonly status: ReservationStatus;
  readonly ledgerEntryId: string | null;
  readonly createdAt: number;
  readonly resolvedAt: number | null;
}

export interface BillingKeystoneMetrics {
  readonly shardCount: number;
  readonly totalRows: number;
  readonly totalLiveBytes: number;
  readonly totalRps: number;
}

export interface AccountBillingSummary {
  readonly accountId: string;
  readonly exists: boolean;
  readonly balanceCredits: number;
  readonly balanceMicroUsd: number;
  readonly reservedCredits: number;
  readonly availableCredits: number;
  readonly availableMicroUsd: number;
  readonly monthlySpentCredits: number;
  readonly currentMonthBucket: string;
  readonly monthlyCapCredits: number | null;
  readonly autoTopUp: AutoTopUpConfig | null;
  readonly planId: string;
  readonly stripeCustomerId: string | null;
  readonly stripeSubscriptionId: string | null;
  readonly subscriptionStatus: SubscriptionStatus;
  readonly creditValueMicroUsd: number;
  readonly createdAt: number | null;
  readonly updatedAt: number | null;
  readonly keystone?: BillingKeystoneMetrics;
}

export interface GrantCreditsInput {
  readonly accountId: string;
  readonly credits: number;
  readonly reason: string;
  readonly idempotencyKey: string;
  readonly nowMs?: number;
}

export interface GrantCreditsResult {
  readonly granted: boolean;
  readonly duplicate: boolean;
  readonly entry: LedgerEntryRecord;
  readonly balanceCredits: number;
  readonly reservedCredits: number;
  readonly availableCredits: number;
}

export interface ReserveCreditsInput {
  readonly accountId: string;
  readonly credits: number;
  readonly reservationId: string;
  readonly nowMs?: number;
}

export type ReserveDenyReason =
  | "insufficient_balance"
  | "monthly_cap_exceeded"
  | "reservation_already_finalized";

export type ReserveCreditsResult =
  | {
      readonly ok: true;
      readonly idempotent: boolean;
      readonly reservation: ReservationRecord;
      readonly balanceCredits: number;
      readonly reservedCredits: number;
      readonly availableCredits: number;
    }
  | {
      readonly ok: false;
      readonly reason: ReserveDenyReason;
      readonly reservation?: ReservationRecord;
      readonly balanceCredits: number;
      readonly reservedCredits: number;
      readonly availableCredits: number;
      readonly monthlySpentCredits: number;
      readonly monthlyCapCredits: number | null;
    };

export interface CommitReservationInput {
  readonly accountId: string;
  readonly reservationId: string;
  readonly actualCredits?: number;
  readonly nowMs?: number;
}

export type CommitDenyReason =
  | "reservation_not_found"
  | "reservation_already_released"
  | "reservation_conflict";

export type CommitReservationResult =
  | {
      readonly ok: true;
      readonly idempotent: boolean;
      readonly reservation: ReservationRecord;
      readonly chargedCredits: number;
      readonly refundedCredits: number;
      readonly balanceCredits: number;
      readonly reservedCredits: number;
      readonly availableCredits: number;
      readonly entry: LedgerEntryRecord | null;
    }
  | {
      readonly ok: false;
      readonly reason: CommitDenyReason;
      readonly reservation?: ReservationRecord;
    };

export interface ReleaseReservationInput {
  readonly accountId: string;
  readonly reservationId: string;
  readonly nowMs?: number;
}

export type ReleaseDenyReason =
  | "reservation_not_found"
  | "reservation_already_committed";

export type ReleaseReservationResult =
  | {
      readonly ok: true;
      readonly idempotent: boolean;
      readonly reservation: ReservationRecord;
      readonly releasedCredits: number;
      readonly balanceCredits: number;
      readonly reservedCredits: number;
      readonly availableCredits: number;
    }
  | {
      readonly ok: false;
      readonly reason: ReleaseDenyReason;
      readonly reservation?: ReservationRecord;
    };

export interface GetSummaryInput {
  readonly accountId: string;
  readonly nowMs?: number;
}

export interface ListLedgerInput {
  readonly accountId: string;
  readonly limit?: number;
  readonly order?: ListOrder;
}

export interface SetLimitsInput {
  readonly accountId: string;
  readonly monthlyCapCredits?: number | null;
  readonly autoTopUp?: AutoTopUpConfig | null;
  readonly nowMs?: number;
}

export interface CreateCheckoutSessionInput {
  readonly accountId: string;
  readonly customerEmail: string;
  readonly planId?: string;
  readonly customCredits?: number;
  readonly successUrl: string;
  readonly cancelUrl: string;
  readonly productPrefix?: string;
}

export interface CheckoutSessionOutput {
  readonly id: string;
  readonly url: string;
  readonly planId: string;
  readonly credits: number;
  readonly priceCents: number;
  readonly discountPercent?: number;
}

export interface CreatePortalSessionInput {
  readonly accountId: string;
  readonly returnUrl: string;
  readonly stripeCustomerId?: string;
}

export interface PortalSessionOutput {
  readonly id: string;
  readonly url: string;
}

export interface ProcessStripeWebhookInput {
  readonly rawBody: string;
  readonly signatureHeader: string | null;
  readonly webhookSecret: string;
  readonly nowMs?: number;
}

export type ProcessStripeWebhookResult =
  | {
      readonly ok: true;
      readonly eventId: string;
      readonly eventType: string;
      readonly duplicate: boolean;
      readonly ignored: boolean;
      readonly accountId: string | null;
      readonly creditsGranted: number;
      readonly balanceCredits?: number;
    }
  | {
      readonly ok: false;
      readonly status: 400;
      readonly error: string;
    };

export interface DeleteAccountInput {
  readonly accountId: string;
}

export interface DeleteAccountResult {
  readonly deleted: boolean;
  readonly accountId: string;
  readonly deletedRecords: number;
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

export interface UsageBillingServiceApi {
  grantCredits(input: GrantCreditsInput): Promise<GrantCreditsResult>;
  reserveCredits(input: ReserveCreditsInput): Promise<ReserveCreditsResult>;
  commitReservation(input: CommitReservationInput): Promise<CommitReservationResult>;
  releaseReservation(input: ReleaseReservationInput): Promise<ReleaseReservationResult>;
  getSummary(input: GetSummaryInput): Promise<AccountBillingSummary>;
  listLedger(input: ListLedgerInput): Promise<readonly LedgerEntryRecord[]>;
  setLimits(input: SetLimitsInput): Promise<AccountBillingSummary>;
  createCheckoutSession(input: CreateCheckoutSessionInput): Promise<CheckoutSessionOutput>;
  createPortalSession(input: CreatePortalSessionInput): Promise<PortalSessionOutput>;
  processStripeWebhook(input: ProcessStripeWebhookInput): Promise<ProcessStripeWebhookResult>;
  deleteAccount(input: DeleteAccountInput): Promise<DeleteAccountResult>;
}

export const MAX_CREDITS_PER_OP = 100_000_000;
export const MAX_MONTHLY_CAP_CREDITS = 100_000_000;

const IDENTIFIER_PATTERN = /^[a-zA-Z0-9._:@/-]{1,128}$/;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MAX_EMAIL_LENGTH = 254;
const MAX_REASON_LENGTH = 128;
const MAX_LIST_LIMIT = 1000;
const DEFAULT_LIST_LIMIT = 50;

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isJsonObject(
  value: JsonValue | undefined,
): value is { readonly [key: string]: JsonValue } {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseAccountId(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("accountId must be a string");
  }
  const trimmed = raw.trim();
  if (!IDENTIFIER_PATTERN.test(trimmed)) {
    throw new RangeError(
      "accountId must be 1-128 characters matching [a-zA-Z0-9._:@/-]",
    );
  }
  return trimmed;
}

export function parseIdentifier(raw: unknown, label: string): string {
  if (typeof raw !== "string") {
    throw new RangeError(`${label} must be a string`);
  }
  const trimmed = raw.trim();
  if (!IDENTIFIER_PATTERN.test(trimmed)) {
    throw new RangeError(
      `${label} must be 1-128 characters matching [a-zA-Z0-9._:@/-]`,
    );
  }
  return trimmed;
}

export function parseReason(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("reason must be a string");
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_REASON_LENGTH) {
    throw new RangeError(`reason must be between 1 and ${MAX_REASON_LENGTH} characters`);
  }
  return trimmed;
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

export function parsePositiveCredits(raw: unknown, label = "credits"): number {
  if (
    typeof raw !== "number" ||
    !Number.isSafeInteger(raw) ||
    raw < 1 ||
    raw > MAX_CREDITS_PER_OP
  ) {
    throw new RangeError(
      `${label} must be a safe integer between 1 and ${MAX_CREDITS_PER_OP}`,
    );
  }
  return raw;
}

export function parseNonNegativeCredits(raw: unknown, label = "credits"): number {
  if (
    typeof raw !== "number" ||
    !Number.isSafeInteger(raw) ||
    raw < 0 ||
    raw > MAX_CREDITS_PER_OP
  ) {
    throw new RangeError(
      `${label} must be a safe integer between 0 and ${MAX_CREDITS_PER_OP}`,
    );
  }
  return raw;
}

export function parseMonthlyCapCredits(raw: unknown): number | null {
  if (raw === null) return null;
  if (
    typeof raw !== "number" ||
    !Number.isSafeInteger(raw) ||
    raw < 0 ||
    raw > MAX_MONTHLY_CAP_CREDITS
  ) {
    throw new RangeError(
      `monthlyCapCredits must be null or a safe integer between 0 and ${MAX_MONTHLY_CAP_CREDITS}`,
    );
  }
  return raw;
}

export function parseAutoTopUpConfig(raw: unknown): AutoTopUpConfig | null {
  if (raw === null) return null;
  if (!isPlainRecord(raw)) {
    throw new RangeError("autoTopUp must be null or an object");
  }
  const enabled = raw["enabled"];
  if (typeof enabled !== "boolean") {
    throw new RangeError("autoTopUp.enabled must be a boolean");
  }
  const thresholdCredits = parseNonNegativeCredits(
    raw["thresholdCredits"],
    "autoTopUp.thresholdCredits",
  );
  const topUpCredits = parsePositiveCredits(raw["topUpCredits"], "autoTopUp.topUpCredits");
  return { enabled, thresholdCredits, topUpCredits };
}

export function parseListOrder(raw: unknown): ListOrder {
  if (raw === "asc" || raw === "desc") return raw;
  throw new RangeError('order must be "asc" or "desc"');
}

export function parseLimit(raw: unknown): number {
  if (raw === undefined) return DEFAULT_LIST_LIMIT;
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 1) {
    throw new RangeError("limit must be a positive integer");
  }
  return Math.min(MAX_LIST_LIMIT, raw);
}

export function parseTimestampMs(raw: unknown): number {
  if (raw === undefined) return Date.now();
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0) {
    throw new RangeError("nowMs must be a non-negative integer epoch millisecond timestamp");
  }
  return raw;
}

export function parseHttpUrl(raw: unknown, label: string): string {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    throw new RangeError(`${label} must be a non-empty URL string`);
  }
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new RangeError(`${label} must be a valid URL`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new RangeError(`${label} must use http: or https:`);
  }
  return parsed.toString();
}

/** UTC month bucket formatted as `YYYY-MM`. */
export function monthBucketForMs(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 7);
}
