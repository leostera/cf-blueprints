/**
 * Usage Billing & integer credit ledger engine backed by KeystoneDB (self-splitting SQLite DO shards).
 *
 * Key layout in the `"usage_billing"` KeystoneDB table:
 * - `["account", accountId]`                       -> AccountBillingRecord
 * - `["ledger", accountId, seq, entryId]`          -> LedgerEntryRecord (immutable append-only)
 * - `["idempotency", accountId, idempotencyKey]`   -> LedgerEntryRecord (deduplication index)
 * - `["reservation", accountId, reservationId]`    -> ReservationRecord (two-phase hold)
 * - `["month_usage", accountId, monthBucket]`      -> `{ spentCredits, updatedAt }`
 * - `["stripe_event", eventId]`                    -> StripeEventRecord (webhook deduplication)
 * - `["stripe_customer", stripeCustomerId]`        -> `{ accountId }` (reverse customer lookup)
 */

import {
  calculateUpfrontCreditPack,
  CREDIT_VALUE_MICRO_USD,
  creditsToMicroUsd,
  DEFAULT_BILLING_PLANS,
  getBillingPlan,
  type BillingPlan,
} from "./pricing.js";
import {
  createStripeCheckoutSession,
  createStripePortalSession,
  verifyStripeWebhookSignature,
} from "./stripe.js";
import {
  isJsonObject,
  isPlainRecord,
  MAX_CREDITS_PER_OP,
  monthBucketForMs,
  parseAccountId,
  parseAutoTopUpConfig,
  parseHttpUrl,
  parseIdentifier,
  parseLimit,
  parseListOrder,
  parseMonthlyCapCredits,
  parseNonNegativeCredits,
  parseNormalizedEmail,
  parsePositiveCredits,
  parseReason,
  parseTimestampMs,
  type AccountBillingRecord,
  type AccountBillingSummary,
  type AutoTopUpConfig,
  type CheckoutSessionOutput,
  type CommitReservationInput,
  type CommitReservationResult,
  type CreateCheckoutSessionInput,
  type CreatePortalSessionInput,
  type DeleteAccountInput,
  type DeleteAccountResult,
  type GetSummaryInput,
  type GrantCreditsInput,
  type GrantCreditsResult,
  type JsonValue,
  type KeystoneTableLike,
  type LedgerEntryKind,
  type LedgerEntryRecord,
  type ListLedgerInput,
  type PortalSessionOutput,
  type ProcessStripeWebhookInput,
  type ProcessStripeWebhookResult,
  type ReleaseReservationInput,
  type ReleaseReservationResult,
  type ReservationRecord,
  type ReservationStatus,
  type ReserveCreditsInput,
  type ReserveCreditsResult,
  type SetLimitsInput,
  type SubscriptionStatus,
  type TupleKey,
  type UsageBillingServiceApi,
} from "./types.js";

export const BILLING_TABLE = "usage_billing";

interface StripeEventRecord {
  readonly eventId: string;
  readonly eventType: string;
  readonly accountId: string | null;
  readonly creditsGranted: number;
  readonly ledgerEntryId: string | null;
  readonly processedAt: number;
}

interface PendingWrite {
  readonly key: TupleKey;
  readonly value: JsonValue;
}

interface StoredAccountRecord extends AccountBillingRecord {
  readonly pendingWrites: readonly PendingWrite[];
}

function accountKey(accountId: string): TupleKey {
  return ["account", accountId];
}

function ledgerKey(accountId: string, seq: number, entryId: string): TupleKey {
  return ["ledger", accountId, seq, entryId];
}

function idempotencyKeyTuple(accountId: string, key: string): TupleKey {
  return ["idempotency", accountId, key];
}

function reservationKey(accountId: string, reservationId: string): TupleKey {
  return ["reservation", accountId, reservationId];
}

function monthUsageKey(accountId: string, monthBucket: string): TupleKey {
  return ["month_usage", accountId, monthBucket];
}

function stripeEventKey(eventId: string): TupleKey {
  return ["stripe_event", eventId];
}

function stripeCustomerKey(stripeCustomerId: string): TupleKey {
  return ["stripe_customer", stripeCustomerId];
}

function defaultAccount(accountId: string, nowMs: number): StoredAccountRecord {
  return {
    accountId,
    balanceCredits: 0,
    reservedCredits: 0,
    monthlyCapCredits: null,
    autoTopUp: null,
    planId: "payg",
    stripeCustomerId: null,
    stripeSubscriptionId: null,
    subscriptionStatus: "none",
    nextSeq: 1,
    createdAt: nowMs,
    updatedAt: nowMs,
    pendingWrites: [],
  };
}

function toJsonTupleKey(key: TupleKey): JsonValue {
  const out: (string | number)[] = [];
  for (const seg of key) {
    if (typeof seg === "string" || typeof seg === "number") {
      out.push(seg);
    } else {
      throw new RangeError("Unsupported non-JSON tuple key segment in pending write");
    }
  }
  return out;
}

function toJsonPendingWrites(writes: readonly PendingWrite[]): JsonValue {
  return writes.map((item) => ({
    key: toJsonTupleKey(item.key),
    value: item.value,
  }));
}

function decodePendingWrites(raw: JsonValue | undefined): readonly PendingWrite[] {
  if (!Array.isArray(raw)) return [];
  const out: PendingWrite[] = [];
  for (const item of raw) {
    if (!isJsonObject(item)) continue;
    const keyRaw = item["key"];
    if (!Array.isArray(keyRaw) || keyRaw.length === 0) continue;
    const key: (string | number)[] = [];
    let validKey = true;
    for (const seg of keyRaw) {
      if (typeof seg === "string" || (typeof seg === "number" && Number.isSafeInteger(seg))) {
        key.push(seg);
      } else {
        validKey = false;
        break;
      }
    }
    if (!validKey) continue;
    const value = item["value"];
    if (value === undefined) continue;
    out.push({ key, value });
  }
  return out;
}

function toJsonAutoTopUp(cfg: AutoTopUpConfig | null): JsonValue {
  if (cfg === null) return null;
  return {
    enabled: cfg.enabled,
    thresholdCredits: cfg.thresholdCredits,
    topUpCredits: cfg.topUpCredits,
  };
}

function toJsonAccount(record: StoredAccountRecord): JsonValue {
  return {
    accountId: record.accountId,
    balanceCredits: record.balanceCredits,
    reservedCredits: record.reservedCredits,
    monthlyCapCredits: record.monthlyCapCredits,
    autoTopUp: toJsonAutoTopUp(record.autoTopUp),
    planId: record.planId,
    stripeCustomerId: record.stripeCustomerId,
    stripeSubscriptionId: record.stripeSubscriptionId,
    subscriptionStatus: record.subscriptionStatus,
    nextSeq: record.nextSeq,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    ...(record.pendingWrites.length > 0
      ? { pendingWrites: toJsonPendingWrites(record.pendingWrites) }
      : {}),
  };
}

function decodeSubscriptionStatus(raw: JsonValue | undefined): SubscriptionStatus {
  if (raw === "active" || raw === "past_due" || raw === "canceled" || raw === "none") {
    return raw;
  }
  return "none";
}

function decodeAutoTopUp(raw: JsonValue | undefined): AutoTopUpConfig | null {
  if (!isJsonObject(raw)) return null;
  const enabled = raw["enabled"];
  const thresholdCredits = raw["thresholdCredits"];
  const topUpCredits = raw["topUpCredits"];
  if (
    typeof enabled !== "boolean" ||
    typeof thresholdCredits !== "number" ||
    !Number.isSafeInteger(thresholdCredits) ||
    thresholdCredits < 0 ||
    typeof topUpCredits !== "number" ||
    !Number.isSafeInteger(topUpCredits) ||
    topUpCredits < 1
  ) {
    return null;
  }
  return { enabled, thresholdCredits, topUpCredits };
}

function decodeAccount(value: JsonValue | undefined): StoredAccountRecord | null {
  if (!isJsonObject(value)) return null;
  const accountId = value["accountId"];
  if (typeof accountId !== "string" || accountId.length === 0) return null;

  const balanceRaw = value["balanceCredits"];
  const reservedRaw = value["reservedCredits"];
  const capRaw = value["monthlyCapCredits"];
  const planRaw = value["planId"];
  const customerRaw = value["stripeCustomerId"];
  const subRaw = value["stripeSubscriptionId"];
  const seqRaw = value["nextSeq"];
  const createdRaw = value["createdAt"];
  const updatedRaw = value["updatedAt"];

  return {
    accountId,
    balanceCredits:
      typeof balanceRaw === "number" && Number.isSafeInteger(balanceRaw) && balanceRaw >= 0
        ? balanceRaw
        : 0,
    reservedCredits:
      typeof reservedRaw === "number" && Number.isSafeInteger(reservedRaw) && reservedRaw >= 0
        ? reservedRaw
        : 0,
    monthlyCapCredits:
      typeof capRaw === "number" && Number.isSafeInteger(capRaw) && capRaw >= 0
        ? capRaw
        : null,
    autoTopUp: decodeAutoTopUp(value["autoTopUp"]),
    planId: typeof planRaw === "string" && planRaw.length > 0 ? planRaw : "payg",
    stripeCustomerId: typeof customerRaw === "string" && customerRaw.length > 0 ? customerRaw : null,
    stripeSubscriptionId: typeof subRaw === "string" && subRaw.length > 0 ? subRaw : null,
    subscriptionStatus: decodeSubscriptionStatus(value["subscriptionStatus"]),
    nextSeq:
      typeof seqRaw === "number" && Number.isSafeInteger(seqRaw) && seqRaw >= 1 ? seqRaw : 1,
    createdAt: typeof createdRaw === "number" && Number.isSafeInteger(createdRaw) ? createdRaw : 0,
    updatedAt: typeof updatedRaw === "number" && Number.isSafeInteger(updatedRaw) ? updatedRaw : 0,
    pendingWrites: decodePendingWrites(value["pendingWrites"]),
  };
}

function toJsonLedgerEntry(entry: LedgerEntryRecord): JsonValue {
  return {
    entryId: entry.entryId,
    accountId: entry.accountId,
    seq: entry.seq,
    kind: entry.kind,
    deltaCredits: entry.deltaCredits,
    balanceAfterCredits: entry.balanceAfterCredits,
    reason: entry.reason,
    idempotencyKey: entry.idempotencyKey,
    reservationId: entry.reservationId,
    stripeEventId: entry.stripeEventId,
    createdAt: entry.createdAt,
  };
}

function decodeLedgerKind(raw: JsonValue | undefined): LedgerEntryKind {
  if (raw === "grant" || raw === "stripe_purchase" || raw === "usage_commit") {
    return raw;
  }
  return "grant";
}

function decodeLedgerEntry(value: JsonValue | undefined): LedgerEntryRecord | null {
  if (!isJsonObject(value)) return null;
  const entryId = value["entryId"];
  const accountId = value["accountId"];
  const seq = value["seq"];
  const deltaCredits = value["deltaCredits"];
  const balanceAfterCredits = value["balanceAfterCredits"];
  const reason = value["reason"];
  const createdAt = value["createdAt"];

  if (
    typeof entryId !== "string" ||
    typeof accountId !== "string" ||
    typeof seq !== "number" ||
    !Number.isSafeInteger(seq) ||
    typeof deltaCredits !== "number" ||
    !Number.isSafeInteger(deltaCredits) ||
    typeof balanceAfterCredits !== "number" ||
    !Number.isSafeInteger(balanceAfterCredits) ||
    typeof reason !== "string" ||
    typeof createdAt !== "number" ||
    !Number.isSafeInteger(createdAt)
  ) {
    return null;
  }

  const idemRaw = value["idempotencyKey"];
  const resRaw = value["reservationId"];
  const stripeRaw = value["stripeEventId"];

  return {
    entryId,
    accountId,
    seq,
    kind: decodeLedgerKind(value["kind"]),
    deltaCredits,
    balanceAfterCredits,
    reason,
    idempotencyKey: typeof idemRaw === "string" ? idemRaw : null,
    reservationId: typeof resRaw === "string" ? resRaw : null,
    stripeEventId: typeof stripeRaw === "string" ? stripeRaw : null,
    createdAt,
  };
}

function toJsonReservation(record: ReservationRecord): JsonValue {
  return {
    reservationId: record.reservationId,
    accountId: record.accountId,
    reservedCredits: record.reservedCredits,
    committedCredits: record.committedCredits,
    status: record.status,
    ledgerEntryId: record.ledgerEntryId,
    createdAt: record.createdAt,
    resolvedAt: record.resolvedAt,
  };
}

function decodeReservationStatus(raw: JsonValue | undefined): ReservationStatus {
  if (raw === "open" || raw === "committed" || raw === "released") {
    return raw;
  }
  return "open";
}

function decodeReservation(value: JsonValue | undefined): ReservationRecord | null {
  if (!isJsonObject(value)) return null;
  const reservationId = value["reservationId"];
  const accountId = value["accountId"];
  const reservedCredits = value["reservedCredits"];
  const createdAt = value["createdAt"];
  if (
    typeof reservationId !== "string" ||
    typeof accountId !== "string" ||
    typeof reservedCredits !== "number" ||
    !Number.isSafeInteger(reservedCredits) ||
    reservedCredits < 1 ||
    typeof createdAt !== "number" ||
    !Number.isSafeInteger(createdAt)
  ) {
    return null;
  }
  const committedRaw = value["committedCredits"];
  const ledgerEntryRaw = value["ledgerEntryId"];
  const resolvedRaw = value["resolvedAt"];
  return {
    reservationId,
    accountId,
    reservedCredits,
    committedCredits:
      typeof committedRaw === "number" && Number.isSafeInteger(committedRaw) ? committedRaw : null,
    status: decodeReservationStatus(value["status"]),
    ledgerEntryId: typeof ledgerEntryRaw === "string" ? ledgerEntryRaw : null,
    createdAt,
    resolvedAt:
      typeof resolvedRaw === "number" && Number.isSafeInteger(resolvedRaw) ? resolvedRaw : null,
  };
}

function decodeStripeEvent(value: JsonValue | undefined): StripeEventRecord | null {
  if (!isJsonObject(value)) return null;
  const eventId = value["eventId"];
  const eventType = value["eventType"];
  const creditsGranted = value["creditsGranted"];
  const processedAt = value["processedAt"];
  if (
    typeof eventId !== "string" ||
    typeof eventType !== "string" ||
    typeof creditsGranted !== "number" ||
    !Number.isSafeInteger(creditsGranted) ||
    typeof processedAt !== "number" ||
    !Number.isSafeInteger(processedAt)
  ) {
    return null;
  }
  const accRaw = value["accountId"];
  const entryRaw = value["ledgerEntryId"];
  return {
    eventId,
    eventType,
    accountId: typeof accRaw === "string" ? accRaw : null,
    creditsGranted,
    ledgerEntryId: typeof entryRaw === "string" ? entryRaw : null,
    processedAt,
  };
}

function decodeMonthSpent(value: JsonValue | undefined): number {
  if (!isJsonObject(value)) return 0;
  const raw = value["spentCredits"];
  return typeof raw === "number" && Number.isSafeInteger(raw) && raw >= 0 ? raw : 0;
}

async function readAccount(
  table: KeystoneTableLike,
  accountId: string,
): Promise<StoredAccountRecord | null> {
  const res = await table.get(accountKey(accountId));
  if (!res.found) return null;
  return decodeAccount(res.value);
}

/**
 * Replays any pending secondary writes committed in the account WAL and clears the WAL.
 * All secondary writes are deterministic absolute puts, so replay is 100% idempotent
 * even across repeated mid-write transient faults.
 */
async function flushPendingWrites(
  table: KeystoneTableLike,
  account: StoredAccountRecord,
): Promise<StoredAccountRecord> {
  if (account.pendingWrites.length === 0) {
    return account;
  }
  for (const item of account.pendingWrites) {
    // semguard: -typescript/no-await-in-loop -- deterministic sequential WAL replay ensures crash-safe secondary materialization
    await table.put(item.key, item.value);
  }
  const clean: StoredAccountRecord = {
    ...account,
    pendingWrites: [],
  };
  await table.put(accountKey(account.accountId), toJsonAccount(clean));
  return clean;
}

async function recoverAccount(
  table: KeystoneTableLike,
  accountId: string,
): Promise<StoredAccountRecord | null> {
  const existing = await readAccount(table, accountId);
  if (existing === null) return null;
  return flushPendingWrites(table, existing);
}

async function commitAccountMutation(
  table: KeystoneTableLike,
  nextAccount: StoredAccountRecord,
  secondaryWrites: readonly PendingWrite[],
): Promise<StoredAccountRecord> {
  const withWal: StoredAccountRecord = {
    ...nextAccount,
    pendingWrites: secondaryWrites,
  };
  // Single-row atomic commit point on ["account", accountId].
  await table.put(accountKey(nextAccount.accountId), toJsonAccount(withWal));
  return flushPendingWrites(table, withWal);
}

async function readMonthSpent(
  table: KeystoneTableLike,
  accountId: string,
  monthBucket: string,
): Promise<number> {
  const res = await table.get(monthUsageKey(accountId, monthBucket));
  if (!res.found) return 0;
  return decodeMonthSpent(res.value);
}

function makeEntryId(seq: number, kind: LedgerEntryKind, suffix?: string): string {
  const cleanSuffix =
    suffix !== undefined && suffix.length > 0
      ? suffix.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 48)
      : "";
  return cleanSuffix.length > 0 ? `${kind}_${seq}_${cleanSuffix}` : `${kind}_${seq}`;
}

function extractMetaString(
  sources: readonly (Record<string, unknown> | null)[],
  key: string,
): string | null {
  for (const src of sources) {
    if (src === null) continue;
    const val = src[key];
    if (typeof val === "string" && val.trim().length > 0) {
      return val.trim();
    }
  }
  return null;
}

function parseStripeCreditsMetadata(
  sources: readonly (Record<string, unknown> | null)[],
  plan: BillingPlan | null,
): number | null {
  let rawCredits: unknown = undefined;
  for (const src of sources) {
    if (src !== null && Object.hasOwn(src, "credits")) {
      rawCredits = src["credits"];
      break;
    }
  }

  if (rawCredits !== undefined && rawCredits !== null) {
    let parsed: number | null = null;
    if (typeof rawCredits === "string") {
      const trimmed = rawCredits.trim();
      if (/^[1-9]\d*$/.test(trimmed)) {
        const num = Number.parseInt(trimmed, 10);
        if (Number.isSafeInteger(num)) parsed = num;
      }
    } else if (typeof rawCredits === "number" && Number.isSafeInteger(rawCredits)) {
      parsed = rawCredits;
    }
    if (parsed === null || parsed < 1 || parsed > MAX_CREDITS_PER_OP) {
      return null;
    }
    return parsed;
  }

  if (plan !== null && Number.isSafeInteger(plan.credits) && plan.credits > 0) {
    return plan.credits;
  }

  return null;
}

function mapStripeSubscriptionStatus(raw: unknown): SubscriptionStatus {
  if (raw === "active" || raw === "trialing") return "active";
  if (raw === "past_due" || raw === "unpaid" || raw === "incomplete") return "past_due";
  if (raw === "canceled" || raw === "incomplete_expired") return "canceled";
  return "none";
}

export interface UsageBillingEngineOptions {
  readonly stripeSecretKey?: string;
  readonly plans?: readonly BillingPlan[];
  readonly creditValueMicroUsd?: number;
  readonly fetchImpl?: typeof fetch;
}

export function createUsageBillingEngine(
  table: KeystoneTableLike,
  options: UsageBillingEngineOptions = {},
): UsageBillingServiceApi {
  const plans = options.plans ?? DEFAULT_BILLING_PLANS;
  const creditValueMicroUsd = options.creditValueMicroUsd ?? CREDIT_VALUE_MICRO_USD;
  const fetchImpl = options.fetchImpl ?? fetch;

  async function buildSummary(
    accountId: string,
    account: AccountBillingRecord | null,
    monthlySpentCredits: number,
    currentMonthBucket: string,
    includeKeystoneStats: boolean,
  ): Promise<AccountBillingSummary> {
    const balanceCredits = account?.balanceCredits ?? 0;
    const reservedCredits = account?.reservedCredits ?? 0;
    const availableCredits = Math.max(0, balanceCredits - reservedCredits);
    const tableStats =
      includeKeystoneStats && table.stats !== undefined
        ? await table.stats().catch(() => undefined)
        : undefined;

    return {
      accountId,
      exists: account !== null,
      balanceCredits,
      balanceMicroUsd: creditsToMicroUsd(balanceCredits, creditValueMicroUsd),
      reservedCredits,
      availableCredits,
      availableMicroUsd: creditsToMicroUsd(availableCredits, creditValueMicroUsd),
      monthlySpentCredits,
      currentMonthBucket,
      monthlyCapCredits: account?.monthlyCapCredits ?? null,
      autoTopUp: account?.autoTopUp ?? null,
      planId: account?.planId ?? "payg",
      stripeCustomerId: account?.stripeCustomerId ?? null,
      stripeSubscriptionId: account?.stripeSubscriptionId ?? null,
      subscriptionStatus: account?.subscriptionStatus ?? "none",
      creditValueMicroUsd,
      createdAt: account?.createdAt ?? null,
      updatedAt: account?.updatedAt ?? null,
      ...(tableStats !== undefined
        ? {
            keystone: {
              shardCount: tableStats.routeCount,
              totalRows: tableStats.totalRows,
              totalLiveBytes: tableStats.totalLiveBytes,
              totalRps: tableStats.totalRps,
            },
          }
        : {}),
    };
  }

  async function deletePrefix(prefix: TupleKey): Promise<number> {
    let deleted = 0;
    for (let pageIdx = 0; pageIdx < 100; pageIdx += 1) {
      // semguard: -typescript/no-await-in-loop -- paginated deletion scans sequential batches until prefix is empty
      const page = await table.scan(prefix, { limit: 500, direction: "asc" });
      if (page.entries.length === 0) break;
      // semguard: -typescript/no-await-in-loop -- delete current batch before scanning remaining keys
      await Promise.all(page.entries.map((entry) => table.rm(entry.key)));
      deleted += page.entries.length;
      if (page.entries.length < 500) break;
    }
    return deleted;
  }

  return {
    async grantCredits(input: GrantCreditsInput): Promise<GrantCreditsResult> {
      const accountId = parseAccountId(input.accountId);
      const credits = parsePositiveCredits(input.credits, "credits");
      const reason = parseReason(input.reason);
      const idempotencyKey = parseIdentifier(input.idempotencyKey, "idempotencyKey");
      const nowMs = parseTimestampMs(input.nowMs);

      // Recover any interrupted prior mutation BEFORE reading secondary keys.
      const existingAccount = await recoverAccount(table, accountId);
      const existingIdem = await table.get(idempotencyKeyTuple(accountId, idempotencyKey));

      if (existingIdem.found) {
        const prevEntry = decodeLedgerEntry(existingIdem.value);
        if (prevEntry !== null) {
          if (prevEntry.deltaCredits !== credits) {
            throw new RangeError(
              `idempotencyKey ${JSON.stringify(idempotencyKey)} already used with different credits (${prevEntry.deltaCredits} !== ${credits})`,
            );
          }
          const acct = existingAccount ?? defaultAccount(accountId, nowMs);
          return {
            granted: false,
            duplicate: true,
            entry: prevEntry,
            balanceCredits: acct.balanceCredits,
            reservedCredits: acct.reservedCredits,
            availableCredits: Math.max(0, acct.balanceCredits - acct.reservedCredits),
          };
        }
      }

      const base = existingAccount ?? defaultAccount(accountId, nowMs);
      const nextBalance = base.balanceCredits + credits;
      if (!Number.isSafeInteger(nextBalance)) {
        throw new RangeError("Credit balance overflowed safe integer range");
      }

      const seq = base.nextSeq;
      const entryId = makeEntryId(seq, "grant", idempotencyKey);
      const entry: LedgerEntryRecord = {
        entryId,
        accountId,
        seq,
        kind: "grant",
        deltaCredits: credits,
        balanceAfterCredits: nextBalance,
        reason,
        idempotencyKey,
        reservationId: null,
        stripeEventId: null,
        createdAt: nowMs,
      };

      const nextAccount: StoredAccountRecord = {
        ...base,
        balanceCredits: nextBalance,
        nextSeq: seq + 1,
        updatedAt: nowMs,
        pendingWrites: [],
      };

      const entryJson = toJsonLedgerEntry(entry);
      const committed = await commitAccountMutation(table, nextAccount, [
        { key: ledgerKey(accountId, seq, entryId), value: entryJson },
        { key: idempotencyKeyTuple(accountId, idempotencyKey), value: entryJson },
      ]);

      return {
        granted: true,
        duplicate: false,
        entry,
        balanceCredits: committed.balanceCredits,
        reservedCredits: committed.reservedCredits,
        availableCredits: committed.balanceCredits - committed.reservedCredits,
      };
    },

    async reserveCredits(input: ReserveCreditsInput): Promise<ReserveCreditsResult> {
      const accountId = parseAccountId(input.accountId);
      const credits = parsePositiveCredits(input.credits, "credits");
      const reservationId = parseIdentifier(input.reservationId, "reservationId");
      const nowMs = parseTimestampMs(input.nowMs);
      const monthBucket = monthBucketForMs(nowMs);

      // Recover any interrupted prior mutation BEFORE reading secondary keys.
      const existingAccount = await recoverAccount(table, accountId);
      const [existingResRow, monthlySpentCredits] = await Promise.all([
        table.get(reservationKey(accountId, reservationId)),
        readMonthSpent(table, accountId, monthBucket),
      ]);

      const account = existingAccount ?? defaultAccount(accountId, nowMs);
      const availableCredits = Math.max(0, account.balanceCredits - account.reservedCredits);

      if (existingResRow.found) {
        const existingRes = decodeReservation(existingResRow.value);
        if (existingRes !== null) {
          if (existingRes.status === "open") {
            if (existingRes.reservedCredits !== credits) {
              throw new RangeError(
                `reservationId ${JSON.stringify(reservationId)} already exists with different credits (${existingRes.reservedCredits} !== ${credits})`,
              );
            }
            return {
              ok: true,
              idempotent: true,
              reservation: existingRes,
              balanceCredits: account.balanceCredits,
              reservedCredits: account.reservedCredits,
              availableCredits,
            };
          }
          return {
            ok: false,
            reason: "reservation_already_finalized",
            reservation: existingRes,
            balanceCredits: account.balanceCredits,
            reservedCredits: account.reservedCredits,
            availableCredits,
            monthlySpentCredits,
            monthlyCapCredits: account.monthlyCapCredits,
          };
        }
      }

      if (availableCredits < credits) {
        return {
          ok: false,
          reason: "insufficient_balance",
          balanceCredits: account.balanceCredits,
          reservedCredits: account.reservedCredits,
          availableCredits,
          monthlySpentCredits,
          monthlyCapCredits: account.monthlyCapCredits,
        };
      }

      if (
        account.monthlyCapCredits !== null &&
        monthlySpentCredits + account.reservedCredits + credits > account.monthlyCapCredits
      ) {
        return {
          ok: false,
          reason: "monthly_cap_exceeded",
          balanceCredits: account.balanceCredits,
          reservedCredits: account.reservedCredits,
          availableCredits,
          monthlySpentCredits,
          monthlyCapCredits: account.monthlyCapCredits,
        };
      }

      const nextReserved = account.reservedCredits + credits;
      const nextAccount: StoredAccountRecord = {
        ...account,
        reservedCredits: nextReserved,
        updatedAt: nowMs,
        pendingWrites: [],
      };
      const reservation: ReservationRecord = {
        reservationId,
        accountId,
        reservedCredits: credits,
        committedCredits: null,
        status: "open",
        ledgerEntryId: null,
        createdAt: nowMs,
        resolvedAt: null,
      };

      const committed = await commitAccountMutation(table, nextAccount, [
        { key: reservationKey(accountId, reservationId), value: toJsonReservation(reservation) },
      ]);

      return {
        ok: true,
        idempotent: false,
        reservation,
        balanceCredits: committed.balanceCredits,
        reservedCredits: committed.reservedCredits,
        availableCredits: committed.balanceCredits - committed.reservedCredits,
      };
    },

    async commitReservation(input: CommitReservationInput): Promise<CommitReservationResult> {
      const accountId = parseAccountId(input.accountId);
      const reservationId = parseIdentifier(input.reservationId, "reservationId");
      const actualCreditsParam =
        input.actualCredits === undefined
          ? undefined
          : parseNonNegativeCredits(input.actualCredits, "actualCredits");
      const nowMs = parseTimestampMs(input.nowMs);

      // Recover any interrupted prior mutation BEFORE reading secondary keys.
      const existingAccount = await recoverAccount(table, accountId);
      const existingResRow = await table.get(reservationKey(accountId, reservationId));

      const reservation = existingResRow.found ? decodeReservation(existingResRow.value) : null;
      if (reservation === null) {
        return { ok: false, reason: "reservation_not_found" };
      }

      const account = existingAccount ?? defaultAccount(accountId, nowMs);

      if (reservation.status === "released") {
        return {
          ok: false,
          reason: "reservation_already_released",
          reservation,
        };
      }

      if (reservation.status === "committed") {
        const committed = reservation.committedCredits ?? reservation.reservedCredits;
        if (actualCreditsParam !== undefined && actualCreditsParam !== committed) {
          return {
            ok: false,
            reason: "reservation_conflict",
            reservation,
          };
        }
        return {
          ok: true,
          idempotent: true,
          reservation,
          chargedCredits: committed,
          refundedCredits: reservation.reservedCredits - committed,
          balanceCredits: account.balanceCredits,
          reservedCredits: account.reservedCredits,
          availableCredits: Math.max(0, account.balanceCredits - account.reservedCredits),
          entry: null,
        };
      }

      const chargedCredits = actualCreditsParam ?? reservation.reservedCredits;
      if (chargedCredits > reservation.reservedCredits) {
        throw new RangeError(
          `actualCredits (${chargedCredits}) cannot exceed reservedCredits (${reservation.reservedCredits})`,
        );
      }

      // Never backdate settlement before reservation creation (prevents charging a past month bucket).
      const settledAt = Math.max(nowMs, reservation.createdAt);
      const monthBucket = monthBucketForMs(settledAt);
      const monthlySpentCredits = await readMonthSpent(table, accountId, monthBucket);

      const refundedCredits = reservation.reservedCredits - chargedCredits;
      const nextBalance = account.balanceCredits - chargedCredits;
      const nextReserved = account.reservedCredits - reservation.reservedCredits;
      if (nextBalance < 0 || nextReserved < 0 || nextBalance < nextReserved) {
        throw new RangeError("Account balance/reservation invariant violation detected");
      }

      const seq = account.nextSeq;
      const entryId = makeEntryId(seq, "usage_commit", reservationId);
      const entry: LedgerEntryRecord = {
        entryId,
        accountId,
        seq,
        kind: "usage_commit",
        deltaCredits: chargedCredits === 0 ? 0 : -chargedCredits,
        balanceAfterCredits: nextBalance,
        reason: `commit:${reservationId}`,
        idempotencyKey: null,
        reservationId,
        stripeEventId: null,
        createdAt: settledAt,
      };

      const nextReservation: ReservationRecord = {
        ...reservation,
        status: "committed",
        committedCredits: chargedCredits,
        ledgerEntryId: entryId,
        resolvedAt: settledAt,
      };

      const nextAccount: StoredAccountRecord = {
        ...account,
        balanceCredits: nextBalance,
        reservedCredits: nextReserved,
        nextSeq: seq + 1,
        updatedAt: settledAt,
        pendingWrites: [],
      };

      const secondaryWrites: PendingWrite[] = [
        { key: reservationKey(accountId, reservationId), value: toJsonReservation(nextReservation) },
        { key: ledgerKey(accountId, seq, entryId), value: toJsonLedgerEntry(entry) },
      ];
      if (chargedCredits > 0) {
        secondaryWrites.push({
          key: monthUsageKey(accountId, monthBucket),
          value: {
            spentCredits: monthlySpentCredits + chargedCredits,
            updatedAt: settledAt,
          },
        });
      }

      const committed = await commitAccountMutation(table, nextAccount, secondaryWrites);

      return {
        ok: true,
        idempotent: false,
        reservation: nextReservation,
        chargedCredits,
        refundedCredits,
        balanceCredits: committed.balanceCredits,
        reservedCredits: committed.reservedCredits,
        availableCredits: committed.balanceCredits - committed.reservedCredits,
        entry,
      };
    },

    async releaseReservation(input: ReleaseReservationInput): Promise<ReleaseReservationResult> {
      const accountId = parseAccountId(input.accountId);
      const reservationId = parseIdentifier(input.reservationId, "reservationId");
      const nowMs = parseTimestampMs(input.nowMs);

      // Recover any interrupted prior mutation BEFORE reading secondary keys.
      const existingAccount = await recoverAccount(table, accountId);
      const existingResRow = await table.get(reservationKey(accountId, reservationId));

      const reservation = existingResRow.found ? decodeReservation(existingResRow.value) : null;
      if (reservation === null) {
        return { ok: false, reason: "reservation_not_found" };
      }

      const account = existingAccount ?? defaultAccount(accountId, nowMs);

      if (reservation.status === "committed") {
        return {
          ok: false,
          reason: "reservation_already_committed",
          reservation,
        };
      }

      if (reservation.status === "released") {
        return {
          ok: true,
          idempotent: true,
          reservation,
          releasedCredits: 0,
          balanceCredits: account.balanceCredits,
          reservedCredits: account.reservedCredits,
          availableCredits: Math.max(0, account.balanceCredits - account.reservedCredits),
        };
      }

      const nextReserved = account.reservedCredits - reservation.reservedCredits;
      if (nextReserved < 0 || account.balanceCredits < nextReserved) {
        throw new RangeError("Account balance/reservation invariant violation detected");
      }
      const resolvedAt = Math.max(nowMs, reservation.createdAt);
      const nextAccount: StoredAccountRecord = {
        ...account,
        reservedCredits: nextReserved,
        updatedAt: resolvedAt,
        pendingWrites: [],
      };
      const nextReservation: ReservationRecord = {
        ...reservation,
        status: "released",
        committedCredits: 0,
        resolvedAt,
      };

      const committed = await commitAccountMutation(table, nextAccount, [
        { key: reservationKey(accountId, reservationId), value: toJsonReservation(nextReservation) },
      ]);

      return {
        ok: true,
        idempotent: false,
        reservation: nextReservation,
        releasedCredits: reservation.reservedCredits,
        balanceCredits: committed.balanceCredits,
        reservedCredits: committed.reservedCredits,
        availableCredits: committed.balanceCredits - committed.reservedCredits,
      };
    },

    async getSummary(input: GetSummaryInput): Promise<AccountBillingSummary> {
      const accountId = parseAccountId(input.accountId);
      const nowMs = parseTimestampMs(input.nowMs);
      const monthBucket = monthBucketForMs(nowMs);

      const account = await recoverAccount(table, accountId);
      const monthlySpentCredits = await readMonthSpent(table, accountId, monthBucket);

      return buildSummary(accountId, account, monthlySpentCredits, monthBucket, true);
    },

    async listLedger(input: ListLedgerInput): Promise<readonly LedgerEntryRecord[]> {
      const accountId = parseAccountId(input.accountId);
      const limit = parseLimit(input.limit);
      const direction = input.order === undefined ? "desc" : parseListOrder(input.order);

      await recoverAccount(table, accountId);

      const page = await table.scan(["ledger", accountId], { limit, direction });
      const entries: LedgerEntryRecord[] = [];
      for (const item of page.entries) {
        const decoded = decodeLedgerEntry(item.value);
        if (decoded !== null) entries.push(decoded);
      }
      return entries;
    },

    async setLimits(input: SetLimitsInput): Promise<AccountBillingSummary> {
      const accountId = parseAccountId(input.accountId);
      const nowMs = parseTimestampMs(input.nowMs);
      const monthBucket = monthBucketForMs(nowMs);

      const hasMonthlyCap = Object.hasOwn(input, "monthlyCapCredits") && input.monthlyCapCredits !== undefined;
      const hasAutoTopUp = Object.hasOwn(input, "autoTopUp") && input.autoTopUp !== undefined;
      if (!hasMonthlyCap && !hasAutoTopUp) {
        throw new RangeError("setLimits requires monthlyCapCredits and/or autoTopUp");
      }

      const nextMonthlyCap = hasMonthlyCap ? parseMonthlyCapCredits(input.monthlyCapCredits) : undefined;
      const nextAutoTopUp = hasAutoTopUp ? parseAutoTopUpConfig(input.autoTopUp) : undefined;

      const existingAccount = await recoverAccount(table, accountId);
      const monthlySpentCredits = await readMonthSpent(table, accountId, monthBucket);

      const base = existingAccount ?? defaultAccount(accountId, nowMs);
      const nextAccount: StoredAccountRecord = {
        ...base,
        monthlyCapCredits: nextMonthlyCap !== undefined ? nextMonthlyCap : base.monthlyCapCredits,
        autoTopUp: nextAutoTopUp !== undefined ? nextAutoTopUp : base.autoTopUp,
        updatedAt: nowMs,
        pendingWrites: [],
      };

      await table.put(accountKey(accountId), toJsonAccount(nextAccount));
      return buildSummary(accountId, nextAccount, monthlySpentCredits, monthBucket, false);
    },

    async createCheckoutSession(input: CreateCheckoutSessionInput): Promise<CheckoutSessionOutput> {
      const secretKey = options.stripeSecretKey?.trim() ?? "";
      if (secretKey.length === 0) {
        throw new Error("STRIPE_SECRET_KEY is not configured");
      }

      const accountId = parseAccountId(input.accountId);
      const customerEmail = parseNormalizedEmail(input.customerEmail);
      const successUrl = parseHttpUrl(input.successUrl, "successUrl");
      const cancelUrl = parseHttpUrl(input.cancelUrl, "cancelUrl");

      let plan: BillingPlan | null = null;
      let discountPercent: number | undefined;

      if (input.customCredits !== undefined) {
        const quote = calculateUpfrontCreditPack(input.customCredits, { creditValueMicroUsd });
        discountPercent = quote.discountPercent;
        const tierId =
          quote.credits >= 10_000
            ? "pack_10000"
            : quote.credits >= 5_000
              ? "pack_5000"
              : "pack_1000";
        plan = {
          id: tierId,
          kind: "pack",
          name: `Custom Pack (${quote.discountPercent}% off)`,
          credits: quote.credits,
          priceCents: quote.finalPriceCents,
          basePriceCents: quote.basePriceCents,
          discountPercent: quote.discountPercent,
          badge: `${quote.discountPercent}% off`,
          highlights: [],
        };
      } else if (typeof input.planId === "string") {
        plan = getBillingPlan(input.planId, plans);
        discountPercent = plan?.discountPercent;
      }

      if (plan === null) {
        throw new RangeError("Invalid billing planId or customCredits");
      }

      const existingAccount = await readAccount(table, accountId);
      const session = await createStripeCheckoutSession({
        secretKey,
        customerEmail,
        stripeCustomerId: existingAccount?.stripeCustomerId ?? null,
        plan,
        accountId,
        successUrl,
        cancelUrl,
        ...(input.productPrefix === undefined ? {} : { productPrefix: input.productPrefix }),
        fetchImpl,
      });

      return {
        id: session.id,
        url: session.url,
        planId: plan.id,
        credits: plan.credits,
        priceCents: plan.priceCents,
        ...(discountPercent === undefined ? {} : { discountPercent }),
      };
    },

    async createPortalSession(input: CreatePortalSessionInput): Promise<PortalSessionOutput> {
      const secretKey = options.stripeSecretKey?.trim() ?? "";
      if (secretKey.length === 0) {
        throw new Error("STRIPE_SECRET_KEY is not configured");
      }

      const accountId = parseAccountId(input.accountId);
      const returnUrl = parseHttpUrl(input.returnUrl, "returnUrl");

      const existingAccount = await readAccount(table, accountId);
      const stripeCustomerId =
        input.stripeCustomerId?.trim() || existingAccount?.stripeCustomerId || "";
      if (stripeCustomerId.length === 0) {
        throw new RangeError("Account does not have a Stripe customer ID yet");
      }

      return createStripePortalSession({
        secretKey,
        stripeCustomerId,
        returnUrl,
        fetchImpl,
      });
    },

    async processStripeWebhook(
      input: ProcessStripeWebhookInput,
    ): Promise<ProcessStripeWebhookResult> {
      const nowMs = parseTimestampMs(input.nowMs);

      // SECURITY INVARIANT: Verify WebCrypto HMAC-SHA256 signature BEFORE parsing or mutating state.
      const valid = await verifyStripeWebhookSignature(
        input.rawBody,
        input.signatureHeader,
        input.webhookSecret,
        { nowMs },
      );
      if (!valid) {
        return { ok: false, status: 400, error: "invalid_signature" };
      }

      let event: unknown;
      try {
        event = JSON.parse(input.rawBody);
      } catch {
        return { ok: false, status: 400, error: "invalid_json" };
      }
      if (!isPlainRecord(event)) {
        return { ok: false, status: 400, error: "invalid_event_object" };
      }

      const eventIdRaw = event["id"];
      const eventTypeRaw = event["type"];
      const dataRaw = event["data"];
      const dataObj =
        isPlainRecord(dataRaw) && isPlainRecord(dataRaw["object"]) ? dataRaw["object"] : null;

      if (
        typeof eventIdRaw !== "string" ||
        eventIdRaw.trim().length === 0 ||
        typeof eventTypeRaw !== "string" ||
        eventTypeRaw.trim().length === 0 ||
        dataObj === null
      ) {
        return { ok: false, status: 400, error: "malformed_stripe_event" };
      }

      let eventId: string;
      try {
        eventId = parseIdentifier(eventIdRaw, "eventId");
      } catch {
        return { ok: false, status: 400, error: "malformed_stripe_event" };
      }
      const eventType = eventTypeRaw.trim();

      // Deduplication check before any mutation.
      const existingEventRow = await table.get(stripeEventKey(eventId));
      if (existingEventRow.found) {
        const decoded = decodeStripeEvent(existingEventRow.value);
        return {
          ok: true,
          eventId,
          eventType: decoded?.eventType ?? eventType,
          duplicate: true,
          ignored: false,
          accountId: decoded?.accountId ?? null,
          creditsGranted: 0,
        };
      }

      const supportedCreditEvents =
        eventType === "checkout.session.completed" || eventType === "invoice.paid";
      const supportedSubscriptionEvents =
        eventType === "customer.subscription.updated" ||
        eventType === "customer.subscription.deleted";

      if (!supportedCreditEvents && !supportedSubscriptionEvents) {
        return {
          ok: true,
          eventId,
          eventType,
          duplicate: false,
          ignored: true,
          accountId: null,
          creditsGranted: 0,
        };
      }

      const metaSources: (Record<string, unknown> | null)[] = [
        isPlainRecord(dataObj["metadata"]) ? dataObj["metadata"] : null,
      ];
      const subDetails = dataObj["subscription_details"];
      if (isPlainRecord(subDetails) && isPlainRecord(subDetails["metadata"])) {
        metaSources.push(subDetails["metadata"]);
      }
      const parentObj = dataObj["parent"];
      if (
        isPlainRecord(parentObj) &&
        isPlainRecord(parentObj["subscription_details"]) &&
        isPlainRecord(parentObj["subscription_details"]["metadata"])
      ) {
        metaSources.push(parentObj["subscription_details"]["metadata"]);
      }
      const linesObj = dataObj["lines"];
      if (isPlainRecord(linesObj) && Array.isArray(linesObj["data"])) {
        const firstLine: unknown = linesObj["data"][0];
        if (isPlainRecord(firstLine) && isPlainRecord(firstLine["metadata"])) {
          metaSources.push(firstLine["metadata"]);
        }
      }

      const stripeCustomerRaw = dataObj["customer"];
      const stripeCustomerId =
        typeof stripeCustomerRaw === "string" && stripeCustomerRaw.trim().length > 0
          ? stripeCustomerRaw.trim()
          : null;

      const stripeSubRaw = dataObj["subscription"];
      const stripeSubscriptionId =
        typeof stripeSubRaw === "string" && stripeSubRaw.trim().length > 0
          ? stripeSubRaw.trim()
          : isPlainRecord(parentObj) &&
              isPlainRecord(parentObj["subscription_details"]) &&
              typeof parentObj["subscription_details"]["subscription"] === "string"
            ? parentObj["subscription_details"]["subscription"].trim()
            : eventType.startsWith("customer.subscription.") &&
                typeof dataObj["id"] === "string" &&
                dataObj["id"].trim().length > 0
              ? dataObj["id"].trim()
              : null;

      let accountIdRaw =
        extractMetaString(metaSources, "account_id") ??
        extractMetaString(metaSources, "user_id") ??
        (typeof dataObj["client_reference_id"] === "string" &&
        dataObj["client_reference_id"].trim().length > 0
          ? dataObj["client_reference_id"].trim()
          : null);

      if (accountIdRaw === null && stripeCustomerId !== null) {
        const reverseRow = await table.get(stripeCustomerKey(stripeCustomerId));
        if (reverseRow.found && isJsonObject(reverseRow.value)) {
          const mapped = reverseRow.value["accountId"];
          if (typeof mapped === "string" && mapped.length > 0) {
            accountIdRaw = mapped;
          }
        }
      }

      if (accountIdRaw === null) {
        return {
          ok: true,
          eventId,
          eventType,
          duplicate: false,
          ignored: true,
          accountId: null,
          creditsGranted: 0,
        };
      }

      let accountId: string;
      try {
        accountId = parseAccountId(accountIdRaw);
      } catch {
        return { ok: false, status: 400, error: "invalid_account_id" };
      }

      // Recover any interrupted prior mutation on this account BEFORE checking secondary keys.
      const existingAccount = await recoverAccount(table, accountId);

      // Re-check stripe_event after WAL recovery in case an earlier attempt committed the
      // account WAL and failed before writing stripe_event.
      const recoveredEventRow = await table.get(stripeEventKey(eventId));
      if (recoveredEventRow.found) {
        const decoded = decodeStripeEvent(recoveredEventRow.value);
        return {
          ok: true,
          eventId,
          eventType: decoded?.eventType ?? eventType,
          duplicate: true,
          ignored: false,
          accountId: decoded?.accountId ?? accountId,
          creditsGranted: 0,
          ...(existingAccount !== null ? { balanceCredits: existingAccount.balanceCredits } : {}),
        };
      }

      if (supportedSubscriptionEvents) {
        const base = existingAccount ?? defaultAccount(accountId, nowMs);
        const nextStatus: SubscriptionStatus =
          eventType === "customer.subscription.deleted"
            ? "canceled"
            : mapStripeSubscriptionStatus(dataObj["status"]);
        const nextAccount: StoredAccountRecord = {
          ...base,
          stripeCustomerId: stripeCustomerId ?? base.stripeCustomerId,
          stripeSubscriptionId: stripeSubscriptionId ?? base.stripeSubscriptionId,
          subscriptionStatus: nextStatus,
          updatedAt: nowMs,
          pendingWrites: [],
        };
        const eventRecord: StripeEventRecord = {
          eventId,
          eventType,
          accountId,
          creditsGranted: 0,
          ledgerEntryId: null,
          processedAt: nowMs,
        };
        const secondaryWrites: PendingWrite[] = [
          { key: stripeEventKey(eventId), value: { ...eventRecord } },
        ];
        if (stripeCustomerId !== null) {
          secondaryWrites.push({ key: stripeCustomerKey(stripeCustomerId), value: { accountId } });
        }
        const committed = await commitAccountMutation(table, nextAccount, secondaryWrites);
        return {
          ok: true,
          eventId,
          eventType,
          duplicate: false,
          ignored: false,
          accountId,
          creditsGranted: 0,
          balanceCredits: committed.balanceCredits,
        };
      }

      const paymentStatus = dataObj["payment_status"];
      if (
        eventType === "checkout.session.completed" &&
        paymentStatus !== undefined &&
        paymentStatus !== "paid" &&
        paymentStatus !== "no_payment_required"
      ) {
        return {
          ok: true,
          eventId,
          eventType,
          duplicate: false,
          ignored: true,
          accountId: null,
          creditsGranted: 0,
        };
      }

      if (
        eventType === "invoice.paid" &&
        (dataObj["paid"] === false ||
          (typeof dataObj["status"] === "string" && dataObj["status"] !== "paid"))
      ) {
        return {
          ok: true,
          eventId,
          eventType,
          duplicate: false,
          ignored: true,
          accountId: null,
          creditsGranted: 0,
        };
      }

      const invoiceId =
        eventType === "invoice.paid" &&
        typeof dataObj["id"] === "string" &&
        dataObj["id"].trim().length > 0
          ? dataObj["id"].trim()
          : eventType === "checkout.session.completed" &&
              dataObj["mode"] === "subscription" &&
              typeof dataObj["invoice"] === "string" &&
              dataObj["invoice"].trim().length > 0
            ? dataObj["invoice"].trim()
            : null;

      // Credit-granting events (`checkout.session.completed`, `invoice.paid`):
      // Deduplicate subscription initial checkout + invoice.paid by shared Stripe invoice ID when present.
      const idemKey = invoiceId !== null ? `stripe:invoice:${invoiceId}` : `stripe:${eventId}`;
      const existingIdem = await table.get(idempotencyKeyTuple(accountId, idemKey));

      if (existingIdem.found) {
        const acct = existingAccount ?? defaultAccount(accountId, nowMs);
        await table.put(stripeEventKey(eventId), {
          eventId,
          eventType,
          accountId,
          creditsGranted: 0,
          ledgerEntryId: null,
          processedAt: nowMs,
        });
        return {
          ok: true,
          eventId,
          eventType,
          duplicate: true,
          ignored: false,
          accountId,
          creditsGranted: 0,
          balanceCredits: acct.balanceCredits,
        };
      }

      const planIdRaw = extractMetaString(metaSources, "plan_id");
      const planSpec =
        (planIdRaw !== null ? getBillingPlan(planIdRaw, plans) : null) ??
        (eventType === "invoice.paid" && existingAccount !== null
          ? getBillingPlan(existingAccount.planId, plans)
          : null);

      const creditsToAdd = parseStripeCreditsMetadata(metaSources, planSpec);
      if (creditsToAdd === null) {
        return { ok: false, status: 400, error: "invalid_credits_metadata" };
      }

      const base = existingAccount ?? defaultAccount(accountId, nowMs);
      const nextBalance = base.balanceCredits + creditsToAdd;
      if (!Number.isSafeInteger(nextBalance)) {
        return { ok: false, status: 400, error: "balance_overflow" };
      }

      const seq = base.nextSeq;
      const entryId = makeEntryId(seq, "stripe_purchase", eventId);
      const entry: LedgerEntryRecord = {
        entryId,
        accountId,
        seq,
        kind: "stripe_purchase",
        deltaCredits: creditsToAdd,
        balanceAfterCredits: nextBalance,
        reason: `stripe:${eventType}`,
        idempotencyKey: idemKey,
        reservationId: null,
        stripeEventId: eventId,
        createdAt: nowMs,
      };

      const isSubEvent =
        eventType === "invoice.paid" ||
        stripeSubscriptionId !== null ||
        planSpec?.kind === "subscription";

      const nextAccount: StoredAccountRecord = {
        ...base,
        balanceCredits: nextBalance,
        planId: planSpec?.id ?? planIdRaw ?? base.planId,
        stripeCustomerId: stripeCustomerId ?? base.stripeCustomerId,
        stripeSubscriptionId: stripeSubscriptionId ?? base.stripeSubscriptionId,
        subscriptionStatus: isSubEvent ? "active" : base.subscriptionStatus,
        nextSeq: seq + 1,
        updatedAt: nowMs,
        pendingWrites: [],
      };

      const eventRecord: StripeEventRecord = {
        eventId,
        eventType,
        accountId,
        creditsGranted: creditsToAdd,
        ledgerEntryId: entryId,
        processedAt: nowMs,
      };

      const entryJson = toJsonLedgerEntry(entry);
      const secondaryWrites: PendingWrite[] = [
        { key: ledgerKey(accountId, seq, entryId), value: entryJson },
        { key: idempotencyKeyTuple(accountId, idemKey), value: entryJson },
        { key: stripeEventKey(eventId), value: { ...eventRecord } },
      ];
      if (stripeCustomerId !== null) {
        secondaryWrites.push({ key: stripeCustomerKey(stripeCustomerId), value: { accountId } });
      }
      const committed = await commitAccountMutation(table, nextAccount, secondaryWrites);

      return {
        ok: true,
        eventId,
        eventType,
        duplicate: false,
        ignored: false,
        accountId,
        creditsGranted: creditsToAdd,
        balanceCredits: committed.balanceCredits,
      };
    },

    async deleteAccount(input: DeleteAccountInput): Promise<DeleteAccountResult> {
      const accountId = parseAccountId(input.accountId);
      const existing = await readAccount(table, accountId);

      const [ledgerDel, idemDel, resDel, monthDel] = await Promise.all([
        deletePrefix(["ledger", accountId]),
        deletePrefix(["idempotency", accountId]),
        deletePrefix(["reservation", accountId]),
        deletePrefix(["month_usage", accountId]),
      ]);

      let deletedRecords = ledgerDel + idemDel + resDel + monthDel;

      if (existing !== null) {
        const directDeletes: Promise<unknown>[] = [table.rm(accountKey(accountId))];
        deletedRecords += 1;
        if (existing.stripeCustomerId !== null) {
          directDeletes.push(table.rm(stripeCustomerKey(existing.stripeCustomerId)));
          deletedRecords += 1;
        }
        await Promise.all(directDeletes);
      }

      return {
        deleted: deletedRecords > 0,
        accountId,
        deletedRecords,
      };
    },
  };
}
