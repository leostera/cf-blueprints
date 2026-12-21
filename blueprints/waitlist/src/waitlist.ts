/**
 * Waitlist & signup-admission engine backed by KeystoneDB (self-splitting SQLite DO shards).
 *
 * Key layout in the `"waitlist"` KeystoneDB table:
 * - `["policy"]`                               -> WaitlistPolicy (runtime policy override)
 * - `["lead", email]`                          -> WaitlistLeadRecord (primary record)
 * - `["by_status", status, createdAt, email]`  -> `{ email }` (FIFO scan + exact prefix count)
 * - `["by_created", createdAt, email]`         -> `{ email }` (newest-first global scan)
 * - `["hour", hourBucket, email]`              -> `{ admittedAt }` (exact per-hour admission count)
 */

import {
  mergePolicy,
  parsePolicyPatch,
  readPolicy,
  resolvePolicyWithFlags,
  writePolicy,
} from "./policy.js";
import {
  hourBucketForMs,
  isJsonObject,
  parseLeadStatus,
  parseLimit,
  parseListOrder,
  parseMetadata,
  parseNormalizedEmail,
  parsePromoteCount,
  parseSource,
  parseTimestampMs,
  type AdmitEmailsResult,
  type DeleteLeadResult,
  type EvaluateSignupInput,
  type EvaluateSignupResult,
  type FlagshipEvaluator,
  type JsonValue,
  type KeystoneTableLike,
  type ListLeadsInput,
  type PromoteNextInput,
  type PromoteNextResult,
  type TupleKey,
  type WaitlistDenyReason,
  type WaitlistLeadRecord,
  type WaitlistLeadStatus,
  type WaitlistPolicy,
  type WaitlistPolicyPatch,
  type WaitlistServiceApi,
  type WaitlistStats,
} from "./types.js";

export const WAITLIST_TABLE = "waitlist";

function leadKey(email: string): TupleKey {
  return ["lead", email];
}

function statusIndexKey(status: WaitlistLeadStatus, createdAt: number, email: string): TupleKey {
  return ["by_status", status, createdAt, email];
}

function createdIndexKey(createdAt: number, email: string): TupleKey {
  return ["by_created", createdAt, email];
}

function hourKey(hourBucket: string, email: string): TupleKey {
  return ["hour", hourBucket, email];
}

function toJsonLead(record: WaitlistLeadRecord): JsonValue {
  return {
    email: record.email,
    status: record.status,
    source: record.source,
    metadata: record.metadata,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    admittedAt: record.admittedAt,
    waitlistEmailSentAt: record.waitlistEmailSentAt,
    attempts: record.attempts,
  };
}

function decodeLead(value: JsonValue | undefined): WaitlistLeadRecord | null {
  if (!isJsonObject(value)) return null;
  const email = value["email"];
  if (typeof email !== "string") return null;

  const statusRaw = value["status"];
  const status: WaitlistLeadStatus = statusRaw === "admitted" ? "admitted" : "waitlisted";
  const sourceRaw = value["source"];
  const source = typeof sourceRaw === "string" && sourceRaw.length > 0 ? sourceRaw : "web";
  const metadataRaw = value["metadata"];
  const metadata = isJsonObject(metadataRaw) ? metadataRaw : null;
  const createdAtRaw = value["createdAt"];
  const updatedAtRaw = value["updatedAt"];
  const admittedAtRaw = value["admittedAt"];
  const waitlistEmailSentAtRaw = value["waitlistEmailSentAt"];
  const attemptsRaw = value["attempts"];

  return {
    email,
    status,
    source,
    metadata,
    createdAt: typeof createdAtRaw === "number" ? createdAtRaw : 0,
    updatedAt: typeof updatedAtRaw === "number" ? updatedAtRaw : 0,
    admittedAt: typeof admittedAtRaw === "number" ? admittedAtRaw : null,
    waitlistEmailSentAt: typeof waitlistEmailSentAtRaw === "number" ? waitlistEmailSentAtRaw : null,
    attempts: typeof attemptsRaw === "number" ? attemptsRaw : 1,
  };
}

function decodeIndexEmail(value: JsonValue): string | null {
  if (!isJsonObject(value)) return null;
  const email = value["email"];
  return typeof email === "string" ? email : null;
}

async function readLead(
  table: KeystoneTableLike,
  email: string,
): Promise<WaitlistLeadRecord | null> {
  const res = await table.get(leadKey(email));
  if (!res.found) return null;
  return decodeLead(res.value);
}

function mergeMetadata(
  existing: Readonly<Record<string, JsonValue>> | null,
  incoming: Readonly<Record<string, JsonValue>> | null,
): Readonly<Record<string, JsonValue>> | null {
  if (incoming === null) return existing;
  if (existing === null) return incoming;
  return { ...existing, ...incoming };
}

function checkAdmissionDenyReason(
  policy: WaitlistPolicy,
  totalAdmitted: number,
  currentHourAdmitted: number,
): WaitlistDenyReason | null {
  if (!policy.signupsEnabled) return "closed";
  if (policy.totalCap >= 0 && totalAdmitted >= policy.totalCap) return "total_cap";
  if (policy.hourlyCap >= 0 && currentHourAdmitted >= policy.hourlyCap) return "hourly_cap";
  return null;
}

export interface WaitlistEngineOptions {
  readonly envDefaults: WaitlistPolicy;
  readonly flags?: FlagshipEvaluator;
}

export function createWaitlistEngine(
  table: KeystoneTableLike,
  options: WaitlistEngineOptions,
): WaitlistServiceApi {
  async function resolveEffectivePolicy(override?: WaitlistPolicyPatch): Promise<WaitlistPolicy> {
    const stored = await readPolicy(table, options.envDefaults);
    const withFlags = await resolvePolicyWithFlags(stored, options.flags);
    if (override === undefined) return withFlags;
    return mergePolicy(withFlags, parsePolicyPatch(override));
  }

  async function promoteLeadRecord(
    record: WaitlistLeadRecord,
    nowMs: number,
    hourBucket: string,
  ): Promise<WaitlistLeadRecord> {
    const promoted: WaitlistLeadRecord = {
      ...record,
      status: "admitted",
      admittedAt: nowMs,
      updatedAt: nowMs,
    };
    await Promise.all([
      table.put(leadKey(record.email), toJsonLead(promoted)),
      table.put(statusIndexKey("admitted", record.createdAt, record.email), { email: record.email }),
      table.put(hourKey(hourBucket, record.email), { admittedAt: nowMs }),
      table.rm(statusIndexKey("waitlisted", record.createdAt, record.email)),
    ]);
    return promoted;
  }

  return {
    async evaluateSignup(input: EvaluateSignupInput): Promise<EvaluateSignupResult> {
      const email = parseNormalizedEmail(input.email);
      const source = parseSource(input.source);
      const incomingMetadata = parseMetadata(input.metadata);
      const nowMs = parseTimestampMs(input.nowMs);
      const hourBucket = hourBucketForMs(nowMs);

      const existing = await readLead(table, email);

      // Monotonicity invariant: once admitted, a lead is never downgraded to waitlisted.
      if (existing !== null && existing.status === "admitted") {
        const updated: WaitlistLeadRecord = {
          ...existing,
          metadata: mergeMetadata(existing.metadata, incomingMetadata),
          updatedAt: nowMs,
          attempts: existing.attempts + 1,
        };
        await table.put(leadKey(email), toJsonLead(updated));
        return {
          admitted: true,
          waitlisted: false,
          sendWaitlistEmail: false,
          alreadyAdmitted: true,
          email,
          lead: updated,
        };
      }

      const [policy, admittedCountRes, hourCountRes] = await Promise.all([
        resolveEffectivePolicy(input.limits),
        table.count(["by_status", "admitted"]),
        table.count(["hour", hourBucket]),
      ]);

      const denyReason = checkAdmissionDenyReason(
        policy,
        admittedCountRes.count,
        hourCountRes.count,
      );
      const createdAt = existing?.createdAt ?? nowMs;
      const mergedMetadata = mergeMetadata(existing?.metadata ?? null, incomingMetadata);

      if (denyReason !== null) {
        // Idempotent email flag: only true the very first time this lead is waitlisted.
        const alreadySent = existing !== null && existing.waitlistEmailSentAt !== null;
        const sendWaitlistEmail = !alreadySent;
        const sentAt = alreadySent ? existing.waitlistEmailSentAt : nowMs;

        const nextRecord: WaitlistLeadRecord =
          existing !== null
            ? {
                ...existing,
                metadata: mergedMetadata,
                status: "waitlisted",
                updatedAt: nowMs,
                waitlistEmailSentAt: sentAt,
                attempts: existing.attempts + 1,
              }
            : {
                email,
                status: "waitlisted",
                source,
                metadata: mergedMetadata,
                createdAt,
                updatedAt: nowMs,
                admittedAt: null,
                waitlistEmailSentAt: sentAt,
                attempts: 1,
              };

        await Promise.all([
          table.put(leadKey(email), toJsonLead(nextRecord)),
          table.put(statusIndexKey("waitlisted", createdAt, email), { email }),
          table.put(createdIndexKey(createdAt, email), { email }),
        ]);

        return {
          admitted: false,
          waitlisted: true,
          sendWaitlistEmail,
          reason: denyReason,
          email,
          lead: nextRecord,
        };
      }

      const nextAdmitted: WaitlistLeadRecord =
        existing !== null
          ? {
              ...existing,
              metadata: mergedMetadata,
              status: "admitted",
              updatedAt: nowMs,
              admittedAt: existing.admittedAt ?? nowMs,
              attempts: existing.attempts + 1,
            }
          : {
              email,
              status: "admitted",
              source,
              metadata: mergedMetadata,
              createdAt,
              updatedAt: nowMs,
              admittedAt: nowMs,
              waitlistEmailSentAt: null,
              attempts: 1,
            };

      const writes: Promise<unknown>[] = [
        table.put(leadKey(email), toJsonLead(nextAdmitted)),
        table.put(statusIndexKey("admitted", createdAt, email), { email }),
        table.put(createdIndexKey(createdAt, email), { email }),
        table.put(hourKey(hourBucket, email), { admittedAt: nowMs }),
      ];
      if (existing !== null && existing.status === "waitlisted") {
        writes.push(table.rm(statusIndexKey("waitlisted", createdAt, email)));
      }
      await Promise.all(writes);

      return {
        admitted: true,
        waitlisted: false,
        sendWaitlistEmail: false,
        alreadyAdmitted: false,
        email,
        lead: nextAdmitted,
      };
    },

    async promoteNext(input: PromoteNextInput): Promise<PromoteNextResult> {
      const requestedCount = parsePromoteCount(input.count);
      const respectCaps = input.respectCaps === true;
      const nowMs = parseTimestampMs(input.nowMs);
      const hourBucket = hourBucketForMs(nowMs);

      // Perform all reads before any writes so transient read errors never leave
      // a partially committed promotion that a caller retry would double-promote.
      const [policy, admittedRes, waitlistedRes, hourRes] = await Promise.all([
        respectCaps ? resolveEffectivePolicy() : Promise.resolve(undefined),
        table.count(["by_status", "admitted"]),
        table.count(["by_status", "waitlisted"]),
        respectCaps ? table.count(["hour", hourBucket]) : Promise.resolve(undefined),
      ]);

      let maxToPromote = requestedCount;
      if (respectCaps && maxToPromote > 0 && policy !== undefined && hourRes !== undefined) {
        if (!policy.signupsEnabled) {
          maxToPromote = 0;
        } else {
          if (policy.totalCap >= 0) {
            maxToPromote = Math.min(maxToPromote, Math.max(0, policy.totalCap - admittedRes.count));
          }
          if (policy.hourlyCap >= 0) {
            maxToPromote = Math.min(maxToPromote, Math.max(0, policy.hourlyCap - hourRes.count));
          }
        }
      }

      const toPromote: WaitlistLeadRecord[] = [];
      if (maxToPromote > 0) {
        // Scan FIFO oldest-first from ["by_status", "waitlisted", createdAt, email].
        const scanLimit = Math.min(1000, Math.max(maxToPromote * 2, maxToPromote));
        const page = await table.scan(["by_status", "waitlisted"], {
          limit: scanLimit,
          direction: "asc",
        });

        const candidateEmails: string[] = [];
        for (const entry of page.entries) {
          const email = decodeIndexEmail(entry.value);
          if (email !== null) candidateEmails.push(email);
        }

        const leads = await Promise.all(candidateEmails.map((email) => readLead(table, email)));
        for (const record of leads) {
          if (toPromote.length >= maxToPromote) break;
          if (record === null || record.status !== "waitlisted") continue;
          toPromote.push(record);
        }
      }

      const promoted = await Promise.all(
        toPromote.map((record) => promoteLeadRecord(record, nowMs, hourBucket)),
      );

      return {
        promoted,
        promotedCount: promoted.length,
        remainingWaitlisted: Math.max(0, waitlistedRes.count - promoted.length),
        totalAdmitted: admittedRes.count + promoted.length,
      };
    },

    async admitEmails(
      rawEmails: readonly string[],
      rawNowMs?: number,
    ): Promise<AdmitEmailsResult> {
      if (!Array.isArray(rawEmails)) {
        throw new RangeError("emails must be an array of strings");
      }
      const nowMs = parseTimestampMs(rawNowMs);
      const hourBucket = hourBucketForMs(nowMs);

      const uniqueNormalized: string[] = [];
      const seen = new Set<string>();
      const invalidEmails: string[] = [];

      for (const raw of rawEmails) {
        try {
          const normalized = parseNormalizedEmail(raw);
          if (!seen.has(normalized)) {
            seen.add(normalized);
            uniqueNormalized.push(normalized);
          }
        } catch {
          invalidEmails.push(String(raw));
        }
      }

      const admittedEmails: string[] = [];
      const alreadyAdmitted: string[] = [];

      const outcomes = await Promise.all(
        uniqueNormalized.map(async (email): Promise<"admitted" | "already_admitted"> => {
          const existing = await readLead(table, email);
          if (existing !== null) {
            if (existing.status === "admitted") return "already_admitted";
            await promoteLeadRecord(existing, nowMs, hourBucket);
            return "admitted";
          }

          const created: WaitlistLeadRecord = {
            email,
            status: "admitted",
            source: "admin",
            metadata: null,
            createdAt: nowMs,
            updatedAt: nowMs,
            admittedAt: nowMs,
            waitlistEmailSentAt: null,
            attempts: 0,
          };
          await Promise.all([
            table.put(leadKey(email), toJsonLead(created)),
            table.put(statusIndexKey("admitted", nowMs, email), { email }),
            table.put(createdIndexKey(nowMs, email), { email }),
            table.put(hourKey(hourBucket, email), { admittedAt: nowMs }),
          ]);
          return "admitted";
        }),
      );

      for (let i = 0; i < uniqueNormalized.length; i += 1) {
        const email = uniqueNormalized[i];
        if (email === undefined) continue;
        if (outcomes[i] === "already_admitted") {
          alreadyAdmitted.push(email);
        } else {
          admittedEmails.push(email);
        }
      }

      return {
        admittedCount: admittedEmails.length,
        admittedEmails,
        alreadyAdmitted,
        invalidEmails,
      };
    },

    async listLeads(input?: ListLeadsInput): Promise<readonly WaitlistLeadRecord[]> {
      const status = input?.status === undefined ? undefined : parseLeadStatus(input.status);
      const limit = parseLimit(input?.limit);
      const direction =
        input?.order === undefined
          ? status !== undefined
            ? "asc"
            : "desc"
          : parseListOrder(input.order);

      const page =
        status !== undefined
          ? await table.scan(["by_status", status], { limit, direction })
          : await table.scan(["by_created"], { limit, direction });

      const emails: string[] = [];
      for (const entry of page.entries) {
        const email = decodeIndexEmail(entry.value);
        if (email !== null) emails.push(email);
      }

      const fetched = await Promise.all(emails.map((email) => readLead(table, email)));
      const out: WaitlistLeadRecord[] = [];
      for (const record of fetched) {
        if (record === null) continue;
        if (status !== undefined && record.status !== status) continue;
        out.push(record);
      }
      return out;
    },

    async getStats(rawNowMs?: number): Promise<WaitlistStats> {
      const nowMs = parseTimestampMs(rawNowMs);
      const currentHourBucket = hourBucketForMs(nowMs);

      const [policy, admittedRes, waitlistedRes, hourRes, tableStats] = await Promise.all([
        resolveEffectivePolicy(),
        table.count(["by_status", "admitted"]),
        table.count(["by_status", "waitlisted"]),
        table.count(["hour", currentHourBucket]),
        table.stats ? table.stats().catch(() => undefined) : Promise.resolve(undefined),
      ]);

      return {
        totalAdmitted: admittedRes.count,
        totalWaitlisted: waitlistedRes.count,
        currentHourAdmitted: hourRes.count,
        currentHourBucket,
        policy,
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
    },

    async deleteLead(rawEmail: string): Promise<DeleteLeadResult> {
      const email = parseNormalizedEmail(rawEmail);
      const existing = await readLead(table, email);
      if (existing === null) {
        return { deleted: false, email };
      }

      const deletes: Promise<unknown>[] = [
        table.rm(leadKey(email)),
        table.rm(statusIndexKey("admitted", existing.createdAt, email)),
        table.rm(statusIndexKey("waitlisted", existing.createdAt, email)),
        table.rm(createdIndexKey(existing.createdAt, email)),
      ];
      if (existing.admittedAt !== null) {
        deletes.push(table.rm(hourKey(hourBucketForMs(existing.admittedAt), email)));
      }
      await Promise.all(deletes);
      return { deleted: true, email };
    },

    async getPolicy(): Promise<WaitlistPolicy> {
      return resolveEffectivePolicy();
    },

    async setPolicy(patch: WaitlistPolicyPatch): Promise<WaitlistPolicy> {
      return writePolicy(table, options.envDefaults, patch);
    },
  };
}
