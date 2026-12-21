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

/**
 * Reconciles all secondary index rows from an already-committed primary lead record.
 *
 * Ordering guarantees crash/retry safety without multi-shard transactions:
 * - For `admitted` leads, all target index rows (`by_status/admitted`, `by_created`, `hour`)
 *   are written BEFORE removing any stale `by_status/waitlisted` row. Until removal completes,
 *   the waitlisted row acts as a durable pending-promotion marker that retries will heal.
 * - For `waitlisted` leads, `by_status/waitlisted` and `by_created` are idempotently written.
 */
async function syncLeadIndexes(
  table: KeystoneTableLike,
  record: WaitlistLeadRecord,
): Promise<void> {
  if (record.status === "admitted") {
    const puts: Promise<unknown>[] = [
      table.put(statusIndexKey("admitted", record.createdAt, record.email), {
        email: record.email,
      }),
      table.put(createdIndexKey(record.createdAt, record.email), {
        email: record.email,
      }),
    ];
    if (record.admittedAt !== null) {
      puts.push(
        table.put(hourKey(hourBucketForMs(record.admittedAt), record.email), {
          admittedAt: record.admittedAt,
        }),
      );
    }
    await Promise.all(puts);
    await table.rm(statusIndexKey("waitlisted", record.createdAt, record.email));
    return;
  }

  await Promise.all([
    table.put(statusIndexKey("waitlisted", record.createdAt, record.email), {
      email: record.email,
    }),
    table.put(createdIndexKey(record.createdAt, record.email), {
      email: record.email,
    }),
  ]);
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
  ): Promise<WaitlistLeadRecord> {
    const promoted: WaitlistLeadRecord = {
      ...record,
      status: "admitted",
      admittedAt: nowMs,
      updatedAt: nowMs,
    };
    await table.put(leadKey(record.email), toJsonLead(promoted));
    await syncLeadIndexes(table, promoted);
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
      // Always reconcile secondary indexes so retries after a mid-write crash heal cleanly.
      if (existing !== null && existing.status === "admitted") {
        const updated: WaitlistLeadRecord = {
          ...existing,
          metadata: mergeMetadata(existing.metadata, incomingMetadata),
          updatedAt: nowMs,
          attempts: existing.attempts + 1,
        };
        await table.put(leadKey(email), toJsonLead(updated));
        await syncLeadIndexes(table, updated);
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
        // Commit primary record with existing waitlistEmailSentAt first, sync secondary indexes,
        // and only stamp waitlistEmailSentAt after indexes succeed so a mid-write fault before
        // returning never swallows the first email, and retries after returning never duplicate it.
        const alreadySent = existing !== null && existing.waitlistEmailSentAt !== null;
        const sendWaitlistEmail = !alreadySent;

        const baseRecord: WaitlistLeadRecord =
          existing !== null
            ? {
                ...existing,
                metadata: mergedMetadata,
                status: "waitlisted",
                updatedAt: nowMs,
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
                waitlistEmailSentAt: null,
                attempts: 1,
              };

        await table.put(leadKey(email), toJsonLead(baseRecord));
        await syncLeadIndexes(table, baseRecord);

        const nextRecord: WaitlistLeadRecord = sendWaitlistEmail
          ? { ...baseRecord, waitlistEmailSentAt: nowMs }
          : baseRecord;
        if (sendWaitlistEmail) {
          await table.put(leadKey(email), toJsonLead(nextRecord));
        }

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

      await table.put(leadKey(email), toJsonLead(nextAdmitted));
      await syncLeadIndexes(table, nextAdmitted);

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

      const staleAdmitted: WaitlistLeadRecord[] = [];
      const orphanWaitlistedKeys: TupleKey[] = [];
      const waitlistedCandidates: WaitlistLeadRecord[] = [];

      if (requestedCount > 0) {
        // Scan FIFO oldest-first from ["by_status", "waitlisted", createdAt, email].
        const scanLimit = Math.min(1000, Math.max(requestedCount * 2, requestedCount + 16));
        const page = await table.scan(["by_status", "waitlisted"], {
          limit: scanLimit,
          direction: "asc",
        });

        const candidateEntries: Array<{ readonly key: TupleKey; readonly email: string }> = [];
        for (const entry of page.entries) {
          const email = decodeIndexEmail(entry.value);
          if (email !== null) {
            candidateEntries.push({ key: entry.key, email });
          } else {
            orphanWaitlistedKeys.push(entry.key);
          }
        }

        const leads = await Promise.all(
          candidateEntries.map((entry) => readLead(table, entry.email)),
        );
        for (let i = 0; i < leads.length; i += 1) {
          const record = leads[i];
          const entry = candidateEntries[i];
          if (entry === undefined) continue;
          if (record === null || record === undefined) {
            orphanWaitlistedKeys.push(entry.key);
          } else if (record.status === "admitted") {
            // Interrupted prior promotion: primary record is already admitted, but its
            // waitlisted index row was not removed yet. Heal and count toward requestedCount.
            staleAdmitted.push(record);
          } else {
            waitlistedCandidates.push(record);
          }
        }
      }

      // Inspect current index presence of any stale-admitted leads BEFORE writes so
      // cap calculations and returned counts stay exact without post-write reads.
      let unindexedAdmittedCount = 0;
      let unindexedHourCount = 0;
      if (staleAdmitted.length > 0) {
        const indexChecks = await Promise.all(
          staleAdmitted.map(async (record) => {
            const admittedIdx = await table.get(
              statusIndexKey("admitted", record.createdAt, record.email),
            );
            const inCurrentHour =
              record.admittedAt !== null && hourBucketForMs(record.admittedAt) === hourBucket;
            const hourIdx = inCurrentHour
              ? await table.get(hourKey(hourBucket, record.email))
              : { found: true };
            return {
              missingAdmitted: !admittedIdx.found,
              missingHour: inCurrentHour && !hourIdx.found,
            };
          }),
        );
        for (const check of indexChecks) {
          if (check.missingAdmitted) unindexedAdmittedCount += 1;
          if (check.missingHour) unindexedHourCount += 1;
        }
      }

      const effectiveAdmitted = admittedRes.count + unindexedAdmittedCount;
      const effectiveHour = (hourRes?.count ?? 0) + unindexedHourCount;
      const healedPromoted = staleAdmitted.slice(0, requestedCount);

      let remainingToPromote = Math.max(0, requestedCount - healedPromoted.length);
      if (respectCaps && remainingToPromote > 0 && policy !== undefined) {
        if (!policy.signupsEnabled) {
          remainingToPromote = 0;
        } else {
          if (policy.totalCap >= 0) {
            remainingToPromote = Math.min(
              remainingToPromote,
              Math.max(0, policy.totalCap - effectiveAdmitted),
            );
          }
          if (policy.hourlyCap >= 0) {
            remainingToPromote = Math.min(
              remainingToPromote,
              Math.max(0, policy.hourlyCap - effectiveHour),
            );
          }
        }
      }

      const toPromote = waitlistedCandidates.slice(0, remainingToPromote);

      // Promote newly selected leads & heal stale entries in crash-safe 3-phase order:
      // 1. Primary records -> 2. Target secondary indexes -> 3. Remove waitlisted index rows.
      const newlyPromoted: WaitlistLeadRecord[] = toPromote.map((record) => ({
        ...record,
        status: "admitted",
        admittedAt: nowMs,
        updatedAt: nowMs,
      }));

      if (newlyPromoted.length > 0) {
        await Promise.all(
          newlyPromoted.map((record) => table.put(leadKey(record.email), toJsonLead(record))),
        );
      }

      const allToSync = [...staleAdmitted, ...newlyPromoted];
      if (allToSync.length > 0) {
        await Promise.all(
          allToSync.map((record) => {
            const puts: Promise<unknown>[] = [
              table.put(statusIndexKey("admitted", record.createdAt, record.email), {
                email: record.email,
              }),
              table.put(createdIndexKey(record.createdAt, record.email), {
                email: record.email,
              }),
            ];
            if (record.admittedAt !== null) {
              puts.push(
                table.put(hourKey(hourBucketForMs(record.admittedAt), record.email), {
                  admittedAt: record.admittedAt,
                }),
              );
            }
            return Promise.all(puts);
          }),
        );
      }

      if (allToSync.length > 0 || orphanWaitlistedKeys.length > 0) {
        await Promise.all([
          ...allToSync.map((record) =>
            table.rm(statusIndexKey("waitlisted", record.createdAt, record.email)),
          ),
          ...orphanWaitlistedKeys.map((key) => table.rm(key)),
        ]);
      }

      const promoted = [...healedPromoted, ...newlyPromoted];
      return {
        promoted,
        promotedCount: promoted.length,
        remainingWaitlisted: Math.max(
          0,
          waitlistedRes.count - staleAdmitted.length - orphanWaitlistedKeys.length - newlyPromoted.length,
        ),
        totalAdmitted: effectiveAdmitted + newlyPromoted.length,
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
            if (existing.status === "admitted") {
              await syncLeadIndexes(table, existing);
              return "already_admitted";
            }
            await promoteLeadRecord(existing, nowMs);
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
          await table.put(leadKey(email), toJsonLead(created));
          await syncLeadIndexes(table, created);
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

      // Delete all secondary indexes BEFORE deleting the primary lead record so that
      // if any deletion fails transiently, retrying deleteLead still finds the primary
      // record and finishes erasing every index row with zero orphans.
      const indexDeletes: Promise<unknown>[] = [
        table.rm(statusIndexKey("admitted", existing.createdAt, email)),
        table.rm(statusIndexKey("waitlisted", existing.createdAt, email)),
        table.rm(createdIndexKey(existing.createdAt, email)),
      ];
      if (existing.admittedAt !== null) {
        indexDeletes.push(table.rm(hourKey(hourBucketForMs(existing.admittedAt), email)));
      }
      await Promise.all(indexDeletes);
      await table.rm(leadKey(email));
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
