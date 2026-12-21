/**
 * Strict read-only Analytics SQL guard and runner.
 *
 * Security invariants:
 * - Only single read-only SELECT statements are permitted.
 * - Rejects SQL comments (line and block comments), multi-statement semicolons, and all
 *   write / DDL / session / PRAGMA / ATTACH keywords.
 * - Rejects explicit accountTag / zoneTag tenancy overrides.
 * - Enforces a bounded LIMIT (default 200, max 1000).
 * - Every execution via `runReadOnlySql` validates the SQL BEFORE calling the binding.
 */

import {
  isPlainRecord,
  type AnalyticsRow,
  type AnalyticsSqlBindingLike,
  type SqlQueryResult,
} from "./types.js";

const MAX_SQL_LENGTH = 4_000;
const DEFAULT_SQL_LIMIT = 200;
const MAX_SQL_LIMIT = 1_000;

export type ValidatedReadOnlySql = string;

const FORBIDDEN_SQL_KEYWORD_RE =
  /\b(INSERT|UPDATE|DELETE|DROP|ALTER|ATTACH|DETACH|PRAGMA|CREATE|REPLACE|TRUNCATE|VACUUM|REINDEX|GRANT|REVOKE|COPY|INTO|OUTFILE|LOAD|EXEC|EXECUTE|CALL|MERGE|UPSERT|SYSTEM|KILL|OPTIMIZE|RENAME|SET|USE|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE|SHOW\s+TABLES)\b/i;

const ACCOUNT_OR_ZONE_SCOPE_RE = /\b(accountTag|zoneTag)\b/i;
const ALL_LIMIT_CLAUSES_RE = /\bLIMIT\s+(\d+)\b/gi;
const TRAILING_LIMIT_RE = /\bLIMIT\s+\d+(?:\s+OFFSET\s+\d+)?\s*$/i;

export type SqlValidationResult =
  | { readonly ok: true; readonly sql: ValidatedReadOnlySql }
  | { readonly ok: false; readonly error: string };

/**
 * Validates and normalizes a read-only Analytics SQL query.
 * Returns a typed result object; never executes SQL.
 */
export function validateReadOnlySql(rawSql: unknown): SqlValidationResult {
  if (typeof rawSql !== "string") {
    return { ok: false, error: "SQL query must be a string" };
  }

  const trimmed = rawSql.trim().replace(/;+\s*$/, "");
  if (trimmed.length === 0) {
    return { ok: false, error: "SQL query cannot be empty" };
  }
  if (trimmed.length > MAX_SQL_LENGTH) {
    return { ok: false, error: `SQL query exceeds ${MAX_SQL_LENGTH} characters` };
  }
  if (
    trimmed.includes(";") ||
    trimmed.includes("--") ||
    trimmed.includes("/*") ||
    trimmed.includes("*/") ||
    trimmed.includes("#")
  ) {
    return {
      ok: false,
      error: "Only a single SELECT statement without SQL comments or semicolons is allowed",
    };
  }
  if (!/^SELECT\s+/i.test(trimmed)) {
    return { ok: false, error: "Only read-only SELECT queries are allowed" };
  }
  if (FORBIDDEN_SQL_KEYWORD_RE.test(trimmed)) {
    return { ok: false, error: "Query contains a forbidden write, DDL, or admin SQL keyword" };
  }
  if (ACCOUNT_OR_ZONE_SCOPE_RE.test(trimmed)) {
    return {
      ok: false,
      error: "Do not specify accountTag or zoneTag (scoped automatically by binding)",
    };
  }

  const withoutFormat = trimmed.replace(/\s+FORMAT\s+[a-zA-Z0-9_]+\s*$/i, "");
  for (const match of withoutFormat.matchAll(ALL_LIMIT_CLAUSES_RE)) {
    const parsedLimit = Number(match[1]);
    if (!Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > MAX_SQL_LIMIT) {
      return {
        ok: false,
        error: `LIMIT must be an integer between 1 and ${MAX_SQL_LIMIT}`,
      };
    }
  }

  if (TRAILING_LIMIT_RE.test(withoutFormat)) {
    return { ok: true, sql: withoutFormat };
  }

  const bounded = `${withoutFormat}\nLIMIT ${DEFAULT_SQL_LIMIT}`;
  return { ok: true, sql: bounded };
}

/**
 * Parse-don't-validate boundary helper: returns a branded ValidatedReadOnlySql
 * or throws RangeError.
 */
export function parseReadOnlySql(rawSql: unknown): ValidatedReadOnlySql {
  const checked = validateReadOnlySql(rawSql);
  if (!checked.ok) {
    throw new RangeError(checked.error);
  }
  return checked.sql;
}

function toAnalyticsRow(raw: unknown): AnalyticsRow {
  if (!isPlainRecord(raw)) return {};
  const row: Record<string, string | number | boolean | null> = {};
  for (const [key, val] of Object.entries(raw)) {
    if (
      typeof val === "string" ||
      typeof val === "number" ||
      typeof val === "boolean" ||
      val === null
    ) {
      row[key] = val;
    } else {
      row[key] = JSON.stringify(val);
    }
  }
  return row;
}

/**
 * Executes a validated read-only SELECT query against an Analytics SQL binding.
 * Always enforces `parseReadOnlySql` before invoking `binding.query(...)`.
 */
export async function runReadOnlySql(
  binding: AnalyticsSqlBindingLike,
  rawSql: unknown,
): Promise<SqlQueryResult> {
  const validatedSql = parseReadOnlySql(rawSql);
  const started = Date.now();
  const res = await binding.query({ query: validatedSql });
  const durationMs =
    typeof res.statistics?.elapsed_ms === "number"
      ? Math.round(res.statistics.elapsed_ms)
      : Math.max(0, Date.now() - started);

  const rows = Array.isArray(res.data) ? res.data.map(toAnalyticsRow) : [];
  const firstRow = rows[0];
  const columns = firstRow !== undefined ? Object.keys(firstRow) : [];

  return {
    columns,
    rows,
    rowCount: rows.length,
    durationMs,
    sql: validatedSql,
  };
}
