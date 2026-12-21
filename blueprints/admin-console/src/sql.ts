/**
 * Strict read-only Analytics SQL guard and runner.
 *
 * Security invariants:
 * - Only single read-only SELECT statements are permitted.
 * - Rejects NUL bytes, control characters, non-ASCII whitespace / zero-width characters.
 * - Lexes single-quoted SQL strings (ANSI `''` escaping only; rejects `\` inside strings
 *   to eliminate MySQL/ClickHouse vs ANSI parser differentials) so benign literals
 *   containing `--` or `;` are distinguished from real SQL comments/stacked queries.
 * - Rejects SQL comments (`--`, `/*`, `*\/`, `#`), multi-statement semicolons, CTEs (`WITH`),
 *   set operations (`UNION`/`INTERSECT`/`EXCEPT`), `FORMAT`, `EXPLAIN`, `PRAGMA`, `ATTACH`,
 *   `VACUUM`, `INTO OUTFILE`, and all write / DDL / session / admin keywords outside strings.
 * - Rejects explicit `accountTag` / `zoneTag` tenancy overrides (quoted or unquoted).
 * - Enforces strictly bounded base-10 integer `LIMIT` (1..=1000) and `OFFSET` (0..=10000)
 *   across all clauses (rejecting two-arg `LIMIT a, b`, hex `0x...`, scientific `1e6`,
 *   expressions, `LIMIT ALL`, `LIMIT n BY ...`, and standalone `OFFSET`).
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
const MAX_SQL_OFFSET = 10_000;

export type ValidatedReadOnlySql = string;

const DISALLOWED_CHARS_RE =
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u00a0\u1680\u2000-\u200f\u2028-\u202f\u205f\u2060-\u206f\u3000\ufeff]/;

const FORBIDDEN_KEYWORDS: ReadonlySet<string> = new Set([
  "INSERT",
  "UPDATE",
  "DELETE",
  "DROP",
  "ALTER",
  "ATTACH",
  "DETACH",
  "PRAGMA",
  "CREATE",
  "REPLACE",
  "TRUNCATE",
  "VACUUM",
  "REINDEX",
  "GRANT",
  "REVOKE",
  "COPY",
  "INTO",
  "OUTFILE",
  "DUMPFILE",
  "INFILE",
  "LOAD",
  "EXEC",
  "EXECUTE",
  "CALL",
  "MERGE",
  "UPSERT",
  "SYSTEM",
  "KILL",
  "OPTIMIZE",
  "RENAME",
  "SET",
  "SETTINGS",
  "USE",
  "BEGIN",
  "COMMIT",
  "ROLLBACK",
  "SAVEPOINT",
  "RELEASE",
  "SHOW",
  "EXPLAIN",
  "DESCRIBE",
  "WITH",
  "UNION",
  "INTERSECT",
  "EXCEPT",
  "FORMAT",
  "FETCH",
  "LOCK",
  "UNLOCK",
  "FLUSH",
  "PREPARE",
  "DEALLOCATE",
  "ANALYZE",
  "HANDLER",
  "IMPORT",
  "EXPORT",
  "TOP",
]);

const FORBIDDEN_SCOPE_IDENTIFIERS: ReadonlySet<string> = new Set(["accounttag", "zonetag"]);

const SAFE_QUOTED_IDENTIFIER_RE = /^[a-zA-Z_][a-zA-Z0-9_ .-]{0,127}$/;
const PLAIN_BASE10_INT_RE = /^\d+$/;

type SqlToken =
  | { readonly kind: "word"; readonly upper: string; readonly raw: string }
  | { readonly kind: "quoted_ident"; readonly value: string }
  | { readonly kind: "string" }
  | { readonly kind: "number"; readonly raw: string }
  | { readonly kind: "lparen" }
  | { readonly kind: "rparen" }
  | { readonly kind: "comma" }
  | { readonly kind: "semicolon"; readonly index: number }
  | { readonly kind: "punct"; readonly raw: string };

type LexResult =
  | { readonly ok: true; readonly tokens: readonly SqlToken[] }
  | { readonly ok: false; readonly error: string };

function isAsciiWhitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

function isWordStart(code: number): boolean {
  return (
    (code >= 0x41 && code <= 0x5a) || // A-Z
    (code >= 0x61 && code <= 0x7a) || // a-z
    code === 0x5f // _
  );
}

function isWordContinue(code: number): boolean {
  return isWordStart(code) || (code >= 0x30 && code <= 0x39);
}

function isDigit(code: number): boolean {
  return code >= 0x30 && code <= 0x39;
}

function lexSql(sql: string): LexResult {
  const tokens: SqlToken[] = [];
  const len = sql.length;
  let i = 0;

  while (i < len) {
    const code = sql.charCodeAt(i);

    if (isAsciiWhitespace(code)) {
      i += 1;
      continue;
    }

    // Comments outside string literals are always rejected.
    if (code === 0x2d && i + 1 < len && sql.charCodeAt(i + 1) === 0x2d) {
      return {
        ok: false,
        error: "Only a single SELECT statement without SQL comments or semicolons is allowed",
      };
    }
    if (
      (code === 0x2f && i + 1 < len && sql.charCodeAt(i + 1) === 0x2a) ||
      (code === 0x2a && i + 1 < len && sql.charCodeAt(i + 1) === 0x2f) ||
      code === 0x23
    ) {
      return {
        ok: false,
        error: "Only a single SELECT statement without SQL comments or semicolons is allowed",
      };
    }

    // Backslash outside string literals is rejected.
    if (code === 0x5c) {
      return { ok: false, error: "Backslash escapes are not permitted in read-only SQL queries" };
    }

    // Single-quoted string literal: ANSI `''` escape only (no backslash escapes).
    if (code === 0x27) {
      i += 1;
      let closed = false;
      while (i < len) {
        const ch = sql.charCodeAt(i);
        if (ch === 0x5c) {
          return {
            ok: false,
            error: "Backslash escapes inside string literals are not permitted (use '')",
          };
        }
        if (ch === 0x27) {
          if (i + 1 < len && sql.charCodeAt(i + 1) === 0x27) {
            i += 2;
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        return { ok: false, error: "Unterminated string literal in SQL query" };
      }
      tokens.push({ kind: "string" });
      continue;
    }

    // Double-quoted or backtick-quoted identifier.
    if (code === 0x22 || code === 0x60) {
      const quote = code;
      i += 1;
      let ident = "";
      let closed = false;
      while (i < len) {
        const ch = sql.charCodeAt(i);
        if (ch === 0x5c) {
          return { ok: false, error: "Backslash escapes inside quoted identifiers are not permitted" };
        }
        if (ch === quote) {
          i += 1;
          closed = true;
          break;
        }
        ident += sql[i];
        i += 1;
      }
      if (!closed) {
        return { ok: false, error: "Unterminated quoted identifier in SQL query" };
      }
      if (!SAFE_QUOTED_IDENTIFIER_RE.test(ident)) {
        return { ok: false, error: "Quoted identifier contains disallowed characters" };
      }
      tokens.push({ kind: "quoted_ident", value: ident });
      continue;
    }

    if (code === 0x28) {
      tokens.push({ kind: "lparen" });
      i += 1;
      continue;
    }
    if (code === 0x29) {
      tokens.push({ kind: "rparen" });
      i += 1;
      continue;
    }
    if (code === 0x2c) {
      tokens.push({ kind: "comma" });
      i += 1;
      continue;
    }
    if (code === 0x3b) {
      tokens.push({ kind: "semicolon", index: i });
      i += 1;
      continue;
    }

    // Number literal (including hex `0x...`, binary `0b...`, scientific `1e6`, decimals `1.5`).
    if (isDigit(code)) {
      const start = i;
      while (i < len && isWordContinue(sql.charCodeAt(i))) {
        i += 1;
      }
      if (i < len && sql.charCodeAt(i) === 0x2e && i + 1 < len && isDigit(sql.charCodeAt(i + 1))) {
        i += 1;
        while (i < len && isWordContinue(sql.charCodeAt(i))) {
          i += 1;
        }
      }
      const raw = sql.slice(start, i);
      tokens.push({ kind: "number", raw });
      continue;
    }

    // Identifier or keyword.
    if (isWordStart(code)) {
      const start = i;
      while (i < len && isWordContinue(sql.charCodeAt(i))) {
        i += 1;
      }
      const raw = sql.slice(start, i);
      tokens.push({ kind: "word", upper: raw.toUpperCase(), raw });
      continue;
    }

    // Standard SQL operators / punctuation (., *, +, -, /, %, =, <, >, !, |, &)
    const ch = sql[i] ?? "";
    if (/[.*+\-/%<>=!|&:]/.test(ch)) {
      tokens.push({ kind: "punct", raw: ch });
      i += 1;
      continue;
    }

    return { ok: false, error: `Unsupported character in SQL query: ${JSON.stringify(ch)}` };
  }

  return { ok: true, tokens };
}

function parseBoundedPlainInt(
  token: SqlToken | undefined,
  min: number,
  max: number,
  label: string,
): { readonly ok: true; readonly value: number } | { readonly ok: false; readonly error: string } {
  if (token === undefined || token.kind !== "number" || !PLAIN_BASE10_INT_RE.test(token.raw)) {
    return {
      ok: false,
      error: `${label} must be a base-10 integer between ${min} and ${max}`,
    };
  }
  const value = Number(token.raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    return {
      ok: false,
      error: `${label} must be an integer between ${min} and ${max}`,
    };
  }
  return { ok: true, value };
}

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

  if (DISALLOWED_CHARS_RE.test(rawSql)) {
    return {
      ok: false,
      error: "SQL query contains disallowed control or non-ASCII whitespace characters",
    };
  }

  const trimmed = rawSql.trim();
  if (trimmed.length === 0) {
    return { ok: false, error: "SQL query cannot be empty" };
  }
  if (trimmed.length > MAX_SQL_LENGTH) {
    return { ok: false, error: `SQL query exceeds ${MAX_SQL_LENGTH} characters` };
  }

  const lexed = lexSql(trimmed);
  if (!lexed.ok) {
    return lexed;
  }

  // Allow at most a single trailing semicolon at EOF (strip it from normalized SQL).
  let tokens = lexed.tokens;
  let normalized = trimmed;
  const lastTok = tokens[tokens.length - 1];
  if (lastTok !== undefined && lastTok.kind === "semicolon") {
    normalized = trimmed.slice(0, lastTok.index).trimEnd();
    tokens = tokens.slice(0, -1);
  }

  // Any remaining semicolon indicates stacked / multi-statement SQL.
  for (const tok of tokens) {
    if (tok.kind === "semicolon") {
      return {
        ok: false,
        error: "Only a single SELECT statement without SQL comments or semicolons is allowed",
      };
    }
  }

  if (tokens.length < 2) {
    return { ok: false, error: "Only read-only SELECT queries are allowed" };
  }

  const first = tokens[0];
  if (first === undefined || first.kind !== "word" || first.upper !== "SELECT") {
    return { ok: false, error: "Only read-only SELECT queries are allowed" };
  }

  let depth = 0;
  let hasTopLevelLimit = false;
  let topLevelLimitEndIndex = -1;

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok === undefined) continue;

    if (tok.kind === "lparen") {
      depth += 1;
      continue;
    }
    if (tok.kind === "rparen") {
      depth -= 1;
      if (depth < 0) {
        return { ok: false, error: "Unbalanced parentheses in SQL query" };
      }
      continue;
    }

    if (tok.kind === "quoted_ident") {
      if (FORBIDDEN_SCOPE_IDENTIFIERS.has(tok.value.trim().toLowerCase())) {
        return {
          ok: false,
          error: "Do not specify accountTag or zoneTag (scoped automatically by binding)",
        };
      }
      continue;
    }

    if (tok.kind !== "word") {
      continue;
    }

    if (FORBIDDEN_KEYWORDS.has(tok.upper)) {
      return { ok: false, error: "Query contains a forbidden write, DDL, or admin SQL keyword" };
    }

    if (FORBIDDEN_SCOPE_IDENTIFIERS.has(tok.raw.toLowerCase())) {
      return {
        ok: false,
        error: "Do not specify accountTag or zoneTag (scoped automatically by binding)",
      };
    }

    if (tok.upper === "OFFSET") {
      return {
        ok: false,
        error: "OFFSET is only permitted immediately after a bounded LIMIT clause",
      };
    }

    if (tok.upper === "LIMIT") {
      const limitCheck = parseBoundedPlainInt(tokens[i + 1], 1, MAX_SQL_LIMIT, "LIMIT");
      if (!limitCheck.ok) {
        return limitCheck;
      }

      let clauseEnd = i + 1;
      const afterLimit = tokens[i + 2];
      if (afterLimit !== undefined && afterLimit.kind === "word" && afterLimit.upper === "OFFSET") {
        const offsetCheck = parseBoundedPlainInt(tokens[i + 3], 0, MAX_SQL_OFFSET, "OFFSET");
        if (!offsetCheck.ok) {
          return offsetCheck;
        }
        clauseEnd = i + 3;
      }

      // Immediately after LIMIT <n> [OFFSET <m>], only EOF or `)` is allowed.
      // This blocks two-arg `LIMIT 10, 50000`, `LIMIT 10 + 999`, `LIMIT 10 BY col`, duplicate LIMIT, etc.
      const follower = tokens[clauseEnd + 1];
      if (follower !== undefined && follower.kind !== "rparen") {
        return {
          ok: false,
          error:
            "LIMIT clause must be a single bounded integer (optional bounded OFFSET) at the end of a SELECT",
        };
      }

      if (depth === 0) {
        hasTopLevelLimit = true;
        topLevelLimitEndIndex = clauseEnd;
      }
      i = clauseEnd;
    }
  }

  if (depth !== 0) {
    return { ok: false, error: "Unbalanced parentheses in SQL query" };
  }

  if (hasTopLevelLimit && topLevelLimitEndIndex === tokens.length - 1) {
    return { ok: true, sql: normalized };
  }

  const bounded = `${normalized}\nLIMIT ${DEFAULT_SQL_LIMIT}`;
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
