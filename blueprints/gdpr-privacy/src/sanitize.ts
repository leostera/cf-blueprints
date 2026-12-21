/**
 * Strict recursive secret-stripping & allowlist sanitizer for GDPR Art. 20
 * portable data exports.
 *
 * Security invariant: `sanitizeExportValue` and `sanitizeExportSources` NEVER emit
 * any object property whose name matches password / passphrase / passwd / secret /
 * token / hash / key / credential / cookie / authorization / encrypted / bearer /
 * jwt (case-insensitive) or prototype-pollution keys (`__proto__`, `constructor`,
 * `prototype`) at any depth, even if an explicit allowlist was provided.
 */

import { isPlainRecord, sha256Hex, type JsonValue } from "./types.js";

export const FORBIDDEN_EXPORT_KEY_PATTERN =
  /(pass[-_]?word|pass[-_]?phrase|passwd|secret|token|hash|key|credential|cookie|authorization|encrypted|bearer|jwt)/i;

const DANGEROUS_PROTOTYPE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const MAX_SANITIZE_DEPTH = 32;

export function isForbiddenExportKey(propertyName: string): boolean {
  return (
    DANGEROUS_PROTOTYPE_KEYS.has(propertyName) ||
    FORBIDDEN_EXPORT_KEY_PATTERN.test(propertyName)
  );
}

export interface SanitizeResult {
  readonly value: JsonValue;
  readonly redactedFieldCount: number;
}

function sanitizeRecursive(
  raw: unknown,
  depth: number,
  seen: Set<object>,
  topLevelAllowlist?: ReadonlySet<string>,
): SanitizeResult {
  if (depth > MAX_SANITIZE_DEPTH) {
    return { value: null, redactedFieldCount: 0 };
  }

  if (raw === null || raw === undefined) {
    return { value: null, redactedFieldCount: 0 };
  }

  if (typeof raw === "string" || typeof raw === "boolean") {
    return { value: raw, redactedFieldCount: 0 };
  }

  if (typeof raw === "number") {
    return { value: Number.isFinite(raw) ? raw : null, redactedFieldCount: 0 };
  }

  if (raw instanceof Date) {
    return {
      value: Number.isFinite(raw.getTime()) ? raw.toISOString() : null,
      redactedFieldCount: 0,
    };
  }

  if (Array.isArray(raw)) {
    if (seen.has(raw)) {
      return { value: null, redactedFieldCount: 0 };
    }
    seen.add(raw);
    const out: JsonValue[] = [];
    let redacted = 0;
    for (const item of raw) {
      if (item === undefined || typeof item === "function" || typeof item === "symbol") {
        continue;
      }
      const child = sanitizeRecursive(item, depth + 1, seen);
      out.push(child.value);
      redacted += child.redactedFieldCount;
    }
    seen.delete(raw);
    return { value: out, redactedFieldCount: redacted };
  }

  if (isPlainRecord(raw)) {
    if (seen.has(raw)) {
      return { value: null, redactedFieldCount: 0 };
    }
    seen.add(raw);
    const out: Record<string, JsonValue> = {};
    let redacted = 0;
    const entries = Object.entries(raw).sort(([a], [b]) => a.localeCompare(b));
    for (const [prop, val] of entries) {
      if (isForbiddenExportKey(prop)) {
        redacted += 1;
        continue;
      }
      if (topLevelAllowlist !== undefined && !topLevelAllowlist.has(prop)) {
        continue;
      }
      if (val === undefined || typeof val === "function" || typeof val === "symbol") {
        continue;
      }
      const child = sanitizeRecursive(val, depth + 1, seen);
      out[prop] = child.value;
      redacted += child.redactedFieldCount;
    }
    seen.delete(raw);
    return { value: out, redactedFieldCount: redacted };
  }

  return { value: null, redactedFieldCount: 0 };
}

export function sanitizeExportValue(
  raw: unknown,
  topLevelAllowlist?: readonly string[],
): SanitizeResult {
  const allowSet =
    topLevelAllowlist === undefined ? undefined : new Set(topLevelAllowlist);
  return sanitizeRecursive(raw, 0, new Set<object>(), allowSet);
}

export interface SanitizedSourcesResult {
  readonly sources: Readonly<Record<string, JsonValue>>;
  readonly sourceNames: readonly string[];
  readonly redactedFieldCount: number;
}

export function sanitizeExportSources(
  rawSources: unknown,
  allowedFields?: Readonly<Record<string, readonly string[]>>,
): SanitizedSourcesResult {
  if (!isPlainRecord(rawSources)) {
    throw new RangeError("sources must be a JSON object mapping source names to payloads");
  }

  const out: Record<string, JsonValue> = {};
  const sourceNames: string[] = [];
  let redactedFieldCount = 0;

  const entries = Object.entries(rawSources).sort(([a], [b]) => a.localeCompare(b));
  for (const [sourceName, payload] of entries) {
    const trimmed = sourceName.trim();
    if (trimmed.length === 0) {
      throw new RangeError("source names must be non-empty strings");
    }
    if (isForbiddenExportKey(trimmed)) {
      redactedFieldCount += 1;
      continue;
    }
    if (Object.hasOwn(out, trimmed)) {
      throw new RangeError(`Duplicate normalized source name: ${JSON.stringify(trimmed)}`);
    }
    const allowlist =
      allowedFields !== undefined && Object.hasOwn(allowedFields, trimmed)
        ? allowedFields[trimmed]
        : undefined;
    const sanitized = sanitizeExportValue(payload, allowlist);
    out[trimmed] = sanitized.value;
    sourceNames.push(trimmed);
    redactedFieldCount += sanitized.redactedFieldCount;
  }

  return {
    sources: out,
    sourceNames,
    redactedFieldCount,
  };
}

/**
 * Audits an arbitrary JSON value and returns all dotted paths whose property name
 * violates `FORBIDDEN_EXPORT_KEY_PATTERN`. Must always return `[]` for any Art. 20 export.
 */
export function findForbiddenExportKeys(value: unknown, prefix = ""): readonly string[] {
  const findings: string[] = [];
  const seen = new Set<object>();

  function walk(node: unknown, path: string, depth: number): void {
    if (depth > MAX_SANITIZE_DEPTH || node === null || typeof node !== "object") {
      return;
    }
    if (seen.has(node)) {
      return;
    }
    seen.add(node);
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], `${path}[${i}]`, depth + 1);
      }
      seen.delete(node);
      return;
    }
    for (const [prop, child] of Object.entries(node)) {
      const nextPath = path.length > 0 ? `${path}.${prop}` : prop;
      if (isForbiddenExportKey(prop)) {
        findings.push(nextPath);
      }
      walk(child, nextPath, depth + 1);
    }
    seen.delete(node);
  }

  walk(value, prefix, 0);
  return findings;
}

/** Deterministic canonical JSON serialization (keys sorted lexicographically at every depth). */
export function canonicalJsonString(value: JsonValue): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonString(item)).join(",")}]`;
  }
  const entries = Object.entries(value)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJsonString(v)}`);
  return `{${entries.join(",")}}`;
}

export async function computeExportChecksum(payload: JsonValue): Promise<string> {
  return sha256Hex(canonicalJsonString(payload));
}
