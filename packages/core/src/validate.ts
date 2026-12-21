import { basename, resolve } from "node:path";

declare const brand: unique symbol;
export type Brand<T, Name extends string> = T & { readonly [brand]: Name };

export type BlueprintSlug = Brand<string, "BlueprintSlug">;
export type WorkerName = Brand<string, "WorkerName">;
export type BucketName = Brand<string, "BucketName">;
export type PackageName = Brand<string, "PackageName">;
export type Hostname = Brand<string, "Hostname">;
export type AccessTeamDomain = Brand<string, "AccessTeamDomain">;
export type AccessAud = Brand<string, "AccessAud">;
export type ClientId = Brand<string, "ClientId">;
export type BindingName = Brand<string, "BindingName">;

export type ParseResult<T> =
  | Readonly<{ ok: true; value: T }>
  | Readonly<{ ok: false; error: string }>;

export interface AccessConfig {
  readonly teamDomain: AccessTeamDomain;
  readonly aud: AccessAud;
}

export interface ConsoleConfig {
  readonly hostname: Hostname;
  readonly access: AccessConfig;
  readonly clientId: ClientId;
}

export const BLUEPRINT_SLUG_PATTERN = /^[a-z](?:[a-z0-9]|-(?=[a-z0-9])){0,62}$/;
export const WORKER_NAME_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
export const BUCKET_NAME_PATTERN = /^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$/;
export const PACKAGE_NAME_PATTERN = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;
export const HOSTNAME_PATTERN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
export const TEAM_DOMAIN_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/;
export const ACCESS_AUD_PATTERN = /^[a-f0-9]{64}$/;
export const CLIENT_ID_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/;
export const BINDING_NAME_PATTERN = /^[A-Z][A-Z0-9_]{0,63}$/;

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Derives a Cloudflare Worker name from a directory path: `my_app` -> `my-app`. */
export function workerNameFor(directory: string): string {
  return basename(resolve(directory))
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

export function validateBlueprintSlug(raw: unknown): BlueprintSlug {
  if (typeof raw !== "string" || !BLUEPRINT_SLUG_PATTERN.test(raw)) {
    throw new RangeError(
      `Invalid blueprint slug ${JSON.stringify(raw)}: use 1 to 63 lowercase letters, digits, and single hyphens starting with a letter`,
    );
  }
  return raw as BlueprintSlug;
}

export function validateWorkerName(
  raw: unknown,
  options?: Readonly<{ maxLength?: number }>,
): WorkerName {
  const maxLength = options?.maxLength ?? 63;
  if (!Number.isInteger(maxLength) || maxLength < 1 || maxLength > 63) {
    throw new RangeError(`maxLength must be an integer between 1 and 63, got ${String(maxLength)}`);
  }
  if (typeof raw !== "string" || raw.length > maxLength || !WORKER_NAME_PATTERN.test(raw)) {
    throw new RangeError(
      `${JSON.stringify(raw)} is not a usable Worker name: use 1 to ${maxLength} lowercase letters, digits, and hyphens`,
    );
  }
  return raw as WorkerName;
}

export function isValidWorkerName(raw: unknown, options?: Readonly<{ maxLength?: number }>): raw is WorkerName {
  try {
    validateWorkerName(raw, options);
    return true;
  } catch {
    return false;
  }
}

export function validateBucketName(raw: unknown): BucketName {
  if (typeof raw !== "string" || !BUCKET_NAME_PATTERN.test(raw)) {
    throw new RangeError(
      `${JSON.stringify(raw)} is not a valid R2 bucket name: use 3 to 63 lowercase letters, digits, and hyphens`,
    );
  }
  return raw as BucketName;
}

export function validatePackageName(raw: unknown): PackageName {
  if (typeof raw !== "string" || raw.length > 214 || !PACKAGE_NAME_PATTERN.test(raw)) {
    throw new RangeError(`${JSON.stringify(raw)} is not a valid npm package name`);
  }
  return raw as PackageName;
}

export function validateHostname(raw: unknown): Hostname {
  if (typeof raw !== "string") {
    throw new RangeError(`Hostname must be a string, got ${typeof raw}`);
  }
  const normalized = raw.toLowerCase();
  if (normalized !== raw || !HOSTNAME_PATTERN.test(normalized)) {
    throw new RangeError(
      `${JSON.stringify(raw)} is not a valid custom hostname (e.g. "app.example.com", lowercase DNS hostname without scheme or path)`,
    );
  }
  if (normalized.endsWith(".workers.dev")) {
    throw new RangeError(
      `Hostname ${JSON.stringify(raw)} uses workers.dev, which is disallowed; use a custom domain protected by Cloudflare Access`,
    );
  }
  return normalized as Hostname;
}

export function validateAccessTeamDomain(raw: unknown): AccessTeamDomain {
  if (typeof raw !== "string" || !TEAM_DOMAIN_PATTERN.test(raw)) {
    throw new RangeError(
      `access.teamDomain ${JSON.stringify(raw)} must be your Zero Trust team domain (<team>.cloudflareaccess.com)`,
    );
  }
  return raw as AccessTeamDomain;
}

export function validateAccessAud(raw: unknown): AccessAud {
  if (typeof raw !== "string" || !ACCESS_AUD_PATTERN.test(raw)) {
    throw new RangeError("access.aud must be the Cloudflare Access application's 64-character lowercase hex AUD tag");
  }
  return raw as AccessAud;
}

export function validateClientId(raw: unknown): ClientId {
  if (typeof raw !== "string" || !CLIENT_ID_PATTERN.test(raw)) {
    throw new RangeError(
      `clientId ${JSON.stringify(raw)} must match ${CLIENT_ID_PATTERN.source}`,
    );
  }
  return raw as ClientId;
}

export function validateBindingName(raw: unknown): BindingName {
  if (typeof raw !== "string" || !BINDING_NAME_PATTERN.test(raw)) {
    throw new RangeError(
      `binding name ${JSON.stringify(raw)} must be uppercase letters, digits, and underscores starting with a letter`,
    );
  }
  return raw as BindingName;
}

export function validateAccessConfig(raw: unknown): AccessConfig {
  if (!isPlainRecord(raw)) {
    throw new RangeError("access config must be an object with { teamDomain, aud }");
  }
  const teamDomain = validateAccessTeamDomain(raw["teamDomain"]);
  const aud = validateAccessAud(raw["aud"]);
  return Object.freeze({ teamDomain, aud });
}

export function validateConsoleConfig(raw: unknown): ConsoleConfig {
  if (!isPlainRecord(raw)) {
    throw new RangeError("console config must be an object with { hostname, access, clientId? }");
  }
  const hostname = validateHostname(raw["hostname"]);
  const access = validateAccessConfig(raw["access"]);
  const clientId = raw["clientId"] === undefined
    ? validateClientId("console")
    : validateClientId(raw["clientId"]);
  return Object.freeze({ hostname, access, clientId });
}

export type UnitGrants<Permission extends string = string> = Readonly<
  Record<string, Readonly<Record<string, readonly Permission[]>>>
>;

/**
 * Parses a FateDB-style `grants` map (`{ [clientId]: { [scopeOrWildcard]: permissions[] } }`).
 * Rejects malformed client IDs, empty scope keys, or disallowed permissions.
 */
export function parseUnitGrants<Permission extends string = string>(
  raw: unknown,
  allowedPermissions?: readonly Permission[],
): UnitGrants<Permission> {
  if (!isPlainRecord(raw)) {
    throw new RangeError("grants must be an object mapping clientId -> { scope: permissions[] }");
  }
  const allowed = allowedPermissions === undefined ? null : new Set<string>(allowedPermissions);
  const out: Record<string, Readonly<Record<string, readonly Permission[]>>> = {};

  for (const [clientKey, scopes] of Object.entries(raw)) {
    const clientId = validateClientId(clientKey);
    if (!isPlainRecord(scopes)) {
      throw new RangeError(`grants[${JSON.stringify(clientId)}] must be an object mapping scope -> permissions[]`);
    }
    const parsedScopes: Record<string, readonly Permission[]> = {};
    for (const [scope, perms] of Object.entries(scopes)) {
      if (scope.length === 0) {
        throw new RangeError(`grants[${JSON.stringify(clientId)}] contains an empty scope key`);
      }
      if (!Array.isArray(perms)) {
        throw new RangeError(`grants[${JSON.stringify(clientId)}][${JSON.stringify(scope)}] must be an array of permissions`);
      }
      const parsedPerms: Permission[] = [];
      for (const perm of perms) {
        if (typeof perm !== "string" || perm.length === 0) {
          throw new RangeError(
            `grants[${JSON.stringify(clientId)}][${JSON.stringify(scope)}] contains invalid permission ${JSON.stringify(perm)}`,
          );
        }
        if (allowed !== null && !allowed.has(perm)) {
          throw new RangeError(
            `grants[${JSON.stringify(clientId)}][${JSON.stringify(scope)}] permission ${JSON.stringify(perm)} must be one of: ${[...allowed].join(", ")}`,
          );
        }
        parsedPerms.push(perm as Permission);
      }
      parsedScopes[scope] = Object.freeze(parsedPerms);
    }
    out[clientId] = Object.freeze(parsedScopes);
  }

  return Object.freeze(out);
}

export function safeParse<T>(parser: () => T): ParseResult<T> {
  try {
    return { ok: true, value: parser() };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
}
