import type {
  AccessAud,
  AccessConfig,
  AccessTeamDomain,
  ClientId,
  Hostname,
  UnitGrants,
  WorkerName,
} from "./validate.js";

/** Cloudflare platform primitives that a blueprint unit may require. */
export const CLOUDFLARE_PRIMITIVES = [
  "workers",
  "durable-objects-sqlite",
  "r2",
  "kv",
  "d1",
  "queues",
  "workflows",
  "analytics-engine",
  "workers-ai",
  "vectorize",
  "email-routing",
  "cloudflare-access",
  "worker-loader",
  "service-bindings",
] as const;

export type CloudflarePrimitive = (typeof CLOUDFLARE_PRIMITIVES)[number];

/** Standard subpath exports in the FateDB-style unit contract. */
export const UNIT_SUBPATHS = [
  "server",
  "cloudflare",
  "vite",
  "vitest",
  "client",
] as const;

export type UnitSubpath = (typeof UNIT_SUBPATHS)[number];

export type JsonValue =
  | string
  | number
  | boolean
  | null
  | readonly JsonValue[]
  | { readonly [key: string]: JsonValue };

export interface ConsoleOptions {
  readonly hostname: string;
  readonly access: Readonly<{
    readonly teamDomain: string;
    readonly aud: string;
  }>;
  readonly clientId?: string;
}

export type ConsoleBindingValue =
  | Readonly<{
      readonly mode?: "access";
      readonly hostname: Hostname;
      readonly teamDomain: AccessTeamDomain;
      readonly aud: AccessAud;
      readonly clientId: ClientId;
      readonly name: WorkerName;
    }>
  | Readonly<{
      readonly mode: "local-dev";
      readonly hostname: "localhost" | "127.0.0.1" | "::1" | "[::1]";
      readonly clientId: ClientId;
      readonly name: WorkerName;
    }>;

export type WorkerBindingSpec =
  | Readonly<{ readonly type: "durable-object"; readonly worker: string; readonly exportName: string }>
  | Readonly<{ readonly type: "r2"; readonly name: string }>
  | Readonly<{ readonly type: "kv"; readonly id: string }>
  | Readonly<{ readonly type: "d1"; readonly name: string }>
  | Readonly<{ readonly type: "queue"; readonly queue: string }>
  | Readonly<{ readonly type: "worker"; readonly worker: string; readonly exportName?: string; readonly props?: JsonValue }>
  | Readonly<{ readonly type: "analytics-engine-dataset"; readonly name?: string }>
  | Readonly<{ readonly type: "worker-loader" }>
  | Readonly<{ readonly type: "secret" }>
  | Readonly<{ readonly type: "text"; readonly value: string }>
  | Readonly<{ readonly type: "json"; readonly value: JsonValue }>;

export type WorkerExportSpec =
  | Readonly<{ readonly type: "durable-object"; readonly storage: "sqlite" }>
  | Readonly<{ readonly type: "worker" }>;

export interface UnitObservabilityConfig {
  readonly enabled?: boolean;
  readonly traces?: Readonly<{ readonly enabled?: boolean }>;
}

/**
 * Base options accepted by a FateDB-style unit's `<unit>/cloudflare` config factory.
 * `cloudflare.ts` modules must be Node-safe (never runtime-import `cloudflare:workers`).
 */
export interface UnitConfigOptions<E = unknown, Permission extends string = string> {
  readonly name: string;
  readonly entrypoint: E;
  readonly compatibilityDate?: string;
  readonly grants?: UnitGrants<Permission>;
  readonly console?: ConsoleOptions;
  readonly observability?: UnitObservabilityConfig;
}

/**
 * Standard Cloudflare Worker configuration emitted by a FateDB-style blueprint unit.
 * Security invariants (`workersDev: false`, `previewUrls: false`) are encoded in the type.
 */
export interface UnitWorkerConfig<E = unknown> {
  readonly name: WorkerName;
  readonly entrypoint: E;
  readonly compatibilityDate: string;
  readonly compatibilityFlags: readonly string[];
  readonly workersDev: false;
  readonly previewUrls: false;
  readonly domains?: readonly Hostname[];
  readonly observability?: UnitObservabilityConfig;
  readonly env: Readonly<Record<string, WorkerBindingSpec>>;
  readonly exports?: Readonly<Record<string, WorkerExportSpec>>;
}

/** Auxiliary local Worker descriptor returned by `devInstance(...)` for `@cloudflare/vite-plugin` and Vitest. */
export interface UnitDevInstance<E = string> {
  readonly devOnly: true;
  readonly config: UnitWorkerConfig<E>;
}

export type { AccessConfig, UnitGrants };
