import type { CloudflarePrimitive, UnitSubpath } from "./contract.js";
import type {
  BlueprintCategory,
  BlueprintConsoleManifest,
  BlueprintEnvManifest,
  BlueprintManifest,
  BlueprintRpcManifest,
  BlueprintStatus,
} from "./manifest.js";
import {
  validateBindingName,
  validateBlueprintSlug,
  validatePackageName,
  type BlueprintSlug,
  type PackageName,
} from "./validate.js";

/** A real, runnable, copyable blueprint loaded from `blueprints/<slug>/`. */
export interface LocalBlueprintEntry {
  readonly kind: "local";
  readonly status: "available";
  readonly source: "first-party";
  readonly slug: BlueprintSlug;
  readonly name: string;
  readonly summary: string;
  readonly description: string;
  readonly category: BlueprintCategory;
  readonly primitives: readonly CloudflarePrimitive[];
  readonly dir: string;
  readonly manifest: BlueprintManifest;
  readonly integrateDoc?: string;
}

/** An external standalone unit distributed as its own npm package & CLI. */
export interface ExternalBlueprintEntry {
  readonly kind: "external";
  readonly status: "available";
  readonly source: "external";
  readonly slug: BlueprintSlug;
  readonly name: string;
  readonly summary: string;
  readonly description: string;
  readonly category: BlueprintCategory;
  readonly packageName: PackageName;
  readonly repository: string;
  readonly docsUrl?: string;
  readonly createCommand: string;
  readonly primitives: readonly CloudflarePrimitive[];
  readonly subpaths: readonly UnitSubpath[];
  readonly rpc?: BlueprintRpcManifest;
  readonly env?: readonly BlueprintEnvManifest[];
  readonly console: BlueprintConsoleManifest;
  readonly integrationSteps: readonly string[];
}

/** A planned first-party blueprint not yet shipped under `blueprints/<slug>/`. */
export interface PlannedBlueprintEntry {
  readonly kind: "planned";
  readonly status: "planned";
  readonly source: "first-party";
  readonly slug: BlueprintSlug;
  readonly name: string;
  readonly summary: string;
  readonly description: string;
  readonly category: BlueprintCategory;
  readonly primitives: readonly CloudflarePrimitive[];
  readonly console: BlueprintConsoleManifest;
}

export type CatalogEntry = LocalBlueprintEntry | ExternalBlueprintEntry | PlannedBlueprintEntry;

export type CatalogFilter = Readonly<{
  includePlanned?: boolean;
  category?: BlueprintCategory;
  status?: BlueprintStatus;
}>;

/** External standalone Cloudflare Worker units following the FateDB unit contract. */
export const EXTERNAL_BLUEPRINTS: readonly ExternalBlueprintEntry[] = Object.freeze([
  Object.freeze({
    kind: "external",
    status: "available",
    source: "external",
    slug: validateBlueprintSlug("fatedb"),
    name: "FateDB",
    summary: "Semantic graph database with Datalog queries, SQLite DOs, R2 index, and /mcp",
    description:
      "A semantic graph database you deploy in your own Cloudflare account. Apps bind to it over Workers RPC with per-clientId grants, and an optional Cloudflare Access-gated Control Plane exposes graph inspection and /mcp.",
    category: "storage",
    packageName: validatePackageName("fatedb"),
    repository: "https://github.com/leostera/fatedb",
    createCommand: "bunx fatedb create <directory>",
    primitives: Object.freeze([
      "workers",
      "durable-objects-sqlite",
      "r2",
      "worker-loader",
      "service-bindings",
      "cloudflare-access",
    ] as const),
    subpaths: Object.freeze(["server", "cloudflare", "vite", "vitest"] as const),
    rpc: Object.freeze({
      bindingName: validateBindingName("FATEDB"),
      serviceType: "Service<FateDBService>",
      props: Object.freeze({ clientId: "my-app" }),
    }),
    console: Object.freeze({
      supported: true,
      accessRequired: true,
      description: "Optional Control Plane UI and /mcp endpoint on a custom domain protected by Cloudflare Access.",
    }),
    integrationSteps: Object.freeze([
      "Scaffold the standalone FateDB Worker with `bunx fatedb create ./units/fatedb`.",
      "Keep `workersDev: false` and `previewUrls: false` in the instance's `cloudflare.config.ts`; configure `grants` for your app's `clientId`.",
      "Bind the Worker in your app's `cloudflare.config.ts`: `FATEDB: bindings.worker({ worker: \"<fatedb-worker>\", props: { clientId: \"<my-app>\" } })`.",
      "Wire `devInstance(...)` with `fatedbVite(...)` in `vite.config.ts` and `fatedbTest(...)` in `vitest.config.ts` for local dev and tests.",
      "If enabling `console`, create a Cloudflare Access application on your custom domain and set `access.teamDomain` and `access.aud` before deploying.",
    ]),
  }),
  Object.freeze({
    kind: "external",
    status: "available",
    source: "external",
    slug: validateBlueprintSlug("keystonedb"),
    name: "KeystoneDB",
    summary: "Multi-tenant ordered KV & lease database on SQLite DOs with live watches",
    description:
      "A self-hosted ordered key-value database with TTL leases, live watch subscriptions, and optional R2 blob offloading backed by SQLite Durable Objects. Ships closed (`workersDev: false`, `previewUrls: false`) and RPC-only.",
    category: "storage",
    packageName: validatePackageName("keystonedb"),
    repository: "https://github.com/leostera/keystonedb",
    docsUrl: "https://keystonedb.leostera.dev",
    createCommand: "bunx keystonedb create <directory>",
    primitives: Object.freeze([
      "workers",
      "durable-objects-sqlite",
      "r2",
      "service-bindings",
    ] as const),
    subpaths: Object.freeze(["server", "cloudflare", "client"] as const),
    rpc: Object.freeze({
      bindingName: validateBindingName("KEYSTONE"),
      entrypoint: "Keystone",
      serviceType: "Service<Keystone>",
    }),
    console: Object.freeze({
      supported: false,
      accessRequired: true,
      description: "RPC-only Worker with no public HTTP surface.",
    }),
    integrationSteps: Object.freeze([
      "Scaffold the standalone KeystoneDB Worker with `bunx keystonedb create ./units/keystonedb`.",
      "Deploy the instance with `bun install && bun run deploy` (never rename the Worker once there is data).",
      "Bind it in your app's `cloudflare.config.ts`: `KEYSTONE: bindings.worker({ worker: \"<keystone-worker>\" })`.",
      "Attach `devInstance({ name: \"<keystone-worker>\" })` in `auxiliaryWorkers` inside your app's `vite.config.ts` for local `cf dev`.",
    ]),
  }),
  Object.freeze({
    kind: "external",
    status: "available",
    source: "external",
    slug: validateBlueprintSlug("cloudcache"),
    name: "CloudCache",
    summary: "Content-addressed build & Bazel remote cache on R2 + SQLite DO ledger",
    description:
      "A self-hosted content-addressed build and Bazel remote cache running on Cloudflare Workers, R2, and a SQLite Durable Object retention ledger, protected by Cloudflare Access or a Bearer token.",
    category: "cache",
    packageName: validatePackageName("cloudcache-cli"),
    repository: "https://github.com/leostera/cloudcache",
    createCommand: "bunx cloudcache-cli create <directory> --domain <hostname> --auth access",
    primitives: Object.freeze([
      "workers",
      "durable-objects-sqlite",
      "r2",
      "cloudflare-access",
    ] as const),
    subpaths: Object.freeze(["server", "cloudflare"] as const),
    env: Object.freeze([
      Object.freeze({
        name: validateBindingName("CLOUDCACHE_TOKEN"),
        kind: "secret",
        required: false,
        description: "Bearer token secret when using `--auth token` instead of Cloudflare Access.",
      }),
    ]),
    console: Object.freeze({
      supported: true,
      accessRequired: true,
      description: "Dashboard and cache API served on an approved custom domain protected by Cloudflare Access.",
    }),
    integrationSteps: Object.freeze([
      "Scaffold CloudCache with `bunx cloudcache-cli create ./units/cloudcache --domain cache.example.com --auth access` (never use `--workers-dev`).",
      "Create a Cloudflare Access application for your custom domain and fill in `access.teamDomain` and `access.aud` in `cloudflare.config.ts`.",
      "Deploy with `bun install && bun run deploy` and configure machines via `cloudcache config set --remote https://<domain>/api --access-app https://<domain>`.",
    ]),
  }),
]);

/**
 * Planned first-party blueprints. When a real `blueprints/<slug>/blueprint.json` directory is
 * added on disk, `loadCatalog(...)` automatically replaces the planned entry with the live local blueprint.
 */
export const PLANNED_BLUEPRINTS: readonly PlannedBlueprintEntry[] = Object.freeze([
  Object.freeze({
    kind: "planned",
    status: "planned",
    source: "first-party",
    slug: validateBlueprintSlug("waitlist"),
    name: "Waitlist",
    summary: "Pre-launch waitlist with double opt-in, referrals, and Access console",
    description:
      "Self-hosted waitlist Worker backed by SQLite Durable Objects with email verification, referral tracking, rate limiting, and an Access-gated admin console.",
    category: "growth",
    primitives: Object.freeze(["workers", "durable-objects-sqlite", "email-routing", "service-bindings", "cloudflare-access"] as const),
    console: Object.freeze({
      supported: true,
      accessRequired: true,
      description: "Planned Access-gated waitlist management and export console.",
    }),
  }),
  Object.freeze({
    kind: "planned",
    status: "planned",
    source: "first-party",
    slug: validateBlueprintSlug("auth"),
    name: "Auth",
    summary: "Passwordless OTP, OAuth PKCE, sessions, handle claim, and device pairing",
    description:
      "Self-hosted authentication Worker backed by embedded KeystoneDB with email OTP, pluggable OAuth PKCE, hashed HttpOnly sessions, CSRF protection, handle claims, device pairing, and per-app RPC.",
    category: "auth",
    primitives: Object.freeze(["workers", "durable-objects-sqlite", "email-routing", "service-bindings", "cloudflare-access"] as const),
    console: Object.freeze({
      supported: true,
      accessRequired: true,
      description: "Planned Access-gated user/session inspection console and /mcp.",
    }),
  }),
  Object.freeze({
    kind: "planned",
    status: "planned",
    source: "first-party",
    slug: validateBlueprintSlug("usage-billing"),
    name: "Usage Billing",
    summary: "Metered usage ingestion, quotas, and billing ledger on SQLite DOs",
    description:
      "Durable usage metering, real-time quota enforcement, idempotent event ingestion, and billing provider webhook reconciliation.",
    category: "billing",
    primitives: Object.freeze(["workers", "durable-objects-sqlite", "queues", "service-bindings", "cloudflare-access"] as const),
    console: Object.freeze({
      supported: true,
      accessRequired: true,
      description: "Planned Access-gated metering & quota console.",
    }),
  }),
  Object.freeze({
    kind: "planned",
    status: "planned",
    source: "first-party",
    slug: validateBlueprintSlug("gdpr-privacy"),
    name: "GDPR Privacy",
    summary: "Consent tracking, DSAR exports/deletions, and retention workflows",
    description:
      "Consent ledger, verifiable DSAR export/deletion orchestration via Cloudflare Workflows, and retention enforcement.",
    category: "compliance",
    primitives: Object.freeze(["workers", "durable-objects-sqlite", "workflows", "r2", "service-bindings", "cloudflare-access"] as const),
    console: Object.freeze({
      supported: true,
      accessRequired: true,
      description: "Planned Access-gated privacy & DSAR operations console.",
    }),
  }),
  Object.freeze({
    kind: "planned",
    status: "planned",
    source: "first-party",
    slug: validateBlueprintSlug("admin-console"),
    name: "Admin Console",
    summary: "Cloudflare Access-gated control plane shell and /mcp aggregator",
    description:
      "Unified Cloudflare Access-gated operations console and /mcp bridge that composes multiple blueprint units behind one verified admin surface.",
    category: "ops",
    primitives: Object.freeze(["workers", "service-bindings", "cloudflare-access", "worker-loader"] as const),
    console: Object.freeze({
      supported: true,
      accessRequired: true,
      description: "Access-gated multi-unit control plane and /mcp endpoint.",
    }),
  }),
]);
