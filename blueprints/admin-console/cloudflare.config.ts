import { bindings, defineConfig, defineWorker, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const WORKER_NAME = "admin-console-worker";

/**
 * Self-hosted Admin Console Worker backed by embedded KeystoneDB Durable Objects.
 *
 * Security invariants:
 * - `workersDev: false` and `previewUrls: false` are always enforced.
 * - HTTP access is ALWAYS fail-closed: when `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD`
 *   are not configured, every HTTP request returns 404 (never boots open).
 * - Attach a custom domain protected by Cloudflare Access and configure
 *   `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, and `ADMIN_ALLOWED_EMAILS` below.
 */
export const adminConsoleWorker = defineWorker({
  name: WORKER_NAME,
  entrypoint,
  compatibilityDate: "2026-12-07",
  compatibilityFlags: ["nodejs_compat"],
  workersDev: false,
  previewUrls: false,
  observability: {
    enabled: true,
    traces: {
      enabled: true,
    },
  },
  // Required for HTTP operator access (attach your Cloudflare Access-protected domain):
  // domains: ["admin.example.com"],
  env: {
    KEYSTONE_SHARD: bindings.durableObject({
      worker: WORKER_NAME,
      exportName: "KeystoneShardDO",
    }),
    KEYSTONE_ROUTER: bindings.durableObject({
      worker: WORKER_NAME,
      exportName: "KeystoneRouterDO",
    }),
    // Required Cloudflare Access configuration for /, /admin/api/*, and /mcp:
    // ACCESS_TEAM_DOMAIN: bindings.text("your-team.cloudflareaccess.com"),
    // ACCESS_AUD: bindings.text("0000000000000000000000000000000000000000000000000000000000000000"),
    // Optional explicit operator email allowlist (comma-separated):
    // ADMIN_ALLOWED_EMAILS: bindings.text("ops@example.com"),
    // Optional cross-blueprint Waitlist RPC binding (auto-enables Waitlist UI + waitlist_* MCP tools):
    // WAITLIST: bindings.worker({ worker: "waitlist-worker", exportName: "Waitlist" }),
    // Optional Workers Analytics SQL binding for read-only SELECT queries:
    // ANALYTICS_SQL: bindings.analyticsSql(),
  },
  exports: {
    KeystoneShardDO: exports.durableObject({ storage: "sqlite" }),
    KeystoneRouterDO: exports.durableObject({ storage: "sqlite" }),
    AdminConsole: exports.worker(),
  },
});

export default defineConfig(({ mode }) => ({
  worker:
    mode === "test"
      ? {
          ...adminConsoleWorker,
          env: {
            ...adminConsoleWorker.env,
            ADMIN: bindings.worker({
              worker: adminConsoleWorker,
              exportName: "AdminConsole",
            }),
          },
        }
      : adminConsoleWorker,
}));
