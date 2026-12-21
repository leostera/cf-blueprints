import { bindings, defineConfig, defineWorker, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const WORKER_NAME = "waitlist-worker";

/**
 * Self-hosted Waitlist Worker backed by embedded KeystoneDB Durable Objects.
 *
 * Security invariants:
 * - `workersDev: false` and `previewUrls: false` are always enforced.
 * - By default (no `ACCESS_TEAM_DOMAIN` / `ACCESS_AUD`), the Worker runs in pure
 *   Workers RPC mode and returns HTTP 404 on every HTTP request.
 * - To enable the operator HTTP surface (`/admin/api/*` and `/mcp`), attach a
 *   custom domain protected by Cloudflare Access and configure `ACCESS_TEAM_DOMAIN`
 *   and `ACCESS_AUD` below.
 */
export const waitlistWorker = defineWorker({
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
  // Optional: enable the Cloudflare Access-gated operator HTTP surface (`/admin/api/*` & `/mcp`):
  // domains: ["waitlist-admin.example.com"],
  env: {
    KEYSTONE_SHARD: bindings.durableObject({
      worker: WORKER_NAME,
      exportName: "KeystoneShardDO",
    }),
    KEYSTONE_ROUTER: bindings.durableObject({
      worker: WORKER_NAME,
      exportName: "KeystoneRouterDO",
    }),
    WAITLIST_SIGNUPS_ENABLED: bindings.text("true"),
    WAITLIST_TOTAL_CAP: bindings.text("1000"),
    WAITLIST_HOURLY_CAP: bindings.text("300"),
    // Optional Cloudflare Access configuration for `/admin/api/*` and `/mcp`:
    // ACCESS_TEAM_DOMAIN: bindings.text("your-team.cloudflareaccess.com"),
    // ACCESS_AUD: bindings.text("0000000000000000000000000000000000000000000000000000000000000000"),
    // ACCESS_ALLOWED_EMAILS: bindings.text("ops@example.com"),
  },
  exports: {
    KeystoneShardDO: exports.durableObject({ storage: "sqlite" }),
    KeystoneRouterDO: exports.durableObject({ storage: "sqlite" }),
    Waitlist: exports.worker(),
  },
});

export default defineConfig(({ mode }) => ({
  worker:
    mode === "test"
      ? {
          ...waitlistWorker,
          env: {
            ...waitlistWorker.env,
            WAITLIST: bindings.worker({
              worker: waitlistWorker,
              exportName: "Waitlist",
            }),
          },
        }
      : waitlistWorker,
}));
