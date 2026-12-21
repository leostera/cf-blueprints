import { bindings, defineConfig, defineWorker, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const WORKER_NAME = "auth-worker";

/**
 * Self-hosted Auth Worker backed by embedded KeystoneDB Durable Objects.
 *
 * Security invariants:
 * - `workersDev: false` and `previewUrls: false` are always enforced.
 * - OTP codes, session tokens, OAuth state tokens, and device pairing secrets are
 *   NEVER persisted in plaintext — only SHA-256 hashes are stored in KeystoneDB.
 * - By default (no `ACCESS_TEAM_DOMAIN` / `ACCESS_AUD`), the Worker runs in pure
 *   Workers RPC mode and returns HTTP 404 on every HTTP request.
 * - To enable the operator HTTP surface (`/admin/api/*` and `/mcp`), attach a
 *   custom domain protected by Cloudflare Access and configure `ACCESS_TEAM_DOMAIN`
 *   and `ACCESS_AUD` below.
 */
export const authWorker = defineWorker({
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
  // domains: ["auth-admin.example.com"],
  env: {
    KEYSTONE_SHARD: bindings.durableObject({
      worker: WORKER_NAME,
      exportName: "KeystoneShardDO",
    }),
    KEYSTONE_ROUTER: bindings.durableObject({
      worker: WORKER_NAME,
      exportName: "KeystoneRouterDO",
    }),
    AUTH_OTP_TTL_MS: bindings.text("600000"),
    AUTH_OTP_COOLDOWN_MS: bindings.text("30000"),
    AUTH_OTP_MAX_ATTEMPTS: bindings.text("5"),
    AUTH_SESSION_TTL_MS: bindings.text("2592000000"),
    AUTH_OAUTH_STATE_TTL_MS: bindings.text("600000"),
    AUTH_PAIRING_TTL_MS: bindings.text("600000"),
    // Optional Cloudflare Access configuration for `/admin/api/*` and `/mcp`:
    // ACCESS_TEAM_DOMAIN: bindings.text("your-team.cloudflareaccess.com"),
    // ACCESS_AUD: bindings.text("0000000000000000000000000000000000000000000000000000000000000000"),
    // ACCESS_ALLOWED_EMAILS: bindings.text("ops@example.com"),
  },
  exports: {
    KeystoneShardDO: exports.durableObject({ storage: "sqlite" }),
    KeystoneRouterDO: exports.durableObject({ storage: "sqlite" }),
    Auth: exports.worker(),
  },
});

export default defineConfig(({ mode }) => ({
  worker:
    mode === "test"
      ? {
          ...authWorker,
          env: {
            ...authWorker.env,
            AUTH: bindings.worker({
              worker: authWorker,
              exportName: "Auth",
            }),
          },
        }
      : authWorker,
}));
