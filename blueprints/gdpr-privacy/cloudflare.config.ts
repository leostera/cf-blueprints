import { bindings, defineConfig, defineWorker, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const WORKER_NAME = "gdpr-privacy-worker";

/**
 * Self-hosted GDPR Privacy & DSAR Worker backed by embedded KeystoneDB Durable Objects.
 *
 * Security invariants:
 * - `workersDev: false` and `previewUrls: false` are always enforced.
 * - By default (`PRIVACY_NOTICE_ENABLED: "false"` and no Access config), the Worker
 *   runs in pure Workers RPC mode and returns HTTP 404 on every HTTP request.
 * - Set `PRIVACY_NOTICE_ENABLED: "true"` and attach a custom domain to serve the
 *   zero-JS public Privacy Policy at `GET /privacy`.
 * - To enable the operator HTTP surface (`/admin/api/*` and `/mcp`), attach a custom
 *   domain protected by Cloudflare Access and configure `ACCESS_TEAM_DOMAIN` and
 *   `ACCESS_AUD` below.
 */
export const gdprPrivacyWorker = defineWorker({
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
  // Optional: attach a custom domain for `GET /privacy` and/or Access-gated `/admin/api/*` & `/mcp`:
  // domains: ["privacy.example.com"],
  env: {
    KEYSTONE_SHARD: bindings.durableObject({
      worker: WORKER_NAME,
      exportName: "KeystoneShardDO",
    }),
    KEYSTONE_ROUTER: bindings.durableObject({
      worker: WORKER_NAME,
      exportName: "KeystoneRouterDO",
    }),
    PRIVACY_NOTICE_ENABLED: bindings.text("false"),
    // Optional Privacy Policy customization when PRIVACY_NOTICE_ENABLED is "true":
    // PRIVACY_SERVICE_NAME: bindings.text("Acme App"),
    // PRIVACY_CONTROLLER_NAME: bindings.text("Acme Inc."),
    // PRIVACY_CONTACT_EMAIL: bindings.text("privacy@example.com"),
    // PRIVACY_DOMAINS: bindings.text("example.com,app.example.com"),
    // PRIVACY_UPDATED_DATE: bindings.text("2026-04-17"),
    // Optional Cloudflare Access configuration for `/admin/api/*` and `/mcp`:
    // ACCESS_TEAM_DOMAIN: bindings.text("your-team.cloudflareaccess.com"),
    // ACCESS_AUD: bindings.text("0000000000000000000000000000000000000000000000000000000000000000"),
    // ACCESS_ALLOWED_EMAILS: bindings.text("privacy-ops@example.com"),
  },
  exports: {
    KeystoneShardDO: exports.durableObject({ storage: "sqlite" }),
    KeystoneRouterDO: exports.durableObject({ storage: "sqlite" }),
    GdprPrivacy: exports.worker(),
  },
});

export default defineConfig(({ mode }) => ({
  worker:
    mode === "test"
      ? {
          ...gdprPrivacyWorker,
          env: {
            ...gdprPrivacyWorker.env,
            GDPR: bindings.worker({
              worker: gdprPrivacyWorker,
              exportName: "GdprPrivacy",
            }),
          },
        }
      : gdprPrivacyWorker,
}));
