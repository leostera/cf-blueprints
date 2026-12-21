import { bindings, defineConfig, defineWorker, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const WORKER_NAME = "usage-billing-worker";

/**
 * Self-hosted Usage Billing Worker backed by embedded KeystoneDB Durable Objects.
 *
 * Security invariants:
 * - `workersDev: false` and `previewUrls: false` are always enforced.
 * - `POST /webhooks/stripe` is active ONLY when `STRIPE_WEBHOOK_SECRET` is configured
 *   and strictly verifies WebCrypto HMAC-SHA256 signatures before mutating state.
 * - `/admin/api/*` and `/mcp` fail closed with 404 unless `ACCESS_TEAM_DOMAIN` and
 *   `ACCESS_AUD` are configured, and verify `Cf-Access-Jwt-Assertion` on every request.
 */
export const usageBillingWorker = defineWorker({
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
  // Optional: attach a custom domain for Stripe webhooks and/or Access-gated operator `/admin/api/*` & `/mcp`:
  // domains: ["billing.example.com"],
  env: {
    KEYSTONE_SHARD: bindings.durableObject({
      worker: WORKER_NAME,
      exportName: "KeystoneShardDO",
    }),
    KEYSTONE_ROUTER: bindings.durableObject({
      worker: WORKER_NAME,
      exportName: "KeystoneRouterDO",
    }),
    // Optional Stripe secrets (configure via `cf secret put` or bindings.secret()):
    // STRIPE_SECRET_KEY: bindings.secret(),
    // STRIPE_WEBHOOK_SECRET: bindings.secret(),
    // Optional Cloudflare Access configuration for `/admin/api/*` and `/mcp`:
    // ACCESS_TEAM_DOMAIN: bindings.text("your-team.cloudflareaccess.com"),
    // ACCESS_AUD: bindings.text("0000000000000000000000000000000000000000000000000000000000000000"),
    // ACCESS_ALLOWED_EMAILS: bindings.text("ops@example.com"),
  },
  exports: {
    KeystoneShardDO: exports.durableObject({ storage: "sqlite" }),
    KeystoneRouterDO: exports.durableObject({ storage: "sqlite" }),
    UsageBilling: exports.worker(),
  },
});

export default defineConfig(({ mode }) => ({
  worker:
    mode === "test"
      ? {
          ...usageBillingWorker,
          env: {
            ...usageBillingWorker.env,
            BILLING: bindings.worker({
              worker: usageBillingWorker,
              exportName: "UsageBilling",
            }),
          },
        }
      : usageBillingWorker,
}));
