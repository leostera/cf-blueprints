# Integrating the Usage Billing Blueprint

This blueprint is a standalone Cloudflare Worker with embedded KeystoneDB Durable Objects (`KeystoneShardDO` and `KeystoneRouterDO`). One `cf deploy` provisions sharded, strongly consistent integer credit-ledger storage with zero external database setup and zero Stripe Node SDK bloat.

## 1. Rename the Worker

Before first deploy (Durable Object state is owned by the Worker name), set your project's Worker name:

- Edit `WORKER_NAME` in `cloudflare.config.ts` (for example, `"acme-usage-billing"`).
- Update `"name"` in `package.json` to match.
- Keep `workersDev: false` and `previewUrls: false`.

## 2. Bind `BILLING` from your app Worker

Add a Workers RPC service binding in your host app's `cloudflare.config.ts`:

```ts
import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "acme-app",
    // ...
    env: {
      BILLING: bindings.worker({
        worker: "acme-usage-billing",
        exportName: "UsageBilling",
      }),
    },
  },
});
```

## 3. Two-phase reserve -> commit / release around metered jobs

Always hold estimated credits before starting a billable job, then settle the exact integer usage on completion (or release the hold on failure):

```ts
const reservation = await env.BILLING.reserveCredits({
  accountId,
  credits: estimatedCredits,
  reservationId: jobId,
});

if (!reservation.ok) {
  return Response.json(
    { error: reservation.reason, availableCredits: reservation.availableCredits },
    { status: 402 },
  );
}

try {
  const actualCredits = await runMeteredJob();
  await env.BILLING.commitReservation({
    accountId,
    reservationId: jobId,
    actualCredits, // <= reservedCredits; unused credits return to available balance automatically
  });
} catch (error) {
  await env.BILLING.releaseReservation({ accountId, reservationId: jobId });
  throw error;
}
```

Available RPC methods on `env.BILLING`:

- `grantCredits({ accountId, credits, reason, idempotencyKey, nowMs? })` — idempotent integer credit grant
- `reserveCredits({ accountId, credits, reservationId, nowMs? })` — checks available balance (`balance - reserved >= credits`) and monthly spending cap, idempotent per `reservationId`
- `commitReservation({ accountId, reservationId, actualCredits?, nowMs? })` — settles actual usage `<= reserved` (refunds unused delta automatically), idempotent
- `releaseReservation({ accountId, reservationId, nowMs? })` — releases held credits on failed job, idempotent
- `getSummary({ accountId, nowMs? })` — balance in integer credits & micro-USD, reserved credits, monthly spend/cap, plan, subscription status, and live KeystoneDB metrics
- `listLedger({ accountId, limit?, order? })` — immutable append-only ledger entries
- `setLimits({ accountId, monthlyCapCredits?, autoTopUp?, nowMs? })` — configure monthly spending cap and optional auto top-up
- `createCheckoutSession({ accountId, customerEmail, planId | customCredits, successUrl, cancelUrl, productPrefix? })` — pure fetch-based Stripe Checkout Session
- `createPortalSession({ accountId, returnUrl, stripeCustomerId? })` — pure fetch-based Stripe Customer Portal Session
- `processStripeWebhook({ rawBody, signatureHeader, webhookSecret, nowMs? })` — WebCrypto HMAC-SHA256 verification + replay tolerance + deduplication by Stripe `event.id`
- `deleteAccount({ accountId })` — complete GDPR erasure of account, ledger, idempotency, reservations, monthly usage, and Stripe customer index

## 4. Stripe Webhooks (`POST /webhooks/stripe`)

`POST /webhooks/stripe` is **disabled (returns 404)** until `STRIPE_WEBHOOK_SECRET` is configured. When enabled on a custom domain:

1. Attach a custom domain in `cloudflare.config.ts` (`domains: ["billing.example.com"]`).
2. Configure `STRIPE_SECRET_KEY` and `STRIPE_WEBHOOK_SECRET` secrets.
3. Point your Stripe webhook endpoint at `https://billing.example.com/webhooks/stripe` for `checkout.session.completed`, `invoice.paid`, and `customer.subscription.*`.
4. Every webhook request verifies `Stripe-Signature` (WebCrypto HMAC-SHA256 + 5-minute replay tolerance) strictly before parsing or crediting, and deduplicates by `["stripe_event", eventId]`.

## 5. Optional: Cloudflare Access operator API & `/mcp`

By default (`ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` unset), `/admin/api/*` and `/mcp` return `404`.

To enable operator endpoints:

1. Protect `/admin/api/*` and `/mcp` on your custom domain with a Cloudflare Access application (keep `/webhooks/stripe` outside the Access path policy so Stripe can deliver signed webhooks).
2. Set `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, and (recommended) `ACCESS_ALLOWED_EMAILS` in `cloudflare.config.ts`.
3. Every operator request verifies `Cf-Access-Jwt-Assertion` cryptographically via JWKS.

Operator endpoints:

- `GET /admin/api/accounts/:accountId/summary`
- `GET /admin/api/accounts/:accountId/ledger?limit=50&order=desc`
- `POST /admin/api/accounts/:accountId/grant` (`{ credits, reason, idempotencyKey }`)
- `PATCH /admin/api/accounts/:accountId/limits` (`{ monthlyCapCredits?, autoTopUp? }`)
- `DELETE /admin/api/accounts/:accountId`
- `POST /mcp` — Streamable HTTP MCP tools: `billing_summary`, `billing_ledger`, `billing_grant_credits`, `billing_set_limits`

## 6. Verify & deploy

```sh
bun install
bun run typecheck
bun run test
bun run specs:check
bun run specs:prove
bun run specs:test
bun run semguard:check
bun run build
bun run deploy
```

(`bun run check` runs `typecheck`, `test`, `specs:check`, `specs:prove`, `specs:test`, and `semguard:check` in sequence.)
