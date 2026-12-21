# Integrating the GDPR Privacy Blueprint

This blueprint is a standalone Cloudflare Worker with embedded KeystoneDB Durable Objects (`KeystoneShardDO` and `KeystoneRouterDO`). One `cf deploy` provisions sharded, strongly consistent GDPR consent tracking, secret-free Art. 20 portable exports, crash-resumable Art. 17 erasure orchestration, non-PII deletion receipts, and an optional zero-JS Privacy Policy page.

## 1. Rename the Worker

Before first deploy (Durable Object state is owned by the Worker name), set your project's Worker name:

- Edit `WORKER_NAME` in `cloudflare.config.ts` (for example, `"acme-gdpr-privacy"`).
- Update `"name"` in `package.json` to match.
- Keep `workersDev: false` and `previewUrls: false`.

## 2. Bind `GDPR` from your app Worker

Add a Workers RPC service binding in your host app's `cloudflare.config.ts`:

```ts
import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "acme-app",
    // ...
    env: {
      GDPR: bindings.worker({
        worker: "acme-gdpr-privacy",
        exportName: "GdprPrivacy",
      }),
    },
  },
});
```

## 3. Consent Ledger, Art. 20 Export & Art. 17 Erasure

### Record & inspect consents

Consents are keyed by SHA-256 subject hash and purpose, with an immutable append-only consent history log. `policyVersion` is monotonic (cannot regress to an older policy version):

```ts
await env.GDPR.recordConsent({
  subjectId: user.id,
  purpose: "marketing_email",
  policyVersion: 2,
  granted: true,
});

const { consents } = await env.GDPR.getConsents({ subjectId: user.id });
```

### Build a secret-free Art. 20 portable JSON export

Pass raw payloads gathered from your services into `buildPortableExport`. The recursive sanitizer unconditionally strips any nested key matching `password`, `secret`, `token`, `hash`, `key`, `credential`, `cookie`, `authorization`, or `encrypted` and attaches a SHA-256 export checksum:

```ts
const exported = await env.GDPR.buildPortableExport({
  subjectId: user.id,
  sources: {
    account: accountProfile,
    waitlist: waitlistRecord,
    billing: billingSummary,
  },
});

return Response.json(exported, {
  headers: {
    "content-disposition": 'attachment; filename="personal-data-export.json"',
    "cache-control": "no-store",
  },
});
```

### Run idempotent, crash-resumable Art. 17 multi-target erasure

Every step is safe to retry after transient RPC or Worker failures. `completeErasure` refuses to finalize until every target has been marked erased, then deletes all subject consent records and returns a permanent non-PII erasure receipt (SHA-256 subject hash + timestamps + erased target names only):

```ts
const { request } = await env.GDPR.startErasure({
  subjectId: user.id,
  targets: ["auth", "waitlist", "billing"],
});

await env.AUTH.deleteUser(user.id);
await env.GDPR.recordTargetErased({ requestId: request.requestId, target: "auth" });

await env.WAITLIST.deleteLead(user.email);
await env.GDPR.recordTargetErased({ requestId: request.requestId, target: "waitlist" });

await env.BILLING.eraseCustomer(user.id);
await env.GDPR.recordTargetErased({ requestId: request.requestId, target: "billing" });

const { receipt } = await env.GDPR.completeErasure({ requestId: request.requestId });
```

### Render a zero-JS Privacy Policy page

Call `renderPrivacyNoticeHtml(config?)` over RPC from your app Worker, or opt into serving `GET /privacy` directly from this Worker by setting `PRIVACY_NOTICE_ENABLED: bindings.text("true")` on a custom domain:

```ts
const html = await env.GDPR.renderPrivacyNoticeHtml({
  serviceName: "Acme App",
  controllerName: "Acme Inc.",
  contactEmail: "privacy@acme.example",
  domains: ["acme.example"],
});
return new Response(html, { headers: { "content-type": "text/html; charset=utf-8" } });
```

Available RPC methods on `env.GDPR`:

- `recordConsent({ subjectId, purpose, policyVersion, granted, nowMs? })`
- `getConsents({ subjectId })`
- `buildPortableExport({ subjectId, sources, allowedFields?, requestId?, nowMs? })`
- `startErasure({ subjectId, targets, requestId?, nowMs? })`
- `recordTargetErased({ requestId, target, nowMs? })`
- `completeErasure({ requestId, nowMs? })`
- `getRequest({ requestId })`
- `listRequests({ status?, limit?, order? })`
- `verifyReceipt({ receiptId })`
- `getStats()`
- `renderPrivacyNoticeHtml(config?)`

## 4. Optional: Enable Cloudflare Access operator API & `/mcp`

By default (`ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` unset, `PRIVACY_NOTICE_ENABLED: "false"`), the Worker operates in pure RPC-only mode and returns `404` for all HTTP requests.

To enable `/admin/api/*` and Streamable HTTP `/mcp`:

1. Create a Cloudflare Access application for a custom domain (e.g. `privacy-admin.example.com`) with an explicit allow policy for your privacy/compliance operators.
2. Uncomment and set `domains`, `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, and (recommended) `ACCESS_ALLOWED_EMAILS` in `cloudflare.config.ts`.
3. Every request is cryptographically verified against the Access team's JWKS via `Cf-Access-Jwt-Assertion` (never trusting raw email headers).

Operator endpoints:

- `GET /admin/api/stats`
- `GET /admin/api/requests?status=pending|in_progress|completed&limit=50`
- `GET /admin/api/requests/:requestId`
- `GET /admin/api/receipts/:receiptId`
- `POST /mcp` — Streamable HTTP MCP tools: `gdpr_stats`, `gdpr_list_requests`, `gdpr_get_request`, `gdpr_verify_receipt`

## 5. Verify & deploy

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
