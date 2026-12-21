# Integrating the Waitlist Blueprint

This blueprint is a standalone Cloudflare Worker with embedded KeystoneDB Durable Objects (`KeystoneShardDO` and `KeystoneRouterDO`). One `cf deploy` provisions sharded, strongly consistent waitlist storage with zero external database setup.

## 1. Rename the Worker

Before first deploy (Durable Object state is owned by the Worker name), set your project's Worker name:

- Edit `WORKER_NAME` in `cloudflare.config.ts` (for example, `"acme-waitlist"`).
- Update `"name"` in `package.json` to match.
- Keep `workersDev: false` and `previewUrls: false`.

## 2. Bind `WAITLIST` from your app Worker

Add a Workers RPC service binding in your host app's `cloudflare.config.ts`:

```ts
import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "acme-app",
    // ...
    env: {
      WAITLIST: bindings.worker({
        worker: "acme-waitlist",
        exportName: "Waitlist",
      }),
    },
  },
});
```

## 3. Evaluate signups & trigger waitlist email once

Call `evaluateSignup` on every signup attempt. It is idempotent, never downgrades an already-admitted user, enforces `signupsEnabled` / `totalCap` / `hourlyCap`, and sets `sendWaitlistEmail: true` **only on the first time** an email is waitlisted:

```ts
const decision = await env.WAITLIST.evaluateSignup({
  email,
  source: "web",
  metadata: { referral: refCode ?? null },
});

if (decision.waitlisted) {
  if (decision.sendWaitlistEmail) {
    await sendWaitlistConfirmationEmail(decision.email);
  }
  return Response.json({ status: "waitlisted", reason: decision.reason }, { status: 202 });
}

// decision.admitted === true -> proceed with account creation / login
```

Available RPC methods on `env.WAITLIST`:

- `evaluateSignup({ email, source?, metadata?, limits?, nowMs? })`
- `promoteNext({ count, respectCaps?, nowMs? })` — FIFO promotion from oldest waitlisted leads
- `admitEmails(emails, nowMs?)` — explicit allowlist / VIP admission
- `listLeads({ status?, limit?, order? })` — FIFO (`status` set) or newest-first listing
- `getStats(nowMs?)` — admitted, waitlisted, current hour bucket, policy, and live KeystoneDB shard metrics
- `deleteLead(email)` — complete GDPR erasure of the lead and all secondary index rows
- `getPolicy()` / `setPolicy(patch)` — inspect or update runtime policy (`signupsEnabled`, `totalCap`, `hourlyCap`)

## 4. Optional: Enable Cloudflare Access operator API & `/mcp`

By default (`ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` unset), the Worker operates in pure RPC-only mode and returns `404` for all HTTP requests.

To enable `/admin/api/*` and Streamable HTTP `/mcp`:

1. Create a Cloudflare Access application for a custom domain (e.g. `waitlist-admin.example.com`) with an explicit allow policy for your operators.
2. Uncomment and set `domains`, `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, and (recommended) `ACCESS_ALLOWED_EMAILS` in `cloudflare.config.ts`.
3. Every request is cryptographically verified against the Access team's JWKS via `Cf-Access-Jwt-Assertion` (never trusting raw email headers).

Operator endpoints:

- `GET /admin/api/stats`
- `GET /admin/api/leads?status=waitlisted&limit=50`
- `POST /admin/api/promote` (`{ count, respectCaps? }`)
- `POST /admin/api/admit` (`{ emails }`)
- `DELETE /admin/api/leads/:email` (or `POST /admin/api/delete` with `{ email }`)
- `GET /admin/api/policy` and `PATCH /admin/api/policy`
- `POST /mcp` — Streamable HTTP MCP tools: `waitlist_stats`, `waitlist_list`, `waitlist_promote_next`, `waitlist_admit`, `waitlist_delete`, `waitlist_set_policy`

## 5. Verify & deploy

```sh
bun install
bun run check        # runs typecheck, test, specs:check, specs:prove (Z3), specs:test (drive + DST), semguard:check
bun run build
bun run deploy
```

You can also run unbounded inductive SMT proofs standalone with `bun run specs:prove`.
