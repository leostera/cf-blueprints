# Integrating the Admin Console Blueprint

This blueprint is a standalone, fail-closed Cloudflare Access operations console backed by embedded KeystoneDB Durable Objects (`KeystoneShardDO` and `KeystoneRouterDO`). It provides:

- An **append-only operator audit log** (`["audit", createdAt, id]`) recording every admin mutation.
- **Saved read-only Analytics SQL queries** (`["saved_query", id]`) guarded by a strict read-only `SELECT` validator.
- A **connected unit registry** (`["unit", slug]`) for tracking bound blueprint units.
- A zero-CDN **SSR HTML dashboard** at `/`, JSON API at `/admin/api/*`, and unified **Streamable HTTP `/mcp`** endpoint.
- A typed **`AdminConsole`** Workers RPC entrypoint (`bindingName: "ADMIN"`, `exportName: "AdminConsole"`).

## 1. Rename the Worker

Before first deploy (Durable Object state is owned by the Worker name), set your project's Worker name:

- Edit `WORKER_NAME` in `cloudflare.config.ts` (for example, `"acme-admin-console"`).
- Update `"name"` in `package.json` to match.
- Keep `workersDev: false` and `previewUrls: false`.

## 2. Configure Cloudflare Access (Mandatory for HTTP)

HTTP access is fail-closed by default: when `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` are unset, every HTTP request returns `404` (the console never boots open).

1. Create a Cloudflare Access application on a custom domain (e.g. `admin.example.com`) with an explicit allow policy for your operators.
2. Uncomment and set `domains`, `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, and (recommended) `ADMIN_ALLOWED_EMAILS` in `cloudflare.config.ts`.
3. Every request to `/`, `/admin/api/*`, and `/mcp` cryptographically verifies `Cf-Access-Jwt-Assertion` (RS256 against the team's JWKS), enforces `ADMIN_ALLOWED_EMAILS` when set, and blocks cross-site writes (CSRF).

## 3. Compose Other Blueprints (Optional `WAITLIST` & `ANALYTICS_SQL`)

Bind the `waitlist` blueprint in `cloudflare.config.ts` to automatically unlock the Waitlist dashboard panel, `/admin/api/waitlist/*`, and `waitlist_*` MCP tools (with every mutation automatically recorded to the append-only audit log):

```ts
WAITLIST: bindings.worker({
  worker: "acme-waitlist",
  exportName: "Waitlist",
}),
```

Bind Workers Analytics SQL to enable the Read-Only SQL Explorer and `admin_run_readonly_sql` MCP tool:

```ts
ANALYTICS_SQL: bindings.analyticsSql(),
```

## 4. Bind `ADMIN` RPC from Other Workers

Any Worker in your account can record audit events, manage saved queries, or read console overview stats over Workers RPC:

```ts
import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "acme-app",
    // ...
    env: {
      ADMIN: bindings.worker({
        worker: "acme-admin-console",
        exportName: "AdminConsole",
      }),
    },
  },
});
```

Available RPC methods on `env.ADMIN`:

- `recordAuditEvent({ actorEmail, action, target, result, detail?, id?, nowMs? })`
- `listAuditEvents({ limit?, order? }?)`
- `saveQuery({ id?, name, sql, actorEmail?, nowMs? })`
- `listSavedQueries({ limit? }?)`
- `deleteSavedQuery({ id, actorEmail?, nowMs? })`
- `registerUnit({ slug, name, category?, bindingName?, summary?, actorEmail?, nowMs? })`
- `listUnits({ limit? }?)`
- `unregisterUnit({ slug, actorEmail?, nowMs? })`
- `getOverview(nowMs?)`

## 5. Operator HTTP & `/mcp` Endpoints

All endpoints require a valid Cloudflare Access JWT:

- `GET /` — SSR HTML operator dashboard (Overview, Waitlist when bound, Read-Only SQL Explorer, Audit Log, MCP Info)
- `GET /admin/api/overview` — overview metrics, capabilities, units, and optional waitlist stats
- `GET /admin/api/audit` / `POST /admin/api/audit` — read or append operator audit entries
- `GET /admin/api/queries` / `POST /admin/api/queries` / `DELETE /admin/api/queries/:id` — manage saved read-only SQL queries
- `POST /admin/api/sql` — execute a validated read-only `SELECT` query via `ANALYTICS_SQL`
- `GET /admin/api/units` / `POST /admin/api/units` / `DELETE /admin/api/units/:slug` — manage connected unit metadata
- `GET /admin/api/waitlist/*` & `POST/PATCH/DELETE /admin/api/waitlist/*` — Waitlist controls (when `WAITLIST` is bound)
- `POST /mcp` — Streamable HTTP MCP tools: `admin_overview`, `admin_audit_log`, `admin_list_saved_queries`, `admin_save_query`, `admin_delete_saved_query`, `admin_run_readonly_sql`, plus auto-exposed `waitlist_stats`, `waitlist_list`, `waitlist_promote_next`, `waitlist_admit`, `waitlist_delete`, `waitlist_set_policy` when `WAITLIST` is bound.

## 6. Verify & Deploy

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

(`bun run check` runs typecheck, Vitest, `specs:check`, `specs:prove`, `specs:test`, and `semguard:check` together.)
