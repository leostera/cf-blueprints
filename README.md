# cf-blueprints

Prebuilt, self-hosted building blocks for apps on Cloudflare Workers.

Each blueprint in `blueprints/<slug>/` is a real, runnable, testable, deployable Cloudflare Worker project with a `blueprint.json` manifest and `INTEGRATE.md` guide — no template engine or string interpolation. `cf-blueprints` copies the real blueprint verbatim into your project and prints structured, agent-ready integration instructions so your coding agent (or you) can wire it into your app cleanly.

Units follow the [FateDB](https://github.com/leostera/fatedb) unit contract (`server`, `cloudflare`, `vite`, `vitest`, `devInstance`, `grants`, and optional Cloudflare Access-gated `console`).

## Quickstart

```sh
# List available blueprints (pass --all to include planned blocks)
bunx cf-blueprints list
bunx cf-blueprints list --all

# Inspect manifest, bindings, primitives, and integration steps
bunx cf-blueprints info waitlist

# Copy one or more blueprints into a directory (interactive in TTY)
bunx cf-blueprints create ./my-project

# Or non-interactively for CI and coding agents
bunx cf-blueprints create ./my-project --blocks waitlist --name my-waitlist

# Copy a blueprint into an existing project and print integration instructions
bunx cf-blueprints add waitlist --dir ./workers/waitlist
```

## Catalog

First-party blueprints live under `blueprints/<slug>/` and are discovered automatically at runtime (and bundled into the `cf-blueprints` npm package). External units (`fatedb`, `keystonedb`, `cloudcache`) are published as standalone packages with their own CLIs.

| Slug | Status | Category | Source | Summary |
| --- | --- | --- | --- | --- |
| `fatedb` | available | storage | external | Semantic graph database with Datalog queries, SQLite DOs, R2 index, and `/mcp` |
| `keystonedb` | available | storage | external | Multi-tenant ordered KV & lease database on SQLite DOs with live watches |
| `cloudcache` | available | cache | external | Content-addressed build & Bazel remote cache on R2 + SQLite DO ledger |
| `waitlist` | planned | growth | first-party | Pre-launch waitlist with double opt-in, referrals, and Access console |
| `email-auth` | planned | auth | first-party | Passwordless magic-link & OTP auth with signed sessions and grants |
| `usage-billing` | planned | billing | first-party | Metered usage ingestion, quotas, and billing ledger on SQLite DOs |
| `gdpr-privacy` | planned | compliance | first-party | Consent tracking, DSAR exports/deletions, and retention workflows |
| `admin-console` | planned | ops | first-party | Cloudflare Access-gated control plane shell and `/mcp` aggregator |

## Security defaults

Every blueprint ships closed by default:

- `workersDev: false` and `previewUrls: false` (no public `workers.dev` URLs)
- Service bindings over Workers RPC for app-to-unit communication
- Custom domains protected by Cloudflare Access (`teamDomain` + `aud`) for any console or HTTP surface

## Development

```sh
bun install
bun run check
```

## License

MIT
