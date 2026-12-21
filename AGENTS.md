# cf-blueprints

Integration: direct to main.

## Gates

Run `bun run check` before committing (builds all packages, syncs bundled blueprints, runs `tsc --noEmit` across the workspace, runs `bun test`, runs `bun run specs:check`, and runs `bun run semguard:check`).

## Guardrails & formal specs

- Every blueprint under `blueprints/<slug>/` **MUST** include its own Spock formal specs (`specs/*.spock`, each with at least one failing bug model `expect = ...`) and SemGuard rules (`.semguard/rules/*.dl` + `semguard.toml`).
- `cf-blueprints create` and `cf-blueprints add` preserve `.semguard/`, `semguard.toml`, and `specs/*.spock` when copying a blueprint into a user's project so guardrails and formal specs travel with the code.

## Workspace layout

- `packages/core` (`@cf-blueprints/core`): typed `blueprint.json` manifest schema, blueprint discovery/loading, validation, verbatim copy-scaffolder, agent-instructions formatter, and the FateDB-style unit contract types.
- `packages/cli` (`cf-blueprints`): CLI for listing, inspecting, copying blueprints verbatim, and emitting structured agent integration instructions.
- `blueprints/*`: actual, runnable, testable, deployable Cloudflare Worker blueprint projects (each with its own `package.json`, `cloudflare.config.ts`, `src/`, tests, `blueprint.json`, and optional `INTEGRATE.md`).
- `examples/*`: example apps composing blueprint units.

## No templating system

- Do **not** build string-interpolated templates or placeholder engines.
- Every blueprint in `blueprints/<slug>/` is a real, standalone Cloudflare Worker project you can develop, test, and deploy directly.
- `cf-blueprints create` and `cf-blueprints add` copy the blueprint directory verbatim (excluding `node_modules`, `.cloudflare`, `.wrangler`, `dist`, `.git`, `*.tsbuildinfo`) and immediately print structured agent-ready integration instructions sourced from `blueprint.json` and `INTEGRATE.md`.

## FateDB-style unit contract

Every blueprint unit is a self-hosted Worker package that apps deploy in their own Cloudflare account and call over Workers RPC service bindings. Units follow the standard contract:

- `server`: Worker entrypoint + Durable Object classes.
- `cloudflare`: Node-safe `cf/config` factory (`<unit>({ name, entrypoint, grants?, console?, ... })`) and `devInstance(...)` for local auxiliary Worker dev/test. Never runtime-import `cloudflare:workers` here.
- `vite` (when applicable): Vite plugin for `cf dev` local auxiliary Worker + local Control Plane / `/mcp`.
- `vitest` (when applicable): Vitest plugin / Miniflare auxiliary worker helper for `@cloudflare/vitest-plugin`.
- `grants`: explicit per-`clientId` authorization passed via binding `props: { clientId }`; deny by default when no grant matches.
- `console`: optional custom-domain Control Plane / `/mcp` gated by Cloudflare Access JWT verification on every request.

## Cloudflare Workers security

- Always keep `workersDev: false` and `previewUrls: false` in every Worker config.
- Never expose an unauthenticated public endpoint or rely on `workers.dev`.
- Any unit console or HTTP surface must use a custom domain protected by Cloudflare Access (`teamDomain` + 64-hex `aud`), with JWT verification enforced in the Worker.
- Treat development, staging, and production as equally requiring authentication (local-dev bypasses are restricted to loopback hosts in dev plugins only).

## Code conventions

- Parse, don't validate: accept `unknown` at boundaries and return branded/validated types or throw `RangeError`.
- Keep dependencies minimal; `@cf-blueprints/core` and `cf-blueprints` avoid unnecessary runtime dependencies.
- Never write evidence, validation, or summary markdown files.
