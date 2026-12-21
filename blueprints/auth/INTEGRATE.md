# Integrating the Auth Blueprint

This blueprint is a standalone Cloudflare Worker with embedded KeystoneDB Durable Objects (`KeystoneShardDO` and `KeystoneRouterDO`). One `cf deploy` provisions sharded, strongly consistent authentication storage (users, email OTP challenges, revocable sessions, OAuth PKCE state, and device/CLI/TV pairing) with zero external database setup.

## 1. Rename the Worker

Before first deploy (Durable Object state is owned by the Worker name), set your project's Worker name:

- Edit `WORKER_NAME` in `cloudflare.config.ts` (for example, `"acme-auth"`).
- Update `"name"` in `package.json` to match.
- Keep `workersDev: false` and `previewUrls: false`.

## 2. Bind `AUTH` from your app Worker

Add a Workers RPC service binding in your host app's `cloudflare.config.ts`:

```ts
import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "acme-app",
    // ...
    env: {
      AUTH: bindings.worker({
        worker: "acme-auth",
        exportName: "Auth",
      }),
    },
  },
});
```

## 3. Sign in with Email OTP & HttpOnly Session Cookies

Start an email OTP challenge, deliver the returned one-time `code` via your email provider, then verify it and set an `HttpOnly; Secure; SameSite=Lax` cookie:

```ts
import {
  buildSessionCookie,
  clearSessionCookie,
  parseSessionCookie,
  assertCsrfOrigin,
} from "./units/auth/src/cookies.js";

// 1. Start OTP challenge
const challenge = await env.AUTH.startEmailChallenge({ email });
if (!challenge.sent) {
  return Response.json(
    { error: "cooldown", retryAfterMs: challenge.retryAfterMs },
    { status: 429 },
  );
}
await sendEmail({ to: challenge.email, code: challenge.code });

// 2. Verify OTP challenge & set HttpOnly session cookie
const verified = await env.AUTH.verifyEmailChallenge({ email, code });
if (!verified.verified) {
  return Response.json({ error: verified.reason }, { status: 401 });
}
const headers = new Headers();
headers.append("Set-Cookie", buildSessionCookie(verified.session.token));
return Response.json({ user: verified.user }, { headers });

// 3. Verify incoming session cookie & protect mutating routes
assertCsrfOrigin(request);
const token = parseSessionCookie(request.headers.get("cookie"));
const session = token ? await env.AUTH.verifySession({ token }) : null;
```

## 4. Available RPC methods on `env.AUTH`

- **Email OTP**:
  - `startEmailChallenge({ email, nowMs? })` — generates a 6-digit OTP, stores only its SHA-256 hash, enforces resend cooldown.
  - `verifyEmailChallenge({ email, code, nowMs? })` — constant-time hash verify, enforces TTL & max attempts, consumes single-use OTP, upserts user, issues session token.
- **Handles**:
  - `claimHandle({ userId, handle, nowMs? })` — validates `/^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/`, blocks reserved handles, CAS-safe uniqueness.
- **OAuth PKCE** (plus exported `buildCloudflareOAuthUrl`, `buildOAuthAuthorizationUrl`, `exchangeOAuthCode`, `generatePkcePair`, `computePkceChallenge`):
  - `startOAuth({ provider, redirectUri, nowMs? })` — issues `state`, `codeVerifier`, `codeChallenge` (`S256`), persists only hashed state + challenge with TTL.
  - `completeOAuth({ state, codeVerifier, providerUser, nowMs? })` — verifies single-use state + PKCE challenge, upserts user by `(provider, subject)` / email, issues session.
- **Sessions**:
  - `verifySession({ token, nowMs? })`
  - `revokeSession({ token, nowMs? })`
  - `revokeAllSessions({ userId, nowMs? })`
- **Device / CLI / TV Pairing**:
  - `createPairing({ deviceName, nowMs? })` — returns human-readable `XXXX-XXXX` `userCode` + `deviceSecret`; stores only SHA-256 hashes.
  - `approvePairing({ userCode, userId, decision?, nowMs? })` — approves or denies a pending pairing before expiry.
  - `pollPairing({ deviceSecret, nowMs? })` — enforces TTL & poll attempt cap; mints a single-use session once approved.
- **GDPR & Operator**:
  - `deleteUser({ userId })` — complete GDPR Art. 17 erasure of user, email/handle/provider indexes, OTPs, sessions, and pairings.
  - `getUser({ userId?, email?, handle? })` — inspect user record & active session count.
  - `getStats(nowMs?)` — total users, active sessions, pending challenges/pairings, and live KeystoneDB shard metrics.

## 5. Optional: Enable Cloudflare Access operator API & `/mcp`

By default (`ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` unset), the Worker operates in pure RPC-only mode and returns `404` for all HTTP requests.

To enable `/admin/api/*` and Streamable HTTP `/mcp`:

1. Create a Cloudflare Access application for a custom domain (e.g. `auth-admin.example.com`) with an explicit allow policy for your operators.
2. Uncomment and set `domains`, `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, and (recommended) `ACCESS_ALLOWED_EMAILS` in `cloudflare.config.ts`.
3. Every request is cryptographically verified against the Access team's JWKS via `Cf-Access-Jwt-Assertion` (never trusting raw email headers).

Operator endpoints:

- `GET /admin/api/stats`
- `GET /admin/api/users?userId=...` (or `?email=...` / `?handle=...`, or `GET /admin/api/users/:userId`)
- `POST /admin/api/users/:userId/revoke-sessions` (or `POST /admin/api/revoke-sessions` with `{ userId }`)
- `DELETE /admin/api/users/:userId` (or `POST /admin/api/delete-user` with `{ userId }`)
- `POST /mcp` — Streamable HTTP MCP tools: `auth_get_user`, `auth_revoke_sessions`, `auth_delete_user`, `auth_stats`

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

Or run all verification gates in one command with `bun run check && bun run build`.
