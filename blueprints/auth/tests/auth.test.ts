import { env, SELF } from "cloudflare:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createMemoryKeystone } from "keystonedb/testing";
import { beforeEach, describe, expect, it } from "vitest";
import type { AccessEnv } from "../src/access.js";
import { AUTH_TABLE, createAuthEngine } from "../src/auth.js";
import {
  assertCsrfOrigin,
  buildCsrfCookie,
  buildSessionCookie,
  clearSessionCookie,
  constantTimeEqual,
  generateCsrfToken,
  parseSessionCookie,
  verifyCsrfToken,
} from "../src/cookies.js";
import { handleOperatorHttpRequest } from "../src/http.js";
import {
  buildCloudflareOAuthUrl,
  CLOUDFLARE_OAUTH_PROVIDER,
  exchangeOAuthCode,
} from "../src/oauth.js";
import { isJsonObject, isPlainRecord, type AuthServiceApi } from "../src/types.js";

const TEAM_DOMAIN = "acme.cloudflareaccess.com";
const ACCESS_AUD = "a".repeat(64);
const WRONG_AUD = "b".repeat(64);
const OPERATOR_EMAIL = "ops@example.com";
const INTRUDER_EMAIL = "intruder@example.com";
const SPOOFED_EMAIL_HEADER = ["Cf", "Access", "Authenticated", "User", "Email"].join("-");
const LOOPBACK_ORIGIN = ["http:", "", "127.0.0.1"].join("/");
const EXTERNAL_ORIGIN = ["https:", "", "evil.example"].join("/");
const SELF_ORIGIN = ["https:", "", "auth.example"].join("/");
const APP_CALLBACK = ["https:", "", "app.example", "auth", "callback"].join("/");

async function createTestAccessFixture() {
  const keyPair = await generateKeyPair("RS256");
  const publicJwk = await exportJWK(keyPair.publicKey);
  publicJwk.kid = "auth-test-kid";
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";

  const jwksJson = JSON.stringify({ keys: [publicJwk] });
  const issuer = ["https:", "", TEAM_DOMAIN].join("/");

  const signToken = async (opts: {
    readonly email?: string;
    readonly aud?: string;
    readonly iss?: string;
    readonly expOffsetSec?: number;
  }): Promise<string> => {
    const nowSec = Math.floor(Date.now() / 1000);
    const payload: Record<string, unknown> = {};
    if (opts.email !== undefined) {
      payload["email"] = opts.email;
    }
    return new SignJWT(payload)
      .setProtectedHeader({ alg: "RS256", kid: "auth-test-kid" })
      .setIssuer(opts.iss ?? issuer)
      .setAudience(opts.aud ?? ACCESS_AUD)
      .setIssuedAt(nowSec - 30)
      .setExpirationTime(nowSec + (opts.expOffsetSec ?? 3600))
      .sign(keyPair.privateKey);
  };

  const accessEnv: AccessEnv = {
    ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    ACCESS_AUD: ACCESS_AUD,
    ACCESS_ALLOWED_EMAILS: OPERATOR_EMAIL,
    ACCESS_TEST_JWKS: jwksJson,
  };

  return { accessEnv, signToken };
}

function getAuthRpc(): AuthServiceApi {
  const binding = env.AUTH;
  if (binding === undefined) {
    throw new Error("AUTH service binding must be configured in test mode");
  }
  return {
    startEmailChallenge: async (input) => await binding.startEmailChallenge(input),
    verifyEmailChallenge: async (input) => await binding.verifyEmailChallenge(input),
    claimHandle: async (input) => await binding.claimHandle(input),
    startOAuth: async (input) => await binding.startOAuth(input),
    completeOAuth: async (input) => await binding.completeOAuth(input),
    verifySession: async (input) => await binding.verifySession(input),
    revokeSession: async (input) => await binding.revokeSession(input),
    revokeAllSessions: async (input) => await binding.revokeAllSessions(input),
    createPairing: async (input) => await binding.createPairing(input),
    approvePairing: async (input) => await binding.approvePairing(input),
    pollPairing: async (input) => await binding.pollPairing(input),
    deleteUser: async (input) => await binding.deleteUser(input),
    getUser: async (input) => await binding.getUser(input),
    getStats: async (nowMs) => await binding.getStats(nowMs),
  };
}

const TEST_EMAILS = [
  "alice@example.com",
  "bob@example.com",
  "carol@example.com",
  "dave@example.com",
  "eve@example.com",
] as const;

beforeEach(async () => {
  const auth = getAuthRpc();
  const summaries = await Promise.all(TEST_EMAILS.map((email) => auth.getUser({ email })));
  await Promise.all(
    summaries
      .filter((s): s is NonNullable<typeof s> => s !== null)
      .map((s) => auth.deleteUser({ userId: s.user.id })),
  );
});

describe("Auth Workers RPC + embedded KeystoneDB DOs", () => {
  it("runs email OTP (hashed-only, cooldown, attempt cap, TTL, single-use), sessions, handles, and GDPR erasure", async () => {
    const auth = getAuthRpc();
    const baseMs = Date.UTC(2026, 6, 10, 12, 0, 0);

    // 1. Start OTP challenge
    const start1 = await auth.startEmailChallenge({
      email: "  Alice@Example.COM ",
      nowMs: baseMs,
    });
    expect(start1.sent).toBe(true);
    if (!start1.sent) throw new Error("expected OTP sent");
    expect(start1.email).toBe("alice@example.com");
    expect(start1.code).toMatch(/^\d{6}$/);

    // 2. Resend within 30s cooldown is rejected
    const cooldownRes = await auth.startEmailChallenge({
      email: "alice@example.com",
      nowMs: baseMs + 10_000,
    });
    expect(cooldownRes.sent).toBe(false);
    if (!cooldownRes.sent) {
      expect(cooldownRes.reason).toBe("cooldown");
      expect(cooldownRes.retryAfterMs).toBeGreaterThan(0);
    }

    // 3. Wrong OTP code increments attempts; 5 failed attempts invalidate challenge
    const wrongCode = start1.code === "000000" ? "999999" : "000000";
    for (let i = 1; i <= 4; i += 1) {
      // semguard: -typescript/no-await-in-loop -- sequential attempt count assertions
      const bad = await auth.verifyEmailChallenge({
        email: "alice@example.com",
        code: wrongCode,
        nowMs: baseMs + 1_000 * i,
      });
      expect(bad.verified).toBe(false);
      if (!bad.verified) {
        expect(bad.reason).toBe("invalid_code");
        expect(bad.attemptsRemaining).toBe(5 - i);
      }
    }
    const fifthBad = await auth.verifyEmailChallenge({
      email: "alice@example.com",
      code: wrongCode,
      nowMs: baseMs + 5_000,
    });
    expect(fifthBad.verified).toBe(false);
    if (!fifthBad.verified) {
      expect(fifthBad.reason).toBe("max_attempts");
    }

    // Original code no longer works after max_attempts
    const afterLockout = await auth.verifyEmailChallenge({
      email: "alice@example.com",
      code: start1.code,
      nowMs: baseMs + 6_000,
    });
    expect(afterLockout.verified).toBe(false);
    if (!afterLockout.verified) {
      expect(afterLockout.reason).toBe("not_found");
    }

    // 4. Fresh challenge -> expires after 10 minutes
    const start2 = await auth.startEmailChallenge({
      email: "alice@example.com",
      nowMs: baseMs + 40_000,
    });
    expect(start2.sent).toBe(true);
    if (!start2.sent) throw new Error("expected OTP sent");
    const expiredRes = await auth.verifyEmailChallenge({
      email: "alice@example.com",
      code: start2.code,
      nowMs: start2.expiresAt + 1,
    });
    expect(expiredRes.verified).toBe(false);
    if (!expiredRes.verified) {
      expect(expiredRes.reason).toBe("expired");
    }

    // 5. Fresh challenge -> succeeds, single-use, creates user + session
    const start3 = await auth.startEmailChallenge({
      email: "alice@example.com",
      nowMs: start2.expiresAt + 1000,
    });
    expect(start3.sent).toBe(true);
    if (!start3.sent) throw new Error("expected OTP sent");

    const loginNow = start2.expiresAt + 2000;
    const ok = await auth.verifyEmailChallenge({
      email: "alice@example.com",
      code: start3.code,
      deviceName: "MacBook Pro",
      nowMs: loginNow,
    });
    expect(ok.verified).toBe(true);
    if (!ok.verified) throw new Error("expected OTP verified");
    expect(ok.isNewUser).toBe(true);
    expect(ok.user.email).toBe("alice@example.com");
    expect(ok.session.deviceName).toBe("MacBook Pro");

    // Replay of OTP fails (single-use)
    const replay = await auth.verifyEmailChallenge({
      email: "alice@example.com",
      code: start3.code,
      nowMs: loginNow + 100,
    });
    expect(replay.verified).toBe(false);

    // 6. Session verify, expiry, and monotonic revocation
    const validSess = await auth.verifySession({
      token: ok.session.token,
      nowMs: loginNow + 500,
    });
    expect(validSess.valid).toBe(true);

    const expiredSess = await auth.verifySession({
      token: ok.session.token,
      nowMs: ok.session.expiresAt + 1,
    });
    expect(expiredSess.valid).toBe(false);
    if (!expiredSess.valid) {
      expect(expiredSess.reason).toBe("expired");
    }

    const revoked = await auth.revokeSession({
      token: ok.session.token,
      nowMs: loginNow + 1000,
    });
    expect(revoked.revoked).toBe(true);

    const afterRevoke = await auth.verifySession({
      token: ok.session.token,
      nowMs: loginNow + 1100,
    });
    expect(afterRevoke.valid).toBe(false);
    if (!afterRevoke.valid) {
      expect(afterRevoke.reason).toBe("revoked");
    }

    // 7. Handles: format/reserved validation + CAS uniqueness + release on change
    await expect(
      auth.claimHandle({ userId: ok.user.id, handle: "admin", nowMs: loginNow + 2000 }),
    ).rejects.toThrow(/reserved/i);
    await expect(
      auth.claimHandle({ userId: ok.user.id, handle: "ab", nowMs: loginNow + 2000 }),
    ).rejects.toThrow();

    const claimed = await auth.claimHandle({
      userId: ok.user.id,
      handle: "Alice-Dev",
      nowMs: loginNow + 2000,
    });
    expect(claimed.claimed).toBe(true);
    if (claimed.claimed) {
      expect(claimed.user.handle).toBe("alice-dev");
    }

    // Create second user Bob via OTP
    const bobStart = await auth.startEmailChallenge({
      email: "bob@example.com",
      nowMs: loginNow + 2100,
    });
    if (!bobStart.sent) throw new Error("expected Bob OTP");
    const bobLogin = await auth.verifyEmailChallenge({
      email: "bob@example.com",
      code: bobStart.code,
      nowMs: loginNow + 2200,
    });
    if (!bobLogin.verified) throw new Error("expected Bob login");

    // Bob cannot steal Alice's handle
    const bobSteal = await auth.claimHandle({
      userId: bobLogin.user.id,
      handle: "alice-dev",
      nowMs: loginNow + 2300,
    });
    expect(bobSteal.claimed).toBe(false);
    if (!bobSteal.claimed) {
      expect(bobSteal.reason).toBe("handle_taken");
    }

    // 8. GDPR deleteUser erases Alice completely and releases her handle
    const deleted = await auth.deleteUser({ userId: ok.user.id });
    expect(deleted.deleted).toBe(true);
    expect(await auth.getUser({ userId: ok.user.id })).toBeNull();
    expect(await auth.getUser({ email: "alice@example.com" })).toBeNull();
    expect(await auth.getUser({ handle: "alice-dev" })).toBeNull();

    // Bob can now claim "alice-dev" after Alice's GDPR erasure
    const bobClaimAfterDelete = await auth.claimHandle({
      userId: bobLogin.user.id,
      handle: "alice-dev",
      nowMs: loginNow + 2500,
    });
    expect(bobClaimAfterDelete.claimed).toBe(true);
  });

  it("enforces single-use OAuth PKCE state and Sign-in with Cloudflare helpers", async () => {
    const auth = getAuthRpc();
    const baseMs = Date.UTC(2026, 6, 10, 14, 0, 0);

    const started = await auth.startOAuth({
      provider: "cloudflare",
      redirectUri: APP_CALLBACK,
      nowMs: baseMs,
    });
    expect(started.codeChallengeMethod).toBe("S256");

    // Helper builds Cloudflare OAuth authorization URL with PKCE S256
    const authUrl = buildCloudflareOAuthUrl({
      clientId: "cf-client-123",
      redirectUri: started.redirectUri,
      state: started.state,
      codeChallenge: started.codeChallenge,
    });
    expect(authUrl.origin).toBe("https://dash.cloudflare.com");
    expect(authUrl.pathname).toBe("/oauth2/auth");
    expect(authUrl.searchParams.get("code_challenge")).toBe(started.codeChallenge);
    expect(authUrl.searchParams.get("code_challenge_method")).toBe("S256");

    // Helper exchanges authorization code with mocked fetcher
    const providerUser = await exchangeOAuthCode(CLOUDFLARE_OAUTH_PROVIDER, {
      clientId: "cf-client-123",
      code: "auth-code-xyz",
      redirectUri: started.redirectUri,
      codeVerifier: started.codeVerifier,
      fetcher: async (input) => {
        const target = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (target.endsWith("/oauth2/token")) {
          return Response.json({ access_token: "cf-access-tok", token_type: "Bearer" });
        }
        return Response.json({
          sub: "cf-user-42",
          email: "carol@example.com",
          name: "Carol",
        });
      },
    });
    expect(providerUser).toEqual({
      provider: "cloudflare",
      subject: "cf-user-42",
      email: "carol@example.com",
      name: "Carol",
    });

    // Wrong PKCE verifier is rejected without consuming state
    const badPkce = await auth.completeOAuth({
      state: started.state,
      codeVerifier: "wrong_verifier_value_0123456789abcdef",
      providerUser,
      nowMs: baseMs + 1000,
    });
    expect(badPkce.completed).toBe(false);
    if (!badPkce.completed) {
      expect(badPkce.reason).toBe("pkce_mismatch");
    }

    // Valid completion creates user & session
    const completed = await auth.completeOAuth({
      state: started.state,
      codeVerifier: started.codeVerifier,
      providerUser,
      nowMs: baseMs + 2000,
    });
    expect(completed.completed).toBe(true);
    if (!completed.completed) throw new Error("expected OAuth completion");
    expect(completed.isNewUser).toBe(true);
    expect(completed.user.email).toBe("carol@example.com");

    // Replay of the same OAuth state is rejected (single-use)
    const replay = await auth.completeOAuth({
      state: started.state,
      codeVerifier: started.codeVerifier,
      providerUser,
      nowMs: baseMs + 3000,
    });
    expect(replay.completed).toBe(false);
    if (!replay.completed) {
      expect(replay.reason).toBe("invalid_state");
    }
  });

  it("runs CLI/TV device pairing approval, denial, expiry, and single-use poll redemption", async () => {
    const auth = getAuthRpc();
    const baseMs = Date.UTC(2026, 6, 10, 16, 0, 0);

    // Create a user via OTP
    const otp = await auth.startEmailChallenge({ email: "dave@example.com", nowMs: baseMs });
    if (!otp.sent) throw new Error("expected OTP");
    const login = await auth.verifyEmailChallenge({
      email: "dave@example.com",
      code: otp.code,
      nowMs: baseMs + 100,
    });
    if (!login.verified) throw new Error("expected login");

    // 1. Create pairing & verify pending poll
    const pairing = await auth.createPairing({
      deviceName: "Apple TV 4K",
      nowMs: baseMs + 200,
    });
    expect(pairing.userCode).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);

    const pendingPoll = await auth.pollPairing({
      deviceSecret: pairing.deviceSecret,
      nowMs: baseMs + 300,
    });
    expect(pendingPoll.status).toBe("pending");

    // 2. Approve using lowercase code without hyphen
    const approved = await auth.approvePairing({
      userCode: pairing.userCode.replace("-", "").toLowerCase(),
      userId: login.user.id,
      nowMs: baseMs + 400,
    });
    expect(approved.ok).toBe(true);

    // 3. Poll returns approved session ONCE, then fails on second poll
    const redeemed = await auth.pollPairing({
      deviceSecret: pairing.deviceSecret,
      nowMs: baseMs + 500,
    });
    expect(redeemed.status).toBe("approved");
    if (redeemed.status !== "approved") throw new Error("expected approved pairing");
    expect(redeemed.user.id).toBe(login.user.id);
    expect(redeemed.session.deviceName).toBe("Apple TV 4K");

    const secondPoll = await auth.pollPairing({
      deviceSecret: pairing.deviceSecret,
      nowMs: baseMs + 600,
    });
    expect(secondPoll.status).toBe("not_found");

    // 4. Denied pairing
    const p2 = await auth.createPairing({ deviceName: "Unknown CLI", nowMs: baseMs + 700 });
    const denied = await auth.approvePairing({
      userCode: p2.userCode,
      userId: login.user.id,
      decision: "deny",
      nowMs: baseMs + 800,
    });
    expect(denied.ok).toBe(true);
    const pollDenied = await auth.pollPairing({
      deviceSecret: p2.deviceSecret,
      nowMs: baseMs + 900,
    });
    expect(pollDenied.status).toBe("denied");

    // 5. Expired pairing
    const p3 = await auth.createPairing({ deviceName: "Slow TV", nowMs: baseMs + 1000 });
    const pollExpired = await auth.pollPairing({
      deviceSecret: p3.deviceSecret,
      nowMs: p3.expiresAt + 1,
    });
    expect(pollExpired.status).toBe("expired");
  });

  it("never stores plaintext OTP codes, session tokens, OAuth state/verifiers, or pairing secrets in KeystoneDB", async () => {
    const baseMs = Date.UTC(2026, 6, 10, 15, 0, 0);
    const rawTable = createMemoryKeystone({ now: () => baseMs }).open(AUTH_TABLE);
    const engine = createAuthEngine(rawTable);

    const otp = await engine.startEmailChallenge({ email: "secret-check@example.com", nowMs: baseMs });
    if (!otp.sent) throw new Error("expected OTP");
    const rawOtp = await rawTable.get(["otp", "secret-check@example.com"]);
    expect(rawOtp.found).toBe(true);
    expect(JSON.stringify(rawOtp.value)).not.toContain(otp.code);
    if (isJsonObject(rawOtp.value)) {
      expect(typeof rawOtp.value["codeHash"]).toBe("string");
      expect(rawOtp.value["code"]).toBeUndefined();
    }

    const login = await engine.verifyEmailChallenge({
      email: "secret-check@example.com",
      code: otp.code,
      nowMs: baseMs + 100,
    });
    if (!login.verified) throw new Error("expected login");
    const rawSession = await rawTable.get(["session", login.session.tokenHash]);
    expect(rawSession.found).toBe(true);
    expect(JSON.stringify(rawSession.value)).not.toContain(login.session.token);

    const oauth = await engine.startOAuth({
      provider: "cloudflare",
      redirectUri: APP_CALLBACK,
      nowMs: baseMs + 200,
    });
    const oauthScan = await rawTable.scan(["oauth_state"], { limit: 10 });
    expect(oauthScan.entries.length).toBe(1);
    const oauthJson = JSON.stringify(oauthScan.entries);
    expect(oauthJson).not.toContain(oauth.state);
    expect(oauthJson).not.toContain(oauth.codeVerifier);

    const pairing = await engine.createPairing({
      deviceName: "Test CLI",
      nowMs: baseMs + 300,
    });
    const pairingScan = await rawTable.scan(["pairing"], { limit: 10 });
    const pairingSecretScan = await rawTable.scan(["pairing_by_secret"], { limit: 10 });
    const pairingJson = JSON.stringify([pairingScan.entries, pairingSecretScan.entries]);
    expect(pairingJson).not.toContain(pairing.userCode);
    expect(pairingJson).not.toContain(pairing.deviceSecret);
  });

  it("exports hardened HttpOnly session cookie & constant-time CSRF helpers", () => {
    const cookie = buildSessionCookie("tok_abc123", { maxAgeSeconds: 3600 });
    expect(cookie).toContain("__Host-auth_session=tok_abc123");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("Secure");
    expect(cookie).toContain("SameSite=Lax");
    expect(cookie).toContain("Path=/");
    expect(cookie).toContain("Max-Age=3600");

    expect(parseSessionCookie(`other=1; __Host-auth_session=tok_abc123`)).toBe("tok_abc123");

    const cleared = clearSessionCookie();
    expect(cleared).toContain("HttpOnly");
    expect(cleared).toContain("Secure");
    expect(cleared).toContain("Max-Age=0");

    const csrf = generateCsrfToken();
    const csrfCookie = buildCsrfCookie(csrf);
    expect(csrfCookie).toContain("__Host-auth_csrf=");
    expect(csrfCookie).toContain("Secure");
    expect(csrfCookie).toContain("SameSite=Lax");
    expect(verifyCsrfToken(csrf, csrf)).toBe(true);
    expect(verifyCsrfToken(csrf, `${csrf}x`)).toBe(false);
    expect(constantTimeEqual("secret-a", "secret-a")).toBe(true);
    expect(constantTimeEqual("secret-a", "secret-b")).toBe(false);

    const sameOriginReq = new Request(`${SELF_ORIGIN}/api/profile`, {
      method: "POST",
      headers: { origin: SELF_ORIGIN, "sec-fetch-site": "same-origin" },
    });
    expect(() => assertCsrfOrigin(sameOriginReq)).not.toThrow();

    const crossSiteReq = new Request(`${SELF_ORIGIN}/api/profile`, {
      method: "POST",
      headers: { origin: EXTERNAL_ORIGIN, "sec-fetch-site": "cross-site" },
    });
    expect(() => assertCsrfOrigin(crossSiteReq)).toThrow(/CSRF/);
  });

  it("fails closed on HTTP operator surface (404 unconfigured, 503 malformed, 401/403 bad JWT, 200 verified /admin/api/* & /mcp)", async () => {
    const auth = getAuthRpc();

    // 1. Default Worker (no Access env vars) returns 404 on every HTTP request
    const rpcOnlyStats = await SELF.fetch(`${SELF_ORIGIN}/admin/api/stats`);
    expect(rpcOnlyStats.status).toBe(404);
    const rpcOnlyMcp = await SELF.fetch(`${SELF_ORIGIN}/mcp`, { method: "POST" });
    expect(rpcOnlyMcp.status).toBe(404);

    // Seed a user with an active session
    const baseMs = Date.UTC(2026, 6, 10, 18, 0, 0);
    const start = await auth.startEmailChallenge({ email: "eve@example.com", nowMs: baseMs });
    if (!start.sent) throw new Error("expected OTP");
    const login = await auth.verifyEmailChallenge({
      email: "eve@example.com",
      code: start.code,
      nowMs: baseMs + 100,
    });
    if (!login.verified) throw new Error("expected login");

    const { accessEnv, signToken } = await createTestAccessFixture();

    // 2. Malformed Access config -> 503
    const malformedRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`),
      { ACCESS_TEAM_DOMAIN: "bad.example", ACCESS_AUD: "not-hex" },
      auth,
    );
    expect(malformedRes.status).toBe(503);

    // 3. Missing JWT + spoofed email header -> 401
    const spoofedRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { [SPOOFED_EMAIL_HEADER]: OPERATOR_EMAIL },
      }),
      accessEnv,
      auth,
    );
    expect(spoofedRes.status).toBe(401);

    // 4. Wrong audience or expired JWT -> 401
    const wrongAudJwt = await signToken({ email: OPERATOR_EMAIL, aud: WRONG_AUD });
    const wrongAudRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { "cf-access-jwt-assertion": wrongAudJwt },
      }),
      accessEnv,
      auth,
    );
    expect(wrongAudRes.status).toBe(401);

    const expiredJwt = await signToken({ email: OPERATOR_EMAIL, expOffsetSec: -600 });
    const expiredRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { "cf-access-jwt-assertion": expiredJwt },
      }),
      accessEnv,
      auth,
    );
    expect(expiredRes.status).toBe(401);

    // 5. Valid JWT for non-allowlisted email -> 403
    const intruderJwt = await signToken({ email: INTRUDER_EMAIL });
    const intruderRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats`, {
        headers: { "cf-access-jwt-assertion": intruderJwt },
      }),
      accessEnv,
      auth,
    );
    expect(intruderRes.status).toBe(403);

    // 6. Cross-site write with valid operator JWT -> 403
    const opJwt = await signToken({ email: OPERATOR_EMAIL });
    const crossSiteRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/revoke-sessions`, {
        method: "POST",
        headers: {
          "cf-access-jwt-assertion": opJwt,
          "sec-fetch-site": "cross-site",
          origin: EXTERNAL_ORIGIN,
          "content-type": "application/json",
        },
        body: JSON.stringify({ userId: login.user.id }),
      }),
      accessEnv,
      auth,
    );
    expect(crossSiteRes.status).toBe(403);

    // 7. Verified operator `/admin/api/stats` & `/admin/api/users`
    const statsRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/stats?nowMs=${baseMs + 200}`, {
        headers: { "cf-access-jwt-assertion": opJwt },
      }),
      accessEnv,
      auth,
    );
    expect(statsRes.status).toBe(200);
    const statsBody: unknown = await statsRes.json();
    expect(isPlainRecord(statsBody)).toBe(true);
    if (isPlainRecord(statsBody)) {
      expect(statsBody["totalUsers"]).toBe(1);
      expect(statsBody["activeSessions"]).toBe(1);
    }

    const userRes = await handleOperatorHttpRequest(
      new Request(`${LOOPBACK_ORIGIN}/admin/api/users?email=eve%40example.com`, {
        headers: { "cf-access-jwt-assertion": opJwt },
      }),
      accessEnv,
      auth,
    );
    expect(userRes.status).toBe(200);

    // 8. Verified operator `/mcp` tools: list + auth_get_user + auth_stats + auth_revoke_sessions + auth_delete_user
    const callMcp = async (method: string, params?: Record<string, unknown>) => {
      const res = await handleOperatorHttpRequest(
        new Request(`${LOOPBACK_ORIGIN}/mcp`, {
          method: "POST",
          headers: {
            "cf-access-jwt-assertion": opJwt,
            "sec-fetch-site": "same-origin",
            "content-type": "application/json",
          },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        }),
        accessEnv,
        auth,
      );
      expect(res.status).toBe(200);
      const body: unknown = await res.json();
      if (!isPlainRecord(body)) {
        throw new Error("expected JSON-RPC object response");
      }
      return body;
    };

    const listResp = await callMcp("tools/list");
    const listResult = listResp["result"];
    expect(isPlainRecord(listResult)).toBe(true);
    if (isPlainRecord(listResult) && Array.isArray(listResult["tools"])) {
      const names = listResult["tools"]
        .filter((t): t is Record<string, unknown> => isPlainRecord(t))
        .map((t) => t["name"]);
      expect(names).toEqual([
        "auth_get_user",
        "auth_revoke_sessions",
        "auth_delete_user",
        "auth_stats",
      ]);
    }

    const getUserResp = await callMcp("tools/call", {
      name: "auth_get_user",
      arguments: { email: "eve@example.com" },
    });
    expect(isPlainRecord(getUserResp["result"]) && getUserResp["result"]["isError"]).toBe(false);

    const statsMcpResp = await callMcp("tools/call", {
      name: "auth_stats",
      arguments: { nowMs: baseMs + 200 },
    });
    expect(isPlainRecord(statsMcpResp["result"]) && statsMcpResp["result"]["isError"]).toBe(false);

    const revokeMcpResp = await callMcp("tools/call", {
      name: "auth_revoke_sessions",
      arguments: { userId: login.user.id, nowMs: baseMs + 300 },
    });
    expect(isPlainRecord(revokeMcpResp["result"]) && revokeMcpResp["result"]["isError"]).toBe(
      false,
    );

    const sessionAfterMcpRevoke = await auth.verifySession({
      token: login.session.token,
      nowMs: baseMs + 400,
    });
    expect(sessionAfterMcpRevoke.valid).toBe(false);

    const deleteMcpResp = await callMcp("tools/call", {
      name: "auth_delete_user",
      arguments: { userId: login.user.id },
    });
    expect(isPlainRecord(deleteMcpResp["result"]) && deleteMcpResp["result"]["isError"]).toBe(
      false,
    );
    expect(await auth.getUser({ userId: login.user.id })).toBeNull();
  });
});
