import { WorkerEntrypoint } from "cloudflare:workers";
import {
  KeystoneRouterDO,
  KeystoneShardDO,
  openKeystone,
  type KeystoneServiceEnv,
} from "keystonedb/server";
import type { AccessEnv } from "./access.js";
import { AUTH_TABLE, createAuthEngine } from "./auth.js";
import { handleOperatorHttpRequest } from "./http.js";
import {
  parseAuthConfigFromEnv,
  type ApprovePairingInput,
  type ApprovePairingResult,
  type AuthConfigEnvVars,
  type AuthServiceApi,
  type AuthStats,
  type AuthUserSummary,
  type ClaimHandleInput,
  type ClaimHandleResult,
  type CompleteOAuthInput,
  type CompleteOAuthResult,
  type CreatePairingInput,
  type CreatePairingResult,
  type DeleteUserInput,
  type DeleteUserResult,
  type GetUserInput,
  type PollPairingInput,
  type PollPairingResult,
  type RevokeAllSessionsInput,
  type RevokeAllSessionsResult,
  type RevokeSessionInput,
  type RevokeSessionResult,
  type StartEmailChallengeInput,
  type StartEmailChallengeResult,
  type StartOAuthInput,
  type StartOAuthResult,
  type VerifyEmailChallengeInput,
  type VerifyEmailChallengeResult,
  type VerifySessionInput,
  type VerifySessionResult,
} from "./types.js";

export { KeystoneRouterDO, KeystoneShardDO };

export type {
  ApprovePairingInput,
  ApprovePairingResult,
  AuthConfig,
  AuthConfigEnvVars,
  AuthKeystoneMetrics,
  AuthProviderLink,
  AuthServiceApi,
  AuthStats,
  AuthUserRecord,
  AuthUserSummary,
  ClaimHandleInput,
  ClaimHandleResult,
  CompleteOAuthFailureReason,
  CompleteOAuthInput,
  CompleteOAuthResult,
  CreatePairingInput,
  CreatePairingResult,
  DeleteUserInput,
  DeleteUserResult,
  GetUserInput,
  IssuedSession,
  OAuthProviderUser,
  PollPairingInput,
  PollPairingResult,
  RevokeAllSessionsInput,
  RevokeAllSessionsResult,
  RevokeSessionInput,
  RevokeSessionResult,
  SessionInfo,
  StartEmailChallengeInput,
  StartEmailChallengeResult,
  StartOAuthInput,
  StartOAuthResult,
  VerifyEmailChallengeFailureReason,
  VerifyEmailChallengeInput,
  VerifyEmailChallengeResult,
  VerifySessionInput,
  VerifySessionResult,
} from "./types.js";

export {
  assertCsrfOrigin,
  buildCsrfCookie,
  buildSessionCookie,
  clearSessionCookie,
  constantTimeEqual,
  DEFAULT_CSRF_COOKIE_NAME,
  DEFAULT_SESSION_COOKIE_NAME,
  generateCsrfToken,
  isSameOriginMutation,
  parseCookieValue,
  parseSessionCookie,
  verifyCsrfToken,
  type CsrfCookieOptions,
  type SessionCookieOptions,
} from "./cookies.js";

export {
  buildCloudflareOAuthUrl,
  buildOAuthAuthorizationUrl,
  CLOUDFLARE_OAUTH_ISSUER,
  CLOUDFLARE_OAUTH_PROVIDER,
  computePkceChallenge,
  exchangeOAuthCode,
  generatePkcePair,
  OAuthProviderError,
  type BuildOAuthUrlInput,
  type ExchangeOAuthCodeInput,
  type OAuthProviderConfig,
  type PkcePair,
} from "./oauth.js";

export { AUTH_TABLE, createAuthEngine } from "./auth.js";
export { handleOperatorHttpRequest } from "./http.js";

export interface AuthEnv extends KeystoneServiceEnv, AuthConfigEnvVars, AccessEnv {}

/**
 * Typed Workers RPC entrypoint for the Auth blueprint.
 *
 * Host apps bind to this entrypoint via:
 * `AUTH: bindings.worker({ worker: "<auth-worker>", exportName: "Auth" })`
 */
export class Auth extends WorkerEntrypoint<AuthEnv> implements AuthServiceApi {
  private engine(): AuthServiceApi {
    const table = openKeystone(this.env).open(AUTH_TABLE);
    const config = parseAuthConfigFromEnv(this.env);
    return createAuthEngine(table, { config });
  }

  startEmailChallenge(input: StartEmailChallengeInput): Promise<StartEmailChallengeResult> {
    return this.engine().startEmailChallenge(input);
  }

  verifyEmailChallenge(input: VerifyEmailChallengeInput): Promise<VerifyEmailChallengeResult> {
    return this.engine().verifyEmailChallenge(input);
  }

  claimHandle(input: ClaimHandleInput): Promise<ClaimHandleResult> {
    return this.engine().claimHandle(input);
  }

  startOAuth(input: StartOAuthInput): Promise<StartOAuthResult> {
    return this.engine().startOAuth(input);
  }

  completeOAuth(input: CompleteOAuthInput): Promise<CompleteOAuthResult> {
    return this.engine().completeOAuth(input);
  }

  verifySession(input: VerifySessionInput): Promise<VerifySessionResult> {
    return this.engine().verifySession(input);
  }

  revokeSession(input: RevokeSessionInput): Promise<RevokeSessionResult> {
    return this.engine().revokeSession(input);
  }

  revokeAllSessions(input: RevokeAllSessionsInput): Promise<RevokeAllSessionsResult> {
    return this.engine().revokeAllSessions(input);
  }

  createPairing(input: CreatePairingInput): Promise<CreatePairingResult> {
    return this.engine().createPairing(input);
  }

  approvePairing(input: ApprovePairingInput): Promise<ApprovePairingResult> {
    return this.engine().approvePairing(input);
  }

  pollPairing(input: PollPairingInput): Promise<PollPairingResult> {
    return this.engine().pollPairing(input);
  }

  deleteUser(input: DeleteUserInput): Promise<DeleteUserResult> {
    return this.engine().deleteUser(input);
  }

  getUser(input: GetUserInput): Promise<AuthUserSummary | null> {
    return this.engine().getUser(input);
  }

  getStats(nowMs?: number): Promise<AuthStats> {
    return this.engine().getStats(nowMs);
  }

  override fetch(request: Request): Promise<Response> {
    return handleOperatorHttpRequest(request, this.env, this.engine());
  }
}

export default Auth;
