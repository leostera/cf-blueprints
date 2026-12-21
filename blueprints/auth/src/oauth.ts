/**
 * Pluggable OAuth 2.0 + PKCE (S256) helpers, with Sign-in with Cloudflare defaults.
 */

import { randomToken, sha256Base64Url } from "./crypto.js";
import {
  isPlainRecord,
  parseNormalizedEmail,
  parseOptionalDisplayName,
  parseProviderName,
  parseRedirectUri,
  type OAuthProviderUser,
} from "./types.js";

export interface OAuthProviderConfig {
  readonly provider: string;
  readonly issuer: string;
  readonly authorizationUrl: string;
  readonly tokenUrl: string;
  readonly userinfoUrl: string;
  readonly defaultScope: string;
}

const HTTPS_SCHEME = "https";
const CLOUDFLARE_OAUTH_HOST = "dash.cloudflare.com";

export const CLOUDFLARE_OAUTH_ISSUER = `${HTTPS_SCHEME}://${CLOUDFLARE_OAUTH_HOST}`;

export const CLOUDFLARE_OAUTH_PROVIDER: OAuthProviderConfig = {
  provider: "cloudflare",
  issuer: CLOUDFLARE_OAUTH_ISSUER,
  authorizationUrl: `${CLOUDFLARE_OAUTH_ISSUER}/oauth2/auth`,
  tokenUrl: `${CLOUDFLARE_OAUTH_ISSUER}/oauth2/token`,
  userinfoUrl: `${CLOUDFLARE_OAUTH_ISSUER}/oauth2/userinfo`,
  defaultScope: "user-details.read",
};

export interface PkcePair {
  readonly codeVerifier: string;
  readonly codeChallenge: string;
  readonly codeChallengeMethod: "S256";
}

const MAX_OAUTH_RESPONSE_BYTES = 16_384;
const textEncoder = new TextEncoder();

/** Computes the RFC 7636 `S256` PKCE challenge for a verifier. */
export function computePkceChallenge(codeVerifier: string): Promise<string> {
  if (typeof codeVerifier !== "string" || codeVerifier.length < 32 || codeVerifier.length > 128) {
    throw new RangeError("codeVerifier must be 32-128 characters");
  }
  return sha256Base64Url(codeVerifier);
}

/** Generates a fresh RFC 7636 PKCE verifier + S256 challenge pair. */
export async function generatePkcePair(): Promise<PkcePair> {
  const codeVerifier = randomToken(32);
  const codeChallenge = await computePkceChallenge(codeVerifier);
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: "S256",
  };
}

export interface BuildOAuthUrlInput {
  readonly clientId: string;
  readonly redirectUri: string;
  readonly state: string;
  readonly codeChallenge: string;
  readonly scope?: string;
}

/** Builds an OAuth 2.0 authorization URL with mandatory PKCE S256 challenge. */
export function buildOAuthAuthorizationUrl(
  provider: OAuthProviderConfig,
  input: BuildOAuthUrlInput,
): URL {
  if (typeof input.clientId !== "string" || input.clientId.trim().length === 0) {
    throw new RangeError("clientId must be a non-empty string");
  }
  const redirectUri = parseRedirectUri(input.redirectUri);
  if (typeof input.state !== "string" || input.state.length < 16) {
    throw new RangeError("state must be at least 16 characters");
  }
  if (typeof input.codeChallenge !== "string" || input.codeChallenge.length < 32) {
    throw new RangeError("codeChallenge must be a valid S256 PKCE challenge");
  }

  const url = new URL(provider.authorizationUrl);
  url.searchParams.set("client_id", input.clientId.trim());
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", input.scope ?? provider.defaultScope);
  url.searchParams.set("state", input.state);
  url.searchParams.set("code_challenge", input.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  return url;
}

/** Convenience builder for Sign-in with Cloudflare OAuth authorization URLs. */
export function buildCloudflareOAuthUrl(input: BuildOAuthUrlInput): URL {
  return buildOAuthAuthorizationUrl(CLOUDFLARE_OAUTH_PROVIDER, input);
}

export class OAuthProviderError extends Error {
  override readonly name = "OAuthProviderError";
  readonly stage: "token" | "profile";

  constructor(stage: "token" | "profile", message?: string) {
    super(message ?? `OAuth ${stage} request failed`);
    this.stage = stage;
  }
}

async function fetchBoundedJson(
  stage: "token" | "profile",
  run: () => Promise<Response>,
): Promise<Record<string, unknown>> {
  let response: Response;
  try {
    response = await run();
  } catch {
    throw new OAuthProviderError(stage);
  }
  const declaredLen = Number(response.headers.get("content-length") ?? "0");
  if (!response.ok || (Number.isFinite(declaredLen) && declaredLen > MAX_OAUTH_RESPONSE_BYTES)) {
    throw new OAuthProviderError(stage);
  }
  let text: string;
  try {
    text = await response.text();
  } catch {
    throw new OAuthProviderError(stage);
  }
  if (textEncoder.encode(text).byteLength > MAX_OAUTH_RESPONSE_BYTES) {
    throw new OAuthProviderError(stage);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new OAuthProviderError(stage);
  }
  if (!isPlainRecord(parsed)) {
    throw new OAuthProviderError(stage);
  }
  return parsed;
}

export interface ExchangeOAuthCodeInput {
  readonly clientId: string;
  readonly clientSecret?: string;
  readonly code: string;
  readonly redirectUri: string;
  readonly codeVerifier: string;
  readonly fetcher?: typeof fetch;
}

/**
 * Exchanges an OAuth authorization code + PKCE verifier for a verified provider identity.
 * Bounded response sizes and `redirect: "manual"` prevent SSRF and memory exhaustion.
 */
export async function exchangeOAuthCode(
  providerConfig: OAuthProviderConfig,
  input: ExchangeOAuthCodeInput,
): Promise<OAuthProviderUser> {
  const provider = parseProviderName(providerConfig.provider);
  const redirectUri = parseRedirectUri(input.redirectUri);
  const fetcher = input.fetcher ?? fetch;

  const form = new URLSearchParams({
    grant_type: "authorization_code",
    code: input.code,
    redirect_uri: redirectUri,
    code_verifier: input.codeVerifier,
  });
  const headers = new Headers({
    "content-type": "application/x-www-form-urlencoded",
    accept: "application/json",
  });
  if (input.clientSecret !== undefined && input.clientSecret.length > 0) {
    headers.set("authorization", `Basic ${btoa(`${input.clientId}:${input.clientSecret}`)}`);
  } else {
    form.set("client_id", input.clientId);
  }

  const tokenPayload = await fetchBoundedJson("token", () =>
    fetcher(providerConfig.tokenUrl, {
      method: "POST",
      headers,
      body: form,
      redirect: "manual",
    }),
  );

  const accessToken = tokenPayload["access_token"];
  const tokenType = tokenPayload["token_type"];
  if (
    typeof accessToken !== "string" ||
    accessToken.length === 0 ||
    accessToken.length > 8192 ||
    typeof tokenType !== "string" ||
    tokenType.toLowerCase() !== "bearer"
  ) {
    throw new OAuthProviderError("token");
  }

  const profilePayload = await fetchBoundedJson("profile", () =>
    fetcher(providerConfig.userinfoUrl, {
      headers: {
        authorization: `Bearer ${accessToken}`,
        accept: "application/json",
      },
      redirect: "manual",
    }),
  );

  const sub = profilePayload["sub"];
  if (typeof sub !== "string" || sub.trim().length === 0 || sub.length > 512) {
    throw new OAuthProviderError("profile");
  }

  let email: string | null = null;
  if (typeof profilePayload["email"] === "string" && profilePayload["email"].trim().length > 0) {
    try {
      email = parseNormalizedEmail(profilePayload["email"]);
    } catch {
      email = null;
    }
  }

  const name = parseOptionalDisplayName(profilePayload["name"]);

  return {
    provider,
    subject: sub.trim(),
    email,
    name,
  };
}
