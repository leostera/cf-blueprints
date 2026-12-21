/**
 * Web Crypto primitives for Auth:
 * - Domain-separated SHA-256 hashing (OTP codes, sessions, OAuth state, pairing codes/secrets)
 * - Constant-time equality comparison
 * - Cryptographically random token, 6-digit OTP, and Crockford base32 pairing code generation
 */

const encoder = new TextEncoder();

const PAIRING_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const PAIRING_CHARSET_SIZE = 32;

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

export function randomToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

export async function sha256Bytes(value: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return new Uint8Array(digest);
}

export async function sha256Hex(value: string): Promise<string> {
  return bytesToHex(await sha256Bytes(value));
}

export async function sha256Base64Url(value: string): Promise<string> {
  return base64UrlEncode(await sha256Bytes(value));
}

/** Constant-time string comparison over UTF-8 byte encodings. */
export function constantTimeEqual(left: string, right: string): boolean {
  const a = encoder.encode(left);
  const b = encoder.encode(right);
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Generates a cryptographically uniform 6-digit numeric OTP code (`000000`..`999999`)
 * using rejection sampling over 32-bit unsigned random integers to avoid modulo bias.
 */
export function generateNumericOtp(): string {
  const bound = 1_000_000;
  // Largest multiple of 1_000_000 below 2^32 = 4_294_000_000
  const maxUnbiased = 4_294_000_000;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    const sample = buf[0] ?? 0;
    if (sample < maxUnbiased) {
      return String(sample % bound).padStart(6, "0");
    }
  }
}

/**
 * Generates a 40-bit Crockford base32 pairing code formatted as `XXXX-XXXX`.
 * Avoids visually ambiguous characters (I, L, O, U).
 */
export function generatePairingCode(): string {
  const bytes = new Uint8Array(5);
  crypto.getRandomValues(bytes);
  let chars = "";
  for (let index = 0; index < 8; index += 1) {
    const bitOffset = index * 5;
    const byteOffset = Math.floor(bitOffset / 8);
    const bitWithinByte = bitOffset % 8;
    const high = bytes[byteOffset] ?? 0;
    const low = bytes[byteOffset + 1] ?? 0;
    const pair = (high << 8) | low;
    const codeIndex = (pair >> (11 - bitWithinByte)) & (PAIRING_CHARSET_SIZE - 1);
    chars += PAIRING_ALPHABET[codeIndex] ?? "0";
  }
  return `${chars.slice(0, 4)}-${chars.slice(4)}`;
}

/** Normalizes user-entered pairing code (strips spaces/hyphens, uppercases). Throws RangeError if invalid. */
export function normalizePairingCode(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new RangeError("userCode must be a string");
  }
  const compact = raw.replace(/[\s-]+/g, "").toUpperCase();
  if (!/^[0-9A-HJKMNP-TV-Z]{8}$/.test(compact)) {
    throw new RangeError("userCode must be an 8-character Crockford base32 code (XXXX-XXXX)");
  }
  return `${compact.slice(0, 4)}-${compact.slice(4)}`;
}

export function hashOtpCode(normalizedEmail: string, code: string): Promise<string> {
  return sha256Hex(`auth:otp:v1:${normalizedEmail}\0${code}`);
}

export function hashSessionToken(token: string): Promise<string> {
  return sha256Hex(`auth:session:v1:${token}`);
}

export function hashOAuthState(state: string): Promise<string> {
  return sha256Hex(`auth:oauth-state:v1:${state}`);
}

export function hashPairingCode(normalizedUserCode: string): Promise<string> {
  return sha256Hex(`auth:pairing-code:v1:${normalizedUserCode}`);
}

export function hashPairingSecret(deviceSecret: string): Promise<string> {
  return sha256Hex(`auth:pairing-secret:v1:${deviceSecret}`);
}
