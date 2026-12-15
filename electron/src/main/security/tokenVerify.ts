/**
 * ID-token signature verification for the renderer-supplied sign-in path.
 *
 * WHY THIS EXISTS
 *
 * The deep-link sign-in path is driven by the operating system and protected by
 * a random, single-use state token, so it does not need to verify Google's
 * signature here. The `auth:complete` path is different: the renderer hands the
 * main process a token and asks it to store a session. If the main process only
 * base64-decoded that token, a hostile renderer could mint a session for any
 * identity and unlock every data-bearing IPC channel.
 *
 * So this module verifies the token properly:
 *
 *   - RS256 signature against Google's published JWKS (cached, with a timeout)
 *   - issuer is Google or Firebase's secure-token service
 *   - audience matches this project's client id or project id
 *   - expiry is in the future and a subject is present
 *
 * Verification needs no npm dependency: Node's `crypto` verifies RS256 and the
 * JWKS is fetched with the platform's `fetch`. If the keys cannot be fetched,
 * verification FAILS CLOSED - no session is stored. That is the correct default
 * for a sign-in gate: a transient network error must never become an auth bypass.
 */

import { createPublicKey, verify } from "node:crypto";

/** Google ID tokens (OAuth implicit flow) are signed with these keys. */
const GOOGLE_JWKS = "https://www.googleapis.com/oauth2/v3/certs";
/** Firebase ID tokens (from `user.getIdToken()`) are signed with these keys. */
const FIREBASE_JWKS = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

const FETCH_TIMEOUT_MS = 8_000;
const CACHE_TTL_MS = 6 * 60 * 60_000;

interface Jwk {
  [key: string]: unknown;
  kid: string;
  kty: string;
  alg?: string;
  use?: string;
  n: string;
  e: string;
}

interface CacheEntry {
  url: string;
  keys: Jwk[];
  fetchedAt: number;
}

let cache: CacheEntry[] = [];

/** Test seam: drop cached keys so tests are isolated. */
export function __resetJwksCache(): void {
  cache = [];
}

async function fetchJwks(url: string): Promise<Jwk[]> {
  const now = Date.now();
  const hit = cache.find((entry) => entry.url === url && now - entry.fetchedAt < CACHE_TTL_MS);
  if (hit) return hit.keys;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const response = await fetch(url, { signal: controller.signal });
    if (!response.ok) throw new Error(`JWKS fetch returned HTTP ${response.status}`);
    const body = (await response.json()) as { keys: Jwk[] };
    if (!Array.isArray(body.keys) || body.keys.length === 0) throw new Error("JWKS response had no keys");
    cache = cache.filter((entry) => entry.url !== url);
    cache.push({ url, keys: body.keys, fetchedAt: now });
    return body.keys;
  } finally {
    clearTimeout(timer);
  }
}

function decodePart(part: string): Record<string, unknown> {
  const parsed = JSON.parse(Buffer.from(part, "base64url").toString("utf8")) as unknown;
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Token part was not a JSON object.");
  }
  return parsed as Record<string, unknown>;
}

export interface TokenExpectation {
  clientId: string;
  projectId: string;
}

/**
 * Verify a Google/Firebase ID token and return its claims.
 *
 * Throws on any failure. Callers must treat a throw as "do not sign in".
 */
export async function verifyIdToken(token: string, expected: TokenExpectation): Promise<Record<string, unknown>> {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("The sign-in token was malformed.");
  const [headerPart, payloadPart, signaturePart] = parts as [string, string, string];

  const header = decodePart(headerPart);
  const payload = decodePart(payloadPart);

  if (header.alg !== "RS256") throw new Error("The sign-in token used an unsupported algorithm.");
  if (typeof header.kid !== "string" || header.kid.length === 0) {
    throw new Error("The sign-in token did not name a signing key.");
  }

  // Claims are checked BEFORE the network fetch so a forged token is rejected
  // cheaply and no request is made on its behalf.
  const issuer = payload.iss;
  if (typeof issuer !== "string" || (!issuer.startsWith("https://accounts.google.com") &&
      !issuer.startsWith("https://securetoken.google.com/"))) {
    throw new Error("The sign-in token came from an unknown issuer.");
  }
  if (typeof payload.exp !== "number" || payload.exp * 1000 <= Date.now()) {
    throw new Error("The sign-in token had already expired.");
  }
  if (typeof payload.sub !== "string" || payload.sub.length === 0) {
    throw new Error("The sign-in token did not identify an account.");
  }
  const audience = payload.aud;
  const audienceMatches =
    audience === expected.clientId ||
    audience === expected.projectId ||
    (Array.isArray(audience) && audience.includes(expected.clientId));
  if (!audienceMatches) throw new Error("The sign-in token was issued for a different application.");

  // Verify the signature against both key sets. The token contains a `kid`, so
  // only the matching key in each set is considered.
  const signedData = Buffer.from(`${headerPart}.${payloadPart}`, "ascii");
  const signature = Buffer.from(signaturePart, "base64url");
  let verified = false;
  for (const url of [GOOGLE_JWKS, FIREBASE_JWKS]) {
    try {
      const keys = await fetchJwks(url);
      const jwk = keys.find((key) => key.kid === header.kid &&
        (key.alg === undefined || key.alg === "RS256") &&
        (key.use === undefined || key.use === "sig"));
      if (!jwk) continue;
      const publicKey = createPublicKey({ key: jwk as never, format: "jwk" });
      if (verify("RSA-SHA256", signedData, publicKey, signature)) {
        verified = true;
        break;
      }
    } catch {
      // Try the other key set. A failure to fetch or verify here is not yet a
      // rejection - only the absence of ANY valid key is.
    }
  }

  if (!verified) throw new Error("The sign-in token's signature could not be verified.");
  return payload;
}
