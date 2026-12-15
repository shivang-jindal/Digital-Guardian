/**
 * ID-token signature verification (the renderer-supplied sign-in path).
 *
 * The critical behaviour is that a forged token - one a hostile renderer could
 * mint by base64-encoding its own claims - must never produce a session. These
 * tests generate a real RSA key, sign a token properly, and check that only a
 * token signed by a published key with the right issuer/audience/expiry passes.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { generateKeyPairSync, sign } from "node:crypto";
import { __resetJwksCache, verifyIdToken } from "../src/main/security/tokenVerify.js";

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = publicKey.export({ format: "jwk" }) as { kty: string; n: string; e: string };
const KID = "test-key-1";

const EXPECTED = { clientId: "client-123", projectId: "project-456" };

function jwt(claims: Record<string, unknown>, kid = KID, alg = "RS256"): string {
  const header = Buffer.from(JSON.stringify({ alg, kid, typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const data = `${header}.${payload}`;
  const signature = sign("RSA-SHA256", Buffer.from(data), privateKey).toString("base64url");
  return `${data}.${signature}`;
}

function validClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: "https://securetoken.google.com/project-456",
    aud: "client-123",
    sub: "google-user-1",
    exp: Math.floor(Date.now() / 1000) + 3600,
    email: "person@example.test",
    email_verified: true,
    ...overrides,
  };
}

/** Mock both JWKS endpoints to return our test public key. */
function mockJwks(): void {
  vi.stubGlobal("fetch", vi.fn(async () => ({
    ok: true,
    status: 200,
    json: async () => ({ keys: [{ ...jwk, kid: KID, alg: "RS256", use: "sig" }] }),
  })));
}

beforeEach(() => {
  __resetJwksCache();
  mockJwks();
});

afterEach(() => {
  vi.unstubAllGlobals();
  __resetJwksCache();
});

describe("ID token verification", () => {
  it("accepts a correctly signed token with matching issuer, audience and expiry", async () => {
    const claims = await verifyIdToken(jwt(validClaims()), EXPECTED);
    expect(claims.sub).toBe("google-user-1");
    expect(claims.email_verified).toBe(true);
  });

  it("rejects a forged token whose signature is not from a published key", async () => {
    // Sign with a DIFFERENT key than the one the JWKS advertises.
    const other = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    const header = Buffer.from(JSON.stringify({ alg: "RS256", kid: KID, typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify(validClaims())).toString("base64url");
    const data = `${header}.${payload}`;
    const signature = sign("RSA-SHA256", Buffer.from(data), other).toString("base64url");

    await expect(verifyIdToken(`${data}.${signature}`, EXPECTED)).rejects.toThrow(/signature/i);
  });

  it("rejects a token with the wrong audience", async () => {
    await expect(
      verifyIdToken(jwt(validClaims({ aud: "some-other-app" })), EXPECTED),
    ).rejects.toThrow(/different application/i);
  });

  it("rejects a token with an unknown issuer", async () => {
    await expect(
      verifyIdToken(jwt(validClaims({ iss: "https://evil.example" })), EXPECTED),
    ).rejects.toThrow(/issuer/i);
  });

  it("rejects an expired token", async () => {
    await expect(
      verifyIdToken(jwt(validClaims({ exp: Math.floor(Date.now() / 1000) - 10 })), EXPECTED),
    ).rejects.toThrow(/expired/i);
  });

  it("fails closed when keys cannot be fetched", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => ({ ok: false, status: 503 })));
    await expect(verifyIdToken(jwt(validClaims()), EXPECTED)).rejects.toThrow(/signature/i);
  });

  it("rejects an unsupported algorithm without a network call", async () => {
    const fetchSpy = vi.mocked(fetch);
    await expect(
      verifyIdToken(jwt(validClaims(), KID, "none"), EXPECTED),
    ).rejects.toThrow(/algorithm/i);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
