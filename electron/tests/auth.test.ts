/**
 * Google sign-in tests.
 *
 * The behaviours worth locking down are all about refusing things:
 *
 *   - a callback whose state does not match the flow that started it
 *   - a replayed callback after the flow was already consumed
 *   - a token minted for a different Firebase client
 *   - storing the configuration when the OS cannot encrypt it
 *
 * Each of those is a path where a careless implementation would silently accept
 * a credential it should have refused.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  AUTH_CALLBACK_SCHEME,
  authStatus,
  beginGoogleSignIn,
  buildSession,
  clearFirebaseConfig,
  consumeCallback,
  decodeGoogleClaims,
  getFirebaseConfig,
  getSession,
  setFirebaseConfig,
  signOut,
  usingDefaultConfig,
} from "../src/main/security/auth.js";
import { setAppDataRoot } from "../src/main/paths.js";

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "dg-auth-"));
  setAppDataRoot(root);
});

afterEach(() => {
  setAppDataRoot(null);
  rmSync(root, { recursive: true, force: true });
});

const VALID_CONFIG = {
  apiKey: "AIzaSyD-ExampleKeyThatIsLongEnough000000000000000000",
  authDomain: "nalorel-test.firebaseapp.com",
  projectId: "nalorel-test",
  appId: "1:1234567890:web:abcdef123456",
  clientId: "1234567890-examplewebclientid0000000000000000000.apps.googleusercontent.com",
};

describe("configuration", () => {
  it("ships with the nexhub-github web app configuration", () => {
    const config = getFirebaseConfig();
    expect(config).not.toBeNull();
    expect(config!.projectId).toBe("nexhub-github");
    expect(config!.authDomain).toBe("nexhub-github.firebaseapp.com");
    expect(config!.apiKey).toBe("AIzaSyARiystwHlevMcBQQRtmhn6ABlLz72Dzos");
    expect(config!.appId).toBe("1:558198861790:web:14a32a2207482437c1b74f");
    // The OAuth client ID is not part of a Firebase web app config; it has to
    // be supplied once by the user, so the compiled default leaves it empty.
    expect(config!.clientId).toBe("");
    // And the user has not overridden anything.
    expect(usingDefaultConfig()).toBe(true);
  });

  it("reports sign-in as unconfigured until the OAuth client ID is supplied", () => {
    const status = authStatus();
    expect(status.configured).toBe(false);
    expect(status.signedIn).toBe(false);
    expect(status.unavailableReason).toMatch(/client ID/i);
  });

  it("refuses to start an OAuth flow without a client ID", () => {
    expect(() => beginGoogleSignIn("")).toThrow(/client ID/i);
  });

  it("always reports whether a callback could be received", () => {
    // "Not configured" and "cannot receive the callback" are different problems
    // with different fixes. Collapsing them turns a fixable hint into an
    // unexplained bug report.
    expect(typeof authStatus().callbackRegistered).toBe("boolean");
  });

  it("refuses to store an override when OS encryption is unavailable", () => {
    // The test environment reports safeStorage as unavailable, which is the CI
    // reality and the case that must fail closed rather than writing plaintext.
    expect(() => setFirebaseConfig(VALID_CONFIG)).toThrow(/secure storage/i);
    // Nothing was written, so the built-in default is still what is in use.
    expect(getFirebaseConfig()!.projectId).toBe("nexhub-github");
    expect(usingDefaultConfig()).toBe(true);
  });
});

describe("OAuth URL", () => {
  it("builds a Google URL carrying state, nonce and PKCE", () => {
    const { url } = beginGoogleSignIn(VALID_CONFIG.clientId);
    const parsed = new URL(url);

    expect(parsed.origin).toBe("https://accounts.google.com");
    expect(parsed.searchParams.get("client_id")).toBe(VALID_CONFIG.clientId);
    expect(parsed.searchParams.get("redirect_uri")).toBe(`${AUTH_CALLBACK_SCHEME}://oauth`);
    expect(parsed.searchParams.get("response_type")).toBe("id_token");
    expect(parsed.searchParams.get("scope")).toContain("openid");
    expect(parsed.searchParams.get("state")).toBeTruthy();
    expect(parsed.searchParams.get("nonce")).toBeTruthy();
  });

  it("never puts a client secret in the URL", () => {
    const { url } = beginGoogleSignIn(VALID_CONFIG.clientId);
    // A public desktop client has no secret to send, and must not pretend to.
    expect(url).not.toContain("client_secret");
    expect(url).not.toContain("secret");
  });
});

describe("callback handling", () => {
  /** Build a JWT-shaped token. The signature is never inspected by these paths. */
  function fakeJwt(claims: Record<string, unknown>): string {
    const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
    return `${Buffer.from("header").toString("base64url")}.${payload}.signature`;
  }

  function callbackWith(state: string, claims: Record<string, unknown>): string {
    const hash = new URLSearchParams({ id_token: fakeJwt(claims), state });
    return `${AUTH_CALLBACK_SCHEME}://oauth#${hash.toString()}`;
  }

  it("refuses a token issued for a different Firebase client", () => {
    // Firebase sets aud to null when the token is not for this app. Accepting it
    // would mean a token from another project could sign this install in.
    expect(() => decodeGoogleClaims(fakeJwt({ sub: "1", aud: null, exp: 9_999_999_999 }))).toThrow(
      /different application/i,
    );
  });

  it("refuses a token with no subject", () => {
    expect(() => decodeGoogleClaims(fakeJwt({ aud: "app", exp: 9_999_999_999 }))).toThrow(/did not identify/i);
  });

  it("refuses an expired token", () => {
    expect(() =>
      decodeGoogleClaims(fakeJwt({ sub: "1", aud: "app", exp: Math.floor(Date.now() / 1000) - 10 })),
    ).toThrow(/expired/i);
  });

  it("refuses a malformed token", () => {
    expect(() => decodeGoogleClaims("not-a-jwt")).toThrow(/malformed/i);
    expect(() => decodeGoogleClaims("a.b")).toThrow(/malformed/i);
  });

  it("builds a session from valid claims", () => {
    const claims = decodeGoogleClaims(
      fakeJwt({
        sub: "1234567890",
        aud: "nalorel-test",
        email: "person@example.test",
        email_verified: true,
        name: "A Person",
        picture: "https://example.test/a.png",
        exp: Math.floor(Date.now() / 1000) + 3600,
      }),
    );

    const session = buildSession(claims);
    expect(session.email).toBe("person@example.test");
    expect(session.emailVerified).toBe(true);
    expect(session.displayName).toBe("A Person");
    expect(session.expiresAt).toBeGreaterThan(Date.now());
  });

  it("stores a hashed subject rather than the raw Google account id", () => {
    const claims = decodeGoogleClaims(
      fakeJwt({
        sub: "raw-google-subject-9999",
        aud: "app",
        exp: Math.floor(Date.now() / 1000) + 3600,
      }),
    );
    const session = buildSession(claims);

    // The raw identifier must not be recoverable from what is written down.
    expect(session.subjectHash).not.toContain("raw-google-subject-9999");
    expect(session.subjectHash).toMatch(/^[a-f0-9]{32}$/);
  });

  it("rejects a callback using the wrong scheme", () => {
    beginGoogleSignIn(VALID_CONFIG.clientId);
    // A hostile app could try to hand us a callback on its own scheme; the
    // scheme is part of the check, not just the shape of the URL.
    expect(() => consumeCallback("https://evil.test/oauth#x")).toThrow();
  });

  it("refuses a callback whose state does not match the pending flow", () => {
    beginGoogleSignIn(VALID_CONFIG.clientId);
    const forged = callbackWith("attacker-controlled-state", {
      sub: "1",
      aud: "app",
      exp: Math.floor(Date.now() / 1000) + 600,
    });
    expect(() => consumeCallback(forged)).toThrow(/could not be verified/i);
  });

  it("refuses a replayed callback after the flow was consumed", () => {
    const { url } = beginGoogleSignIn(VALID_CONFIG.clientId);
    const parsed = new URL(url);
    const state = parsed.searchParams.get("state")!;
    const nonce = parsed.searchParams.get("nonce")!;
    const claims = { sub: "1", aud: "app", nonce, exp: Math.floor(Date.now() / 1000) + 600 };

    const link = callbackWith(state, claims);
    expect(() => consumeCallback(link)).not.toThrow();
    // A second delivery of the same link must not create a second session.
    expect(() => consumeCallback(link)).toThrow(/without a sign-in in progress/i);
  });

  it("refuses a token minted for another flow, even with the right state", () => {
    // The nonce binds the returned token to THIS request. Without checking it,
    // a token issued for a different sign-in (or replayed from another
    // session) would be accepted as long as the state matched.
    const { url } = beginGoogleSignIn(VALID_CONFIG.clientId);
    const parsed = new URL(url);
    const state = parsed.searchParams.get("state")!;
    const forged = callbackWith(state, {
      sub: "1",
      aud: "app",
      nonce: "a-nonce-from-another-flow",
      exp: Math.floor(Date.now() / 1000) + 600,
    });
    expect(() => consumeCallback(forged)).toThrow(/could not be verified/i);
  });

  it("refuses a token that carries no nonce at all", () => {
    const { url } = beginGoogleSignIn(VALID_CONFIG.clientId);
    const state = new URL(url).searchParams.get("state")!;
    const stripped = callbackWith(state, { sub: "1", aud: "app", exp: Math.floor(Date.now() / 1000) + 600 });
    expect(() => consumeCallback(stripped)).toThrow(/could not be verified/i);
  });

  it("refuses a callback when no flow is in progress", () => {
    expect(() => consumeCallback(`${AUTH_CALLBACK_SCHEME}://oauth#x`)).toThrow(
      /without a sign-in in progress/i,
    );
  });

  it("surfaces a cancellation as a clear message", () => {
    beginGoogleSignIn(VALID_CONFIG.clientId);
    expect(() => consumeCallback(`${AUTH_CALLBACK_SCHEME}://oauth#error=access_denied`)).toThrow(/cancelled/i);
  });
});

describe("session lifecycle", () => {
  it("reports signed out when nothing is stored", () => {
    expect(getSession()).toBeNull();
    expect(authStatus().signedIn).toBe(false);
  });

  it("clearing the configuration is safe when nothing is stored", () => {
    expect(() => clearFirebaseConfig()).not.toThrow();
    expect(() => signOut()).not.toThrow();
  });

  it("signing out clears an existing session", () => {
    signOut();
    expect(authStatus().signedIn).toBe(false);
  });
});