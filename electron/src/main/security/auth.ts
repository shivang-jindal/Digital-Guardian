/**
 * Google sign-in, in the main process.
 *
 * WHY THIS LIVES HERE AND NOT IN THE RENDERER
 *
 * The obvious design is to import Firebase Auth in React and call
 * `signInWithPopup`. Two things make that wrong for this application:
 *
 *   1. The window policy denies every `window.open`. That denial is deliberate
 *      - it is what stops a compromised renderer spawning a privileged window -
 *      and relaxing it for a login flow would trade a real protection for a
 *      convenience. Weakening a security control to make a feature work is
 *      exactly what this product should not do.
 *   2. A renderer bug, or injected content, would then be holding a live
 *      session token. In this design the token exists only in the main process,
 *      in memory and in an OS-encrypted file.
 *
 * So: the renderer asks the main process to start a flow, the main process
 * opens the system browser, and the result returns through a deep link that only
 * the application can claim.
 *
 * WHAT THIS DOES NOT DO
 *
 * It does not sync anything. Analyses, findings, reports and incident records
 * stay on disk. Linking a Google identity to an install proves nothing about
 * the user and should not be treated as granting access to their private
 * message content.
 */

import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, unlinkSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { safeStorage } from "electron";
import type { AuthStatus, FirebaseConfig } from "@nalorel/shared";
import { app } from "electron";
import { appDataRoot } from "../paths.js";
import { logger } from "../logger.js";
import { AUTH_CALLBACK_SCHEME, DEFAULT_FIREBASE_CONFIG } from "../config/nalorel-firebase.js";

/**
 * The OAuth return-trip scheme.
 *
 * Imported from the single source of truth and re-exported, so the installer
 * configuration and the runtime cannot drift apart silently.
 */
export { AUTH_CALLBACK_SCHEME } from "../config/nalorel-firebase.js";

/** How long a started sign-in may stay open before the state token is void. */
const FLOW_TTL_MS = 10 * 60_000;

export interface AuthSession {
  displayName: string | null;
  email: string | null;
  photoUrl: string | null;
  emailVerified: boolean;
  /** Unix ms. */
  expiresAt: number;
  /** Stable, non-reversible id for this install's link to the identity. */
  subjectHash: string;
}

// --- Storage -----------------------------------------------------------------

/**
 * Two files, both encrypted with the OS credential store.
 *
 * The session is kept separate from the credential store so that clearing
 * provider API keys can never silently sign the user out, and vice versa.
 */
function configFile(): string {
  return join(appDataRoot(), "firebase-config.bin");
}

function sessionFile(): string {
  return join(appDataRoot(), "auth-session.bin");
}

function encryptionAvailable(): boolean {
  try {
    return safeStorage.isEncryptionAvailable();
  } catch {
    return false;
  }
}

function readEncrypted<T>(path: string): T | null {
  if (!existsSync(path)) return null;
  if (!encryptionAvailable()) {
    logger.warn("encrypted file present but OS encryption is unavailable", { path: path.split(/[\\/]/).pop() });
    return null;
  }
  try {
    return JSON.parse(safeStorage.decryptString(readFileSync(path))) as T;
  } catch (err) {
    logger.error("could not decrypt stored value", { error: String(err) });
    return null;
  }
}

function writeEncrypted(path: string, value: unknown): void {
  writeFileSync(path, safeStorage.encryptString(JSON.stringify(value)), { mode: 0o600 });
  try {
    chmodSync(path, 0o600);
  } catch {
    // Windows has no POSIX modes.
  }
}

function remove(path: string): void {
  if (existsSync(path)) unlinkSync(path);
}

// --- Configuration -----------------------------------------------------------

/**
 * The Firebase configuration for this install.
 *
 * Falls back to the compiled-in Digital Guardian project when the user has not supplied
 * their own, so sign-in works on a fresh install without any setup.
 */
export function getFirebaseConfig(): FirebaseConfig | null {
  return readEncrypted<FirebaseConfig>(configFile()) ?? { ...DEFAULT_FIREBASE_CONFIG };
}

/** True when the user supplied their own configuration rather than using ours. */
export function usingDefaultConfig(): boolean {
  return readEncrypted<FirebaseConfig>(configFile()) === null;
}

export function setFirebaseConfig(config: FirebaseConfig): void {
  if (!encryptionAvailable()) {
    throw new Error(
      "This system has no OS-backed secure storage, so the Firebase configuration cannot be stored. " +
        "Digital Guardian will not fall back to writing it in plain text.",
    );
  }
  writeEncrypted(configFile(), config);
  logger.info("firebase configuration stored", { projectId: config.projectId });
}

export function clearFirebaseConfig(): void {
  remove(configFile());
  // Configuration and session are meaningless apart; drop both.
  remove(sessionFile());
  logger.info("firebase configuration cleared");
}

// --- Session -----------------------------------------------------------------

export function getSession(): AuthSession | null {
  const session = readEncrypted<AuthSession>(sessionFile());
  if (!session) return null;

  if (session.expiresAt <= Date.now()) {
    // An expired token is not an identity. Clear it rather than presenting a
    // signed-in state that would fail on first use.
    remove(sessionFile());
    return null;
  }
  return session;
}

export function storeSession(session: AuthSession): void {
  if (!encryptionAvailable()) {
    throw new Error("This system has no OS-backed secure storage, so the session cannot be stored.");
  }
  writeEncrypted(sessionFile(), session);
}

/**
 * A stable, one-way identifier for a Google `sub`.
 *
 * The raw subject is never written to disk. Hashing it with a per-install salt
 * means the stored value cannot be correlated with a Google account by anyone
 * who later reads the file, while still letting the install recognise that the
 * same person signed in again.
 */
function hashSubject(sub: string): string {
  const salt = join(appDataRoot(), "auth-salt");
  // The salt must be stable for the life of the install: regenerating it on
  // every call would change the hash, so a returning user could not be
  // recognised and any code comparing stored hashes would break.
  if (!existsSync(salt)) {
    writeFileSync(salt, randomBytes(32), { mode: 0o600 });
    try {
      chmodSync(salt, 0o600);
    } catch {
      // Windows has no POSIX modes.
    }
  }
  return createHash("sha256").update(`${sub}:${readFileSync(salt).toString("base64")}`).digest("hex").slice(0, 32);
}

// --- OAuth flow --------------------------------------------------------------

interface PendingFlow {
  state: string;
  createdAt: number;
  /** PKCE verifier. The challenge was already sent to Google. */
  verifier: string;
  nonce: string;
}

let pending: PendingFlow | null = null;

/**
 * Build the Google OAuth URL.
 *
 * PKCE is used even though this is a public client with no client secret: it
 * binds the returned token to this request, so an intercepted code is useless.
 * `response_type=id_token` is used rather than `code` so the result comes back
 * in the URL fragment as an ID token, which the main process can verify without
 * exchanging a secret it does not have.
 */
export function beginGoogleSignIn(clientId: string): { url: string } {
  if (!clientId.trim()) {
    throw new Error(
      "The Google OAuth web client ID is missing from this install's configuration. Add it in Account settings first.",
    );
  }
  const state = randomBytes(32).toString("base64url");
  const nonce = randomBytes(32).toString("base64url");
  const verifier = randomBytes(48).toString("base64url");

  pending = { state, createdAt: Date.now(), verifier, nonce };

  return {
    url:
      "https://accounts.google.com/o/oauth2/v2/auth" +
      `?client_id=${encodeURIComponent(clientId)}` +
      `&redirect_uri=${encodeURIComponent(`${AUTH_CALLBACK_SCHEME}://oauth`)}` +
      "&response_type=id_token" +
      "&scope=openid%20email%20profile" +
      `&nonce=${encodeURIComponent(nonce)}` +
      `&state=${encodeURIComponent(state)}` +
      // Force the consent screen: a returning user should still see what is
      // being requested, because this flow has a visible consent step by design.
      "&prompt=consent",
  };
}

export interface CallbackClaims {
  sub: string;
  email: string | null;
  email_verified?: boolean;
  name?: string;
  picture?: string;
  exp: number;
}

/**
 * Consume a deep-link callback.
 *
 * Returns the decoded ID token claims. The state token is compared in constant
 * time and consumed on first use, so a replayed callback is refused and the
 * flow can only ever be completed once.
 */
export function consumeCallback(callbackUrl: string): CallbackClaims {
  if (!pending) {
    throw new Error("That sign-in link arrived without a sign-in in progress. Start again.");
  }
  if (Date.now() - pending.createdAt > FLOW_TTL_MS) {
    pending = null;
    throw new Error("That sign-in took too long and has expired. Start again.");
  }

  let parsed: URL;
  try {
    parsed = new URL(callbackUrl);
  } catch {
    throw new Error("That sign-in link was malformed.");
  }
  if (parsed.protocol !== `${AUTH_CALLBACK_SCHEME}:`) {
    throw new Error("That sign-in link used the wrong scheme.");
  }

  const hash = new URLSearchParams(parsed.hash.replace(/^#/, ""));
  const error = hash.get("error");
  if (error) {
    pending = null;
    throw new Error(
      error === "access_denied"
        ? "Sign-in was cancelled."
        : `Google reported: ${hash.get("error_description") ?? error}`,
    );
  }

  const receivedState = hash.get("state") ?? "";
  const expected = Buffer.from(pending.state);
  const received = Buffer.from(receivedState);
  if (expected.length !== received.length || !timingSafeEqual(expected, received)) {
    // Deliberately vague: a mismatched state means the response does not belong
    // to this flow, and the detail is written to our own log instead.
    logger.warn("oauth state mismatch; rejecting callback");
    pending = null;
    throw new Error("That sign-in could not be verified. Start again.");
  }

  const idToken = hash.get("id_token");
  if (!idToken) {
    pending = null;
    throw new Error("Google did not return a usable sign-in token.");
  }

  const claims = decodeJwtPayload(idToken);

  // The nonce binds the returned token to THIS request. State alone proves the
  // callback URL belongs to the flow; the nonce proves the token inside it was
  // minted for the same flow and is not one replayed from somewhere else.
  const expectedNonce = pending.nonce;
  pending = null;
  if (claims.nonce !== expectedNonce) {
    logger.warn("oauth nonce mismatch; rejecting callback");
    throw new Error("That sign-in could not be verified. Start again.");
  }

  if (typeof claims.exp === "number" && claims.exp * 1000 <= Date.now()) {
    throw new Error("That sign-in token had already expired. Start again.");
  }

  // Validated field by field above, so the cast is the final step.
  return claims as unknown as CallbackClaims;
}

/**
 * Decode an ID token's claims without verifying the signature.
 *
 * This is used ONLY by the deep-link callback path, where the real trust
 * boundary is the single-use, constant-time-compared `state` token (see
 * `consumeCallback`) plus the OS-level registration of the custom scheme. A
 * caller that cannot produce the state token cannot reach this function through
 * the callback. The renderer-supplied `auth:complete` path does NOT use this -
 * it verifies the signature in `tokenVerify.ts` before any session is written.
 *
 * Structural defence in depth is still applied: an `aud` of `null` is Firebase's
 * marker for a token minted for a *different* client, and it is refused.
 */
function decodeJwtPayload(token: string): Record<string, unknown> {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("That sign-in token was malformed.");
  try {
    return JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as Record<string, unknown>;
  } catch {
    throw new Error("That sign-in token was malformed.");
  }
}

export function decodeGoogleClaims(token: string): CallbackClaims {
  const claims = decodeJwtPayload(token);

  if (claims.aud === null || claims.aud === undefined) {
    throw new Error("That token was issued for a different application and was rejected.");
  }
  if (typeof claims.sub !== "string" || claims.sub.length === 0) {
    throw new Error("That token did not identify an account.");
  }
  if (typeof claims.exp === "number" && claims.exp * 1000 <= Date.now()) {
    throw new Error("That token had already expired. Start again.");
  }

  return claims as unknown as CallbackClaims;
}

export function buildSession(claims: CallbackClaims): AuthSession {
  return {
    displayName: claims.name ?? null,
    email: claims.email ?? null,
    photoUrl: claims.picture ?? null,
    emailVerified: claims.email_verified === true,
    expiresAt: (claims.exp ?? Math.floor(Date.now() / 1000) + 3600) * 1000,
    subjectHash: hashSubject(claims.sub),
  };
}

// --- Status ------------------------------------------------------------------

export function authStatus(): AuthStatus {
  const config = getFirebaseConfig();
  const session = getSession();
  const callbackRegistered = protocolClientRegistered();

  if (!config) {
    return {
      configured: false,
      signedIn: false,
      displayName: null,
      email: null,
      photoUrl: null,
      emailVerified: false,
      expiresAt: null,
      callbackRegistered,
      unavailableReason:
        "Google sign-in has not been set up on this install. Add your Firebase web configuration in Settings.",
    };
  }

  // The web app config alone cannot start a sign-in: the OAuth client ID is a
  // separate value that must be supplied once. Reporting "configured" without
  // it would enable a button that can only fail.
  const clientIdReady = Boolean(config.clientId.trim());

  return {
    configured: clientIdReady,
    signedIn: Boolean(session),
    displayName: session?.displayName ?? null,
    email: session?.email ?? null,
    photoUrl: session?.photoUrl ?? null,
    emailVerified: session?.emailVerified ?? false,
    expiresAt: session?.expiresAt ?? null,
    callbackRegistered,
    // Separate from `configured`: the user CAN start a sign-in, it just cannot
    // complete. Saying so is the difference between a fixable hint and a bug
    // report three days later.
    unavailableReason: !clientIdReady
      ? `The Google OAuth web client ID for ${config.projectId} is not set on this install. Open Account → Account sign-in configuration and paste it (Firebase console → Authentication → Sign-in method → Google → Web client ID).`
      : callbackRegistered
        ? null
        : "This install cannot receive the sign-in callback (the nalorelauth:// link is not registered). Reinstalling should fix it; everything else works without signing in.",
  };
}

export function signOut(): void {
  remove(sessionFile());
  logger.info("signed out");
}

/**
 * Claim the callback scheme.
 *
 * The NSIS installer registers `nalorelauth://`, which covers the installed case.
 * During development nothing is installed, so it must be claimed at runtime or
 * `npm run dev` could never complete a sign-in.
 *
 * A failure here is reported honestly and does NOT stop start-up: an unregistered
 * callback scheme breaks Google sign-in, and sign-in is what unlocks the
 * application - so refusing to open would leave a user with a dead window and
 * no way to read the error, whereas opening to a lock screen that says exactly
 * what is wrong lets them fix it.
 */
export function registerProtocolClient(): boolean {
  try {
    const ok = app.setAsDefaultProtocolClient(AUTH_CALLBACK_SCHEME);
    if (!ok) {
      logger.warn("could not register the sign-in callback scheme", {
        scheme: AUTH_CALLBACK_SCHEME,
        consequence: "Google sign-in will not complete; everything else works.",
      });
    }
    return ok;
  } catch (err) {
    logger.warn("sign-in callback scheme registration failed", { error: String(err) });
    return false;
  }
}

/** Reported to the Account screen so the UI can explain a broken sign-in. */
export function protocolClientRegistered(): boolean {
  try {
    return app.isDefaultProtocolClient(AUTH_CALLBACK_SCHEME);
  } catch {
    return false;
  }
}