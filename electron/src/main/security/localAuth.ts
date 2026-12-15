/**
 * Offline local unlock.
 *
 * Google sign-in cannot work without Google's servers. This path lets anyone
 * download, set up and use the whole application with no account, no network
 * and no external service. A passphrase is derived with scrypt; the verifier is
 * encrypted with the OS credential store; a local session is then written so
 * the normal auth gate applies exactly as it does after Google sign-in.
 *
 * The local credential never authenticates anything off this machine. It is an
 * unlock, not an identity, and is displayed as such in the UI.
 */

import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, unlinkSync, writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { safeStorage } from "electron";
import { appDataRoot } from "../paths.js";
import { buildSession, storeSession, signOut, type AuthSession } from "./auth.js";
import { logger } from "../logger.js";

const ITERATIONS = 32_768; // scrypt N (2^15)
const KEY_LENGTH = 32;
const SESSION_DAYS = 30;
const MAX_ATTEMPTS = 5;
const LOCK_MS = 60_000;

interface LocalCredential {
  salt: string;
  verifier: string;
  hint: string;
  createdAt: string;
  failedAttempts: number;
  lockedUntil: number | null;
}

export interface LocalAuthStatus {
  /** OS credential store must be available; we never write plaintext. */
  available: boolean;
  configured: boolean;
  hint: string | null;
  lockedUntil: number | null;
  attemptsRemaining: number;
  note: string;
}

function credentialPath(): string {
  return join(appDataRoot(), "local-credential.bin");
}

function encryptionAvailable(): boolean {
  try {
    return safeStorage.isEncryptionAvailable();
  } catch {
    return false;
  }
}

function read(): LocalCredential | null {
  const file = credentialPath();
  if (!existsSync(file) || !encryptionAvailable()) return null;
  try {
    return JSON.parse(safeStorage.decryptString(readFileSync(file))) as LocalCredential;
  } catch {
    return null;
  }
}

function write(credential: LocalCredential): void {
  const file = credentialPath();
  writeFileSync(file, safeStorage.encryptString(JSON.stringify(credential)), { mode: 0o600 });
  try { chmodSync(file, 0o600); } catch { /* Windows has no POSIX modes */ }
}

function derive(passphrase: string, saltHex: string): Buffer {
  return scryptSync(passphrase, Buffer.from(saltHex, "hex"), KEY_LENGTH, {
    N: ITERATIONS, r: 8, p: 1, maxmem: 64 * 1024 * 1024,
  });
}

/** Build the local session that the normal IPC gate accepts. */
function localSession(saltHex: string): AuthSession {
  const subjectHash = `local-${createHash("sha256").update(saltHex).digest("hex").slice(0, 32)}`;
  return buildSession({
    sub: subjectHash,
    email: null,
    email_verified: false,
    name: "Local user",
    exp: Math.floor(Date.now() / 1000) + SESSION_DAYS * 86_400,
  } as Parameters<typeof buildSession>[0]);
}

export function localAuthStatus(): LocalAuthStatus {
  const available = encryptionAvailable();
  const credential = read();
  return {
    available,
    configured: Boolean(credential),
    hint: credential?.hint ?? null,
    lockedUntil: credential?.lockedUntil ?? null,
    attemptsRemaining: credential ? Math.max(0, MAX_ATTEMPTS - credential.failedAttempts) : MAX_ATTEMPTS,
    note: available
      ? "Offline unlock: no account, no network. The passphrase unlocks this install only."
      : "This system has no OS-backed secure storage, so offline unlock cannot be used. Nothing is stored in plaintext.",
  };
}

export function setupLocalAuth(passphrase: string, hint: string): {
  ok: boolean;
  message: string;
} {
  if (!encryptionAvailable()) return { ok: false, message: "OS-backed secure storage is unavailable; refusing to store a credential." };
  if (typeof passphrase !== "string" || passphrase.length < 10 || passphrase.length > 200) {
    return { ok: false, message: "Choose a passphrase of at least 10 characters." };
  }
  if (existsSync(credentialPath())) return { ok: false, message: "An offline unlock is already set up. Clear it first." };

  const salt = randomBytes(32).toString("hex");
  const verifier = derive(passphrase, salt).toString("hex");
  write({
    salt,
    verifier,
    hint: hint.trim().slice(0, 80),
    createdAt: new Date().toISOString(),
    failedAttempts: 0,
    lockedUntil: null,
  });
  storeSession(localSession(salt));
  logger.info("offline unlock set up");
  return { ok: true, message: "Offline unlock set up. The app is now usable without Google or any network access." };
}

export function unlockLocal(passphrase: string): { ok: boolean; message: string } {
  const available = encryptionAvailable();
  const credential = read();
  if (!available || !credential) {
    return { ok: false, message: available ? "No offline unlock is set up on this install." : "OS-backed secure storage is unavailable." };
  }
  if (credential.lockedUntil && Date.now() < credential.lockedUntil) {
    const seconds = Math.ceil((credential.lockedUntil - Date.now()) / 1000);
    return { ok: false, message: `Too many failed attempts. Try again in ${seconds} seconds.` };
  }
  const attempt = derive(passphrase, credential.salt);
  const expected = Buffer.from(credential.verifier, "hex");
  if (expected.length !== attempt.length || !timingSafeEqual(expected, attempt)) {
    const failedAttempts = credential.failedAttempts + 1;
    const lockedUntil = failedAttempts >= MAX_ATTEMPTS ? Date.now() + LOCK_MS : null;
    write({ ...credential, failedAttempts: lockedUntil ? 0 : failedAttempts, lockedUntil });
    logger.warn("offline unlock rejected", { failedAttempts });
    return {
      ok: false,
      message: lockedUntil
        ? `Incorrect passphrase. Locked for ${LOCK_MS / 1000} seconds.`
        : `Incorrect passphrase. ${MAX_ATTEMPTS - failedAttempts} attempt(s) remaining.`,
    };
  }
  write({ ...credential, failedAttempts: 0, lockedUntil: null });
  storeSession(localSession(credential.salt));
  logger.info("offline unlock succeeded");
  return { ok: true, message: "Unlocked. The app is usable offline." };
}

export function clearLocalAuth(): { ok: boolean; message: string } {
  if (existsSync(credentialPath())) unlinkSync(credentialPath());
  // A local session is meaningless without its credential.
  signOut();
  logger.info("offline unlock cleared");
  return { ok: true, message: "Offline unlock and its session were removed." };
}
