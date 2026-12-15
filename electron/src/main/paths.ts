/**
 * Filesystem locations.
 *
 * Every writable path is derived from Electron's per-user application-data
 * directory, never from the installation directory. Installs are read-only on
 * macOS and frequently read-only on Windows, and putting user data next to the
 * binary would mean an uninstall destroys their history.
 */

import { app } from "electron";
import { mkdirSync } from "node:fs";
import { join } from "node:path";

/** Overridable root so tests can point the whole app at a temp directory. */
let rootOverride: string | null = null;

/** Test seam: redirect all application data without touching a real profile. */
export function setAppDataRoot(path: string | null): void {
  rootOverride = path;
}

export function appDataRoot(): string {
  if (rootOverride) return rootOverride;
  return app.getPath("userData");
}

export function databasePath(): string {
  return join(appDataRoot(), "nalorel.sqlite");
}

/**
 * Credentials, encrypted with the OS keychain via `safeStorage`.
 * Kept out of SQLite so a stolen database file yields no usable API keys.
 */
export function credentialsPath(): string {
  return join(appDataRoot(), "credentials.bin");
}

/**
 * Authenticator (TOTP) secrets, encrypted the same way but in their own file.
 *
 * Separate because the blast radius is different: a provider key leaks access
 * to a search API, while an authentication key leaks access to the accounts
 * that matter most. One file that can be copied wholesale should not hold both.
 */
export function authenticatorPath(): string {
  return join(appDataRoot(), "authenticator.bin");
}

/** Structured operational logs, redacted before they are written. */
export function logPath(): string {
  return join(appDataRoot(), "logs", "app.log");
}

/** Temporary uploads and fetched pages. Swept on start and on demand. */
export function tempDir(): string {
  return join(appDataRoot(), "tmp");
}

/** User-selected exports. The OS save dialog decides the real location. */
export function exportDir(): string {
  return join(appDataRoot(), "exports");
}

/**
 * Encrypted vault entries, stored with the OS credential store via `safeStorage`.
 * Kept out of SQLite because vault data is user secrets, not operational data.
 */
export function vaultPath(): string {
  return join(appDataRoot(), "vault.bin");
}

/**
 * Licence / entitlement state. Encrypted with the OS credential store.
 * Holds any redeemed coupon code and activation metadata.
 */
export function licensePath(): string {
  return join(appDataRoot(), "license.bin");
}

/**
 * Sign-in log webhook configuration, encrypted with the OS credential store.
 * The Apps Script URL is a bearer capability, so it is never kept in SQLite or
 * in the renderer bundle.
 */
export function signInLogPath(): string {
  return join(appDataRoot(), "signin-log.bin");
}

export function ensureDirs(): void {
  for (const dir of [appDataRoot(), join(appDataRoot(), "logs"), tempDir(), exportDir()]) {
    mkdirSync(dir, { recursive: true });
  }
}