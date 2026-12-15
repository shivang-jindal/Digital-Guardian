/**
 * Provider credential storage.
 *
 * API keys are encrypted with the operating system's credential store through
 * Electron's `safeStorage` (DPAPI on Windows, Keychain on macOS, libsecret on
 * Linux) and written to a single opaque binary file.
 *
 * They are deliberately NOT in SQLite. That file is unencrypted, is included in
 * ordinary backups, and is the first thing a user copies when asking for help -
 * an encrypted blob that the OS unwraps only for this signed application is a
 * materially different situation from a plaintext column.
 *
 * Encrypting a key inside an installer is explicitly NOT accepted as a
 * substitute: an installer is public the moment it ships.
 */

import { existsSync, readFileSync, writeFileSync, unlinkSync, chmodSync } from "node:fs";
import { safeStorage } from "electron";
import { credentialsPath } from "../paths.js";
import { logger } from "../logger.js";

export type ProviderName = "ai" | "search" | "threatIntel" | "mediaForensics" | "exposure" | "virusTotal";

export interface StoredCredential {
  apiKey: string;
  baseUrl?: string;
  model?: string;
}

type CredentialFile = Partial<Record<ProviderName, string>>;

let cache: CredentialFile | null = null;

export function secureStorageAvailable(): boolean {
  try {
    return safeStorage.isEncryptionAvailable();
  } catch {
    return false;
  }
}

function load(): CredentialFile {
  if (cache) return cache;
  const file = credentialsPath();
  if (!existsSync(file)) {
    cache = {};
    return cache;
  }
  try {
    if (!secureStorageAvailable()) {
      logger.warn("credential file present but OS encryption is unavailable");
      cache = {};
      return cache;
    }
    const blob = readFileSync(file);
    cache = JSON.parse(safeStorage.decryptString(blob)) as CredentialFile;
  } catch (err) {
    // A corrupt or undecryptable file must not prevent the app from starting.
    logger.error("could not read credential store", { error: String(err) });
    cache = {};
  }
  return cache;
}

function persist(next: CredentialFile): void {
  cache = next;
  const file = credentialsPath();
  if (Object.keys(next).length === 0) {
    if (existsSync(file)) unlinkSync(file);
    return;
  }
  const encrypted = safeStorage.encryptString(JSON.stringify(next));
  writeFileSync(file, encrypted, { mode: 0o600 });
  try {
    chmodSync(file, 0o600);
  } catch {
    // Windows does not implement POSIX modes; no action needed there.
  }
}

export function setCredential(provider: ProviderName, value: StoredCredential): void {
  if (!secureStorageAvailable()) {
    throw new Error(
      "This system has no OS-backed secure storage available, so Digital Guardian will not store the key. " +
        "Set the provider key in the DG_AI_API_KEY / DG_SEARCH_API_KEY / DG_THREAT_INTEL_API_KEY environment variables instead.",
    );
  }
  const next = { ...load(), [provider]: value.apiKey };
  // baseUrl and model are not secret, so they live in settings; only the key here.
  persist(next);
  logger.info("credential stored", { provider, secure: true });
}

export function getCredential(provider: ProviderName): StoredCredential | null {
  const apiKey = load()[provider];
  if (!apiKey) return null;
  return { apiKey };
}

export function hasCredential(provider: ProviderName): boolean {
  return Boolean(load()[provider]);
}

export function clearCredential(provider: ProviderName): void {
  const next = { ...load() };
  delete next[provider];
  persist(next);
  logger.info("credential cleared", { provider });
}

/** Test seam. */
export function __resetCache(): void {
  cache = null;
}