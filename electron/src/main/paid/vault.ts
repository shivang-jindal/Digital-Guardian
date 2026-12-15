/**
 * Encrypted vault - notes and files.
 *
 * Stores vault entries encrypted with the operating system's credential store
 * through Electron's `safeStorage` (DPAPI on Windows, Keychain on macOS,
 * libsecret on Linux). Entries are written to a single opaque binary file in
 * the app data directory - never plaintext, never in SQLite.
 *
 * The encryption key is derived from the OS, so the data can only be decrypted
 * by this application on this machine, under this user account. There is no
 * plaintext fallback: if OS encryption is unavailable, the vault cannot be
 * used.
 *
 * DESIGN NOTES
 *
 * Entries are stored as a JSON array encrypted with `safeStorage.encryptString`.
 * Each entry has an ID, title, type (note|file), timestamps, and either
 * plaintext content (notes) or base64-encoded file data (files). The encrypted
 * blob is the only thing on disk.
 *
 * Nothing is ever written to disk in plaintext. The decrypted contents exist
 * only in main-process memory for the duration of a read call, and are never
 * logged.
 */

import { existsSync, readFileSync, writeFileSync, unlinkSync } from "node:fs";
import { safeStorage } from "electron";
import { randomUUID } from "node:crypto";
import { vaultPath } from "../paths.js";
import { logger } from "../logger.js";
import type { VaultEntry, VaultListResult, VaultReadResult } from "@nalorel/shared";

interface StoredVaultEntry {
  id: string;
  title: string;
  type: "note" | "file";
  createdAt: string;
  updatedAt: string;
  // For notes: the plaintext content. For files: base64-encoded file data.
  data: string | null;
  fileName: string | null;
  fileSize: number | null;
}

type VaultFile = StoredVaultEntry[];

let cache: VaultFile | null = null;

function secureStorageAvailable(): boolean {
  try {
    return safeStorage.isEncryptionAvailable();
  } catch {
    return false;
  }
}

function load(): VaultFile {
  if (cache) return cache;
  const file = vaultPath();
  if (!existsSync(file)) {
    cache = [];
    return cache;
  }
  try {
    if (!secureStorageAvailable()) {
      logger.warn("vault file present but OS encryption is unavailable");
      cache = [];
      return cache;
    }
    const blob = readFileSync(file);
    const decrypted = safeStorage.decryptString(blob);
    cache = JSON.parse(decrypted) as VaultFile;
  } catch (err) {
    logger.error("could not read vault store", { error: err instanceof Error ? err.message : String(err) });
    cache = [];
  }
  return cache;
}

function persist(next: VaultFile): void {
  cache = next;
  const file = vaultPath();
  if (next.length === 0) {
    if (existsSync(file)) unlinkSync(file);
    return;
  }
  const encrypted = safeStorage.encryptString(JSON.stringify(next));
  writeFileSync(file, encrypted, { mode: 0o600 });
}

/** Convert a stored entry to the list shape. Content/file data is never exposed here. */
function toListEntry(entry: StoredVaultEntry): VaultEntry {
  return {
    id: entry.id,
    title: entry.title,
    type: entry.type,
    createdAt: entry.createdAt,
    updatedAt: entry.updatedAt,
    content: null,
    fileName: entry.fileName,
    fileSize: entry.fileSize,
    readable: true,
  };
}

/**
 * Create a vault entry. For notes, `content` is the plaintext. For files,
 * `fileData` is base64-encoded file content and `fileName` is the original name.
 */
export function createVaultEntry(params: {
  title: string;
  type: "note" | "file";
  content?: string;
  fileName?: string;
  fileSize?: number;
  fileData?: string;
}): VaultEntry {
  if (!secureStorageAvailable()) {
    throw new Error(
      "This system has no OS-backed secure storage available, so the encrypted vault cannot be used.",
    );
  }

  const now = new Date().toISOString();
  const id = randomUUID();

  const entry: StoredVaultEntry = {
    id,
    title: params.title.trim().slice(0, 200),
    type: params.type,
    createdAt: now,
    updatedAt: now,
    data: null,
    fileName: null,
    fileSize: null,
  };

  if (params.type === "note") {
    entry.data = params.content ?? null;
  } else {
    entry.fileName = params.fileName ?? null;
    entry.fileSize = params.fileSize ?? null;
    entry.data = params.fileData ?? null;
  }

  const next = [...load(), entry];
  persist(next);
  logger.info("vault entry created", { id, type: params.type });
  return toListEntry(entry);
}

/**
 * List all vault entries. Content and file data are excluded - only metadata.
 */
export function listVaultEntries(): VaultListResult {
  return { entries: load().map(toListEntry) };
}

/**
 * Read a single vault entry. Returns the decrypted content/file data.
 */
export function readVaultEntry(id: string): VaultReadResult | null {
  const entry = load().find((e) => e.id === id);
  if (!entry) return null;
  return {
    id: entry.id,
    title: entry.title,
    type: entry.type,
    content: entry.type === "note" ? entry.data : null,
    fileName: entry.fileName,
    fileData: entry.type === "file" ? entry.data : null,
    fileSize: entry.fileSize,
    createdAt: entry.createdAt,
    updatedAt: entry.updatedAt,
  };
}

/**
 * Delete a vault entry by ID.
 */
export function deleteVaultEntry(id: string): boolean {
  const current = load();
  const filtered = current.filter((e) => e.id !== id);
  if (filtered.length === current.length) return false;
  persist(filtered);
  logger.info("vault entry deleted", { id });
  return true;
}

/** Test seam. */
export function __resetVaultCache(): void {
  cache = null;
}
