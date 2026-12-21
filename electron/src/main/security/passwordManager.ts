/**
 * Local-first password manager.
 *
 * Entries are stored in one encrypted file under the app data directory. The
 * password is never returned in list results, never logged, and never sent to
 * any service. If the OS credential store is unavailable, reads and writes are
 * refused rather than falling back to plaintext.
 */

import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, unlinkSync, writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { safeStorage } from "electron";
import { auditVaultEntries, type VaultAuditSummary } from "@nalorel/shared";
import { appDataRoot } from "../paths.js";
import { logger } from "../logger.js";

export interface PasswordEntry {
  id: string;
  title: string;
  site: string;
  username: string;
  password: string;
  notes: string;
  createdAt: string;
  updatedAt: string;
}

export interface PasswordSummary {
  id: string;
  title: string;
  site: string;
  username: string;
  createdAt: string;
  updatedAt: string;
}

type StoredEntry = PasswordEntry;

function storePath(): string {
  return join(appDataRoot(), "password-manager.bin");
}

function encryptionAvailable(): boolean {
  try { return safeStorage.isEncryptionAvailable(); } catch { return false; }
}

interface StoreRead {
  entries: StoredEntry[];
  /**
   * False when a file exists but could not be decrypted or parsed. Callers that
   * write must refuse in that case: "could not read" is not "empty", and treating
   * it as empty would overwrite every saved password on the next add.
   */
  readable: boolean;
}

function readStore(): StoreRead {
  const file = storePath();
  if (!existsSync(file)) return { entries: [], readable: true };
  if (!encryptionAvailable()) return { entries: [], readable: false };
  try {
    const parsed = JSON.parse(safeStorage.decryptString(readFileSync(file))) as unknown;
    if (!Array.isArray(parsed)) {
      logger.warn("password store has an unexpected shape");
      return { entries: [], readable: false };
    }
    return { entries: parsed as StoredEntry[], readable: true };
  } catch {
    logger.warn("password store could not be decrypted");
    return { entries: [], readable: false };
  }
}

function readAll(): StoredEntry[] {
  return readStore().entries;
}

function writeAll(entries: StoredEntry[]): void {
  const file = storePath();
  writeFileSync(file, safeStorage.encryptString(JSON.stringify(entries)), { mode: 0o600 });
  try { chmodSync(file, 0o600); } catch { /* Windows has no POSIX modes */ }
}

function clean(value: unknown, max: number): string {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

export function listPasswords(): { available: boolean; entries: PasswordSummary[]; note: string } {
  const available = encryptionAvailable();
  const store = readStore();
  const entries = store.entries.map(({ id, title, site, username, createdAt, updatedAt }) => ({
    id, title, site, username, createdAt, updatedAt,
  }));
  return {
    available,
    entries,
    note: !available
      ? "This device has no secure storage, so the password manager is unavailable. Nothing will be stored in plaintext."
      : !store.readable
        ? "The saved passwords could not be read on this device. Nothing was changed or deleted; reopening the app usually fixes it."
        : "Passwords stay on this device, protected by your device's secure storage.",
  };
}

export function getPassword(id: string): { ok: boolean; message: string; entry?: PasswordEntry } {
  if (!encryptionAvailable()) return { ok: false, message: "Secure storage is unavailable." };
  const entry = readAll().find((e) => e.id === id);
  return entry ? { ok: true, message: "Retrieved.", entry } : { ok: false, message: "That entry does not exist." };
}

export function addPassword(input: {
  title: string; site: string; username: string; password: string; notes: string;
}): { ok: boolean; message: string; id?: string } {
  if (!encryptionAvailable()) return { ok: false, message: "Secure storage is unavailable; nothing was saved." };
  const store = readStore();
  if (!store.readable) {
    return {
      ok: false,
      message:
        "The saved passwords could not be read on this device, so nothing was written. " +
        "The existing file is left untouched - a store that cannot be read is never overwritten.",
    };
  }
  const title = clean(input.title, 120);
  const password = typeof input.password === "string" ? input.password.slice(0, 1000) : "";
  if (!title || !password) return { ok: false, message: "A title and password are required." };
  const now = new Date().toISOString();
  const entry: PasswordEntry = {
    id: randomUUID(),
    title,
    site: clean(input.site, 300),
    username: clean(input.username, 300),
    password,
    notes: clean(input.notes, 2000),
    createdAt: now,
    updatedAt: now,
  };
  writeAll([entry, ...store.entries]);
  logger.info("password entry added");
  return { ok: true, message: "Saved locally.", id: entry.id };
}

export function updatePassword(id: string, input: {
  title: string; site: string; username: string; password: string; notes: string;
}): { ok: boolean; message: string } {
  if (!encryptionAvailable()) return { ok: false, message: "Secure storage is unavailable." };
  const entries = readAll();
  const existing = entries.find((e) => e.id === id);
  if (!existing) return { ok: false, message: "That entry does not exist." };
  const title = clean(input.title, 120);
  const password = typeof input.password === "string" ? input.password.slice(0, 1000) : "";
  if (!title || !password) return { ok: false, message: "A title and password are required." };
  Object.assign(existing, {
    title,
    site: clean(input.site, 300),
    username: clean(input.username, 300),
    password,
    notes: clean(input.notes, 2000),
    updatedAt: new Date().toISOString(),
  });
  writeAll(entries);
  logger.info("password entry updated");
  return { ok: true, message: "Updated." };
}

export function deletePassword(id: string): { ok: boolean; message: string } {
  if (!encryptionAvailable()) return { ok: false, message: "Secure storage is unavailable." };
  const entries = readAll();
  if (!entries.some((e) => e.id === id)) return { ok: false, message: "That entry does not exist." };
  writeAll(entries.filter((e) => e.id !== id));
  logger.info("password entry deleted");
  return { ok: true, message: "Deleted from this device." };
}

export function clearPasswords(): { ok: boolean; message: string } {
  const file = storePath();
  if (existsSync(file)) unlinkSync(file);
  logger.info("password store cleared");
  return { ok: true, message: "All saved passwords were removed from this device." };
}

/**
 * Reviews the saved entries in this process. The passwords are decrypted and
 * scored here and never leave it: the renderer receives titles, scores and
 * reuse relationships only.
 */
export function auditPasswords(): VaultAuditSummary & { available: boolean } {
  const available = encryptionAvailable();
  if (!available) {
    return {
      available,
      checked: 0,
      weak: [],
      reused: [],
      note: "This device has no secure storage, so there is nothing to review.",
    };
  }
  logger.info("password vault reviewed");
  return { available, ...auditVaultEntries(readAll()) };
}
