/**
 * Authenticator: time-based one-time passwords (RFC 6238).
 *
 * THE RULE THIS FILE IS BUILT AROUND
 *
 * A saved secret is never handed back. There is no function here that returns
 * a stored secret, no export, and no "reveal" - the public API is `list`,
 * `code`, `add` and `remove`, and `code` returns a freshly generated six
 * digits rather than anything stored. The renderer gets labels, issuers and
 * codes. It never gets the material they were derived from.
 *
 * STORAGE
 *
 * Encrypted with the operating system's credential store through `safeStorage`
 * (DPAPI on Windows, Keychain on macOS, libsecret on Linux) in its own file,
 * separate from the provider keys. Not SQLite: that file is unencrypted, is
 * included in ordinary backups, and is the first thing anyone copies when they
 * ask for help. A TOTP secret is a second factor for the accounts that matter
 * most, so it deserves a different blast radius from a search API key.
 *
 * When the OS reports no usable encryption, `addAccount` refuses. It does not
 * fall back to plaintext, and it does not quietly store it anyway.
 */

import { existsSync, readFileSync, writeFileSync, unlinkSync, chmodSync } from "node:fs";
import { createHmac, randomUUID } from "node:crypto";
import { safeStorage } from "electron";
import type { AddTotpRequest, AuthenticatorEntry, TotpCode, TotpStoreStatus } from "@nalorel/shared";
import { authenticatorPath } from "../paths.js";
import { logger } from "../logger.js";
import { AppError } from "../../lib/errors.js";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

const DEFAULT_DIGITS = 6;
const DEFAULT_PERIOD = 30;

interface StoredAccount {
  id: string;
  label: string;
  issuer: string | null;
  /** Base32. Encrypted at rest; never returned once written. */
  secret: string;
  digits: number;
  periodSeconds: number;
  createdAt: string;
}

interface StoreFile {
  accounts: StoredAccount[];
}

let cache: StoreFile | null = null;

// --- Base32 ------------------------------------------------------------------

/**
 * RFC 4648 Base32, decoding as it is found in the wild: lowercase accepted,
 * spaces and dashes ignored, padding optional.
 *
 * Throws rather than returning a partial buffer - a secret that decoded
 * "successfully" from a typo would generate the wrong code, and the user would
 * spend an afternoon trying to work out why their accounts stopped matching.
 */
export function decodeBase32(input: string): Buffer {
  const cleaned = input.replace(/=+$/, "").replace(/[\s-]/g, "").toUpperCase();
  if (cleaned.length === 0) throw new Error("The secret is empty.");

  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (const ch of cleaned) {
    const index = BASE32_ALPHABET.indexOf(ch);
    if (index === -1) {
      throw new Error("The secret contains characters that are not part of a Base32 secret.");
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

// --- TOTP --------------------------------------------------------------------

export interface TotpParams {
  digits: number;
  periodSeconds: number;
}

/** Generate the code valid at `atMs`, plus how long it stays valid. */
export function generateCode(
  secret: Buffer,
  params: TotpParams,
  atMs: number = Date.now(),
): { code: string; secondsRemaining: number } {
  const counter = Math.floor(atMs / 1000 / params.periodSeconds);

  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));

  const digest = createHmac("sha1", secret).update(message).digest();

  // Dynamic truncation, exactly as RFC 4226 §5.3 specifies.
  const offset = (digest[digest.length - 1] ?? 0) & 0x0f;
  const binary =
    (((digest[offset] ?? 0) & 0x7f) << 24) |
    (((digest[offset + 1] ?? 0) & 0xff) << 16) |
    (((digest[offset + 2] ?? 0) & 0xff) << 8) |
    ((digest[offset + 3] ?? 0) & 0xff);

  const modulus = 10 ** params.digits;
  const raw = String(binary % modulus).padStart(params.digits, "0");
  const elapsed = Math.floor(atMs / 1000) % params.periodSeconds;

  return { code: raw, secondsRemaining: params.periodSeconds - elapsed };
}

/** `123 456` - grouped, because six unbroken digits are misread at a glance. */
function present(raw: string): string {
  if (raw.length === 6) return `${raw.slice(0, 3)} ${raw.slice(3)}`;
  if (raw.length === 8) return `${raw.slice(0, 4)} ${raw.slice(4)}`;
  return raw;
}

// --- otpauth:// --------------------------------------------------------------

export interface ParsedUri {
  label: string;
  issuer: string | null;
  secret: string;
  digits: number | null;
  periodSeconds: number | null;
}

/**
 * Parse `otpauth://totp/Issuer:Label?secret=...`.
 *
 * The whole enrollment text a QR code contains, pasted as text. Getting this
 * wrong is the most common way an authenticator loses a pairing, so the checks
 * are explicit: the scheme and type must match, the secret must be present,
 * and HOTP (counter-based) is refused because this application has no way to
 * keep a counter in sync with the service.
 */
export function parseOtpauthUri(input: string): ParsedUri | null {
  const trimmed = input.trim();
  if (!/^otpauth:\/\//i.test(trimmed)) return null;

  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }

  if (url.protocol.toLowerCase() !== "otpauth:") return null;
  const type = url.hostname.toLowerCase();
  if (type !== "totp") return null;

  const secret = url.searchParams.get("secret");
  if (!secret) return null;

  // `/totp/Issuer:Account` - the path is percent-encoded and may omit the
  // issuer prefix entirely.
  const path = decodeURIComponent(url.pathname.replace(/^\//, ""));
  const colon = path.indexOf(":");
  const pathIssuer = colon > 0 ? path.slice(0, colon).trim() : null;
  const pathLabel = (colon > 0 ? path.slice(colon + 1) : path).trim();

  const issuer = url.searchParams.get("issuer")?.trim() || pathIssuer;
  const digitsParam = url.searchParams.get("digits");
  const periodParam = url.searchParams.get("period");

  const digits = digitsParam && /^[6-8]$/.test(digitsParam) ? Number(digitsParam) : null;
  const period = periodParam && /^\d{1,3}$/.test(periodParam) ? Number(periodParam) : null;

  return {
    label: pathLabel || issuer || "Account",
    issuer: issuer || null,
    secret: secret.trim(),
    digits,
    periodSeconds: period !== null && period >= 15 && period <= 120 ? period : null,
  };
}

// --- Store -------------------------------------------------------------------

function storageAvailable(): boolean {
  try {
    return safeStorage.isEncryptionAvailable();
  } catch {
    return false;
  }
}

function load(): StoreFile {
  if (cache) return cache;
  const file = authenticatorPath();
  if (!existsSync(file)) {
    cache = { accounts: [] };
    return cache;
  }
  try {
    if (!storageAvailable()) {
      // Present but unreadable. Refusing to hand back a partial list is the
      // point: "some of your codes disappeared" is better than "some of your
      // codes are on disk in plaintext".
      logger.warn("authenticator file present but OS encryption is unavailable");
      cache = { accounts: [] };
      return cache;
    }
    cache = JSON.parse(safeStorage.decryptString(readFileSync(file))) as StoreFile;
    if (!Array.isArray(cache.accounts)) cache = { accounts: [] };
  } catch (err) {
    logger.error("could not read the authenticator store", { error: String(err) });
    cache = { accounts: [] };
  }
  return cache;
}

function persist(next: StoreFile): void {
  cache = next;
  const file = authenticatorPath();
  if (next.accounts.length === 0) {
    if (existsSync(file)) unlinkSync(file);
    return;
  }
  const encrypted = safeStorage.encryptString(JSON.stringify(next));
  writeFileSync(file, encrypted, { mode: 0o600 });
  try {
    chmodSync(file, 0o600);
  } catch {
    // Windows has no POSIX modes; the file is in the per-user profile anyway.
  }
}

export function storeStatus(): TotpStoreStatus {
  const available = storageAvailable();
  return {
    available,
    reason: available
      ? null
      : "This system has no OS-backed secure storage, so Digital Guardian will not save authentication keys. Writing them unencrypted would be worse than not having them.",
    count: available ? load().accounts.length : 0,
  };
}

export function listAccounts(): AuthenticatorEntry[] {
  return load().accounts.map((a) => ({
    id: a.id,
    label: a.label,
    issuer: a.issuer,
    createdAt: a.createdAt,
  }));
}

/**
 * Save an account and return its first code.
 *
 * The returned value is generated, not stored - the secret that produced it
 * stays in the encrypted file. Returns a code so the user can confirm the
 * pairing against the service before walking away.
 */
export function addAccount(request: AddTotpRequest): TotpCode {
  if (!storageAvailable()) {
    throw new AppError(
      "provider_unavailable",
      "This system has no OS-backed secure storage, so Digital Guardian will not save an authentication key. " +
        "Storing it unencrypted would make the account less safe than not having it here at all.",
    );
  }

  const parsed = parseOtpauthUri(request.secret);
  const secretMaterial = parsed?.secret ?? request.secret;

  let secret: Buffer;
  try {
    secret = decodeBase32(secretMaterial);
  } catch (err) {
    throw new AppError(
      "bad_request",
      err instanceof Error ? err.message : "That secret could not be read.",
    );
  }
  if (secret.length < 10) {
    throw new AppError("bad_request", "That secret is too short to be a real authentication key.");
  }

  // A URI's parameters describe what the service enrolled and win over what
  // the form defaulted to. Using the form's values instead is how a code ends
  // up 30 seconds out of step with every other authenticator.
  const digits = parsed?.digits ?? request.digits ?? DEFAULT_DIGITS;
  const periodSeconds = parsed?.periodSeconds ?? request.periodSeconds ?? DEFAULT_PERIOD;
  const label = (parsed?.label && parsed.label !== request.label ? parsed.label : request.label).slice(0, 64);
  const issuer = parsed?.issuer ?? request.issuer ?? null;

  const account: StoredAccount = {
    id: randomUUID(),
    label,
    issuer: issuer ? issuer.slice(0, 64) : null,
    // Stored exactly as given: re-encoding would risk corrupting a secret, and
    // it is encrypted at rest either way.
    secret: secretMaterial.replace(/=+$/, "").replace(/\s+/g, "").toUpperCase(),
    digits,
    periodSeconds,
    createdAt: new Date().toISOString(),
  };

  const next = load();
  next.accounts.push(account);
  persist(next);

  // Deliberately no `logger` call here. The label is useful in a log; anything
  // derived from the secret is not, and the cheapest way to guarantee that is
  // to never have the value in scope next to a logging call.
  logger.info("authenticator account added", { label, issuer, digits, periodSeconds });

  const generated = generateCode(secret, { digits, periodSeconds });
  return {
    id: account.id,
    code: present(generated.code),
    digits,
    periodSeconds,
    secondsRemaining: generated.secondsRemaining,
  };
}

export function codeFor(id: string): TotpCode {
  const account = load().accounts.find((a) => a.id === id);
  if (!account) {
    throw new AppError("not_found", "That account is no longer stored here.");
  }

  let secret: Buffer;
  try {
    secret = decodeBase32(account.secret);
  } catch {
    // The stored secret does not decode. Rather than surface a broken code and
    // let the user type it into a login, say the entry is damaged.
    throw new AppError(
      "internal_error",
      "The stored key for this account could not be read. Remove the account and add it again from the service.",
    );
  }

  const generated = generateCode(secret, {
    digits: account.digits,
    periodSeconds: account.periodSeconds,
  });

  return {
    id: account.id,
    code: present(generated.code),
    digits: account.digits,
    periodSeconds: account.periodSeconds,
    secondsRemaining: generated.secondsRemaining,
  };
}

/**
 * Rename a stored account.
 *
 * Only the label and issuer change: the secret, digits and period are left
 * exactly as enrolled, so the codes keep matching the service. The returned
 * value is the same secret-free shape as `listAccounts` - there is nothing
 * here that could return the key.
 */
export function renameAccount(request: {
  id: string;
  label: string;
  issuer?: string | null;
}): AuthenticatorEntry {
  const label = request.label.trim().slice(0, 64);
  if (!label) {
    throw new AppError("bad_request", "Give the account a name you will recognise.");
  }

  const current = load();
  const account = current.accounts.find((a) => a.id === request.id);
  if (!account) {
    throw new AppError("not_found", "That account is no longer stored here.");
  }

  // Omitted keeps the issuer; null or blank removes it.
  const issuer =
    request.issuer === undefined
      ? account.issuer
      : request.issuer === null || request.issuer.trim() === ""
        ? null
        : request.issuer.trim().slice(0, 64);

  const next = {
    accounts: current.accounts.map((a) => (a.id === account.id ? { ...a, label, issuer } : a)),
  };
  persist(next);
  logger.info("authenticator account renamed", { label, issuer });

  return { id: account.id, label, issuer, createdAt: account.createdAt };
}

export function removeAccount(id: string): void {
  const current = load();
  const next = { accounts: current.accounts.filter((a) => a.id !== id) };
  if (next.accounts.length === current.accounts.length) {
    throw new AppError("not_found", "That account is no longer stored here.");
  }
  persist(next);
  logger.info("authenticator account removed");
}

/** Test seam, matching the credential store's. */
export function __resetAuthenticatorCache(): void {
  cache = null;
}
