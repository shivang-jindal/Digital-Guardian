/**
 * Our own signature database.
 *
 * This is a first-party hash database owned by Digital Guardian. It is NOT
 * ClamAV's or Microsoft's. Detection here is exact SHA-256 matching against
 * entries we ship and entries the user/operator adds or imports.
 *
 * HONEST SCOPE
 * The bundled seed contains the industry-standard EICAR test sample (so the
 * engine can be verified end-to-end) plus any operator-supplied signatures.
 * A meaningful commercial-grade database needs a research team and a live
 * feed; this module provides the real engine and a clean seam for such a feed
 * (setSignatures / importSignatures), without pretending the seed is one.
 *
 * Storage lives in appDataRoot() so it follows the E-drive data location.
 */

import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { appDataRoot } from "../paths.js";
import { logger } from "../logger.js";

export type SignatureSeverity = "malicious" | "suspicious";

export interface SignatureEntry {
  sha256: string;
  name: string;
  severity: SignatureSeverity;
  description: string;
  source: string;
  addedAt: string;
}

export interface SignatureDatabase {
  /** Increments whenever the set of signatures changes. */
  version: number;
  updatedAt: string;
  signatures: SignatureEntry[];
  /** SHA-256 of the canonical signature set, for update verification. */
  digest: string;
}

/** Verify a proposed signature set before it is written. */
export function verifySignatureSet(entries: unknown[]): {
  ok: boolean;
  errors: string[];
  count: number;
  digest: string;
} {
  const errors: string[] = [];
  const seen = new Set<string>();
  const valid: SignatureEntry[] = [];
  for (const [i, raw] of entries.entries()) {
    const e = raw as Partial<SignatureEntry> | null;
    if (!e || typeof e !== "object") { errors.push(`entry ${i}: not an object`); continue; }
    if (typeof e.sha256 !== "string" || !/^[a-f0-9]{64}$/i.test(e.sha256)) {
      errors.push(`entry ${i}: sha256 must be 64 hex characters`);
      continue;
    }
    const hash = e.sha256.toLowerCase();
    if (seen.has(hash)) { errors.push(`entry ${i}: duplicate hash ${hash.slice(0, 12)}`); continue; }
    seen.add(hash);
    if (typeof e.name !== "string" || e.name.trim().length === 0 || e.name.length > 120) {
      errors.push(`entry ${i}: name is empty or too long`);
    }
    if (e.severity !== "malicious" && e.severity !== "suspicious") {
      errors.push(`entry ${i}: severity must be malicious or suspicious`);
    }
    valid.push(e as SignatureEntry);
  }
  const canonical = valid
    .map((e) => ({ sha256: e.sha256.toLowerCase(), name: e.name, severity: e.severity, description: e.description, source: e.source }))
    .sort((a, b) => a.sha256.localeCompare(b.sha256));
  const digest = createHash("sha256").update(JSON.stringify(canonical)).digest("hex");
  return { ok: errors.length === 0, errors, count: valid.length, digest };
}

/** EICAR standard antivirus test file - lets us verify the engine honestly. */
const EICAR_HASH = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

const SEED: SignatureEntry[] = [
  {
    sha256: EICAR_HASH,
    name: "EICAR-Test-File",
    severity: "malicious",
    description: "The standard EICAR antivirus test string. Harmless, but must be detected by any working engine.",
    source: "Digital Guardian seed",
    addedAt: "2026-01-01T00:00:00.000Z",
  },
];

function customPath(): string {
  return join(appDataRoot(), "our-av", "signatures.json");
}

function emptyDb(): SignatureDatabase {
  return { version: 1, updatedAt: new Date().toISOString(), signatures: [], digest: verifySignatureSet([]).digest };
}

/** Read the operator/custom signature file, or an empty database. */
function readCustom(): SignatureDatabase {
  const path = customPath();
  if (!existsSync(path)) return emptyDb();
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as Partial<SignatureDatabase>;
    const list = Array.isArray(parsed.signatures) ? parsed.signatures : [];
    const signatures = list.filter(
      (e): e is SignatureEntry =>
        typeof e === "object" &&
        e !== null &&
        typeof (e as SignatureEntry).sha256 === "string" &&
        /^[a-f0-9]{64}$/i.test((e as SignatureEntry).sha256),
    );
    return {
      version: typeof parsed.version === "number" ? parsed.version : 1,
      updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : new Date().toISOString(),
      signatures,
      digest: verifySignatureSet(signatures).digest,
    };
  } catch (err) {
    logger.warn("could not read our-av signature database", { error: String(err) });
    return emptyDb();
  }
}

function writeCustom(db: SignatureDatabase): void {
  const path = customPath();
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(db, null, 2), { mode: 0o600 });
}

/** Everything the engine matches against: bundled seed + custom entries. */
export function getSignatureDatabase(): SignatureDatabase {
  const custom = readCustom();
  // Seed entries cannot be removed by the custom file; custom entries are additive.
  const byHash = new Map<string, SignatureEntry>();
  for (const entry of SEED) byHash.set(entry.sha256.toLowerCase(), entry);
  for (const entry of custom.signatures) byHash.set(entry.sha256.toLowerCase(), entry);
  const signatures = [...byHash.values()];
  return {
    version: custom.version,
    updatedAt: custom.updatedAt,
    signatures,
    digest: verifySignatureSet(signatures).digest,
  };
}

/**
 * O(1) lookup index. Built once and invalidated on every write, so a scan of
 * thousands of files does not do a linear search through the database per file.
 */
let index: Map<string, SignatureEntry> | null = null;

function getIndex(): Map<string, SignatureEntry> {
  if (!index) {
    index = new Map();
    for (const entry of getSignatureDatabase().signatures) {
      index.set(entry.sha256.toLowerCase(), entry);
    }
  }
  return index;
}

/** Exact-match lookup. Returns the matching signature or null. */
export function matchSignature(sha256: string): SignatureEntry | null {
  return getIndex().get(sha256.toLowerCase()) ?? null;
}

/** Add or replace a signature (by hash). Bumps the database version. */
export function addSignature(entry: Omit<SignatureEntry, "addedAt"> & { addedAt?: string }): SignatureEntry {
  const db = readCustom();
  const full: SignatureEntry = {
    ...entry,
    sha256: entry.sha256.toLowerCase(),
    addedAt: entry.addedAt ?? new Date().toISOString(),
  };
  const without = db.signatures.filter((e) => e.sha256.toLowerCase() !== full.sha256);
  writeCustom({
    version: db.version + 1,
    updatedAt: new Date().toISOString(),
    signatures: [...without, full],
    digest: verifySignatureSet([...without, full]).digest,
  });
  index = null;
  logger.info("our-av signature added", { name: full.name });
  return full;
}

/** Replace the entire custom signature set - used by an update feed. */
export function setSignatures(entries: Omit<SignatureEntry, "addedAt">[]): SignatureDatabase {
  const verification = verifySignatureSet(entries);
  if (!verification.ok) {
    throw new Error(`Signature update rejected: ${verification.errors.slice(0, 3).join("; ")}`);
  }
  const db = readCustom();
  const now = new Date().toISOString();
  const normalized = entries.map((e) => ({
    ...e,
    sha256: e.sha256.toLowerCase(),
    addedAt: now,
  }));
  const next: SignatureDatabase = {
    version: db.version + 1,
    updatedAt: now,
    signatures: normalized,
    digest: verification.digest,
  };
  writeCustom(next);
  index = null;
  logger.info("our-av signature set updated", { count: normalized.length });
  return next;
}

export function signatureCount(): number {
  return getSignatureDatabase().signatures.length;
}

export function signatureVersion(): number {
  return readCustom().version;
}

export function signatureUpdatedAt(): string {
  return readCustom().updatedAt;
}
