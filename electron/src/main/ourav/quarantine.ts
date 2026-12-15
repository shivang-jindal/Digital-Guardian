/**
 * Digital Guardian's own quarantine.
 *
 * Detected files are moved here with a `.dgq` suffix so nothing will execute
 * them if the folder is opened. Each item is recorded in a manifest so it can
 * be restored to its exact original path. Files stay on disk under our app data
 * (E drive) - quarantine is never deletion, and restoration is always possible.
 *
 * Path safety: names are validated to contain no separators or traversal, and
 * every resolved path is checked to remain inside the quarantine directory.
 */

import { createHash, randomUUID } from "node:crypto";
import { copyFile, mkdir, readFile, readdir, rename, unlink, writeFile } from "node:fs/promises";
import { basename, join, resolve, sep } from "node:path";
import { appDataRoot } from "../paths.js";
import { logger } from "../logger.js";

export interface QuarantineEntry {
  /** Safe, generated name of the quarantined file on disk. */
  id: string;
  originalName: string;
  originalPath: string;
  size: number;
  sha256: string;
  quarantinedAt: string;
  /** Which rule/signature detected it. */
  reason: string;
}

function quarantineDir(): string {
  return join(appDataRoot(), "our-av", "quarantine");
}

function manifestPath(): string {
  return join(quarantineDir(), "manifest.json");
}

function safeName(id: string): boolean {
  return (
    typeof id === "string" &&
    id.length > 0 &&
    id.length <= 160 &&
    !id.includes("/") &&
    !id.includes("\\") &&
    !id.includes("..") &&
    basename(id) === id
  );
}

async function readManifest(): Promise<QuarantineEntry[]> {
  try {
    const raw = await readFile(manifestPath(), "utf8");
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed as QuarantineEntry[]) : [];
  } catch {
    return [];
  }
}

async function writeManifest(entries: QuarantineEntry[]): Promise<void> {
  await mkdir(quarantineDir(), { recursive: true });
  await writeFile(manifestPath(), JSON.stringify(entries, null, 2), { mode: 0o600 });
}

/**
 * Move when the filesystem supports it; otherwise copy completely and remove
 * the source only after the destination exists. Some Windows sandboxed and
 * monitored folders refuse rename even within one volume.
 */
async function moveSafely(source: string, destination: string): Promise<void> {
  try {
    await rename(source, destination);
    return;
  } catch (renameError) {
    try {
      await copyFile(source, destination);
      await unlink(source);
    } catch {
      throw renameError;
    }
  }
}

/** Move a file into our quarantine and record it. */
export async function quarantineFile(
  path: string,
  reason: string,
): Promise<{ ok: boolean; message: string; id?: string }> {
  try {
    const data = await readFile(path);
    const sha256 = createHash("sha256").update(data).digest("hex");
    // Include a unique component so restoring and quarantining the same file
    // again cannot collide with a previous quarantine entry.
    const id = `${sha256.slice(0, 16)}-${randomUUID()}-${basename(path).slice(0, 60)}.dgq`;
    if (!safeName(id)) return { ok: false, message: "That file name cannot be quarantined safely." };

    const dir = quarantineDir();
    await mkdir(dir, { recursive: true });
    const destination = join(dir, id);
    // Containment check: the destination must remain inside the quarantine dir.
    if (!resolve(destination).startsWith(resolve(dir) + sep)) {
      return { ok: false, message: "Refusing a path outside quarantine." };
    }

    await moveSafely(path, destination);
    const manifest = await readManifest();
    manifest.unshift({
      id,
      originalName: basename(path),
      originalPath: path,
      size: data.length,
      sha256,
      quarantinedAt: new Date().toISOString(),
      reason,
    });
    await writeManifest(manifest);
    logger.info("our-av file quarantined", { id });
    return {
      ok: true,
      message: "Moved to Digital Guardian quarantine. The original location is now clear and it can be restored.",
      id,
    };
  } catch (err) {
    return { ok: false, message: `Could not quarantine that file: ${err instanceof Error ? err.message : String(err)}` };
  }
}

export async function listQuarantine(): Promise<QuarantineEntry[]> {
  const entries = await readManifest();
  // Reconcile with disk so stale records do not appear.
  const names = new Set(await readdir(quarantineDir()).catch(() => [] as string[]));
  return entries.filter((e) => names.has(e.id));
}

/** Restore a quarantined item to its exact original path. */
export async function restoreQuarantined(id: string): Promise<{ ok: boolean; message: string }> {
  if (!safeName(id)) return { ok: false, message: "That is not a valid quarantined item." };
  const manifest = await readManifest();
  const entry = manifest.find((e) => e.id === id);
  if (!entry) return { ok: false, message: "That quarantined item is not recorded." };
  const dir = quarantineDir();
  const source = resolve(join(dir, id));
  if (!source.startsWith(resolve(dir) + sep)) {
    return { ok: false, message: "Refusing a path outside quarantine." };
  }
  try {
    await moveSafely(source, entry.originalPath);
    await writeManifest(manifest.filter((e) => e.id !== id));
    logger.info("our-av file restored", { id });
    return { ok: true, message: "Restored to its original location." };
  } catch (err) {
    return { ok: false, message: `Could not restore that file: ${err instanceof Error ? err.message : String(err)}` };
  }
}

/** Delete a quarantined item permanently. */
export async function deleteQuarantined(id: string): Promise<{ ok: boolean; message: string }> {
  if (!safeName(id)) return { ok: false, message: "That is not a valid quarantined item." };
  const manifest = await readManifest();
  if (!manifest.some((e) => e.id === id)) {
    return { ok: false, message: "That quarantined item is not recorded." };
  }
  const dir = quarantineDir();
  const target = resolve(join(dir, id));
  if (!target.startsWith(resolve(dir) + sep)) {
    return { ok: false, message: "Refusing a path outside quarantine." };
  }
  try {
    await unlink(target);
    await writeManifest(manifest.filter((e) => e.id !== id));
    logger.info("our-av file deleted", { id });
    return { ok: true, message: "Deleted permanently." };
  } catch (err) {
    return { ok: false, message: `Could not delete that file: ${err instanceof Error ? err.message : String(err)}` };
  }
}
