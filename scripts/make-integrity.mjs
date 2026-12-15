#!/usr/bin/env node
/**
 * Generate the file-integrity manifest consumed by the System Protection page.
 *
 * The app reads `<resources>/app/integrity.json` and verifies the SHA-256 hash
 * of each listed file. A mismatch is reported to the user - it never triggers
 * self-defence, deletion, or any attempt to hide the application.
 *
 * Usage:
 *   node scripts/make-integrity.mjs [directory] [output]
 *
 * Defaults: electron/dist -> electron/integrity.json
 * The output sits at the packaged app root (app.getAppPath()) so the System
 * Protection page can find it inside the asar.
 * Run this AFTER `npm run build` and BEFORE packaging. Development runs do not
 * need a manifest; the page reports "unavailable" when none is present.
 */

import { createHash } from "node:crypto";
import { readdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const target = resolve(root, process.argv[2] ?? "electron/dist");
const output = resolve(root, process.argv[3] ?? "electron/integrity.json");

const SKIP = new Set(["integrity.json", "*.map", ".DS_Store", "Thumbs.db"]);
const files = [];

async function walk(dir) {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      await walk(full);
    } else if (entry.isFile() && !SKIP.has(entry.name) && !entry.name.endsWith(".map")) {
      files.push(full);
    }
  }
}

await walk(target);
const manifest = { generatedAt: new Date().toISOString(), algorithm: "sha256", files: {} };
for (const file of files.sort()) {
  // Paths are relative to the packaged app root (electron/), not to dist/,
  // because the System Protection check resolves them from app.getAppPath().
  const rel = relative(dirname(target), file).split(sep).join("/");
  const data = await readFile(file);
  manifest.files[rel] = createHash("sha256").update(data).digest("hex");
}
await writeFile(output, JSON.stringify(manifest, null, 2) + "\n", { mode: 0o644 });
console.log(`Wrote ${output}: ${Object.keys(manifest.files).length} files hashed.`);
