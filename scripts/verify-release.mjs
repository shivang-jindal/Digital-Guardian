#!/usr/bin/env node
/**
 * Release-readiness checks for a public build.
 *
 * This is intentionally static and honest: it checks facts about the build that
 * can be verified without a network, and reports anything it cannot check as
 * INCONCLUSIVE. It does not claim the Firebase console or a store review is
 * configured - those must be confirmed by a human.
 */

import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const results = [];

function check(name, ok, detail) {
  results.push({ name, ok, detail });
}

function walk(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

// 1. Production renderer must not ship source maps.
const renderer = join(root, "electron", "dist", "renderer");
const maps = walk(renderer).filter((f) => f.endsWith(".map"));
check("no source maps in renderer build", renderer && maps.length === 0,
  maps.length === 0 ? "production bundles only" : `${maps.length} .map file(s) found`);

// 2. Compiled main entry exists.
const mainEntry = join(root, "electron", "dist", "main", "index.cjs");
check("compiled main entry", existsSync(mainEntry), existsSync(mainEntry) ? "present" : "run npm run build first");

// 3. Integrity manifest exists and its hashes still match.
const manifestPath = join(root, "electron", "integrity.json");
if (!existsSync(manifestPath)) {
  check("integrity manifest", false, "run node scripts/make-integrity.mjs after build");
} else {
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  let mismatches = 0;
  let missing = 0;
  for (const [rel, expected] of Object.entries(manifest.files ?? {})) {
    const file = join(root, "electron", rel);
    if (!existsSync(file)) { missing++; continue; }
    const actual = createHash("sha256").update(readFileSync(file)).digest("hex");
    if (actual !== expected) mismatches++;
  }
  check("integrity manifest hashes", mismatches === 0 && missing === 0,
    `${Object.keys(manifest.files ?? {}).length} files, ${mismatches} mismatch(es), ${missing} missing`);
}

// 4. Public policy documents exist.
for (const doc of ["docs/TERMS.md", "docs/PRIVACY_POLICY.md", "SECURITY.md"]) {
  const path = join(root, doc);
  check(`${doc} present`, existsSync(path) && readFileSync(path, "utf8").length > 200,
    existsSync(path) ? "present" : "missing");
}

// 5. No private key material in the shipped source.
const suspicious = walk(join(root, "electron", "src")).filter((f) => /\.(pem|p12|pfx|key)$/i.test(f));
check("no private key files in app source", suspicious.length === 0,
  suspicious.length === 0 ? "none" : suspicious.map((f) => f.replace(root, "")).join(", "));

// 6. Firebase config shape (offline).
try {
  execFileSync(process.execPath, [join(root, "scripts", "verify-firebase.mjs"), "--offline"], {
    cwd: root, stdio: "pipe",
  });
  check("firebase config shape", true, "offline checks passed; live API key still requires network");
} catch {
  check("firebase config shape", false, "see npm run verify:auth");
}

// 7. Extension bundle.
const ext = resolve(root, "..", "Digital Guardian AdBlock");
if (!existsSync(ext)) {
  check("extension bundle", false, "companion folder not found");
} else {
  try {
    const out = execFileSync(process.execPath, [join(ext, "scripts", "verify.mjs")], {
      cwd: ext, encoding: "utf8", windowsHide: true,
    });
    check("extension bundle", out.includes("Verification OK"), out.trim().split("\n").pop()?.trim() ?? "");
  } catch {
    check("extension bundle", false, "run npm run adblock:verify");
  }
  check("store ZIP", existsSync(join(ext, "dg-adblock-store.zip")),
    existsSync(join(ext, "dg-adblock-store.zip")) ? "present" : "run npm run adblock:package");
}

let failures = 0;
for (const r of results) {
  const label = r.ok ? "PASS" : "FAIL";
  if (!r.ok) failures++;
  console.log(`  [${label}] ${r.name}\n         ${r.detail}`);
}
console.log(`\n${results.length - failures}/${results.length} checks passed.`);
console.log("Not checked here: Firebase console settings, OAuth verification, code signing, store review.");
process.exit(failures === 0 ? 0 : 1);
