#!/usr/bin/env node
/**
 * Verify the compiled-in Firebase configuration.
 *
 * WHY THIS EXISTS
 *
 * A Firebase web config is five unrelated values that have to agree with each
 * other and with a console nobody has open while they are being edited. When
 * they disagree the application does not say so: sign-in simply fails at
 * runtime with `auth/invalid-api-key`, or silently signs into the wrong
 * project. Nothing in the build, the type system or the test suite can notice,
 * because the values are strings either way.
 *
 * So this checks the three things that can actually be checked:
 *
 *   1. Shape. Each field matches the format Google issues.
 *   2. Agreement. The project number in the clientId, the appId and the
 *      messagingSenderId must be the same number, and authDomain must belong
 *      to projectId. These are free, offline, and catch most transcription
 *      errors.
 *   3. Reality. An optional live probe asks Firebase whether the API key is
 *      valid at all. This is the only check that can confirm the key matches
 *      the console, and the only one that needs the network.
 *
 * A live probe that cannot reach Google reports INCONCLUSIVE, never failure.
 * Reporting "your key is wrong" because of a captive portal would be worse
 * than saying nothing.
 *
 * Usage:
 *   node scripts/verify-firebase.mjs [--offline] [--expect-apiKey=...] [--expect-appId=...]
 *
 * `--expect-*` compares against values read from the Firebase console, which is
 * how a mismatch is confirmed rather than suspected. Exits non-zero on a real
 * failure, so it is usable as a CI step.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const CONFIG_PATH = join(root, "electron", "src", "main", "config", "nalorel-firebase.ts");

const args = process.argv.slice(2);
const offline = args.includes("--offline");
const expect = {};
for (const arg of args) {
  const match = /^--expect-(apiKey|appId)=(.+)$/.exec(arg);
  if (match) expect[match[1]] = match[2];
}

/** @type {{ name: string, ok: boolean | null, detail: string }[]} */
const results = [];

/**
 * ok: true   passed
 * ok: false  failed
 * ok: null   inconclusive - could not be determined, and must not be reported
 *            as either a pass or a failure.
 */
function record(name, ok, detail) {
  results.push({ name, ok, detail });
}

function readConfig() {
  const source = readFileSync(CONFIG_PATH, "utf8");
  const block = /DEFAULT_FIREBASE_CONFIG\s*[:=][\s\S]*?\{([\s\S]*?)\n\}/.exec(source);
  if (!block) throw new Error(`Could not locate DEFAULT_FIREBASE_CONFIG in ${CONFIG_PATH}`);

  const config = {};
  for (const field of block[1].matchAll(/(\w+)\s*:\s*"([^"]*)"/g)) {
    config[field[1]] = field[2];
  }
  return config;
}

async function probeApiKey(apiKey) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);

  try {
    const response = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:createAuthUri?key=${encodeURIComponent(apiKey)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        // Read-only: asks what sign-in methods exist. It creates no account
        // and changes nothing on the project.
        body: JSON.stringify({ continueUri: "http://localhost", identifier: "probe@example.com" }),
        signal: controller.signal,
      },
    );

    if (response.ok) return { ok: true, detail: "Firebase accepted this API key" };

    const body = await response.text();
    if (/API_KEY_INVALID|API key not valid|INVALID_API_KEY/i.test(body)) {
      return { ok: false, detail: "Firebase reports this API key is not valid" };
    }
    return {
      ok: null,
      detail: `Inconclusive - Firebase answered HTTP ${response.status}, which is not a verdict on the key`,
    };
  } catch (err) {
    return { ok: null, detail: `Inconclusive - could not reach Google (${err?.name ?? "error"})` };
  } finally {
    clearTimeout(timer);
  }
}

function structuralChecks(config) {
  // Google API keys are "AIza" plus 35 characters: 39 total.
  record(
    "apiKey format",
    /^AIza[0-9A-Za-z_-]{35}$/.test(config.apiKey ?? ""),
    (config.apiKey ?? "").length === 39
      ? "39 characters with the AIza prefix"
      : `expected 39 characters with the AIza prefix, found ${(config.apiKey ?? "").length}`,
  );

  record(
    "appId format",
    /^1:\d+:web:[0-9a-f]+$/i.test(config.appId ?? ""),
    /^1:\d+:web:[0-9a-f]+$/i.test(config.appId ?? "")
      ? "matches Google's 1:<project number>:web:<hex> shape"
      : `does not match 1:<project number>:web:<hex>: ${config.appId}`,
  );

  const appIdNumber = /^1:(\d+):/i.exec(config.appId ?? "")?.[1];
  const senderId = config.messagingSenderId ?? "";
  record(
    "appId and messagingSenderId agree",
    Boolean(appIdNumber) && appIdNumber === senderId,
    appIdNumber === senderId
      ? `both are project number ${senderId}`
      : appIdNumber
        ? `appId says ${appIdNumber}, messagingSenderId says ${senderId}`
        : "appId carries no readable project number",
  );

  const clientIdNumber = /^(\d+)-/.exec(config.clientId ?? "")?.[1];
  record(
    "clientId belongs to this project",
    Boolean(clientIdNumber) && clientIdNumber === senderId,
    clientIdNumber === senderId
      ? `client ID is issued to project number ${senderId}`
      : clientIdNumber
        ? `client ID belongs to ${clientIdNumber}, project number is ${senderId} - this is a sign-in that fails with redirect_uri_mismatch`
        : "client ID is not in Google's <project number>-<hash>.apps.googleusercontent.com form",
  );

  record(
    "authDomain belongs to projectId",
    (config.authDomain ?? "").startsWith(`${config.projectId}.`),
    (config.authDomain ?? "").startsWith(`${config.projectId}.`)
      ? `${config.authDomain} belongs to ${config.projectId}`
      : `${config.authDomain} does not belong to project ${config.projectId}`,
  );

  // measurementId only exists when Firebase Analytics is enabled, and this
  // application never uses Analytics. It is optional in the shared schema, so
  // its absence is not a defect - but a value that IS present should be shaped
  // like one Google issues.
  if (config.measurementId) {
    record(
      "measurementId format",
      /^G-[A-Z0-9]+$/i.test(config.measurementId),
      /^G-[A-Z0-9]+$/i.test(config.measurementId) ? "G- prefixed" : `unexpected: ${config.measurementId}`,
    );
  }

  for (const field of ["apiKey", "authDomain", "projectId", "appId", "clientId"]) {
    record(
      `${field} is present`,
      Boolean(config[field]),
      config[field]
        ? "set"
        : field === "clientId"
          ? "empty - Google sign-in cannot work on a fresh install until an OAuth web client ID is supplied (Account -> Account sign-in configuration)"
          : "empty or missing",
    );
  }
}

async function main() {
  const config = readConfig();

  console.log("Firebase configuration under test");
  console.log(`  source: ${CONFIG_PATH.replace(`${root}${"/"}`, "")}`);
  for (const [key, value] of Object.entries(config)) {
    console.log(`  ${key.padEnd(18)} ${value}`);
  }
  console.log("");

  structuralChecks(config);

  // Comparison against the console, when supplied. This is the check that turns
  // "these two strings look different" into a confirmed mismatch.
  for (const field of ["apiKey", "appId"]) {
    if (!expect[field]) continue;
    const matches = expect[field] === config[field];
    record(
      `${field} matches the console`,
      matches,
      matches
        ? "identical"
        : `compiled-in: ${config[field]}\n    console:      ${expect[field]}\n    The two differ, so this build will not talk to that Firebase app.`,
    );
  }

  if (offline) {
    record("live API key probe", null, "skipped (--offline)");
  } else {
    const probe = await probeApiKey(config.apiKey);
    record("live API key probe", probe.ok, probe.detail);
  }

  console.log("Results");
  for (const result of results) {
    const mark = result.ok === true ? "PASS" : result.ok === false ? "FAIL" : "??  ";
    console.log(`  [${mark}] ${result.name}`);
    console.log(`         ${result.detail}`);
  }

  const failures = results.filter((r) => r.ok === false).length;
  const inconclusive = results.filter((r) => r.ok === null).length;

  console.log("");
  if (failures === 0 && inconclusive === 0) {
    console.log("All checks passed.");
  } else if (failures === 0) {
    console.log(`No failures. ${inconclusive} check(s) inconclusive - rerun when the network is available.`);
  } else {
    console.log(`${failures} check(s) FAILED. Sign-in will not work until these are corrected.`);
  }

  process.exit(failures > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error(`Could not verify the configuration: ${err.message}`);
  process.exit(1);
});
