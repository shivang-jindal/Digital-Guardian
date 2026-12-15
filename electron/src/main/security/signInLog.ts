/**
 * Sign-in log: record sign-in events to a Google Sheet via an Apps Script
 * webhook, controlled by the user.
 *
 * DESIGN
 *
 * Google Sheets cannot be written to directly without a service account, and a
 * service-account private key must never ship in a desktop binary. The standard
 * no-secret pattern is a Google Apps Script Web App: the user creates a Sheet,
 * pastes a small `doPost` script, deploys it as a web app, and gives the app the
 * resulting HTTPS URL. Possession of that URL is the capability to append a row,
 * so:
 *
 *   - the URL is stored ENCRYPTED with `safeStorage`, never in SQLite or a log;
 *   - it is never returned to the renderer (only a host + short suffix);
 *   - only HTTPS endpoints are accepted;
 *   - recording is best-effort and FAIL-OPEN: a logging failure must never stop
 *     somebody signing in. Failures are written to the local log, never surfaced
 *     as an auth error.
 *
 * WHAT IS SENT
 *
 * Only sign-in metadata: an event label, UTC timestamp, the signed-in email (if
 * present), a stable install identifier (hash, not raw), and the app version.
 * No token, password, analysis or vault content is ever sent.
 */

import { existsSync, readFileSync, writeFileSync, unlinkSync } from "node:fs";
import { safeStorage } from "electron";
import { createHash } from "node:crypto";
import type { SignInLogConfig, SignInLogTestResult } from "@nalorel/shared";
import { signInLogPath } from "../paths.js";
import { logger } from "../logger.js";

interface StoredConfig {
  url: string;
  enabled: boolean;
}

const FETCH_TIMEOUT_MS = 8_000;
let cache: StoredConfig | null = null;
let loaded = false;

function secureStorageAvailable(): boolean {
  try {
    return safeStorage.isEncryptionAvailable();
  } catch {
    return false;
  }
}

/** Test seam: reset the in-memory cache. */
export function __resetSignInLogCache(): void {
  cache = null;
  loaded = false;
}

function load(): StoredConfig | null {
  if (loaded) return cache;
  loaded = true;
  const file = signInLogPath();
  if (!existsSync(file)) return null;
  try {
    if (!secureStorageAvailable()) {
      logger.warn("sign-in log config present but OS encryption is unavailable");
      return null;
    }
    const parsed = JSON.parse(safeStorage.decryptString(readFileSync(file))) as StoredConfig;
    if (typeof parsed.url !== "string" || parsed.url.length === 0) return null;
    cache = { url: parsed.url, enabled: parsed.enabled !== false };
    return cache;
  } catch (err) {
    logger.error("could not read sign-in log config", { error: err instanceof Error ? err.message : String(err) });
    cache = null;
    return null;
  }
}

function persist(next: StoredConfig | null): void {
  cache = next;
  loaded = true;
  const file = signInLogPath();
  if (!next) {
    if (existsSync(file)) unlinkSync(file);
    return;
  }
  if (!secureStorageAvailable()) {
    throw new Error("This system has no OS-backed secure storage, so the sign-in log URL cannot be stored.");
  }
  writeFileSync(file, safeStorage.encryptString(JSON.stringify(next)), { mode: 0o600 });
}

function publicConfig(config: StoredConfig | null): SignInLogConfig {
  if (!config) return { configured: false, enabled: false, host: null, suffix: null };
  let host: string | null = null;
  try {
    host = new URL(config.url).host;
  } catch {
    // Should not happen: URLs are validated when set.
  }
  return {
    configured: true,
    enabled: config.enabled,
    host,
    suffix: config.url.slice(-8),
  };
}

export function getSignInLogConfig(): SignInLogConfig {
  return publicConfig(load());
}

export function setSignInLogConfig(url: string, enabled = true): SignInLogConfig {
  // Validate again in the main process: the renderer is not trusted.
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("That is not a valid URL.");
  }
  if (parsed.protocol !== "https:") throw new Error("The sign-in log URL must use https.");
  if (url.length > 2048) throw new Error("That URL is too long.");
  persist({ url, enabled });
  logger.info("sign-in log configured", { host: parsed.host, enabled });
  return publicConfig(cache);
}

export function clearSignInLogConfig(): SignInLogConfig {
  persist(null);
  logger.info("sign-in log cleared");
  return publicConfig(null);
}

/** A stable, non-reversible identifier for this install - never the raw path or machine name. */
function installId(): string {
  const file = signInLogPath();
  return createHash("sha256").update(`dg-install:${file}`).digest("hex").slice(0, 16);
}

export type SignInEvent = "sign-in" | "session-refresh" | "test";

/**
 * Write a sign-in event. Never throws: a logging failure cannot block sign-in.
 * Returns true when a request was actually made and accepted.
 */
export async function recordSignIn(event: SignInEvent, email: string | null): Promise<boolean> {
  const config = load();
  if (!config || !config.enabled) return false;

  const payload = JSON.stringify({
    event,
    timestamp: new Date().toISOString(),
    email: email ?? null,
    installId: installId(),
    appVersion: process.env.npm_package_version ?? "unknown",
  });

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const response = await fetch(config.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: payload,
      signal: controller.signal,
    });
    if (!response.ok) {
      logger.warn("sign-in log rejected the event", { status: response.status });
      return false;
    }
    logger.info("sign-in event recorded", { event });
    return true;
  } catch (err) {
    // Best-effort by design. The error is logged locally, never shown as an auth
    // failure, and the URL is never included in the log.
    logger.warn("could not record sign-in event", {
      error: err instanceof Error ? err.message : String(err),
    });
    return false;
  } finally {
    clearTimeout(timer);
  }
}

/** Send a harmless test event to verify the endpoint is reachable. */
export async function testSignInLog(): Promise<SignInLogTestResult> {
  const config = load();
  if (!config) {
    return { ok: false, message: "No sign-in log URL has been configured." };
  }
  const ok = await recordSignIn("test", null);
  return ok
    ? { ok: true, message: "Test event recorded. Check your Google Sheet." }
    : { ok: false, message: "The endpoint did not accept the test event. Check the Apps Script deployment." };
}
