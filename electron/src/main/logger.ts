/**
 * Operational logging.
 *
 * Two hard rules, because this is a security product:
 *
 *   1. Nothing that could be a credential or the content of a user's private
 *      message is ever written. Redaction happens at the call boundary, not at
 *      the formatter, because a formatter cannot know what a field means.
 *   2. Logs are local, size-capped and readable offline. No telemetry leaves the
 *      machine unless the user explicitly turns it on, which nothing currently
 *      does.
 */

import { appendFileSync, mkdirSync, readFileSync, statSync, renameSync } from "node:fs";
import { dirname } from "node:path";
import { logPath } from "./paths.js";

export type LogLevel = "debug" | "info" | "warn" | "error";

const LEVEL_ORDER: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

let threshold: LogLevel = (process.env.LOG_LEVEL as LogLevel | undefined) ?? "info";
let fileLoggingEnabled = true;

/** Cap the log at ~2 MB so a long-running install cannot fill the disk. */
const MAX_BYTES = 2 * 1024 * 1024;

/**
 * Keys whose values must never be persisted, even if a caller passes them by
 * mistake. Redacted by key name at every level.
 */
const SENSITIVE_KEYS = new Set([
  "apikey",
  "api_key",
  "authorization",
  "token",
  "password",
  "secret",
  "credential",
  "cookie",
  "input",
  "content",
  "body",
  "message_body",
  "text",
]);

function redact(value: unknown, depth = 0): unknown {
  if (depth > 4) return "[deep]";
  if (value === null || value === undefined) return value;
  if (typeof value === "string") return value.length > 300 ? `${value.slice(0, 300)}…` : value;
  if (typeof value !== "object") return value;
  if (Array.isArray(value)) return value.slice(0, 20).map((v) => redact(v, depth + 1));

  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
    out[key] = SENSITIVE_KEYS.has(key.toLowerCase()) ? "[redacted]" : redact(val, depth + 1);
  }
  return out;
}

function rotateIfNeeded(file: string): void {
  try {
    if (statSync(file).size > MAX_BYTES) renameSync(file, `${file}.1`);
  } catch {
    // No file yet, or it was rotated a moment ago. Not worth failing over.
  }
}

function write(level: LogLevel, message: string, meta?: Record<string, unknown>): void {
  if (LEVEL_ORDER[level] < LEVEL_ORDER[threshold]) return;

  const line = JSON.stringify({
    ts: new Date().toISOString(),
    level,
    message,
    ...(meta ? { meta: redact(meta) as Record<string, unknown> } : {}),
  });

  const sink = level === "error" || level === "warn" ? console.error : console.log;
  sink(line);

  if (!fileLoggingEnabled) return;
  try {
    const file = logPath();
    mkdirSync(dirname(file), { recursive: true });
    rotateIfNeeded(file);
    appendFileSync(file, `${line}\n`, "utf8");
  } catch {
    // Logging must never take down the app.
  }
}

export const logger = {
  debug: (message: string, meta?: Record<string, unknown>) => write("debug", message, meta),
  info: (message: string, meta?: Record<string, unknown>) => write("info", message, meta),
  warn: (message: string, meta?: Record<string, unknown>) => write("warn", message, meta),
  error: (message: string, meta?: Record<string, unknown>) => write("error", message, meta),

  /** Read the current log file contents for the "export logs" feature. */
  read(): string {
    try {
      return readFileSync(logPath(), "utf8");
    } catch {
      return "";
    }
  },

  configure(options: { level?: LogLevel; fileLogging?: boolean }): void {
    if (options.level) threshold = options.level;
    if (options.fileLogging !== undefined) fileLoggingEnabled = options.fileLogging;
  },
};