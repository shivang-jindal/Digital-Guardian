/**
 * Digital Guardian's real-time file shield.
 *
 * Watches folders the user chooses. When a new or changed file appears, it is
 * scanned immediately by OUR engine. An exact signature match triggers
 * automatic quarantine (high confidence). Heuristic findings raise an alert but
 * are never auto-quarantined, because a heuristic is a reason to look, not proof.
 *
 * This is a user-space watcher, not a kernel driver. It protects the folders you
 * add while the app is running; it does not claim boot-time or system-wide
 * protection. It never hides itself or blocks your OS settings.
 */

import { watch, type FSWatcher } from "node:fs";
import { stat } from "node:fs/promises";
import { join, resolve, sep, basename } from "node:path";
import { randomUUID } from "node:crypto";
import { appDataRoot } from "../paths.js";
import { logger } from "../logger.js";
import { scanOneFile } from "./engine.js";
import { quarantineFile } from "./quarantine.js";

export type ShieldEventKind =
  | "watcher-started"
  | "watcher-stopped"
  | "file-quarantined"
  | "file-alert"
  | "scan-error";

export interface ShieldEvent {
  id: string;
  at: string;
  kind: ShieldEventKind;
  path: string | null;
  detail: string;
}

export interface ShieldStatus {
  running: boolean;
  watchedPaths: string[];
  autoQuarantine: boolean;
  events: ShieldEvent[];
  note: string;
}

const MAX_EVENTS = 200;
const DEBOUNCE_MS = 600;

let watchers: FSWatcher[] = [];
let watchedPaths: string[] = [];
let autoQuarantine = true;
let events: ShieldEvent[] = [];
const pending = new Map<string, NodeJS.Timeout>();

function record(kind: ShieldEventKind, path: string | null, detail: string): void {
  events.unshift({ id: randomUUID(), at: new Date().toISOString(), kind, path, detail });
  if (events.length > MAX_EVENTS) events.length = MAX_EVENTS;
}

function isOwnQuarantine(path: string): boolean {
  const q = resolve(join(appDataRoot(), "our-av", "quarantine"));
  const p = resolve(path);
  return p === q || p.startsWith(q + sep);
}

async function handleFile(path: string): Promise<void> {
  if (isOwnQuarantine(path)) return;
  try {
    const info = await stat(path).catch(() => null);
    if (!info || !info.isFile()) return;
    const detections = await scanOneFile(path);
    if (detections.length === 0) return;

    const signatureHits = detections.filter((d) => d.source === "signature" && d.severity === "malicious");
    if (signatureHits.length > 0) {
      if (autoQuarantine) {
        const result = await quarantineFile(path, `shield:${signatureHits[0]!.rule}`);
        record(
          result.ok ? "file-quarantined" : "scan-error",
          path,
          result.ok
            ? `Auto-quarantined: ${signatureHits.map((d) => d.name).join(", ")}.`
            : `Signature matched but quarantine failed: ${result.message}`,
        );
        logger.warn("shield quarantined a file", { name: basename(path) });
      } else {
        record("file-alert", path, `Signature match (auto-quarantine off): ${signatureHits.map((d) => d.name).join(", ")}.`);
      }
      return;
    }

    record(
      "file-alert",
      path,
      `Heuristic finding for review (not auto-quarantined): ${detections.map((d) => d.rule).join(", ")}.`,
    );
  } catch (err) {
    record("scan-error", path, `Could not scan: ${err instanceof Error ? err.message : String(err)}`);
  }
}

/** Schedule a scan for a path, coalescing bursts of filesystem events. */
function schedule(path: string): void {
  const existing = pending.get(path);
  if (existing) clearTimeout(existing);
  pending.set(
    path,
    setTimeout(() => {
      pending.delete(path);
      void handleFile(path);
    }, DEBOUNCE_MS),
  );
}

export function startShield(paths: string[], quarantineOnSignature: boolean): {
  started: boolean;
  message: string;
} {
  stopShield();
  autoQuarantine = quarantineOnSignature;
  let startedAny = false;
  for (const raw of paths) {
    const path = resolve(raw);
    try {
      // Node's recursive watch works on Windows; on other platforms it watches
      // the directory and we degrade gracefully rather than pretending.
      const watcher = watch(path, { recursive: true }, (_event, filename) => {
        if (filename) schedule(join(path, filename.toString()));
      });
      watcher.on("error", () => undefined);
      watchers.push(watcher);
      startedAny = true;
    } catch (err) {
      record("scan-error", path, `Could not watch: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  if (!startedAny) {
    return { started: false, message: "None of the chosen folders could be watched." };
  }
  watchedPaths = paths.map((p) => resolve(p));
  record("watcher-started", null, `Watching ${watchedPaths.length} folder(s); auto-quarantine ${autoQuarantine ? "on" : "off"}.`);
  logger.info("our-av shield started", { paths: watchedPaths.length, autoQuarantine });
  return {
    started: true,
    message: `Shield active on ${watchedPaths.length} folder(s). Auto-quarantine on signature match is ${autoQuarantine ? "on" : "off"}.`,
  };
}

export function stopShield(): { ok: boolean; message: string } {
  for (const watcher of watchers) watcher.close();
  watchers = [];
  for (const timer of pending.values()) clearTimeout(timer);
  pending.clear();
  const had = watchedPaths.length > 0;
  watchedPaths = [];
  if (had) record("watcher-stopped", null, "Real-time shield stopped.");
  return { ok: true, message: had ? "Shield stopped." : "Shield was not running." };
}

export function getShieldStatus(): ShieldStatus {
  return {
    running: watchers.length > 0,
    watchedPaths: watchedPaths.slice(),
    autoQuarantine,
    events: events.slice(),
    note:
      "This is a user-space folder watcher. It protects the folders you add while the app is running. " +
      "It is not a kernel driver, gives no boot-time protection, and never hides itself or blocks OS settings.",
  };
}
