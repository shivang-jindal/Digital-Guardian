/**
 * Digital Guardian Protection Service - one supervisor for every monitor.
 *
 * Runs the process, network, persistence and integrity monitors on a timer,
 * keeps a bounded event timeline, and exposes a single status. It is the
 * "always-on" layer: start it once and it watches in the background while the
 * app is open, including with the window closed (main process).
 *
 * HONEST LIMIT: this is user-space monitoring. It is not a kernel driver, it
 * cannot see kernel rootkits or boot-time activity, and it cannot stop an
 * attack before a process runs. It reports, and the user decides.
 */

import { randomUUID } from "node:crypto";
import {
  snapshotProcesses,
  snapshotNetwork,
  snapshotPersistence,
  snapshotIntegrity,
  resetMonitorBaselines,
  terminateProcess,
  type ProcessRecord,
  type NetworkRecord,
  type PersistenceItem,
} from "./monitors.js";
import { logger } from "../logger.js";

export type ProtectionEventKind =
  | "service-started"
  | "service-stopped"
  | "process-flag"
  | "network-flag"
  | "persistence-change"
  | "integrity-change"
  | "monitor-error";

export interface ProtectionEvent {
  id: string;
  at: string;
  kind: ProtectionEventKind;
  detail: string;
  data?: unknown;
}

export interface ProtectionStatus {
  running: boolean;
  intervalSeconds: number;
  lastRunAt: string | null;
  nextRunAt: string | null;
  processesChecked: number;
  connectionsChecked: number;
  events: ProtectionEvent[];
  /** Consecutive failed cycles; reset to 0 after a successful one. */
  consecutiveFailures: number;
  lastError: string | null;
  note: string;
}

const MAX_EVENTS = 300;
let timer: NodeJS.Timeout | null = null;
let intervalSeconds = 60;
let running = false;
let lastRunAt: string | null = null;
let events: ProtectionEvent[] = [];
let integrityPaths: string[] = [];
let checksInFlight = false;
let processesChecked = 0;
let connectionsChecked = 0;
let consecutiveFailures = 0;
let lastError: string | null = null;

function emit(kind: ProtectionEventKind, detail: string, data?: unknown): void {
  events.unshift({ id: randomUUID(), at: new Date().toISOString(), kind, detail, data });
  if (events.length > MAX_EVENTS) events.length = MAX_EVENTS;
}

export function getProtectionStatus(): ProtectionStatus {
  return {
    running,
    intervalSeconds,
    lastRunAt,
    nextRunAt: running && lastRunAt ? new Date(Date.parse(lastRunAt) + intervalSeconds * 1000).toISOString() : null,
    processesChecked,
    connectionsChecked,
    events: events.slice(),
    consecutiveFailures,
    lastError,
    note:
      "User-space, report-only monitoring. It cannot see kernel rootkits or boot-time activity, and does not stop processes automatically. " +
      "A flag is a reason to investigate, not proof of infection.",
  };
}

/** Run all monitors once. Safe to call from a timer or manually. */
export async function runProtectionCycle(): Promise<{ ok: boolean; message: string }> {
  if (checksInFlight) return { ok: false, message: "A protection check is already running." };
  checksInFlight = true;
  lastRunAt = new Date().toISOString();
  try {
    const [processes, network, persistence, integrity] = await Promise.all([
      snapshotProcesses(),
      snapshotNetwork(),
      snapshotPersistence(),
      integrityPaths.length > 0 ? snapshotIntegrity(integrityPaths) : Promise.resolve(null),
    ]);

    processesChecked = processes.count;
    connectionsChecked = network.count;

    for (const p of processes.flagged) {
      emit(
        "process-flag",
        `${p.name} (pid ${p.pid}) flagged${p.rule ? ` by ${p.rule}` : " as unsigned in a user-writable path"}${p.path ? ` - ${p.path}` : ""}.`,
        p satisfies ProcessRecord,
      );
    }
    for (const n of network.flagged) {
      emit(
        "network-flag",
        `${n.process} ${n.state.toLowerCase()} ${n.localPort ?? "?"}${n.remoteAddress ? ` -> ${n.remoteAddress}:${n.remotePort ?? "?"}` : ""}${n.blockedByPolicy ? " (IP on our blocklist)" : " (user-writable owner)"}.`,
        n satisfies NetworkRecord,
      );
    }
    if (persistence.changes.added.length > 0 || persistence.changes.removed.length > 0) {
      emit(
        "persistence-change",
        `${persistence.changes.added.length} autorun entr${persistence.changes.added.length === 1 ? "y" : "ies"} added, ${persistence.changes.removed.length} removed.`,
        persistence.changes satisfies { added: PersistenceItem[]; removed: PersistenceItem[] },
      );
    }
    if (integrity && integrity.changes.length > 0) {
      emit("integrity-change", `${integrity.changes.length} watched file(s) changed.`, integrity.changes);
    }
    for (const result of [processes, network, persistence]) {
      if (!result.available) emit("monitor-error", result.note);
    }
    consecutiveFailures = 0;
    lastError = null;
    logger.info("protection cycle complete", { processes: processes.count, network: network.count });
    return { ok: true, message: `Checked ${processes.count} processes and ${network.count} connections.` };
  } catch (err) {
    consecutiveFailures++;
    lastError = err instanceof Error ? err.message : String(err);
    emit("monitor-error", `Protection cycle failed (${consecutiveFailures} consecutive): ${lastError}`);
    logger.warn("protection cycle failed", { error: lastError });
    // A failed cycle is never fatal: the timer reschedules with backoff so a
    // transient OS-query failure recovers without restarting the app.
    return { ok: false, message: `Protection check failed: ${lastError}` };
  } finally {
    checksInFlight = false;
  }
}

function schedule(): void {
  if (timer) clearTimeout(timer);
  // Exponential backoff up to 10x the interval after repeated failures.
  const delay = intervalSeconds * 1000 * Math.min(10, 1 + consecutiveFailures);
  timer = setTimeout(() => {
    void runProtectionCycle().finally(() => { if (running) schedule(); });
  }, delay);
  timer.unref?.();
}

export function startProtectionService(seconds = 60, paths: string[] = []): { started: boolean; message: string } {
  intervalSeconds = Math.max(15, Math.min(3600, Math.floor(seconds)));
  integrityPaths = paths.slice(0, 200);
  resetMonitorBaselines();
  if (running) return { started: false, message: "The protection service is already running." };
  running = true;
  emit("service-started", `Protection service started; checking every ${intervalSeconds} seconds.`);
  void runProtectionCycle();
  schedule();
  logger.info("protection service started", { intervalSeconds, watchedFiles: integrityPaths.length });
  return { started: true, message: `Protection service active, checking every ${intervalSeconds} seconds.` };
}

export function stopProtectionService(): { ok: boolean; message: string } {
  if (!running) return { ok: false, message: "The protection service was not running." };
  running = false;
  if (timer) clearTimeout(timer);
  timer = null;
  emit("service-stopped", "Protection service stopped.");
  logger.info("protection service stopped");
  return { ok: true, message: "Protection service stopped. Monitors are no longer running." };
}

/**
 * Terminate a process only when the caller supplies an explicit confirmation.
 * The main process never terminates anything on its own from a heuristic score.
 */
export async function terminateFlaggedProcess(pid: number, confirmed: boolean): Promise<{ ok: boolean; message: string }> {
  if (!confirmed) return { ok: false, message: "Termination requires explicit user confirmation." };
  const result = await terminateProcess(pid);
  emit("process-flag", `User action: ${result.message}`, { pid });
  return result;
}

export function clearProtectionEvents(): { ok: boolean; message: string } {
  events = [];
  return { ok: true, message: "Event timeline cleared." };
}
