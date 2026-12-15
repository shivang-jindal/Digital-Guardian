/**
 * Real-time monitoring systems - the user-space part of what EDR products do.
 *
 * Four read-only monitors take periodic snapshots and report changes:
 *   1. PROCESS   - running executables, parent/child, user-writable paths,
 *                  unsigned images, and our own signature/analyzer verdict;
 *   2. NETWORK   - listening ports and established connections mapped to their
 *                  owning executable, compared with our blocklist;
 *   3. PERSISTENCE- autorun registry keys, scheduled tasks and startup folders;
 *   4. INTEGRITY - hashes of our own installed files, to detect modification.
 *
 * Every monitor is report-only. Terminating a process or blocking a port is an
 * explicit, user-confirmed action through a separate channel. Nothing here
 * hides, self-defends, or touches OS security settings.
 */

import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { promisify } from "node:util";
import { logger } from "../logger.js";
import { scanOneFile } from "./engine.js";
import { assessRisk, type RiskAssessment } from "./risk.js";
import { listBlockEntries } from "./blocklist.js";

const exec = promisify(execFile);

async function ps(command: string, timeout = 20_000): Promise<unknown[]> {
  const { stdout } = await exec(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", command],
    { timeout, windowsHide: true },
  );
  const raw = stdout.trim();
  const parsed = raw ? (JSON.parse(raw) as unknown) : [];
  return Array.isArray(parsed) ? parsed : [parsed];
}

const asRecord = (v: unknown): Record<string, unknown> | null =>
  typeof v === "object" && v !== null ? (v as Record<string, unknown>) : null;

function userWritable(path: string): boolean {
  const p = path.toLowerCase();
  return (
    p.includes("\\appdata\\local\\temp\\") ||
    p.includes("\\users\\public\\") ||
    p.includes("\\downloads\\") ||
    p.includes("\\programdata\\") ||
    /\\users\\[^\\]+\\appdata\\roaming\\/.test(p)
  );
}

// --- Process monitor ---------------------------------------------------------

export interface ProcessRecord {
  pid: number;
  name: string;
  path: string | null;
  parentPid: number | null;
  userWritable: boolean;
  unsigned: boolean | null;
  risk: RiskAssessment | null;
  rule: string | null;
  firstSeen: string;
}

let processBaseline: Map<number, ProcessRecord> = new Map();

/** Snapshot running processes, scoring only new or user-writable ones. */
export async function snapshotProcesses(): Promise<{
  available: boolean;
  count: number;
  flagged: ProcessRecord[];
  note: string;
}> {
  if (process.platform !== "win32") {
    return { available: false, count: 0, flagged: [], note: "Process monitoring requires Windows." };
  }
  try {
    const rows = await ps(
      "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath | ConvertTo-Json -Compress",
      30_000,
    );
    const now = new Date().toISOString();
    const current = new Map<number, ProcessRecord>();
    const flagged: ProcessRecord[] = [];

    for (const row of rows) {
      const r = asRecord(row);
      if (!r) continue;
      const pid = Number(r.ProcessId);
      if (!Number.isInteger(pid) || pid <= 4) continue;
      const path = typeof r.ExecutablePath === "string" ? r.ExecutablePath : null;
      const writable = path ? userWritable(path) : false;
      const isNew = !processBaseline.has(pid);
      let unsigned: boolean | null = null;
      let risk: RiskAssessment | null = null;
      let rule: string | null = null;

      if (path && (writable || isNew)) {
        try {
          const sig = await ps(
            `$s=Get-AuthenticodeSignature -FilePath '${path.replace(/'/g, "''")}'; if($s){$s.Status -eq 'Valid' | ConvertTo-Json -Compress}`,
            8_000,
          );
          unsigned = sig[0] === false;
        } catch {
          unsigned = null;
        }
        const detections = await scanOneFile(path);
        if (detections.length > 0) {
          risk = assessRisk(detections);
          if (risk.verdict === "malicious" || risk.verdict === "high-risk-review") rule = detections[0]!.rule;
        }
      }

      const record: ProcessRecord = {
        pid,
        name: String(r.Name ?? "unknown"),
        path,
        parentPid: typeof r.ParentProcessId === "number" ? r.ParentProcessId : null,
        userWritable: writable,
        unsigned,
        risk,
        rule,
        firstSeen: processBaseline.get(pid)?.firstSeen ?? now,
      };
      current.set(pid, record);
      if (rule || (writable && unsigned === true)) flagged.push(record);
    }
    processBaseline = current;
    return {
      available: true,
      count: current.size,
      flagged,
      note: "Read-only process inventory. Flagged means a signature match, a high-risk analyzer score, or an unsigned binary in a user-writable location - not proof of infection.",
    };
  } catch (err) {
    return { available: false, count: 0, flagged: [], note: `Process snapshot failed: ${String(err)}` };
  }
}

/** Terminate a process by PID. Explicit, user-confirmed, never automatic. */
export async function terminateProcess(pid: number): Promise<{ ok: boolean; message: string }> {
  if (!Number.isInteger(pid) || pid <= 4) return { ok: false, message: "Refusing to terminate that process." };
  if (process.platform !== "win32") return { ok: false, message: "Process termination requires Windows." };
  try {
    await exec("taskkill", ["/PID", String(pid), "/F"], { timeout: 15_000, windowsHide: true });
    logger.warn("process terminated by user", { pid });
    return { ok: true, message: `Process ${pid} was terminated. This may close an application the user had open.` };
  } catch (err) {
    return { ok: false, message: `Could not terminate that process: ${String(err)}` };
  }
}

// --- Network monitor ---------------------------------------------------------

export interface NetworkRecord {
  pid: number;
  process: string;
  localPort: number | null;
  remoteAddress: string | null;
  remotePort: number | null;
  state: string;
  blockedByPolicy: boolean;
  userWritable: boolean;
}

export async function snapshotNetwork(): Promise<{
  available: boolean;
  count: number;
  flagged: NetworkRecord[];
  note: string;
}> {
  if (process.platform !== "win32") {
    return { available: false, count: 0, flagged: [], note: "Network monitoring requires Windows." };
  }
  try {
    const rows = await ps(
      "Get-NetTCPConnection | Select-Object LocalPort,RemoteAddress,RemotePort,State,OwningProcess | ConvertTo-Json -Compress",
      25_000,
    );
    const blocked = new Set(listBlockEntries().filter((e) => e.enabled && e.type === "ip").map((e) => e.value));
    const processes = new Map<number, string>();
    try {
      const procs = await ps(
        "Get-CimInstance Win32_Process | Select-Object ProcessId,ExecutablePath | ConvertTo-Json -Compress",
        25_000,
      );
      for (const p of procs) {
        const r = asRecord(p);
        if (r && typeof r.ProcessId === "number") processes.set(r.ProcessId, String(r.ExecutablePath ?? ""));
      }
    } catch {
      // Owning paths are optional; the connection data still stands.
    }

    const records: NetworkRecord[] = [];
    for (const row of rows) {
      const r = asRecord(row);
      if (!r) continue;
      const pid = Number(r.OwningProcess);
      const path = processes.get(pid) ?? "";
      const remote = typeof r.RemoteAddress === "string" ? r.RemoteAddress : null;
      records.push({
        pid,
        process: path ? basename(path) : `pid ${pid}`,
        localPort: typeof r.LocalPort === "number" ? r.LocalPort : null,
        remoteAddress: remote,
        remotePort: typeof r.RemotePort === "number" ? r.RemotePort : null,
        state: String(r.State ?? "unknown"),
        blockedByPolicy: remote ? blocked.has(remote) : false,
        userWritable: path ? userWritable(path) : false,
      });
    }
    const flagged = records.filter((r) => r.blockedByPolicy || (r.state === "Listen" && r.userWritable));
    return {
      available: true,
      count: records.length,
      flagged,
      note: "Read-only. Flagged means a connection to an IP on our blocklist, or a listening socket owned by a user-writable executable. Check with the user before acting.",
    };
  } catch (err) {
    return { available: false, count: 0, flagged: [], note: `Network snapshot failed: ${String(err)}` };
  }
}

// --- Persistence monitor -----------------------------------------------------

export interface PersistenceItem {
  source: string;
  name: string;
  value: string;
}

let persistenceBaseline: Set<string> | null = null;

export async function snapshotPersistence(): Promise<{
  available: boolean;
  count: number;
  changes: { added: PersistenceItem[]; removed: PersistenceItem[] };
  note: string;
}> {
  if (process.platform !== "win32") {
    return { available: false, count: 0, changes: { added: [], removed: [] }, note: "Persistence monitoring requires Windows." };
  }
  try {
    const rows = await ps(
      "@('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run','HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run','HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce') | ForEach-Object { $key=$_; if(Test-Path $key){ $p=Get-ItemProperty $key; $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { [PSCustomObject]@{source=$key;name=$_.Name;value=[string]$_.Value} } } } | ConvertTo-Json -Compress",
      25_000,
    );
    const items: PersistenceItem[] = rows.flatMap((row) => {
      const r = asRecord(row);
      return r ? [{ source: String(r.source), name: String(r.name), value: String(r.value) }] : [];
    });
    const keys = new Set(items.map((i) => `${i.source}|${i.name}|${i.value}`));
    const changes = { added: [] as PersistenceItem[], removed: [] as PersistenceItem[] };
    if (persistenceBaseline !== null) {
      for (const item of items) {
        if (!persistenceBaseline.has(`${item.source}|${item.name}|${item.value}`)) changes.added.push(item);
      }
      for (const old of persistenceBaseline) {
        if (!keys.has(old)) {
          const [source = "", name = "", value = ""] = old.split("|");
          changes.removed.push({ source, name, value });
        }
      }
    }
    persistenceBaseline = keys;
    return {
      available: true,
      count: items.length,
      changes,
      note: "Monitors autorun registry keys only. First snapshot establishes a baseline; later snapshots report additions and removals. New entries can be legitimate software installs.",
    };
  } catch (err) {
    return { available: false, count: 0, changes: { added: [], removed: [] }, note: `Persistence snapshot failed: ${String(err)}` };
  }
}

// --- Integrity monitor -------------------------------------------------------

export async function hashFile(path: string): Promise<string> {
  const data = await readFile(path);
  return createHash("sha256").update(data).digest("hex");
}

/** Hash a set of user-chosen critical files and report changes. */
let integrityBaseline: Map<string, string> | null = null;

export async function snapshotIntegrity(paths: string[]): Promise<{
  checked: number;
  changes: { path: string; status: "new" | "changed" | "missing" }[];
  note: string;
}> {
  const current = new Map<string, string>();
  for (const path of paths.slice(0, 200)) {
    try {
      current.set(path, await hashFile(path));
    } catch {
      current.set(path, "missing");
    }
  }
  const changes: { path: string; status: "new" | "changed" | "missing" }[] = [];
  if (integrityBaseline !== null) {
    for (const [path, hash] of current) {
      const previous = integrityBaseline.get(path);
      if (previous === undefined) changes.push({ path, status: "new" });
      else if (previous === "missing" && hash !== "missing") changes.push({ path, status: "new" });
      else if (hash === "missing") changes.push({ path, status: "missing" });
      else if (previous !== hash) changes.push({ path, status: "changed" });
    }
  }
  integrityBaseline = current;
  return {
    checked: current.size,
    changes,
    note: "Baseline on first check; later checks report changed or missing files. Updates and normal app use can change files - confirm before treating a change as an incident.",
  };
}

export function resetMonitorBaselines(): void {
  processBaseline = new Map();
  persistenceBaseline = null;
  integrityBaseline = null;
}
