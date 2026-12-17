/**
 * Antivirus suite: one interface over the real engine on this machine.
 *
 * -----------------------------------------------------------------------
 * WHAT THIS IS (AND IS NOT)
 *
 * This module does NOT contain an antivirus engine. It orchestrates the real
 * one: Microsoft Defender on Windows, ClamAV elsewhere, auto-detected with the
 * best available engine preferred. The engine does the detection and removal;
 * this module adds the product-shaped layer around it:
 *
 *   - a full-system scan driven by the engine
 *   - the engine's own threat history, read back
 *   - signature updates triggered through the engine's own tools
 *   - a monitor that watches real-time protection and records state changes
 *   - a schedule that can run a full system scan unattended
 *
 * It never claims a machine is "clean" when no engine scanned it, and it never
 * presents itself as the engine. The note in every overview says so plainly.
 * -----------------------------------------------------------------------
 */

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import {
  engineStatus,
  listSecurityProducts,
  scanPaths,
  describeError,
  type EngineKind,
  type ScanResult,
} from "./engine.js";
import { logger } from "../logger.js";

const exec = promisify(execFile);

// --- Engine selection (auto-detect, best available wins) --------------------

/**
 * Choose the engine with the best real protection available.
 *
 * On Windows, Defender is preferred because it has real-time protection and a
 * maintained signature database; ClamAV is a fallback if Defender is off. On
 * other platforms ClamAV is used when installed. The underlying engineStatus()
 * already reports "unavailable" honestly when neither works.
 */
export async function selectEngine(): Promise<{
  kind: EngineKind;
  name: string;
  available: boolean;
  reason: string | null;
}> {
  const status = await engineStatus();
  if (status.available) {
    return { kind: status.kind, name: status.name, available: true, reason: null };
  }

  // Defender present but disabled on Windows: fall back to ClamAV if installed.
  if (process.platform === "win32") {
    try {
      await exec("clamscan", ["--version"], { timeout: 8_000, windowsHide: true });
      return {
        kind: "clamav",
        name: "ClamAV (fallback - Defender is off)",
        available: true,
        reason: null,
      };
    } catch {
      // Neither engine usable.
    }
  }

  return { kind: "unavailable", name: status.name, available: false, reason: status.reason };
}

// --- Threat history ---------------------------------------------------------

async function defenderThreatHistory(): Promise<{
  available: boolean;
  note: string;
  records: import("@nalorel/shared").ThreatRecord[];
}> {
  try {
    const { stdout } = await exec(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 50 | ConvertTo-Json -Compress",
      ],
      { timeout: 20_000, windowsHide: true },
    );
    const raw = stdout.trim();
    const parsed = raw ? (JSON.parse(raw) as unknown) : [];
    const rows = Array.isArray(parsed) ? parsed : [parsed];
    const records = rows
      .filter((row): row is Record<string, unknown> => typeof row === "object" && row !== null)
      .map((row, i) => ({
        id: String(row.ThreatID ?? row.ActionID ?? i),
        name: String(row.ThreatName ?? "Unknown detection"),
        severity: String(row.SeverityID ?? "unknown"),
        path: typeof row.Resources === "string" ? (row.Resources.split(",")[0] ?? null) : null,
        detectedAt: String(row.InitialDetectionTime ?? new Date().toISOString()),
        remediation: row.ActionSuccess !== undefined ? String(row.ActionSuccess) : null,
        source: "Microsoft Defender",
      }));
    return {
      available: true,
      note: "Read from Microsoft Defender's own detection history.",
      records,
    };
  } catch (err) {
    return {
      available: false,
      note: `Defender threat history could not be read: ${describeError(err)}`,
      records: [],
    };
  }
}

/** ClamAV has no structured detection database; report honestly. */
function clamavThreatHistory(): { available: boolean; note: string; records: import("@nalorel/shared").ThreatRecord[] } {
  return {
    available: false,
    note:
      "ClamAV does not keep a structured detection history that this app can read. " +
      "Run a scan to see results for the files you selected.",
    records: [],
  };
}

export async function getThreatHistory(): Promise<{
  available: boolean;
  note: string;
  records: import("@nalorel/shared").ThreatRecord[];
}> {
  const engine = await selectEngine();
  if (!engine.available) {
    return {
      available: false,
      note: "No antivirus engine is available, so there is no threat history to read.",
      records: [],
    };
  }
  return engine.kind === "defender" ? defenderThreatHistory() : clamavThreatHistory();
}

// --- Full system scan -------------------------------------------------------

let fullScan: {
  state: import("@nalorel/shared").FullScanState;
  startedAt: string | null;
  finishedAt: string | null;
  message: string;
  threatsFound: number;
  engine: EngineKind;
} = {
  state: "idle",
  startedAt: null,
  finishedAt: null,
  message: "No full system scan has been run yet.",
  threatsFound: 0,
  engine: "unavailable",
};

export function getFullScanStatus(): typeof fullScan {
  return { ...fullScan };
}

/**
 * Start a full system scan in the background and return immediately.
 *
 * A full scan can take a long time (30+ minutes on a large disk), so it runs
 * asynchronously and the UI polls getFullScanStatus(). This is the engine's own
 * full-scan mode, not a hand-rolled walk of the filesystem.
 */
export async function startFullSystemScan(): Promise<{
  started: boolean;
  message: string;
  engine: EngineKind;
}> {
  const engine = await selectEngine();
  if (!engine.available) {
    return {
      started: false,
      message: engine.reason ?? "No antivirus engine is available to run a full scan.",
      engine: "unavailable",
    };
  }
  if (fullScan.state === "running") {
    return { started: false, message: "A full system scan is already running.", engine: fullScan.engine };
  }

  fullScan = {
    state: "running",
    startedAt: new Date().toISOString(),
    finishedAt: null,
    message: `${engine.name} full system scan started.`,
    threatsFound: 0,
    engine: engine.kind,
  };

  // Fire-and-forget on purpose: the IPC call must not block for the duration.
  void (async () => {
    try {
      let result: ScanResult;
      if (engine.kind === "defender") {
        result = await runDefenderFullScan();
      } else {
        result = await scanPaths([await systemScanTarget()]);
      }
      fullScan = {
        ...fullScan,
        state: result.verdict === "error" ? "error" : "completed",
        finishedAt: new Date().toISOString(),
        message: result.message,
        threatsFound: result.threats.length,
      };
      logger.info("full system scan finished", { verdict: result.verdict, threats: result.threats.length });
    } catch (err) {
      fullScan = {
        ...fullScan,
        state: "error",
        finishedAt: new Date().toISOString(),
        message: `Full scan failed: ${describeError(err)}`,
      };
      logger.warn("full system scan failed", { error: describeError(err) });
    }
  })();

  return { started: true, message: fullScan.message, engine: engine.kind };
}

/** The target ClamAV scans for a "full system" run. */
async function systemScanTarget(): Promise<string> {
  if (process.platform === "win32") return "C:\\";
  if (process.platform === "darwin") return "/";
  return "/";
}

/** Defender's real full-scan mode, then read its detections. */
async function runDefenderFullScan(): Promise<ScanResult> {
  const started = Date.now();
  try {
    await exec(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", "Start-MpScan -ScanType FullScan"],
      { timeout: 3_600_000, windowsHide: true },
    );
    const history = await defenderThreatHistory();
    const recent = history.records.slice(0, 25);
    return {
      verdict: recent.length > 0 ? "detected" : "clean",
      engine: "defender",
      scanned: 1,
      threats: recent.map((r) => ({
        path: r.path ?? "",
        name: r.name,
        detail: "Reported by Microsoft Defender",
        severity: "unknown" as const,
      })),
      durationMs: Date.now() - started,
      message:
        recent.length > 0
          ? `Microsoft Defender full scan reported ${recent.length} recent detection(s). Check the threat history.`
          : "Microsoft Defender full scan completed. It reported no detections in its recent history.",
      quarantined: [],
    };
  } catch (err) {
    return {
      verdict: "error",
      engine: "defender",
      scanned: 0,
      threats: [],
      durationMs: Date.now() - started,
      message: `Defender full scan could not complete: ${describeError(err)}`,
      quarantined: [],
    };
  }
}

// --- Signature updates ------------------------------------------------------

export async function updateSignatures(): Promise<{
  ok: boolean;
  message: string;
  engine: EngineKind;
}> {
  const engine = await selectEngine();
  if (!engine.available) {
    return { ok: false, message: engine.reason ?? "No engine available.", engine: "unavailable" };
  }
  try {
    if (engine.kind === "defender") {
      await exec(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", "Update-MpSignature"],
        { timeout: 300_000, windowsHide: true },
      );
      return { ok: true, message: "Microsoft Defender signature update requested.", engine: "defender" };
    }
    await exec("freshclam", [], { timeout: 300_000 });
    return { ok: true, message: "ClamAV signature database updated.", engine: "clamav" };
  } catch (err) {
    return { ok: false, message: `Signature update failed: ${describeError(err)}`, engine: engine.kind };
  }
}

// --- Real-time protection monitor -------------------------------------------

const protectionEvents: import("@nalorel/shared").ProtectionEvent[] = [];
let lastKnownRT: boolean | null | undefined = undefined;
let monitorTimer: NodeJS.Timeout | null = null;

/** Record a protection-state observation, noting a change from the last one. */
function observeProtection(realTimeProtection: boolean | null): void {
  if (lastKnownRT !== undefined && lastKnownRT !== realTimeProtection) {
    const message =
      realTimeProtection === true
        ? "Real-time protection is back on."
        : realTimeProtection === false
          ? "Real-time protection is OFF. Turn it back on in your OS antivirus settings."
          : "Real-time protection state could not be determined.";
    protectionEvents.unshift({ at: new Date().toISOString(), realTimeProtection, message });
    if (protectionEvents.length > 50) protectionEvents.length = 50;
    logger.warn("real-time protection state changed", { realTimeProtection });
  }
  lastKnownRT = realTimeProtection;
}

/** Check the engine now and begin monitoring if not already. */
export async function startProtectionMonitor(): Promise<void> {
  // The probe is an OS call and this function is started fire-and-forget, so a
  // failure must stop the monitor, not escape as an unhandled rejection.
  const status = await engineStatus().catch(() => null);
  if (status) observeProtection(status.realTimeProtection);
  if (monitorTimer) return;
  monitorTimer = setInterval(() => {
    void engineStatus()
      .then((s) => observeProtection(s.realTimeProtection))
      .catch(() => undefined);
  }, 5 * 60_000);
  monitorTimer.unref?.();
}

export function getProtectionEvents(): import("@nalorel/shared").ProtectionEvent[] {
  return protectionEvents.slice();
}

// --- Combined overview ------------------------------------------------------

export async function getAntivirusOverview(): Promise<import("@nalorel/shared").AntivirusOverview> {
  const [engine, products, history] = await Promise.all([
    selectEngine(),
    listSecurityProducts(),
    getThreatHistory(),
  ]);
  const status = await engineStatus();
  return {
    engine: engine.kind,
    engineName: engine.name,
    available: engine.available,
    reason: engine.reason ?? status.reason,
    realTimeProtection: status.realTimeProtection,
    signatureAgeDays: status.signatureAgeDays,
    productCount: products.products.length,
    recentThreats: history.records.slice(0, 10),
    protectionEvents: getProtectionEvents(),
    checkedAt: new Date().toISOString(),
    note:
      "This app is not an antivirus engine. It drives the real engine installed on this machine " +
      "(Microsoft Defender or ClamAV). Protection and removal are performed by that engine.",
  };
}
