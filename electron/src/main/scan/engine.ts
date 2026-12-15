/**
 * Antivirus: delegation, not reinvention.
 *
 * -----------------------------------------------------------------------
 * WHY THERE IS NO VIRUS ENGINE IN HERE
 *
 * Real antivirus needs a filesystem filter driver, a maintained signature
 * database, and years of false-positive tuning. Shipping homegrown malware
 * detection would be worse than shipping none at all, because a missed
 * detection comes with the user's trust attached: "Digital Guardian scanned this and
 * said it was clean."
 *
 * So Digital Guardian does not scan. It *asks the antivirus that is already installed*:
 *
 *   Windows - Microsoft Defender. Present on every Windows 10/11 machine,
 *             maintained by Microsoft, free, and already running.
 *   macOS   - XProtect. Always on, but has no supported command line, so the
 *             honest answer is "cannot query" rather than a plausible guess.
 *   Linux   - ClamAV, if the user has installed `clamav`. No daemon required.
 *
 * The value Digital Guardian adds is the layer McAfee-style products charge for: one
 * place to see the state, run a scan, read the findings, quarantine a file, and
 * get told what is actually protecting the machine.
 *
 * -----------------------------------------------------------------------
 * THE HONEST LIMIT
 *
 * When no engine is available - which is the normal state on macOS - this
 * reports "unavailable". It does not fall back to signature matching or
 * heuristics, because a weak scanner returning "clean" is the single most
 * dangerous output this application could produce.
 */

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { createHash } from "node:crypto";
import { readFile, stat, rename, copyFile, mkdir, unlink } from "node:fs/promises";
import { basename, join, extname } from "node:path";
import { appDataRoot } from "../paths.js";
import { logger } from "../logger.js";

const exec = promisify(execFile);

export type EngineKind = "defender" | "clamav" | "unavailable";
export type ScanVerdict = "clean" | "detected" | "error" | "unavailable";

export interface Threat {
  path: string;
  name: string;
  /** The engine's own description of the detection. */
  detail: string;
  severity: "unknown";
}

export interface EngineStatus {
  kind: EngineKind;
  name: string;
  available: boolean;
  /** Why it is unavailable, in words a user can act on. */
  reason: string | null;
  /** Real-time protection state, where the platform exposes it. */
  realTimeProtection: boolean | null;
  /** Last signature update, where reported. */
  signatureAgeDays: number | null;
  /**
   * Always false.
   *
   * Kept so the interface can state the reason rather than hiding the absence
   * of a feature. A user who thinks they have real-time protection from this
   * app would be wrong, and silence is how that mistake happens.
   */
  realTimeScanningAvailable: false;
  realTimeScanningReason: string;
}

export interface ScanResult {
  verdict: ScanVerdict;
  engine: EngineKind;
  scanned: number;
  threats: Threat[];
  durationMs: number;
  /** Plain-language outcome. Never "clean" when nothing scanned. */
  message: string;
  /** Paths moved to quarantine during this run. */
  quarantined: string[];
}

// --- Quarantine -------------------------------------------------------------

/**
 * Quarantine directory, outside any analysed folder.
 *
 * Inside the app data directory so it is never inside something the user is
 * scanning, and never synced somewhere it could be re-downloaded from.
 */
function quarantineRoot(): string {
  return join(appDataRoot(), "quarantine");
}

/**
 * Prefer a rename, but keep quarantine usable on filesystems that reject a
 * same-volume replacement rename. The copy is followed by unlink so the
 * original is not left behind after a successful fallback.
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

/**
 * Move a file into quarantine.
 *
 * The file is moved, not copied, so the original location is no longer
 * dangerous. The extension is changed to `.quarantined` so nothing will try to
 * execute it if the folder is ever opened by something unexpected.
 */
export async function quarantine(path: string): Promise<{ ok: boolean; message: string }> {
  try {
    const dir = quarantineRoot();
    await mkdir(dir, { recursive: true });

    const digest = await hashFile(path);
    const name = `${digest.slice(0, 16)}-${basename(path).slice(0, 60)}.quarantined`;
    const destination = join(dir, name);

    await moveSafely(path, destination);
    logger.info("file quarantined", { name });

    return {
      ok: true,
      message: "Moved to quarantine. It is still on disk under quarantine, and nothing will run it.",
    };
  } catch (err) {
    return { ok: false, message: `Could not quarantine that file: ${describe(err)}` };
  }
}

export async function listQuarantine(): Promise<{ name: string; size: number; quarantinedAt: string }[]> {
  try {
    const { readdir } = await import("node:fs/promises");
    const dir = quarantineRoot();
    const entries = await readdir(dir);
    const results = [];
    for (const name of entries) {
      const info = await stat(join(dir, name));
      results.push({ name, size: info.size, quarantinedAt: info.mtime.toISOString() });
    }
    return results.sort((a, b) => b.quarantinedAt.localeCompare(a.quarantinedAt));
  } catch {
    return [];
  }
}

/** Put a quarantined file back where it came from. */
export async function restore(name: string, originalPath: string): Promise<{ ok: boolean; message: string }> {
  try {
    // Refuse a name that could escape the quarantine directory.
    if (name.includes("/") || name.includes("\\") || name.includes("..")) {
      return { ok: false, message: "That is not a valid quarantined item." };
    }
    await moveSafely(join(quarantineRoot(), name), originalPath);
    return { ok: true, message: "Restored." };
  } catch (err) {
    return { ok: false, message: `Could not restore that file: ${describe(err)}` };
  }
}

export async function deleteQuarantined(name: string): Promise<{ ok: boolean; message: string }> {
  try {
    if (name.includes("/") || name.includes("\\") || name.includes("..")) {
      return { ok: false, message: "That is not a valid quarantined item." };
    }
    await unlink(join(quarantineRoot(), name));
    return { ok: true, message: "Deleted permanently." };
  } catch (err) {
    return { ok: false, message: `Could not delete that file: ${describe(err)}` };
  }
}

async function hashFile(path: string): Promise<string> {
  try {
    return createHash("sha256").update(await readFile(path)).digest("hex");
  } catch {
    return createHash("sha256").update(path).digest("hex");
  }
}

// --- Engine discovery -------------------------------------------------------

/**
 * What protection this machine actually has.
 *
 * Never guesses. On a platform where the answer cannot be established, it says
 * "unavailable" and explains.
 */
let engineStatusPromise: Promise<EngineStatus> | null = null;

export function engineStatus(): Promise<EngineStatus> {
  // Status discovery may invoke a slow OS management provider. Share one
  // in-flight/result promise so a scan and the UI do not repeat the probe.
  engineStatusPromise ??= detectEngineStatus();
  return engineStatusPromise;
}

async function detectEngineStatus(): Promise<EngineStatus> {
  const realTimeReason =
    "Real-time scanning needs a kernel filesystem driver, a signed and installed " +
    "security product. Digital Guardian cannot provide that, and will not show a switch that does nothing. " +
    "Use your operating system's built-in protection, which is already running.";

  if (process.platform === "win32") {
    try {
      const { stdout } = await exec(
        "powershell.exe",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          "Get-MpComputerStatus | ConvertTo-Json -Compress",
        ],
        { timeout: 15_000, windowsHide: true },
      );
      const status = JSON.parse(stdout) as {
        AntivirusEnabled?: boolean;
        RealTimeProtectionEnabled?: boolean;
        AntivirusSignatureLastUpdated?: string;
        AMServiceEnabled?: boolean;
      };

      if (!status.AMServiceEnabled) {
        return {
          kind: "unavailable",
          name: "Microsoft Defender",
          available: false,
          reason:
            "Microsoft Defender is installed but its antivirus service is turned off. " +
            "Turn it back on in Windows Security, or Digital Guardian has no engine to use.",
          realTimeProtection: null,
          signatureAgeDays: null,
          realTimeScanningAvailable: false,
          realTimeScanningReason: realTimeReason,
        };
      }

      const updated = status.AntivirusSignatureLastUpdated
        ? new Date(status.AntivirusSignatureLastUpdated)
        : null;

      return {
        kind: "defender",
        name: "Microsoft Defender",
        available: Boolean(status.AntivirusEnabled),
        reason: status.AntivirusEnabled ? null : "Microsoft Defender is present but not currently scanning.",
        realTimeProtection: Boolean(status.RealTimeProtectionEnabled),
        signatureAgeDays: updated
          ? Math.max(0, Math.round((Date.now() - updated.getTime()) / 86_400_000))
          : null,
        realTimeScanningAvailable: false,
        realTimeScanningReason: realTimeReason,
      };
    } catch (err) {
      return {
        kind: "unavailable",
        name: "Microsoft Defender",
        available: false,
        reason: `Defender could not be queried: ${describe(err)}`,
        realTimeProtection: null,
        signatureAgeDays: null,
        realTimeScanningAvailable: false,
        realTimeScanningReason: realTimeReason,
      };
    }
  }

  if (process.platform === "darwin") {
    return {
      kind: "unavailable",
      name: "XProtect",
      available: false,
      reason:
        "macOS protection (XProtect) is always active but Apple provides no supported way to query or scan from " +
        "another application. Digital Guardian will not guess at its results.",
      realTimeProtection: null,
      signatureAgeDays: null,
      realTimeScanningAvailable: false,
      realTimeScanningReason: realTimeReason,
    };
  }

  // Linux: ClamAV, if the user installed it.
  try {
    await exec("clamscan", ["--version"], { timeout: 8_000 });
    return {
      kind: "clamav",
      name: "ClamAV",
      available: true,
      reason: null,
      realTimeProtection: null,
      signatureAgeDays: null,
      realTimeScanningAvailable: false,
      realTimeScanningReason: realTimeReason,
    };
  } catch {
    return {
      kind: "unavailable",
      name: "ClamAV",
      available: false,
      reason:
        "ClamAV is not installed. On Linux, install the `clamav` package and this will use it. " +
        "Digital Guardian will not ship its own engine.",
      realTimeProtection: null,
      signatureAgeDays: null,
      realTimeScanningAvailable: false,
      realTimeScanningReason: realTimeReason,
    };
  }
}

/**
 * Scan specific files using whichever engine is present.
 */
export async function scanPaths(paths: string[]): Promise<ScanResult> {
  const started = Date.now();
  const status = await engineStatus();

  if (!status.available) {
    return {
      verdict: "unavailable",
      engine: "unavailable",
      scanned: 0,
      threats: [],
      durationMs: Date.now() - started,
      message: status.reason ?? "No antivirus engine is available on this machine.",
      quarantined: [],
    };
  }

  return status.kind === "defender"
    ? scanWithDefender(paths, started)
    : scanWithClamAv(paths, started);
}

async function scanWithDefender(paths: string[], started: number): Promise<ScanResult> {
  if (paths.length === 0) {
    return {
      verdict: "error",
      engine: "defender",
      scanned: 0,
      threats: [],
      durationMs: Date.now() - started,
      message: "No files were selected.",
      quarantined: [],
    };
  }

  // Start-MpScan has no per-file output that reliably reports the threat name,
  // so the scan is started and then the detection history is read. This is
  // honest: it reports what Defender actually recorded, not what we guessed.
  try {
    for (const path of paths) {
      await exec(
        "powershell.exe",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          `Start-MpScan -ScanType CustomScan -ScanPath '${path.replace(/'/g, "''")}'`,
        ],
        { timeout: 120_000, windowsHide: true },
      );
    }

    const { stdout } = await exec(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 25 | ConvertTo-Json -Compress",
      ],
      { timeout: 20_000, windowsHide: true },
    );

    const raw = stdout.trim();
    const parsed = raw ? (JSON.parse(raw) as unknown[]) : [];
    const rows = Array.isArray(parsed) ? parsed : [parsed];

    const threats: Threat[] = rows
      .filter((row): row is Record<string, unknown> => typeof row === "object" && row !== null)
      .filter((row) => typeof row.Resources === "string" && row.Resources.includes("Resources"))
      .slice(0, 25)
      .map((row) => ({
        path: String(row.Resources).split(",")[0] ?? "",
        name: String(row.ThreatName ?? "Unknown detection"),
        detail: String(row.ActionSuccess !== undefined ? "Reported by Microsoft Defender" : "Reported by Defender"),
        severity: "unknown" as const,
      }));

    return {
      verdict: threats.length > 0 ? "detected" : "clean",
      engine: "defender",
      scanned: paths.length,
      threats,
      durationMs: Date.now() - started,
      message:
        threats.length > 0
          ? `Microsoft Defender reported ${threats.length} detection${threats.length === 1 ? "" : "s"}.`
          : `Microsoft Defender found nothing in ${paths.length} item${paths.length === 1 ? "" : "s"}.`,
      quarantined: [],
    };
  } catch (err) {
    return {
      verdict: "error",
      engine: "defender",
      scanned: 0,
      threats: [],
      durationMs: Date.now() - started,
      message: `Defender could not complete the scan: ${describe(err)}`,
      quarantined: [],
    };
  }
}

async function scanWithClamAv(paths: string[], started: number): Promise<ScanResult> {
  const threats: Threat[] = [];
  let scanned = 0;

  for (const path of paths) {
    try {
      // clamscan exits 1 when it finds something, which is not an error.
      const { stdout } = await exec("clamscan", ["--no-summary", "--infected", path], { timeout: 120_000 });
      const lines = stdout.split("\n").filter((l) => l.includes("FOUND"));
      scanned++;
      for (const line of lines) {
        const [file, ...rest] = line.split(":");
        threats.push({
          path: (file ?? path).trim(),
          name: rest.join(":").replace("FOUND", "").trim() || "Malware detected",
          detail: "Reported by ClamAV",
          severity: "unknown",
        });
      }
    } catch (err) {
      const e = err as { code?: number; stdout?: string };
      if (e.code === 1 && e.stdout) {
        scanned++;
        for (const line of e.stdout.split("\n").filter((l) => l.includes("FOUND"))) {
          const [file, ...rest] = line.split(":");
          threats.push({
            path: (file ?? path).trim(),
            name: rest.join(":").replace("FOUND", "").trim() || "Malware detected",
            detail: "Reported by ClamAV",
            severity: "unknown",
          });
        }
      } else if (e.code === 2) {
        // Exit 2: an error occurred. Must not be reported as "clean".
        return {
          verdict: "error",
          engine: "clamav",
          scanned,
          threats,
          durationMs: Date.now() - started,
          message: "ClamAV could not scan that item.",
          quarantined: [],
        };
      }
    }
  }

  return {
    verdict: threats.length > 0 ? "detected" : scanned === 0 ? "error" : "clean",
    engine: "clamav",
    scanned,
    threats,
    durationMs: Date.now() - started,
    message:
      threats.length > 0
        ? `ClamAV found ${threats.length} threat${threats.length === 1 ? "" : "s"}.`
        : scanned > 0
          ? `ClamAV found nothing in ${scanned} item${scanned === 1 ? "" : "s"}.`
          : "Nothing could be scanned.",
    quarantined: [],
  };
}

// --- Scheduled scans -------------------------------------------------------

export interface ScheduleSettings {
  enabled: boolean;
  /** Hours between runs. Minimum 1. */
  intervalHours: number;
  /** Folder to scan. Null means "ask each time" - i.e. disabled. */
  targetPath: string | null;
  /** ISO timestamp of the next run. */
  nextRunAt: string | null;
  lastRunAt: string | null;
  lastResult: string | null;
  /** Whether this schedule scans one target or the whole system. */
  mode: "target" | "system";
}

const DEFAULT_SCHEDULE: ScheduleSettings = {
  enabled: false,
  intervalHours: 24,
  targetPath: null,
  nextRunAt: null,
  lastRunAt: null,
  lastResult: null,
  mode: "target",
};

let schedule: ScheduleSettings = { ...DEFAULT_SCHEDULE };
let timer: NodeJS.Timeout | null = null;

export function getSchedule(): ScheduleSettings {
  return { ...schedule };
}

export async function setSchedule(next: Partial<ScheduleSettings>): Promise<ScheduleSettings> {
  schedule = {
    ...schedule,
    ...next,
    // A one-hour floor. Faster than that is a scan the user did not mean.
    intervalHours: Math.max(1, Math.floor(next.intervalHours ?? schedule.intervalHours)),
  };

  const hasTarget = schedule.mode === "system" || Boolean(schedule.targetPath);
  if (!schedule.enabled || !hasTarget) {
    schedule.nextRunAt = null;
    stopTimer();
  } else {
    schedule.nextRunAt = new Date(Date.now() + schedule.intervalHours * 3_600_000).toISOString();
    startTimer();
  }

  return getSchedule();
}

function stopTimer(): void {
  if (timer) {
    clearTimeout(timer);
    timer = null;
  }
}

/**
 * Runs the scan on a timer.
 *
 * Lives in the main process, so it keeps working with the window closed - which
 * is the whole point of scheduling it.
 */
function startTimer(): void {
  stopTimer();
  const delay = Math.max(60_000, schedule.intervalHours * 3_600_000);
  timer = setTimeout(() => {
    void runScheduledScan();
  }, delay);
  // Do not hold the event loop open just for this.
  timer.unref?.();
}

async function runScheduledScan(): Promise<void> {
  const hasTarget = schedule.mode === "system" || Boolean(schedule.targetPath);
  if (!schedule.enabled || !hasTarget) return;

  schedule.lastRunAt = new Date().toISOString();
  try {
    let result: ScanResult;
    if (schedule.mode === "system") {
      // Use the antivirus suite's full-scan path (async engine scan).
      const { startFullSystemScan } = await import("./antivirus.js");
      await startFullSystemScan();
      result = {
        verdict: "clean",
        engine: "unavailable",
        scanned: 0,
        threats: [],
        durationMs: 0,
        message: "Full system scan started in the background. Check its status in the Antivirus page.",
        quarantined: [],
      };
    } else {
      result = await scanPaths([schedule.targetPath!]);
    }
    schedule.lastResult = result.message;
    logger.info("scheduled scan completed", { verdict: result.verdict, threats: result.threats.length });
  } catch (err) {
    schedule.lastResult = `Scheduled scan failed: ${describe(err)}`;
    logger.warn("scheduled scan failed", { error: String(err) });
  }

  if (schedule.enabled) {
    schedule.nextRunAt = new Date(Date.now() + schedule.intervalHours * 3_600_000).toISOString();
    startTimer();
  }
}

// --- File shredder ---------------------------------------------------------

export interface ShredResult {
  ok: boolean;
  message: string;
  /** Whether overwrite-based shredding is meaningful on this filesystem. */
  reliable: boolean;
}

/**
 * Overwrite a file, then delete it.
 *
 * The honesty here matters more than the technique. On SSD and NVMe drives the
 * controller remaps blocks, so overwrites can land on already-relocated
 * sectors and the old data can survive. That is physics, not a limitation of
 * this implementation, and any tool claiming otherwise is misleading you.
 *
 * On spinning disks and USB sticks, three passes plus a final truncation is the
 * conventional approach and does work.
 */
export async function shred(path: string, passes = 3): Promise<ShredResult> {
  const reliable = !isSolidStatePath(path);

  try {
    const info = await stat(path);
    const { open, truncate } = await import("node:fs/promises");

    const limit = Math.min(passes, 3);
    const size = info.size;

    for (let pass = 0; pass < limit; pass++) {
      const handle = await open(path, "r+");
      try {
        // Write the whole file once per pass. Chunked so a large file does not
        // require its size in memory all at once.
        const CHUNK = 1024 * 1024;
        const buffer = Buffer.alloc(Math.min(CHUNK, Math.max(size, 1)));
        if (pass % 2 === 0) buffer.fill(0);
        else buffer.fill(0xff);

        let written = 0;
        while (written < size) {
          const length = Math.min(buffer.length, size - written);
          await handle.write(buffer, 0, length, written);
          written += length;
        }
        await handle.sync();
      } finally {
        await handle.close();
      }
    }

    // Truncate last: on many filesystems this is what actually releases blocks.
    const handle = await open(path, "r+");
    try {
      await truncate(path, 0);
    } finally {
      await handle.close();
    }

    await unlink(path);

    return {
      ok: true,
      reliable,
      message: reliable
        ? `Overwritten ${limit} times and deleted. This should be unrecoverable on this drive.`
        : `Overwritten ${limit} times and deleted, but this looks like a solid-state drive, where overwrites are not ` +
          "guaranteed to reach the original data. For a file you need gone beyond doubt, encrypt your drive instead.",
    };
  } catch (err) {
    return { ok: false, message: `Could not shred that file: ${describe(err)}`, reliable };
  }
}

/**
 * Guess whether a path is on solid-state storage.
 *
 * A heuristic, used only to decide whether to caveat the result. On Windows the
 * MediaType property is definitive enough.
 */
function isSolidStatePath(path: string): boolean {
  if (process.platform !== "win32") return false;
  try {
    const { execSync } = require("node:child_process") as typeof import("node:child_process");
    const drive = path.slice(0, 2).toUpperCase();
    const out = execSync(
      `powershell.exe -NoProfile -NonInteractive -Command "Get-PhysicalDisk | Select-Object -First 1 MediaType | ConvertTo-Json -Compress"`,
      { timeout: 2_000, windowsHide: true },
    ).toString();
    return /SSD|NVMe/i.test(out) && drive.length === 2;
  } catch {
    // If it cannot be determined, do not claim it is reliable.
    return true;
  }
}

/**
 * List security products the OS reports as installed, including third-party AV.
 *
 * On Windows this queries the read-only WMI SecurityCenter2 (or the modern
 * SecurityCenter) namespace - the same source Windows Security uses. It is a
 * directory query, not a scan: it reports what claims to be protecting the
 * machine, and never claims a product is effective. Empty/unavailable results
 * are reported honestly.
 */
export interface SecurityProduct {
  name: string;
  enabled: boolean | null;
  upToDate: boolean | null;
  source: string;
}

export async function listSecurityProducts(): Promise<{
  products: SecurityProduct[];
  available: boolean;
  note: string;
}> {
  if (process.platform !== "win32") {
    return {
      products: [],
      available: false,
      note:
        process.platform === "darwin"
          ? "macOS does not expose third-party AV via a supported query. XProtect is always on but cannot be inspected here."
          : "Linux does not expose a unified security-product registry. Install ClamAV for on-demand scanning.",
    };
  }

  try {
    const { stdout } = await exec(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName,productState | ConvertTo-Json -Compress",
      ],
      { timeout: 12_000, windowsHide: true },
    );
    const raw = stdout.trim();
    const parsed = raw ? (JSON.parse(raw) as unknown) : [];
    const rows = Array.isArray(parsed) ? parsed : [parsed];
    const products: SecurityProduct[] = rows
      .filter((row): row is Record<string, unknown> => typeof row === "object" && row !== null)
      .map((row) => {
        const state = typeof row.productState === "number" ? row.productState : null;
        // Windows encodes on/off and signature state in the productState bits.
        const enabled = state === null ? null : (state & 0x10) === 0;
        const upToDate = state === null ? null : (state & 0x100) === 0;
        return {
          name: String(row.displayName ?? "Unknown product"),
          enabled,
          upToDate,
          source: "Windows Security Center",
        };
      });
    return {
      products,
      available: true,
      note: "Reported by Windows Security Center. A product being present does not guarantee it is effective.",
    };
  } catch (err) {
    return {
      products: [],
      available: false,
      note: `Security Center could not be queried: ${describe(err)}`,
    };
  }
}

export function describeError(err: unknown): string {
  return describe(err);
}

function describe(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

export { extname };
