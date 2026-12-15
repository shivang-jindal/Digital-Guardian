/**
 * Security hardening + quiet mode ("shut up").
 *
 * SECURITY HARDENING
 * Read-only audit of OS-level hardening settings the user can improve, plus
 * opt-in apply actions that harden the system. Everything is best-effort and
 * read-mostly: nothing is removed or changed without an explicit apply.
 *
 * QUIET MODE ("SHUT UP")
 * A toggle that suppresses non-critical notifications/alerts while keeping
 * protection active. Stored encrypted with OS safeStorage so it survives
 * restarts. When enabled, non-critical UI banners and non-fatal alerts are
 * suppressed; critical security findings still surface.
 */

import { existsSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { safeStorage } from "electron";
import { join } from "node:path";
import { appDataRoot } from "../paths.js";
import type {
  HardeningAudit,
  HardeningFinding,
  QuietModeState,
  ApplyHardeningResult,
  QuietModeResult,
} from "@nalorel/shared";

const exec = promisify(execFile);

function quietModePath(): string {
  return join(appDataRoot(), "quiet-mode.bin");
}
let quietCache: { enabled: boolean } | null = null;
let quietLoaded = false;

/** Run all hardening checks (read-only). */
export async function runSecurityAudit(): Promise<HardeningAudit> {
  const findings: HardeningFinding[] = [];

  // Windows Defender real-time protection
  if (process.platform === "win32") {
    try {
      const { stdout } = await exec(
        "powershell.exe",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled | ConvertTo-Json -Compress",
        ],
        { timeout: 10_000, windowsHide: true },
      );
      const parsed = JSON.parse(stdout.trim()) as { RealTimeProtectionEnabled?: boolean };
      const applied = parsed.RealTimeProtectionEnabled === true;
      findings.push({
        id: "defender-realtime",
        title: "Real-time protection",
        detail: "Real-time antivirus protection monitors files as they are accessed.",
        category: "antivirus",
        severity: applied ? "info" : "high",
        action:
          applied
            ? "Already enabled."
            : "Turn on real-time protection in Windows Security.",
        applied,
      });
    } catch {
      findings.push({
        id: "defender-realtime",
        title: "Real-time protection",
        detail: "Could not determine real-time protection state.",
        category: "antivirus",
        severity: "info",
        action: "Check Windows Security manually.",
        applied: false,
      });
    }
  }

  // Firewall status
  if (process.platform === "win32") {
    try {
      const { stdout } = await exec(
        "powershell.exe",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress",
        ],
        { timeout: 10_000, windowsHide: true },
      );
      const parsed = JSON.parse(stdout.trim()) as unknown[];
      const allEnabled = parsed.every((p) => (p as { Enabled?: boolean }).Enabled === true);
      const anyDisabled = parsed.some((p) => (p as { Enabled?: boolean }).Enabled === false);
      findings.push({
        id: "firewall",
        title: "Firewall",
        detail: allEnabled
          ? "Firewall is enabled on all network profiles."
          : anyDisabled
            ? "One or more network profiles have the firewall disabled."
            : "Unable to determine firewall state.",
        category: "network",
        severity: allEnabled ? "info" : "high",
        action: allEnabled ? "Already enabled." : "Turn on the firewall in Windows Security.",
        applied: allEnabled,
      });
    } catch {
      findings.push({
        id: "firewall",
        title: "Firewall",
        detail: "Could not determine firewall state.",
        category: "network",
        severity: "info",
        action: "Check your firewall settings manually.",
        applied: false,
      });
    }
  }

  // Automatic updates
  if (process.platform === "win32") {
    try {
      const { stdout } = await exec(
        "powershell.exe",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          "Get-WindowsUpdateStatus | Select-Object -First 1 | Select-Object UpdateStatus,NumberOfUpdates | ConvertTo-Json -Compress",
        ],
        { timeout: 15_000, windowsHide: true },
      );
      const parsed = JSON.parse(stdout.trim()) as { UpdateStatus?: number } | null;
      const applied = parsed?.UpdateStatus === 0; // 0 = NotInstalled means up to date
      findings.push({
        id: "windows-update",
        title: "Windows Update",
        detail: "Operating system updates are current.",
        category: "updates",
        severity: applied ? "info" : "medium",
        action: applied ? "Already up to date." : "Install pending Windows updates.",
        applied,
      });
    } catch {
      // Non-fatal; Windows Update status is optional context.
    }
  }

  return {
    checkedAt: new Date().toISOString(),
    platform: process.platform,
    findings,
    openCount: findings.filter((f) => !f.applied).length,
    limitations: [
      "This is a read-only audit. It reports what it can see and suggests fixes.",
      "Applying a fix requires an explicit confirm step; nothing is changed automatically.",
      "Not all hardening checks are available on every platform or Windows version.",
    ],
  };
}

/** Apply a single hardening fix by ID. */
export async function applyHardening(id: string): Promise<ApplyHardeningResult> {
  if (id === "defender-realtime" && process.platform === "win32") {
    try {
      await exec(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", "Set-MpPreference -DisableRealtimeMonitoring $false"],
        { timeout: 15_000, windowsHide: true },
      );
      return { ok: true, message: "Real-time protection enabled.", applied: true };
    } catch (err) {
      return {
        ok: false,
        message: `Could not enable real-time protection: ${describeError(err)}`,
        applied: false,
      };
    }
  }
  if (id === "firewall" && process.platform === "win32") {
    try {
      await exec(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True"],
        { timeout: 15_000, windowsHide: true },
      );
      return { ok: true, message: "Firewall enabled on all profiles.", applied: true };
    } catch (err) {
      return {
        ok: false,
        message: `Could not enable firewall: ${describeError(err)}`,
        applied: false,
      };
    }
  }
  return { ok: false, message: "Unknown hardening action or not applicable on this system.", applied: false };
}

// --- Quiet mode ("shut up") ----------------------------------------------

/** Test seam: reset the in-memory quiet-mode cache. */
export function __resetQuietCache(): void {
  quietCache = null;
  quietLoaded = false;
}

function secureStorageAvailable(): boolean {
  try {
    return safeStorage.isEncryptionAvailable();
  } catch {
    return false;
  }
}

function loadQuietMode(): boolean {
  if (quietLoaded) return quietCache?.enabled ?? false;
  quietLoaded = true;
  if (!existsSync(quietModePath())) {
    quietCache = { enabled: false };
    return false;
  }
  try {
    if (!secureStorageAvailable()) {
      quietCache = { enabled: false };
      return false;
    }
    const blob = readFileSync(quietModePath());
    const decrypted = safeStorage.decryptString(blob);
    quietCache = JSON.parse(decrypted) as { enabled: boolean };
    return quietCache.enabled === true;
  } catch {
    quietCache = { enabled: false };
    return false;
  }
}

function persistQuietMode(enabled: boolean): void {
  quietCache = { enabled };
  quietLoaded = true;
  const file = quietModePath();
  if (!secureStorageAvailable()) {
    throw new Error("OS secure storage is not available.");
  }
  const encrypted = safeStorage.encryptString(JSON.stringify({ enabled }));
  writeFileSync(file, encrypted, { mode: 0o600 });
  try {
    chmodSync(file, 0o600);
  } catch {
    // Windows does not implement POSIX modes.
  }
}

export function getQuietMode(): QuietModeState {
  const enabled = loadQuietMode();
  return {
    enabled,
    since: enabled ? new Date().toISOString() : null,
  };
}

export function setQuietMode(enabled: boolean): QuietModeResult {
  persistQuietMode(enabled);
  return {
    enabled,
    message: enabled
      ? "Quiet mode enabled. Non-critical alerts are silenced; critical alerts still show."
      : "Quiet mode disabled. All alerts are shown.",
  };
}

function describeError(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}
