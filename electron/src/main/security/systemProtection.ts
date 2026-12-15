/**
 * Firewall & system protection integration.
 *
 * WHAT THIS IS
 * An honest integration with the operating system's OWN protection features:
 *   - Windows Firewall profile status and opt-in changes (via Microsoft cmdlets)
 *   - Microsoft Defender Tamper Protection status (read-only - Microsoft owns it)
 *   - Secure Boot / BitLocker / UAC status for the user to review
 *   - package integrity: verifies the running app's files against a manifest hash
 *
 * WHAT THIS IS NOT
 * It is not a firewall driver, and it does not hide this application, block the
 * user's OS settings, or defend itself by destroying code. Software that fights
 * its owner or resists inspection is malware; this app does the opposite - it
 * reports facts and tells the user how to change them themselves. Every change
 * here is explicit, opt-in, and reversible through Windows Security.
 *
 * On non-Windows platforms, the status functions report "unavailable" with a
 * clear explanation rather than guessing.
 */

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { app } from "electron";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type {
  FirewallStatus,
  FirewallSetResult,
  TamperProtectionStatus,
  SystemIntegrityStatus,
  IntegrityCheck,
} from "@nalorel/shared";
import { logger } from "../logger.js";

const exec = promisify(execFile);

function pwsh(command: string, timeout = 15_000): Promise<{ stdout: string }> {
  return exec("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", command], {
    timeout,
    windowsHide: true,
  });
}

// --- Windows Firewall -------------------------------------------------------

const FIREWALL_MANAGE_HINT =
  "Windows Security → Firewall & network protection. Any change made here can be reverted there.";

export async function getFirewallStatus(): Promise<FirewallStatus> {
  if (process.platform !== "win32") {
    return {
      available: false,
      profiles: [],
      note: "Firewall profiles are managed by the OS on this platform and cannot be queried through a supported command here.",
      manageHint: "Use your operating system's firewall settings.",
    };
  }
  try {
    const { stdout } = await pwsh(
      "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress",
    );
    const raw = stdout.trim();
    const parsed = raw ? (JSON.parse(raw) as unknown) : [];
    const rows = Array.isArray(parsed) ? parsed : [parsed];
    const profiles = rows
      .filter((r): r is Record<string, unknown> => typeof r === "object" && r !== null)
      .map((r) => ({
        name: String(r.Name ?? "Unknown"),
        enabled: typeof r.Enabled === "boolean" ? r.Enabled : null,
      }));
    return {
      available: true,
      profiles,
      note:
        profiles.length === 0
          ? "No firewall profiles were reported."
          : "Live state read from Windows Firewall. This app manages it through Microsoft's own commands only.",
      manageHint: FIREWALL_MANAGE_HINT,
    };
  } catch (err) {
    return {
      available: false,
      profiles: [],
      note: `Windows Firewall could not be queried: ${err instanceof Error ? err.message : String(err)}`,
      manageHint: FIREWALL_MANAGE_HINT,
    };
  }
}

/** Enable one firewall profile. Explicit, opt-in, reversible. */
export async function setFirewallProfile(
  name: "Domain" | "Public" | "Private",
  enabled: boolean,
): Promise<FirewallSetResult> {
  if (process.platform !== "win32") {
    return { ok: false, applied: false, message: "Firewall control is only available on Windows." };
  }
  // Restrict to the three known profile names; never interpolate arbitrary text.
  const allowed = new Set(["Domain", "Public", "Private"]);
  if (!allowed.has(name)) {
    return { ok: false, applied: false, message: "Unknown firewall profile." };
  }
  try {
    await pwsh(`Set-NetFirewallProfile -Profile ${name} -Enabled ${enabled ? "True" : "False"}`);
    logger.info("firewall profile changed", { profile: name, enabled });
    return {
      ok: true,
      applied: true,
      message: `${name} firewall profile ${enabled ? "enabled" : "disabled"}. You can revert this in Windows Security.`,
    };
  } catch (err) {
    return {
      ok: false,
      applied: false,
      message: `Could not change the firewall profile (administrator rights may be required): ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

// --- Defender Tamper Protection --------------------------------------------

const TAMPER_MANAGE_HINT =
  "Windows Security → Virus & threat protection → Manage settings → Tamper Protection. Microsoft controls this setting.";

export async function getTamperProtectionStatus(): Promise<TamperProtectionStatus> {
  if (process.platform !== "win32") {
    return {
      available: false,
      enabled: null,
      note: "Defender Tamper Protection is a Windows feature and cannot be reported on this platform.",
      manageHint: "Use your OS antivirus settings.",
    };
  }
  try {
    // Tamper Protection is reported through the security-health provider, which
    // is more reliable than the older registry location. If it is not readable,
    // we say so rather than guessing.
    const { stdout } = await pwsh(
      "Get-MpComputerStatus | Select-Object IsTamperProtected | ConvertTo-Json -Compress",
    );
    const parsed = JSON.parse(stdout.trim()) as { IsTamperProtected?: boolean };
    if (typeof parsed.IsTamperProtected === "boolean") {
      return {
        available: true,
        enabled: parsed.IsTamperProtected,
        note: parsed.IsTamperProtected
          ? "Tamper Protection is on: Windows prevents changes to key Defender settings."
          : "Tamper Protection is off: malware could disable your antivirus. Turn it on in Windows Security.",
        manageHint: TAMPER_MANAGE_HINT,
      };
    }
  } catch {
    // fall through to unavailable
  }
  return {
    available: false,
    enabled: null,
    note: "This Windows build does not expose Tamper Protection state through a supported query. Check it manually in Windows Security.",
    manageHint: TAMPER_MANAGE_HINT,
  };
}

// --- System integrity checks ------------------------------------------------

async function secureBootCheck(): Promise<IntegrityCheck> {
  const hint = "PC settings → Security → Secure Boot (firmware/UEFI settings).";
  if (process.platform !== "win32") {
    return {
      id: "secure-boot",
      title: "Secure Boot",
      detail: "Not queryable through a supported command on this platform.",
      status: "unavailable",
      manageHint: hint,
    };
  }
  try {
    const { stdout } = await pwsh("Confirm-SecureBootUEFI", 10_000);
    const on = /True/i.test(stdout);
    return {
      id: "secure-boot",
      title: "Secure Boot",
      detail: on
        ? "Secure Boot is on: the PC checks boot components for tampering."
        : "Secure Boot is off: the PC will not verify boot components.",
      status: on ? "ok" : "warning",
      manageHint: hint,
    };
  } catch {
    return {
      id: "secure-boot",
      title: "Secure Boot",
      detail: "Could not determine Secure Boot state (it may be unsupported on this firmware).",
      status: "unavailable",
      manageHint: hint,
    };
  }
}

async function bitLockerCheck(): Promise<IntegrityCheck> {
  const hint = "Control Panel → BitLocker Drive Encryption, or Settings → Privacy & security → Device encryption.";
  if (process.platform !== "win32") {
    return {
      id: "bitlocker",
      title: "Drive encryption",
      detail: "Not queryable through a supported command on this platform.",
      status: "unavailable",
      manageHint: hint,
    };
  }
  try {
    const { stdout } = await pwsh("Get-BitLockerVolume | Select-Object MountPoint,ProtectionStatus | ConvertTo-Json -Compress", 10_000);
    const raw = stdout.trim();
    const parsed = raw ? (JSON.parse(raw) as unknown) : [];
    const rows = Array.isArray(parsed) ? parsed : [parsed];
    const encrypted = rows.some(
      (r) => (r as { ProtectionStatus?: number }).ProtectionStatus === 1,
    );
    return {
      id: "bitlocker",
      title: "Drive encryption (BitLocker)",
      detail: encrypted
        ? "At least one volume is protected by BitLocker."
        : "No BitLocker-protected volume was found. Encryption protects data if the device is lost or stolen.",
      status: encrypted ? "ok" : "warning",
      manageHint: hint,
    };
  } catch {
    return {
      id: "bitlocker",
      title: "Drive encryption (BitLocker)",
      detail: "Could not determine encryption state (BitLocker may not be available on this edition).",
      status: "unavailable",
      manageHint: hint,
    };
  }
}

async function uacCheck(): Promise<IntegrityCheck> {
  const hint = "Control Panel → User Account Control → Change UAC settings.";
  if (process.platform !== "win32") {
    return {
      id: "uac",
      title: "User Account Control",
      detail: "Windows-specific; not applicable on this platform.",
      status: "unavailable",
      manageHint: hint,
    };
  }
  try {
    const { stdout } = await pwsh(
      "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System').EnableLUA",
      10_000,
    );
    const on = stdout.trim() === "1";
    return {
      id: "uac",
      title: "User Account Control (UAC)",
      detail: on
        ? "UAC is on: apps ask before making privileged changes."
        : "UAC is off: apps can make privileged changes without asking.",
      status: on ? "ok" : "warning",
      manageHint: hint,
    };
  } catch {
    return {
      id: "uac",
      title: "User Account Control (UAC)",
      detail: "Could not determine UAC state.",
      status: "unavailable",
      manageHint: hint,
    };
  }
}

/**
 * Verify package integrity: hash the shipped bundles and compare with a manifest
 * written at build time. A mismatch means the installed files were modified -
 * we report it, never "self-destruct" or hide.
 */
async function packageIntegrityCheck(): Promise<IntegrityCheck> {
  const hint = "Reinstall Digital Guardian from the official installer to restore a verified copy.";
  try {
    // app.getAppPath() resolves to the app root in dev and to the asar root in
    // a packaged build. `resourcesPath/app` does not exist in an asar build.
    const manifestPath = join(app.getAppPath(), "integrity.json");
    const manifestRaw = await readFile(manifestPath, "utf8");
    const manifest = JSON.parse(manifestRaw) as { files?: Record<string, string> };
    const files = manifest.files ?? {};
    let mismatches = 0;
    for (const [rel, expected] of Object.entries(files)) {
      try {
        const buf = await readFile(join(app.getAppPath(), rel));
        const actual = createHash("sha256").update(buf).digest("hex");
        if (actual !== expected) mismatches += 1;
      } catch {
        mismatches += 1;
      }
    }
    return {
      id: "package-integrity",
      title: "Application file integrity",
      detail:
        mismatches === 0
          ? "Installed files match the signed-off build manifest."
          : `${mismatches} installed file(s) do not match the build manifest. The app may have been modified.`,
      status: mismatches === 0 ? "ok" : "warning",
      manageHint: hint,
    };
  } catch {
    return {
      id: "package-integrity",
      title: "Application file integrity",
      detail:
        "No integrity manifest is present in this build (development builds do not ship one). Package builds can include one.",
      status: "unavailable",
      manageHint: hint,
    };
  }
}

export async function getSystemIntegrityStatus(): Promise<SystemIntegrityStatus> {
  const [secureBoot, bitLocker, uac, integrity] = await Promise.all([
    secureBootCheck(),
    bitLockerCheck(),
    uacCheck(),
    packageIntegrityCheck(),
  ]);
  return {
    platform: process.platform,
    checkedAt: new Date().toISOString(),
    checks: [secureBoot, bitLocker, uac, integrity],
    note:
      "This app cannot hide itself, block OS settings, or destroy code to prevent inspection - that would be malware behaviour. " +
      "It reports facts, and every change is explicit, opt-in, and reversible by you in OS settings.",
  };
}
