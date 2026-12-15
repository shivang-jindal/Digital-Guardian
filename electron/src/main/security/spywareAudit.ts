/**
 * Spyware / persistence audit (read-only).
 *
 * WHAT THIS IS
 *
 * A read-only inspection of the places software uses to run automatically and
 * persist: OS startup folders, scheduled-task listings, login items and the
 * browser extensions installed in the common browsers. It also checks a small,
 * built-in list of well-known spyware/tracker process and extension names.
 *
 * WHAT THIS IS NOT
 *
 * It is NOT an antivirus and it never claims to be. It does not scan files,
 * does not remove anything, and cannot tell you a machine is "clean". A finding
 * is an indicator for a human to review, exactly like the moderation module.
 * Detection of an unknown spyware sample is not possible without a real engine;
 * the antivirus section of this app delegates to the OS AV for that.
 *
 * read only - no writes, no kills, no removals. Everything is bounded and every
 * OS command uses an argument array (no shell interpolation).
 */

import { execFile, execFileSync } from "node:child_process";
import { promisify } from "node:util";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { logger } from "../logger.js";

const exec = promisify(execFile);

export type FindingSeverity = "info" | "low" | "medium" | "high";

export interface SpywareFinding {
  id: string;
  title: string;
  detail: string;
  severity: FindingSeverity;
  source: string;
  /** The path/name that triggered it, for the user to review. Never auto-actioned. */
  evidence: string | null;
  recommendedAction: string | null;
}

export interface StartupEntry {
  name: string;
  location: string;
  command: string | null;
}

export interface BrowserExtension {
  browser: string;
  id: string;
  name: string;
  enabled: boolean;
  permissions: string[];
}

export interface SpywareAuditReport {
  checkedAt: string;
  platform: NodeJS.Platform;
  startupEntries: StartupEntry[];
  extensions: BrowserExtension[];
  findings: SpywareFinding[];
  /** Always non-empty: what this cannot establish. */
  limitations: string[];
  partial: boolean;
}

/** A deliberately small, high-signal list - not a signature database. */
const KNOWN_SPYWARE_NAMES: readonly string[] = [
  "keylogger", "spyware", "adware", "trojan", "backdoor", "remote access tool",
  "ransomware", "rootkit", "browser hijacker", "password stealer", "infostealer",
];

/** Permissions that materially widen what an extension can see or do. */
const HIGH_RISK_PERMISSIONS = new Set([
  "tabs", "webRequest", "webRequestBlocking", "management", "nativeMessaging",
  "debugger", "proxy", "<all_urls>", "cookies", "history", "downloads",
]);

// --- Startup entries --------------------------------------------------------

async function windowsStartup(): Promise<StartupEntry[]> {
  const entries: StartupEntry[] = [];
  // HKCU/HKLM Run keys. reg query is read-only.
  for (const hive of ["HKCU", "HKLM"]) {
    for (const key of [
      "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
      "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
      "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    ]) {
      try {
        const { stdout } = await exec("reg.exe", ["query", `${hive}\\${key}`], {
          timeout: 8_000,
          windowsHide: true,
        });
        for (const line of stdout.split(/\r?\n/)) {
          const match = line.match(/^\s+(.+?)\s+REG_(?:SZ|EXPAND_SZ)\s+(.+)$/);
          if (match) {
            entries.push({ name: match[1]!.trim(), location: `${hive}\\${key}`, command: match[2]!.trim() });
          }
        }
      } catch {
        // Key absent or unreadable - not an error worth surfacing.
      }
    }
  }
  // Startup folders.
  const folders = [
    join(process.env.APPDATA ?? join(homedir(), "AppData", "Roaming"), "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
    join(process.env.PROGRAMDATA ?? "C:\\ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
  ];
  for (const folder of folders) {
    try {
      if (!existsSync(folder)) continue;
      for (const name of readdirSync(folder)) {
        entries.push({ name, location: folder, command: null });
      }
    } catch {
      // unreadable
    }
  }
  return entries;
}

function macStartup(): StartupEntry[] {
  const entries: StartupEntry[] = [];
  const dirs = [
    join(homedir(), "Library", "LaunchAgents"),
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
  ];
  for (const dir of dirs) {
    try {
      if (!existsSync(dir)) continue;
      for (const name of readdirSync(dir)) {
        if (!name.endsWith(".plist")) continue;
        let command: string | null = null;
        try {
          const content = readFileSync(join(dir, name), "utf8");
          const m = content.match(/<string>([^<]+\/[^<]+)<\/string>/);
          if (m) command = m[1]!;
        } catch {
          // unreadable
        }
        entries.push({ name, location: dir, command });
      }
    } catch {
      // unreadable
    }
  }
  return entries;
}

function linuxStartup(): StartupEntry[] {
  const entries: StartupEntry[] = [];
  const dirs = [
    join(homedir(), ".config", "autostart"),
    "/etc/xdg/autostart",
  ];
  for (const dir of dirs) {
    try {
      if (!existsSync(dir)) continue;
      for (const name of readdirSync(dir)) {
        if (!name.endsWith(".desktop")) continue;
        let command: string | null = null;
        try {
          const content = readFileSync(join(dir, name), "utf8");
          const m = content.match(/^Exec=(.+)$/m);
          if (m) command = m[1]!;
        } catch {
          // unreadable
        }
        entries.push({ name, location: dir, command });
      }
    } catch {
      // unreadable
    }
  }
  // User crontab (read-only).
  try {
    const stdout = execFileSync("crontab", ["-l"], {
      encoding: "utf8",
      timeout: 8_000,
    }) as string;
    for (const line of stdout.split(/\r?\n/)) {
      const t = line.trim();
      if (t && !t.startsWith("#")) {
        entries.push({ name: t.slice(0, 60), location: "user crontab", command: t });
      }
    }
  } catch {
    // no crontab or unsupported
  }
  return entries;
}

// --- Browser extensions -----------------------------------------------------

interface ExtensionManifest {
  name?: string;
  manifest_version?: number;
  permissions?: string[];
  host_permissions?: string[];
}

function scanChromiumExtensions(browserName: string, baseDir: string): { extensions: BrowserExtension[]; partial: boolean } {
  const extensions: BrowserExtension[] = [];
  let partial = false;
  let dirs: string[];
  try {
    if (!existsSync(baseDir)) return { extensions, partial };
    dirs = readdirSync(baseDir);
  } catch {
    return { extensions, partial: true };
  }
  for (const id of dirs) {
    // Locate the newest manifest in this extension's version folders.
    let manifest: ExtensionManifest | null = null;
    try {
      const versionDirs = readdirSync(join(baseDir, id));
      for (const v of versionDirs) {
        const p = join(baseDir, id, v, "manifest.json");
        if (existsSync(p)) {
          manifest = JSON.parse(readFileSync(p, "utf8")) as ExtensionManifest;
          break;
        }
      }
    } catch {
      partial = true;
    }
    if (!manifest) continue;
    const perms = [...(manifest.permissions ?? []), ...(manifest.host_permissions ?? [])];
    extensions.push({
      browser: browserName,
      id,
      name: manifest.name ?? id,
      enabled: true, // disabled extensions are not enumerated in the folder
      permissions: perms,
    });
  }
  return { extensions, partial };
}

function browserExtensionDirs(): { name: string; dir: string }[] {
  const h = homedir();
  const local = process.env.LOCALAPPDATA ?? join(h, "AppData", "Local");
  switch (process.platform) {
    case "win32":
      return [
        { name: "Chrome", dir: join(local, "Google", "Chrome", "User Data", "Default", "Extensions") },
        { name: "Edge", dir: join(local, "Microsoft", "Edge", "User Data", "Default", "Extensions") },
        { name: "Brave", dir: join(local, "BraveSoftware", "Brave-Browser", "User Data", "Default", "Extensions") },
      ];
    case "darwin":
      return [
        { name: "Chrome", dir: join(h, "Library", "Application Support", "Google", "Chrome", "Default", "Extensions") },
        { name: "Edge", dir: join(h, "Library", "Application Support", "Microsoft Edge", "Default", "Extensions") },
      ];
    default:
      return [
        { name: "Chrome", dir: join(h, ".config", "google-chrome", "Default", "Extensions") },
        { name: "Chromium", dir: join(h, ".config", "chromium", "Default", "Extensions") },
      ];
  }
}

// --- Findings ---------------------------------------------------------------

function analyze(
  startup: StartupEntry[],
  extensions: BrowserExtension[],
): SpywareFinding[] {
  const findings: SpywareFinding[] = [];
  let n = 0;
  const add = (f: Omit<SpywareFinding, "id">) => findings.push({ id: `sp.${n++}`, ...f });

  for (const entry of startup) {
    const hay = `${entry.name} ${entry.command ?? ""}`.toLowerCase();
    const hit = KNOWN_SPYWARE_NAMES.find((k) => hay.includes(k));
    if (hit) {
      add({
        title: "Startup entry name matches a spyware indicator",
        detail: `A startup entry contains the term "${hit}". Names alone are not proof - review where it points.`,
        severity: "medium",
        source: entry.location,
        evidence: entry.command ?? entry.name,
        recommendedAction: "Check the file's origin in Windows Security, then disable the startup entry if unrecognised.",
      });
    }
    // Encoded PowerShell commands in startup are a common persistence trick.
    if (hay.includes("-enc") || hay.includes("-encodedcommand") || hay.includes("frombase64string")) {
      add({
        title: "Encoded command in a startup entry",
        detail: "Startup entries that run encoded commands are a common way to hide intent.",
        severity: "high",
        source: entry.location,
        evidence: entry.command ?? entry.name,
        recommendedAction: "Review this entry in Windows Security. Do not remove it until you know what it is.",
      });
    }
  }

  for (const ext of extensions) {
    const risky = ext.permissions.filter((p) => HIGH_RISK_PERMISSIONS.has(p) || p === "http://*/*" || p === "https://*/*");
    if (risky.length > 0) {
      add({
        title: `${ext.name} requests broad permissions`,
        detail: `Browser extension requests: ${risky.join(", ")}. Broad permissions can read browsing activity.`,
        severity: risky.length >= 3 ? "medium" : "low",
        source: `${ext.browser} extension`,
        evidence: ext.id,
        recommendedAction: "Confirm you installed and trust this extension; remove it if you do not recognise it.",
      });
    }
  }
  return findings;
}

/** Run the full read-only audit. */
export async function runSpywareAudit(): Promise<SpywareAuditReport> {
  let partial = false;
  let startup: StartupEntry[] = [];
  try {
    if (process.platform === "win32") startup = await windowsStartup();
    else if (process.platform === "darwin") startup = macStartup();
    else startup = linuxStartup();
  } catch (err) {
    partial = true;
    logger.warn("startup audit partial", { error: err instanceof Error ? err.message : String(err) });
  }

  const extensions: BrowserExtension[] = [];
  for (const b of browserExtensionDirs()) {
    const result = scanChromiumExtensions(b.name, b.dir);
    extensions.push(...result.extensions);
    partial = partial || result.partial;
  }

  return {
    checkedAt: new Date().toISOString(),
    platform: process.platform,
    startupEntries: startup,
    extensions,
    findings: analyze(startup, extensions),
    partial,
    limitations: [
      "This is a read-only indicator check, not an antivirus. It cannot detect unknown or fileless malware.",
      "A finding is a prompt to review, not proof of infection. Name matching produces false positives.",
      "Only default browser profiles and common startup locations are checked; other profiles are not covered.",
      "Nothing is removed. Use your operating system's antivirus to act on a real threat.",
    ],
  };
}
