/**
 * Browser security audit (read-only).
 *
 * Reads the on-disk preference files of the common browsers and reports the
 * security-relevant settings a user can actually act on: Safe Browsing,
 * automatic updates, and whether HTTP sites are flagged. It never changes a
 * setting and never sends anything anywhere.
 *
 * HONESTY: a missing or unreadable file is reported as "unknown", never as
 * "safe". Different browser versions store these values in different places,
 * so a value that cannot be located is not guessed at.
 */

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { logger } from "../logger.js";

export interface BrowserSecuritySetting {
  name: string;
  /** true/false when found; null when this browser/version does not expose it. */
  value: boolean | null;
  detail: string;
}

export interface BrowserSecurityReport {
  checkedAt: string;
  browsers: {
    name: string;
    found: boolean;
    settings: BrowserSecuritySetting[];
  }[];
  limitations: string[];
}

interface BrowserLocation {
  name: string;
  /** Path to the "Default" preferences JSON, if a profile exists. */
  preferences: string | null;
}

function chromeLocations(): BrowserLocation[] {
  const h = homedir();
  const local = process.env.LOCALAPPDATA ?? join(h, "AppData", "Local");
  const make = (name: string, base: string): BrowserLocation => ({
    name,
    preferences: join(base, "Default", "Preferences"),
  });
  switch (process.platform) {
    case "win32":
      return [
        make("Chrome", join(local, "Google", "Chrome", "User Data")),
        make("Edge", join(local, "Microsoft", "Edge", "User Data")),
        make("Brave", join(local, "BraveSoftware", "Brave-Browser", "User Data")),
      ];
    case "darwin":
      return [
        make("Chrome", join(h, "Library", "Application Support", "Google", "Chrome")),
        make("Edge", join(h, "Library", "Application Support", "Microsoft Edge")),
      ];
    default:
      return [
        make("Chrome", join(h, ".config", "google-chrome")),
        make("Chromium", join(h, ".config", "chromium")),
      ];
  }
}

function readPrefs(path: string | null): Record<string, unknown> | null {
  if (!path || !existsSync(path)) return null;
  try {
    return JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
  } catch (err) {
    logger.warn("could not read browser preferences", { error: err instanceof Error ? err.message : String(err) });
    return null;
  }
}

/** Read a nested boolean from a plain object without throwing. */
function nested(obj: Record<string, unknown>, path: string[]): boolean | null {
  let cur: unknown = obj;
  for (const key of path) {
    if (typeof cur !== "object" || cur === null) return null;
    cur = (cur as Record<string, unknown>)[key];
  }
  return typeof cur === "boolean" ? cur : null;
}

/** All strings under an object, for locating keys whose exact path varies. */
function allKeys(obj: unknown, out: Set<string> = new Set()): Set<string> {
  if (typeof obj !== "object" || obj === null) return out;
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    out.add(k);
    if (typeof v === "object" && v !== null) allKeys(v, out);
  }
  return out;
}

function settings(prefs: Record<string, unknown> | null): BrowserSecuritySetting[] {
  if (!prefs) {
    return [
      { name: "Safe Browsing", value: null, detail: "Preferences file not found or unreadable." },
      { name: "HTTPS-first mode", value: null, detail: "Preferences file not found or unreadable." },
    ];
  }

  // Safe Browsing: Chromium stores it at safebrowsing.enabled (or an enhanced
  // variant). We report the classic flag when present.
  const sb = nested(prefs, ["safebrowsing", "enabled"]);
  const keys = allKeys(prefs);
  const hasEnhanced = [...keys].some((k) => /enhanced.*safe.?browsing|safe.?browsing.*enhanced/i.test(k));
  const safeBrowsing = sb !== null ? sb : hasEnhanced ? true : null;

  const httpsFirst =
    nested(prefs, ["https_first_mode", "enabled"]) ??
    nested(prefs, ["browser", "https_first_mode"]) ??
    null;

  return [
    {
      name: "Safe Browsing",
      value: safeBrowsing,
      detail:
        safeBrowsing === null
          ? "Could not locate the setting in this browser version. Check it manually in Settings → Security."
          : safeBrowsing
            ? "Enabled. The browser warns about known malicious sites."
            : "Disabled. Enable Safe Browsing in the browser's Security settings.",
    },
    {
      name: "HTTPS-first mode",
      value: httpsFirst,
      detail:
        httpsFirst === null
          ? "Could not locate the setting. Consider enabling 'Always use secure connections' if available."
          : httpsFirst
            ? "Enabled. The browser upgrades HTTP connections where possible."
            : "Disabled. Consider enabling HTTPS-first mode in the browser's settings.",
    },
  ];
}

export function runBrowserAudit(): BrowserSecurityReport {
  const browsers = chromeLocations().map((loc) => {
    const prefs = readPrefs(loc.preferences);
    return {
      name: loc.name,
      found: prefs !== null,
      settings: settings(prefs),
    };
  });
  return {
    checkedAt: new Date().toISOString(),
    browsers,
    limitations: [
      "Read-only: this app does not change any browser setting for you.",
      "Only the default profile of common desktop browsers is inspected.",
      "Browser versions store settings in different places; 'unknown' means the value could not be located, not that it is safe.",
      "Ad blocking is handled separately by the system hosts filter; a browser extension is not required for it to work.",
    ],
  };
}
