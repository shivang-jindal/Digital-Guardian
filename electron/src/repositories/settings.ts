/**
 * Application settings.
 *
 * Plain key/value on purpose. Every value here is a preference the user can see
 * and change; credentials never come near this table (they live in an
 * OS-encrypted file) and neither do secrets of any kind.
 */

import type { Db } from "../database/connection.js";
import type { Settings } from "@nalorel/shared";

export const DEFAULT_SETTINGS: Settings = {
  theme: "system",
  retentionDays: 90,
  // Sending anything the user typed to a third party is opt-in, every time.
  allowExternalAiByDefault: false,
  // Reserved for a future local model. Currently a no-op that the UI reports as
  // unavailable rather than pretending a model is loaded.
  localAiEnabled: false,
  // Outbound fetching of user-supplied URLs is the single largest SSRF surface
  // in the product, so it is off until the user turns it on deliberately.
  performPageFetch: false,
  telemetryEnabled: false,
  currency: "USD",
};

const NUMERIC_KEYS = new Set(["retentionDays"]);
const BOOLEAN_KEYS = new Set([
  "allowExternalAiByDefault",
  "localAiEnabled",
  "performPageFetch",
  "telemetryEnabled",
]);

export function getSettings(db: Db): Settings {
  const rows = db.prepare(`SELECT key, value FROM settings`).all<{ key: string; value: string }>();
  const stored = Object.fromEntries(rows.map((r) => [r.key, r.value]));

  const out = { ...DEFAULT_SETTINGS };
  for (const [key, raw] of Object.entries(stored)) {
    if (!(key in DEFAULT_SETTINGS)) continue;
    if (NUMERIC_KEYS.has(key)) {
      const n = Number(raw);
      if (Number.isFinite(n)) (out as Record<string, unknown>)[key] = n;
    } else if (BOOLEAN_KEYS.has(key)) {
      (out as Record<string, unknown>)[key] = raw === "true" || raw === "1";
    } else {
      (out as Record<string, unknown>)[key] = raw;
    }
  }
  return out;
}

export function updateSettings(db: Db, patch: Partial<Settings>): Settings {
  const stmt = db.prepare(
    `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now'))
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')`,
  );

  db.transaction(() => {
    for (const [key, value] of Object.entries(patch)) {
      // Only known keys, and never a credential: this is the boundary where a
      // renderer-supplied object stops being able to invent new settings.
      if (!(key in DEFAULT_SETTINGS) || value === undefined || value === null) continue;
      stmt.run(key, typeof value === "boolean" ? String(value) : String(value));
    }
  });

  return getSettings(db);
}