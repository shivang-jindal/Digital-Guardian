/**
 * The personal security checklist.
 *
 * Progress only. This table has no column for a password, a recovery code or a
 * secret, and the API rejects any note that looks like one is being stored, so
 * "the user's own data" can never quietly become a credential store.
 */

import type { Db } from "../database/connection.js";
import type { ChecklistItemView } from "@nalorel/shared";

/** Product copy lives with the feature, not in the renderer. */
export const CHECKLIST_DEFINITIONS: {
  key: string;
  title: string;
  detail: string;
  category: string;
}[] = [
  {
    key: "unique_passwords",
    title: "Use a different password for every account",
    detail:
      "Reuse is what turns one leaked site into a compromised email, then every account that email can reach.",
    category: "accounts",
  },
  {
    key: "password_manager",
    title: "Use a password manager",
    detail:
      "Strong, unique passwords are only practical if something remembers them for you.",
    category: "accounts",
  },
  {
    key: "mfa",
    title: "Turn on multi-factor authentication",
    detail:
      "Prefer an authenticator app or a hardware key over SMS, which is vulnerable to SIM swapping.",
    category: "accounts",
  },
  {
    key: "recovery_options",
    title: "Check your account recovery options",
    detail:
      "Make sure the recovery email and phone are ones you still control, and are not shared with anyone else.",
    category: "accounts",
  },
  {
    key: "software_updates",
    title: "Keep your operating system and apps updated",
    detail:
      "Most exploited vulnerabilities already have a fix available before they are abused.",
    category: "device",
  },
  {
    key: "device_lock",
    title: "Lock your screen automatically",
    detail:
      "A short timeout protects an unattended machine from anyone who walks past it.",
    category: "device",
  },
  {
    key: "suspicious_login_awareness",
    title: "Know how to review recent account activity",
    detail:
      "Find the login-history page now, while nothing is wrong, so it is easy to use later.",
    category: "awareness",
  },
  {
    key: "phishing_awareness",
    title: "Treat unexpected login requests as suspicious",
    detail:
      "Open the service yourself instead of following the link in the message that prompted the login.",
    category: "awareness",
  },
  {
    key: "privacy_settings",
    title: "Review privacy and tracking settings",
    detail:
      "Check the defaults on the platforms you use most; they usually favour collection, not privacy.",
    category: "privacy",
  },
  {
    key: "recovery_planning",
    title: "Plan how you would recover a lost account",
    detail:
      "Know which email address and phone number each important account depends on.",
    category: "accounts",
  },
];

/** Seeded on first run so the list is complete from the start. */
export function seedChecklist(db: Db): void {
  const stmt = db.prepare(
    `INSERT INTO privacy_checklist (key, completed) VALUES (?, 0) ON CONFLICT(key) DO NOTHING`,
  );
  db.transaction(() => {
    for (const item of CHECKLIST_DEFINITIONS) stmt.run(item.key);
  });
}

export function getChecklist(db: Db): ChecklistItemView[] {
  const rows = db
    .prepare(`SELECT key, completed, note, updated_at FROM privacy_checklist`)
    .all<{ key: string; completed: number; note: string | null; updated_at: string | null }>();
  const state = new Map(rows.map((r) => [r.key, r]));

  return CHECKLIST_DEFINITIONS.map((def) => {
    const stored = state.get(def.key);
    return {
      ...def,
      completed: stored?.completed === 1,
      note: stored?.note ?? null,
      updatedAt: stored?.updated_at ?? null,
    };
  });
}

export function updateChecklistItem(
  db: Db,
  key: string,
  completed: boolean,
  note?: string | null,
): void {
  if (!CHECKLIST_DEFINITIONS.some((d) => d.key === key)) {
    throw new Error("That checklist item is not recognised.");
  }
  db.prepare(
    `INSERT INTO privacy_checklist (key, completed, note, updated_at)
     VALUES (?, ?, ?, datetime('now'))
     ON CONFLICT(key) DO UPDATE SET completed = excluded.completed,
                                    note = excluded.note,
                                    updated_at = datetime('now')`,
  ).run(key, completed ? 1 : 0, note ?? null);
}