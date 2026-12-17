/**
 * Backup and restore of the local database.
 *
 * WHY THIS EXISTS
 *
 * Everything the application knows about a user's analyses, reports, incident
 * cases and checklist lives in one SQLite file. Losing it means losing the
 * record, and moving to a new machine means starting over - unless there is a
 * way to take it with you. `AppStatus.lastBackupAt` has been part of the
 * contract since the beginning with nothing behind it; this is the module that
 * fills it in.
 *
 * WHY JSON AND NOT A COPY OF THE SQLITE FILE
 *
 * A raw copy of the database is only restorable into the exact schema that
 * wrote it, is unsafe to take while the connection is open, and cannot be
 * inspected. A JSON document is readable, diffable, survives a schema
 * migration, and can be merged back row by row.
 *
 * WHAT IS DELIBERATELY ABSENT
 *
 * Credentials, the local unlock passphrase, the sign-in session, password
 * manager entries, authenticator secrets, the vault and the licence state are
 * all encrypted with the operating system's credential store, which is bound
 * to one machine. Their ciphertext is useless elsewhere and their plaintext
 * has no business in a portable file. The backup states this in its own
 * contents rather than leaving it to the documentation.
 *
 * HOW RESTORE STAYS SAFE
 *
 * Content rows (analyses, reports, cases, notes, audit events) are merged: an
 * existing row is never overwritten or deleted, so restoring the wrong file -
 * or the same file twice - cannot destroy what is already there. Preference
 * rows (settings and the checklist) are replaced, because "restore" there means
 * making this machine match the backup rather than keeping a stale default,
 * and the interface says so before it runs.
 *
 * Table and column names come from this file's own allowlist and from
 * `PRAGMA table_info`, never from the backup, and values are always bound
 * parameters, so a hostile backup cannot inject SQL. A constraint failure rolls
 * the whole restore back and reports that nothing was changed.
 */

import { readFile, stat, writeFile } from "node:fs/promises";
import { basename } from "node:path";
import { z } from "zod";
import type { BackupResult, BackupRow, BackupTableSummary, RestoreResult } from "@nalorel/shared";
import { BACKUP_FORMAT, BACKUP_SCHEMA_VERSION } from "@nalorel/shared";
import type { Db, SqlValue } from "../database/connection.js";
import { AppError } from "../lib/errors.js";
import { logger } from "./logger.js";

/**
 * Tables included, parents before children so foreign keys hold during a
 * restore. This list is the allowlist: a table not named here cannot be
 * written to, whatever the backup file says.
 *
 * `merge` keeps the local row when the key already exists. `replace` overwrites
 * it: preferences and checklist progress are what a restore exists to bring
 * back, and a fresh install seeds the checklist with defaults, so keeping the
 * local row would silently restore nothing.
 */
const BACKUP_TABLES: { table: string; label: string; mode: "merge" | "replace" }[] = [
  { table: "analyses", label: "Analyses and their findings", mode: "merge" },
  { table: "reports", label: "Saved reports", mode: "merge" },
  { table: "moderation_cases", label: "Incident cases", mode: "merge" },
  { table: "moderation_notes", label: "Case notes", mode: "merge" },
  { table: "settings", label: "Preferences", mode: "replace" },
  { table: "privacy_checklist", label: "Security checklist", mode: "replace" },
  { table: "audit_events", label: "Activity log", mode: "merge" },
];

/**
 * Install-local settings keys that must not travel.
 *
 * `backup.last_created_at` describes this installation, not the user's data:
 * restoring it from an old file would make the interface claim a backup that
 * was never taken here.
 */
const LOCAL_ONLY_SETTINGS_PREFIX = "backup.";

const LAST_BACKUP_KEY = "backup.last_created_at";

/** Stated in the file itself, so the limit travels with the data. */
const EXCLUDES = [
  "API keys, the sign-in session and the local unlock passphrase - encrypted by your operating system and not portable.",
  "Password-manager entries, authenticator secrets, the vault and licence state - encrypted with this machine's credential store.",
  "Quarantined files and VPN profiles - they live outside the database as files.",
];

/** Refuse rather than pull a hostile multi-gigabyte file into memory. */
const MAX_BACKUP_BYTES = 256 * 1024 * 1024;

const cellSchema = z.union([z.string(), z.number(), z.boolean(), z.null()]);

const backupFileSchema = z.object({
  format: z.literal(BACKUP_FORMAT),
  schemaVersion: z.number().int().min(1),
  createdAt: z.string().min(1),
  appVersion: z.string(),
  note: z.string().optional(),
  // At most a few hundred thousand values; the file-size cap bounds this
  // before it is ever parsed.
  tables: z.record(z.string().max(64), z.array(z.record(z.string().max(64), cellSchema))),
});

type BackupFile = z.infer<typeof backupFileSchema>;

// --- Last backup time -------------------------------------------------------

/**
 * When this installation last wrote a backup.
 *
 * Stored in the settings key/value table like any other preference, under a
 * key `getSettings` ignores, so it can never leak into the `Settings` object
 * the renderer receives.
 */
export function lastBackupAt(db: Db): string | null {
  const row = db.prepare(`SELECT value FROM settings WHERE key = ?`).get<{ value: string }>(LAST_BACKUP_KEY);
  return row?.value ?? null;
}

function recordBackupAt(db: Db, iso: string): void {
  db.prepare(
    `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now'))
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')`,
  ).run(LAST_BACKUP_KEY, iso);
}

// --- Create -----------------------------------------------------------------

/** Read one table into plain rows, dropping install-local settings keys. */
function readTable(db: Db, table: string): BackupRow[] {
  const rows = db.prepare(`SELECT * FROM "${table}"`).all<BackupRow>();
  if (table !== "settings") return rows;
  return rows.filter((row) => !String(row.key ?? "").startsWith(LOCAL_ONLY_SETTINGS_PREFIX));
}

/**
 * Write a backup of the database to `path`.
 *
 * The path comes from the OS save dialog in the IPC handler; the renderer
 * never names it. Returns what was written so the interface can report it
 * honestly instead of saying "backup complete".
 */
export async function createBackup(db: Db, path: string, appVersion: string): Promise<BackupResult> {
  const createdAt = new Date().toISOString();

  const tables: Record<string, BackupRow[]> = {};
  const summaries: BackupTableSummary[] = [];
  for (const { table, label } of BACKUP_TABLES) {
    const rows = readTable(db, table);
    tables[table] = rows;
    summaries.push({ table, label, rows: rows.length });
  }

  const file: BackupFile = {
    format: BACKUP_FORMAT,
    schemaVersion: BACKUP_SCHEMA_VERSION,
    createdAt,
    appVersion,
    note:
      "Digital Guardian backup. Contains the text you submitted for analysis - treat it as private. " +
      "It does not contain credentials, the vault, authenticator secrets or the password manager.",
    tables,
  };

  const text = JSON.stringify(file, null, 2);
  await writeFile(path, text, "utf8");
  recordBackupAt(db, createdAt);

  logger.info("database backup written", { tables: BACKUP_TABLES.length });

  return {
    createdAt,
    appVersion,
    filename: basename(path),
    sizeBytes: Buffer.byteLength(text, "utf8"),
    tables: summaries,
    excludes: EXCLUDES,
  };
}

// --- Restore ----------------------------------------------------------------

interface ColumnInfo {
  name: string;
  notnull: number;
  defaultValue: unknown;
  pk: number;
}

/**
 * Read a backup file, refusing an oversized one BEFORE it is loaded.
 *
 * The cap exists to bound memory against a hostile file, so checking it after
 * `readFile` would already have paid the cost. `stat` answers the same question
 * from the directory entry. The post-read check stays as well: `stat` measures
 * bytes on disk, and the JSON parser works on the decoded text.
 */
export async function readBackupText(path: string, maxBytes = MAX_BACKUP_BYTES): Promise<string> {
  const info = await stat(path);
  if (info.size > maxBytes) {
    throw new AppError(
      "payload_too_large",
      `That backup is larger than ${Math.floor(maxBytes / 1_048_576)} MB, which is more than this application can restore at once.`,
    );
  }

  const text = await readFile(path, "utf8");
  if (Buffer.byteLength(text, "utf8") > maxBytes) {
    throw new AppError(
      "payload_too_large",
      `That backup is larger than ${Math.floor(maxBytes / 1_048_576)} MB, which is more than this application can restore at once.`,
    );
  }
  return text;
}

/** Read and validate the file. Nothing touches the database until this passes. */
async function readBackup(path: string): Promise<BackupFile> {
  const text = await readBackupText(path);

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new AppError("invalid_backup", "That file is not valid JSON, so it is not a Digital Guardian backup.");
  }

  const result = backupFileSchema.safeParse(parsed);
  if (!result.success) {
    const first = result.error.issues[0];
    throw new AppError(
      "invalid_backup",
      `That file is not a Digital Guardian backup${first ? `: ${first.path.join(".") || "root"} ${first.message}` : ""}.`,
    );
  }

  if (result.data.schemaVersion > BACKUP_SCHEMA_VERSION) {
    throw new AppError(
      "backup_too_new",
      "That backup was written by a newer version of Digital Guardian. Update the application before restoring it.",
    );
  }

  return result.data;
}

/**
 * Merge a backup file into the database.
 *
 * Never deletes and never overwrites: a row whose primary key already exists is
 * counted as skipped. Returns per-table counts so the user can see exactly what
 * happened rather than reading "restored".
 */
export async function restoreBackup(db: Db, path: string): Promise<RestoreResult> {
  const file = await readBackup(path);

  const inserted: Record<string, number> = {};
  const updated: Record<string, number> = {};
  const skipped: Record<string, number> = {};

  db.transaction(() => {
    for (const { table, mode } of BACKUP_TABLES) {
      const rows = file.tables[table] ?? [];
      inserted[table] = 0;
      updated[table] = 0;
      skipped[table] = 0;
      if (rows.length === 0) continue;

      const columns = db
        .prepare(`PRAGMA table_info("${table}")`)
        .all<ColumnInfo>();
      const allowed = new Set(columns.map((c) => c.name));
      const required = columns.filter((c) => c.notnull === 1 && c.defaultValue === null).map((c) => c.name);
      // A TEXT PRIMARY KEY is nullable in SQLite unless declared NOT NULL, so
      // `notnull` alone would not make an id mandatory. Every table here is
      // identified by one of these two.
      const identity = allowed.has("id") ? "id" : "key";
      if (allowed.has(identity)) required.push(identity);

      rows.forEach((row, index) => {
        // Install-local keys describe this machine, not the user's data. A
        // hand-edited file could contain one; it is ignored rather than
        // allowed to overwrite the local backup timestamp.
        if (table === "settings" && String(row.key ?? "").startsWith(LOCAL_ONLY_SETTINGS_PREFIX)) {
          skipped[table] = (skipped[table] ?? 0) + 1;
          return;
        }

        const keys = Object.keys(row);
        for (const key of keys) {
          if (!allowed.has(key)) {
            throw new AppError(
              "invalid_backup",
              `Row ${index + 1} of "${table}" has a field ("${key}") this version does not understand. Nothing was changed.`,
            );
          }
        }
        for (const key of required) {
          if (!(key in row)) {
            throw new AppError(
              "invalid_backup",
              `Row ${index + 1} of "${table}" is missing "${key}". Nothing was changed.`,
            );
          }
        }

        // A backup from an older build may simply not have a column that was
        // added later; those get their default. Values are always bound.
        const values: SqlValue[] = keys.map((key) => {
          const value = row[key];
          if (value === undefined || value === null) return null;
          if (typeof value === "boolean") return value ? 1 : 0;
          return value;
        });
        const placeholders = keys.map(() => "?").join(", ");
        const columnList = keys.map((k) => `"${k}"`).join(", ");

        const sql =
          mode === "replace"
            ? `INSERT INTO "${table}" (${columnList}) VALUES (${placeholders})
               ON CONFLICT DO UPDATE SET ${keys.map((k) => `"${k}" = excluded."${k}"`).join(", ")}`
            : `INSERT OR IGNORE INTO "${table}" (${columnList}) VALUES (${placeholders})`;

        const rawIdentity = row[identity];
        const identityValue: SqlValue =
          rawIdentity === undefined || rawIdentity === null
            ? null
            : typeof rawIdentity === "boolean"
              ? rawIdentity
                ? 1
                : 0
              : rawIdentity;
        const existed =
          mode === "replace" &&
          db.prepare(`SELECT 1 FROM "${table}" WHERE "${identity}" = ?`).get(identityValue) !== null;

        try {
          const result = db.prepare(sql).run(...values);
          if (mode === "replace" && existed) updated[table] = (updated[table] ?? 0) + 1;
          else if (result.changes > 0) inserted[table] = (inserted[table] ?? 0) + 1;
          else skipped[table] = (skipped[table] ?? 0) + 1;
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          throw new AppError(
            "invalid_backup",
            `Row ${index + 1} of "${table}" could not be restored (${message.slice(0, 200)}). Nothing was changed.`,
          );
        }
      });
    }
  });

  const totalInserted = Object.values(inserted).reduce((a, b) => a + b, 0);
  const totalUpdated = Object.values(updated).reduce((a, b) => a + b, 0);
  const totalSkipped = Object.values(skipped).reduce((a, b) => a + b, 0);

  logger.info("database backup restored", { totalInserted, totalUpdated, totalSkipped });

  return {
    backupCreatedAt: file.createdAt,
    backupAppVersion: file.appVersion,
    inserted,
    updated,
    skipped,
    totalInserted,
    totalUpdated,
    totalSkipped,
    excludes: EXCLUDES,
  };
}
