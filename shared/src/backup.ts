/**
 * Backup and restore of the local database.
 *
 * A backup is a single JSON file the user can move, keep and read. It is
 * deliberately plain: the point of a backup is that it survives the
 * application, so it must not be a format only this build understands.
 *
 * What is NOT in it, by design: credentials, the password-manager entries, the
 * authenticator secrets, the vault and the licence state. Every one of those
 * is encrypted with the operating system's credential store, which is bound
 * to this machine - copying the ciphertext to another machine would produce a
 * file that cannot be decrypted, and copying the plaintext would turn a backup
 * into a secret leak. The backup says so itself, so nobody assumes otherwise.
 */

/** Marks the file as ours. A JSON file without it is refused. */
export const BACKUP_FORMAT = "digital-guardian-backup";

/**
 * Bumped only when the shape changes incompatibly.
 *
 * A restore refuses a file newer than the running application understands,
 * rather than guessing at fields it has never seen.
 */
export const BACKUP_SCHEMA_VERSION = 1;

/** One table's worth of rows, keyed by column name. */
export type BackupRow = Record<string, string | number | boolean | null>;

export interface BackupTableSummary {
  /** Database table name. */
  table: string;
  /** What the rows are, in the words the interface uses. */
  label: string;
  rows: number;
}

/** What the interface shows after a backup was written. */
export interface BackupResult {
  createdAt: string;
  appVersion: string;
  /** Basename only: the full path stays in the main process. */
  filename: string;
  sizeBytes: number;
  tables: BackupTableSummary[];
  /** Things this backup does not contain, stated rather than implied. */
  excludes: string[];
}

/** What the interface shows after a backup was read back in. */
export interface RestoreResult {
  /** When the backup being restored was written. */
  backupCreatedAt: string;
  /** The application version that wrote it. */
  backupAppVersion: string;
  inserted: Record<string, number>;
  /** Rows that existed and were deliberately replaced (preferences, checklist). */
  updated: Record<string, number>;
  /** Rows that were already present and left alone (content tables). */
  skipped: Record<string, number>;
  totalInserted: number;
  totalUpdated: number;
  totalSkipped: number;
  /** Things a restore never touches, stated rather than implied. */
  excludes: string[];
}

/**
 * Cancellation is not an error.
 *
 * The file dialog is the only place these operations start, so "the user
 * closed the dialog" has to be a distinct, non-alarming answer.
 */
export type BackupOutcome = { canceled: true } | { canceled: false; result: BackupResult };
export type RestoreOutcome = { canceled: true } | { canceled: false; result: RestoreResult };
