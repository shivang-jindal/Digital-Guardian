/**
 * Migrations.
 *
 * Ordered, applied once, recorded in `schema_migrations`. A migration already
 * present is skipped, so running this on every start is cheap and safe.
 *
 * The SQL is imported with Vite's `?raw` suffix rather than read from disk at
 * runtime. That matters: `import.meta.url` does not survive the CommonJS bundle
 * Electron loads, and a migration read off the filesystem would be missing from
 * the packaged `asar`. Inlining keeps dev and production identical.
 */

import type { Db } from "./connection.js";
import { logger } from "../main/logger.js";

import initSql from "./migrations/001_init.sql?raw";

/** Append-only. Never edit a migration that has shipped - add a new file. */
const MIGRATIONS: { version: string; sql: string }[] = [
  { version: "001_init", sql: initSql },
];

export function runMigrations(db: Db): string[] {
  db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL DEFAULT (datetime('now'))
  )`);

  const applied = new Set(
    db
      .prepare(`SELECT version FROM schema_migrations`)
      .all<{ version: string }>()
      .map((r) => r.version),
  );

  const ran: string[] = [];
  for (const { version, sql } of MIGRATIONS) {
    if (applied.has(version)) continue;

    try {
      // DDL in SQLite is transactional, so a broken migration leaves the
      // database untouched rather than half-upgraded.
      db.transaction(() => {
        db.exec(sql);
        db.prepare(`INSERT INTO schema_migrations (version) VALUES (?)`).run(version);
      });
      ran.push(version);
      logger.info("migration applied", { migration: version });
    } catch (err) {
      logger.error("migration failed", { migration: version, error: String(err) });
      throw new Error(
        `Migration ${version} failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
  return ran;
}