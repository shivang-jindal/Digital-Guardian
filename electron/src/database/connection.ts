/**
 * SQLite connection.
 *
 * Uses Node's built-in `node:sqlite`, so there is no native module to compile,
 * no prebuilt binary to match an Electron ABI, and nothing for the end user to
 * install. The API surface we use (prepare/run/all/get/exec) is tiny, which
 * keeps this wrapper honest about what it exposes.
 */

import { DatabaseSync, type StatementSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { databasePath } from "../main/paths.js";

export type SqlValue = string | number | bigint | null | Uint8Array;

let handle: Db | null = null;

/** One prepared statement. Bind parameters are always positional `?`. */
export class Statement {
  constructor(private readonly stmt: StatementSync) {}

  run(...params: SqlValue[]): { changes: number; lastInsertRowid: number } {
    const result = this.stmt.run(...params);
    return { changes: Number(result.changes), lastInsertRowid: Number(result.lastInsertRowid) };
  }

  get<T = Record<string, unknown>>(...params: SqlValue[]): T | null {
    const row = this.stmt.get(...params);
    return (row as T | undefined) ?? null;
  }

  all<T = Record<string, unknown>>(...params: SqlValue[]): T[] {
    return this.stmt.all(...params) as T[];
  }
}

export interface Db {
  prepare(sql: string): Statement;
  exec(sql: string): void;
  transaction<T>(fn: () => T): T;
  close(): void;
  readonly path: string;
}

class SqliteDb implements Db {
  private readonly cache = new Map<string, Statement>();

  constructor(
    private readonly db: DatabaseSync,
    readonly path: string,
  ) {}

  prepare(sql: string): Statement {
    let stmt = this.cache.get(sql);
    if (!stmt) {
      stmt = new Statement(this.db.prepare(sql));
      this.cache.set(sql, stmt);
    }
    return stmt;
  }

  exec(sql: string): void {
    this.db.exec(sql);
  }

  /**
   * Synchronous transaction. Used so a report and its analysis can never end up
   * half-written if the app is killed mid-save.
   */
  transaction<T>(fn: () => T): T {
    this.db.exec("BEGIN");
    try {
      const result = fn();
      this.db.exec("COMMIT");
      return result;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // Already rolled back; the original error is what matters.
      }
      throw err;
    }
  }

  close(): void {
    this.cache.clear();
    this.db.close();
  }
}

export function openDatabase(file: string): Db {
  if (file !== ":memory:") mkdirSync(dirname(file), { recursive: true });
  const raw = new DatabaseSync(file);
  // WAL survives crashes better; foreign keys are OFF by default in SQLite and
  // must be enabled per connection or the ON DELETE rules above do nothing.
  raw.exec("PRAGMA journal_mode = WAL");
  raw.exec("PRAGMA foreign_keys = ON");
  raw.exec("PRAGMA busy_timeout = 5000");
  return new SqliteDb(raw, file);
}

export function getDb(): Db {
  if (!handle) handle = openDatabase(databasePath());
  return handle;
}

/** Test seam: install an explicit database (e.g. `:memory:`). */
export function setDb(db: Db | null): void {
  handle = db;
}

export function closeDb(): void {
  handle?.close();
  handle = null;
}