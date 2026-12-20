import { mkdirSync } from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { SqlDatabaseLike, SqlStatementLike } from "../../ports/index.ts";

export interface LocalSqliteHandle {
  readonly db: SqlDatabaseLike;
  readonly dbPath: string;
  close(): void;
}

/**
 * Local Node built-in SQLite adapter (`node:sqlite`).
 * Isolated under `src/adapters/local/` so host plugins (e.g. BB) never bundle or import it.
 */
export function openLocalSqlite(dbPath: string): LocalSqliteHandle {
  if (dbPath !== ":memory:") {
    mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const raw = new DatabaseSync(dbPath);
  raw.exec("PRAGMA foreign_keys = ON;");
  raw.exec("PRAGMA busy_timeout = 5000;");
  if (dbPath !== ":memory:") {
    raw.exec("PRAGMA journal_mode = WAL;");
  }

  const db: SqlDatabaseLike = {
    prepare(sql: string): SqlStatementLike {
      const stmt = raw.prepare(sql);
      return {
        get: (...params: unknown[]) => stmt.get(...(params as never[])),
        all: (...params: unknown[]) => stmt.all(...(params as never[])),
        run: (...params: unknown[]) => stmt.run(...(params as never[])),
      };
    },
    exec(sql: string): void {
      raw.exec(sql);
    },
    withTx<T>(fn: () => T): T {
      raw.exec("BEGIN IMMEDIATE");
      try {
        const out = fn();
        raw.exec("COMMIT");
        return out;
      } catch (error) {
        try {
          raw.exec("ROLLBACK");
        } catch {
          /* preserve original error */
        }
        throw error;
      }
    },
  };

  return {
    db,
    dbPath,
    close: () => raw.close(),
  };
}
