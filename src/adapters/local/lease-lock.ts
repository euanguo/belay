import { chmodSync, lstatSync, mkdirSync } from "node:fs";
import path from "node:path";
import lockfile from "proper-lockfile";
import type { StoredRepoLeaseRow } from "../../core/index.ts";
import { captureProcessStartTime } from "../../host/gates/detached-job-store.ts";
import type { LocalSqliteHandle } from "./sqlite.ts";

const LOCK_STALE_MS = 10_000;
const LOCK_RETRIES = { retries: 10, minTimeout: 20, maxTimeout: 200 };

function getErrnoCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return getErrnoCode(err) !== "ESRCH";
  }
}

/**
 * Verifies OS PID liveness + `ps -o lstart=` identity so recycled PIDs are never
 * mistaken for an active lease owner and live owners are never stolen.
 * On POSIX, a `null` stored start time is treated as unverified/dead once expired
 * so corrupted/legacy rows can never permanently deadlock on recycled PIDs.
 */
export function isLeaseOwnerAlive(row: StoredRepoLeaseRow): boolean {
  if (!isPidAlive(row.ownerPid)) {
    return false;
  }
  if (process.platform === "win32") {
    return true;
  }
  if (row.processStartTime === null) {
    return false;
  }
  const actualStartTime = captureProcessStartTime(row.ownerPid);
  if (actualStartTime === null) {
    // Fail closed if `ps` fails transiently while the PID still exists.
    return true;
  }
  return actualStartTime === row.processStartTime;
}

function ensureBelayLockDir(dbPath: string): { readonly dir: string; readonly lockPath: string } {
  const dir = path.dirname(path.resolve(dbPath));
  try {
    const stat = lstatSync(dir);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new Error(`UNTRUSTED_LOCK_DIR: '${dir}' must be a real non-symlink directory`);
    }
    if (
      process.platform !== "win32" &&
      typeof process.getuid === "function" &&
      stat.uid === process.getuid() &&
      (stat.mode & 0o777) !== 0o700
    ) {
      chmodSync(dir, 0o700);
    }
  } catch (err) {
    if (getErrnoCode(err) !== "ENOENT") {
      throw err;
    }
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    chmodSync(dir, 0o700);
  }
  return { dir, lockPath: path.join(dir, "repo.lock") };
}

export async function withRepoLock<T>(dbPath: string, fn: () => Promise<T>): Promise<T> {
  const { dir, lockPath } = ensureBelayLockDir(dbPath);
  const release = await lockfile.lock(dir, {
    lockfilePath: lockPath,
    stale: LOCK_STALE_MS,
    retries: LOCK_RETRIES,
  });
  try {
    return await fn();
  } finally {
    await release();
  }
}

/** Lazily imports `sqlite.ts` so non-DB CLI paths never load `node:sqlite`. */
export async function withSqlite<T>(
  dbPath: string,
  fn: (handle: LocalSqliteHandle) => T,
): Promise<T> {
  const { openLocalSqlite } = await import("./sqlite.ts");
  const handle = openLocalSqlite(dbPath);
  try {
    return fn(handle);
  } finally {
    handle.close();
  }
}

export function requireVerifiedProcessStartTime(
  ownerPid: number,
  explicit: string | null | undefined,
): string | null {
  const startTime = explicit !== undefined ? explicit : captureProcessStartTime(ownerPid);
  if (process.platform !== "win32" && (startTime === null || startTime.trim().length === 0)) {
    throw new Error(
      `PROCESS_IDENTITY_UNAVAILABLE: cannot acquire repo lease for pid=${ownerPid} without verified process start time`,
    );
  }
  return startTime;
}

export function isSameLeaseOwner(
  row: StoredRepoLeaseRow,
  input: {
    readonly sessionId?: string | undefined;
    readonly ownerPid: number;
    readonly processStartTime: string | null;
  },
): boolean {
  if (row.ownerPid !== input.ownerPid) {
    return false;
  }
  if (input.sessionId !== undefined && row.sessionId !== input.sessionId) {
    return false;
  }
  if (process.platform !== "win32") {
    if (row.processStartTime === null || input.processStartTime === null) {
      return false;
    }
    return row.processStartTime === input.processStartTime;
  }
  if (row.processStartTime !== null && input.processStartTime !== null) {
    return row.processStartTime === input.processStartTime;
  }
  return true;
}

export function formatLeaseHeldError(row: StoredRepoLeaseRow): string {
  return `SESSION_LEASE_HELD: repository lease for "${row.canonicalRepoPath}" is held by session=${row.sessionId} pid=${row.ownerPid} (expiresAt=${row.expiresAt})`;
}
