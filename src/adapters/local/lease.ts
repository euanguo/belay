import { existsSync } from "node:fs";
import path from "node:path";
import { createLoopStore } from "../../core/index.ts";
import { applyBelaySchema } from "../../core/ledger/schema.ts";
import { captureProcessStartTime } from "../../host/gates/detached-job-store.ts";
import { isDelegatedLeaseAuthorized } from "./lease-delegation.ts";
import {
  formatLeaseHeldError,
  isLeaseOwnerAlive,
  isSameLeaseOwner,
  requireVerifiedProcessStartTime,
  withRepoLock,
  withSqlite,
} from "./lease-lock.ts";

export const DEFAULT_LEASE_TTL_MS = 60_000;

export interface AcquireRepoLeaseInput {
  readonly canonicalRepoRoot: string;
  readonly dbPath: string;
  readonly sessionId: string;
  readonly ownerPid?: number;
  readonly processStartTime?: string | null;
  readonly ttlMs?: number;
  readonly nowMs?: number;
}

interface RepoLeaseDelegation {
  readonly delegationTokenHash: string;
  readonly delegatedWorktreePath: string;
}

export interface RepoLeaseHandle {
  readonly canonicalRepoRoot: string;
  readonly dbPath: string;
  readonly sessionId: string;
  readonly ownerPid: number;
  readonly processStartTime: string | null;
  readonly expiresAt: number;
  heartbeat(ttlMs?: number, nowMs?: number): Promise<number>;
  setDelegation(delegation: RepoLeaseDelegation | null): Promise<void>;
  release(): Promise<void>;
}

export interface LeaseCheckInput {
  readonly canonicalRepoRoot: string;
  readonly dbPath: string;
  readonly sessionId?: string;
  readonly ownerPid?: number;
  readonly nowMs?: number;
  readonly repoPath?: string;
  readonly targetPath?: string;
  readonly allowDelegation?: boolean;
}

export interface ScopedRepoLeaseInput {
  readonly canonicalRepoRoot: string;
  readonly dbPath: string;
  readonly sessionId: string;
  readonly ownerPid?: number;
  readonly processStartTime?: string | null;
  readonly ttlMs?: number;
  readonly nowMs?: number;
  readonly repoPath?: string;
  readonly targetPath?: string;
  readonly allowDelegation?: boolean;
}

/**
 * Acquires the repo/session write lease using strict lock order:
 *   1. `proper-lockfile` on `<commonGitDir>/belay/repo.lock` (mode `0700` dir)
 *   2. SQLite `BEGIN IMMEDIATE` transaction on `belay_repo_leases`
 *
 * Fails closed on POSIX when `captureProcessStartTime(ownerPid)` is unavailable.
 */
export async function acquireRepoLease(input: AcquireRepoLeaseInput): Promise<RepoLeaseHandle> {
  const ownerPid = input.ownerPid ?? process.pid;
  const processStartTime = requireVerifiedProcessStartTime(ownerPid, input.processStartTime);
  const ttlMs = input.ttlMs ?? DEFAULT_LEASE_TTL_MS;
  const nowMs = input.nowMs ?? Date.now();
  const expiresAt = nowMs + ttlMs;
  const canonicalRepoRoot = path.resolve(input.canonicalRepoRoot);

  await withRepoLock(input.dbPath, () =>
    withSqlite(input.dbPath, (handle) => {
      applyBelaySchema((sql) => handle.db.exec(sql));
      const loopStore = createLoopStore(handle.db);
      handle.db.withTx?.(() => {
        const existing = loopStore.getRepoLease(canonicalRepoRoot);
        if (existing !== null) {
          const sameOwner = isSameLeaseOwner(existing, {
            sessionId: input.sessionId,
            ownerPid,
            processStartTime,
          });
          if (!sameOwner) {
            const canRecover = existing.expiresAt < nowMs && !isLeaseOwnerAlive(existing);
            if (!canRecover) {
              throw new Error(formatLeaseHeldError(existing));
            }
          }
        }
        loopStore.putRepoLease({
          canonicalRepoPath: canonicalRepoRoot,
          sessionId: input.sessionId,
          ownerPid,
          processStartTime,
          delegationTokenHash: null,
          delegatedWorktreePath: null,
          heartbeatAt: nowMs,
          expiresAt,
        });
      });
    }),
  );

  let currentExpiresAt = expiresAt;
  let released = false;

  return {
    canonicalRepoRoot,
    dbPath: input.dbPath,
    sessionId: input.sessionId,
    ownerPid,
    processStartTime,
    get expiresAt(): number {
      return currentExpiresAt;
    },
    async heartbeat(nextTtlMs = ttlMs, hbNowMs = Date.now()): Promise<number> {
      if (released) {
        throw new Error("SESSION_LEASE_RELEASED: cannot heartbeat a released lease");
      }
      const nextExpiresAt = hbNowMs + nextTtlMs;
      await withRepoLock(input.dbPath, () =>
        withSqlite(input.dbPath, (handle) => {
          applyBelaySchema((sql) => handle.db.exec(sql));
          const loopStore = createLoopStore(handle.db);
          const updated = handle.db.withTx?.(() =>
            loopStore.heartbeatRepoLease({
              canonicalRepoPath: canonicalRepoRoot,
              sessionId: input.sessionId,
              ownerPid,
              processStartTime,
              heartbeatAt: hbNowMs,
              expiresAt: nextExpiresAt,
            }),
          );
          if (!updated) {
            throw new Error(
              `SESSION_LEASE_LOST: lease for "${canonicalRepoRoot}" is no longer owned by session=${input.sessionId} pid=${ownerPid}`,
            );
          }
        }),
      );
      currentExpiresAt = nextExpiresAt;
      return nextExpiresAt;
    },
    async setDelegation(delegation: RepoLeaseDelegation | null): Promise<void> {
      if (released) return;
      await withRepoLock(input.dbPath, () =>
        withSqlite(input.dbPath, (handle) => {
          applyBelaySchema((sql) => handle.db.exec(sql));
          const loopStore = createLoopStore(handle.db);
          const updated = handle.db.withTx?.(() =>
            loopStore.setRepoLeaseDelegation({
              canonicalRepoPath: canonicalRepoRoot,
              sessionId: input.sessionId,
              ownerPid,
              processStartTime,
              delegationTokenHash: delegation?.delegationTokenHash ?? null,
              delegatedWorktreePath: delegation?.delegatedWorktreePath ?? null,
            }),
          );
          if (!updated && delegation !== null) {
            throw new Error(
              `SESSION_LEASE_LOST: cannot set delegation on lease for "${canonicalRepoRoot}"`,
            );
          }
        }),
      );
    },
    async release(): Promise<void> {
      if (released) return;
      released = true;
      await releaseRepoLease({
        canonicalRepoRoot,
        dbPath: input.dbPath,
        sessionId: input.sessionId,
        ownerPid,
        processStartTime,
      });
    },
  };
}

export async function heartbeatRepoLease(input: {
  readonly canonicalRepoRoot: string;
  readonly dbPath: string;
  readonly sessionId: string;
  readonly ownerPid?: number;
  readonly processStartTime?: string | null;
  readonly ttlMs?: number;
  readonly nowMs?: number;
}): Promise<boolean> {
  const ownerPid = input.ownerPid ?? process.pid;
  const processStartTime =
    input.processStartTime !== undefined
      ? input.processStartTime
      : captureProcessStartTime(ownerPid);
  if (process.platform !== "win32" && processStartTime === null) {
    return false;
  }
  const nowMs = input.nowMs ?? Date.now();
  const expiresAt = nowMs + (input.ttlMs ?? DEFAULT_LEASE_TTL_MS);
  const canonicalRepoRoot = path.resolve(input.canonicalRepoRoot);

  return withRepoLock(input.dbPath, () =>
    withSqlite(input.dbPath, (handle) => {
      applyBelaySchema((sql) => handle.db.exec(sql));
      const loopStore = createLoopStore(handle.db);
      return Boolean(
        handle.db.withTx?.(() =>
          loopStore.heartbeatRepoLease({
            canonicalRepoPath: canonicalRepoRoot,
            sessionId: input.sessionId,
            ownerPid,
            processStartTime,
            heartbeatAt: nowMs,
            expiresAt,
          }),
        ),
      );
    }),
  );
}

export async function releaseRepoLease(input: {
  readonly canonicalRepoRoot: string;
  readonly dbPath: string;
  readonly sessionId: string;
  readonly ownerPid?: number;
  readonly processStartTime?: string | null;
}): Promise<boolean> {
  if (!existsSync(input.dbPath)) {
    return false;
  }
  const ownerPid = input.ownerPid ?? process.pid;
  const processStartTime =
    input.processStartTime !== undefined
      ? input.processStartTime
      : captureProcessStartTime(ownerPid);
  if (process.platform !== "win32" && processStartTime === null) {
    return false;
  }
  const canonicalRepoRoot = path.resolve(input.canonicalRepoRoot);

  return withRepoLock(input.dbPath, () =>
    withSqlite(input.dbPath, (handle) => {
      const loopStore = createLoopStore(handle.db);
      if (!loopStore.hasTable("belay_repo_leases")) {
        return false;
      }
      return Boolean(
        handle.db.withTx?.(() =>
          loopStore.deleteRepoLease({
            canonicalRepoPath: canonicalRepoRoot,
            sessionId: input.sessionId,
            ownerPid,
            processStartTime,
          }),
        ),
      );
    }),
  );
}

/**
 * Checks whether another active owner holds the repo/session write lease.
 * Allows callers presenting a valid `BELAY_LEASE_TOKEN_FILE` scoped strictly
 * inside the active lease's `delegatedWorktreePath`.
 * No-op when `dbPath` does not exist yet (preserves zero-SQLite hook fast paths).
 */
export async function assertNoConflictingRepoLease(input: LeaseCheckInput): Promise<void> {
  if (!existsSync(input.dbPath)) {
    return;
  }
  const ownerPid = input.ownerPid ?? process.pid;
  const processStartTime = captureProcessStartTime(ownerPid);
  const nowMs = input.nowMs ?? Date.now();
  const canonicalRepoRoot = path.resolve(input.canonicalRepoRoot);

  await withSqlite(input.dbPath, (handle) => {
    const loopStore = createLoopStore(handle.db);
    if (!loopStore.hasTable("belay_repo_leases")) {
      return;
    }
    const existing = loopStore.getRepoLease(canonicalRepoRoot);
    if (existing === null) {
      return;
    }
    if (
      isSameLeaseOwner(existing, {
        sessionId: input.sessionId,
        ownerPid,
        processStartTime,
      })
    ) {
      return;
    }
    if (
      isDelegatedLeaseAuthorized(existing, {
        sessionId: input.sessionId,
        repoPath: input.repoPath,
        targetPath: input.targetPath,
        allowDelegation: input.allowDelegation,
        nowMs,
      })
    ) {
      return;
    }
    if (existing.expiresAt < nowMs && !isLeaseOwnerAlive(existing)) {
      return;
    }
    throw new Error(formatLeaseHeldError(existing));
  });
}

/**
 * Runs a mutating operation under a scoped repo lease (eliminates check-then-act TOCTOU):
 * - Re-enters without releasing if the caller already owns the active lease.
 * - Proceeds without releasing if `BELAY_LEASE_TOKEN_FILE` delegates strictly inside
 *   `row.delegatedWorktreePath` (and `allowDelegation !== false`).
 * - Otherwise acquires a short-lived lease under `proper-lockfile` -> `BEGIN IMMEDIATE`,
 *   maintains a background heartbeat, and releases in `finally`.
 */
export async function withScopedRepoLease<T>(
  input: ScopedRepoLeaseInput,
  fn: () => Promise<T>,
): Promise<T> {
  const ownerPid = input.ownerPid ?? process.pid;
  const processStartTime =
    input.processStartTime !== undefined
      ? input.processStartTime
      : captureProcessStartTime(ownerPid);
  const ttlMs = input.ttlMs ?? DEFAULT_LEASE_TTL_MS;
  const nowMs = input.nowMs ?? Date.now();
  const canonicalRepoRoot = path.resolve(input.canonicalRepoRoot);

  const acquired = await withRepoLock(input.dbPath, () =>
    withSqlite(input.dbPath, (handle) => {
      applyBelaySchema((sql) => handle.db.exec(sql));
      const loopStore = createLoopStore(handle.db);
      return Boolean(
        handle.db.withTx?.(() => {
          const existing = loopStore.getRepoLease(canonicalRepoRoot);
          if (existing !== null) {
            if (
              isSameLeaseOwner(existing, {
                sessionId: input.sessionId,
                ownerPid,
                processStartTime,
              })
            ) {
              return false;
            }
            if (
              isDelegatedLeaseAuthorized(existing, {
                sessionId: input.sessionId,
                repoPath: input.repoPath,
                targetPath: input.targetPath,
                allowDelegation: input.allowDelegation,
                nowMs,
              })
            ) {
              return false;
            }
            if (!(existing.expiresAt < nowMs && !isLeaseOwnerAlive(existing))) {
              throw new Error(formatLeaseHeldError(existing));
            }
          }
          if (
            process.platform !== "win32" &&
            (processStartTime === null || processStartTime.trim().length === 0)
          ) {
            throw new Error(
              `PROCESS_IDENTITY_UNAVAILABLE: cannot acquire repo lease for pid=${ownerPid} without verified process start time`,
            );
          }
          loopStore.putRepoLease({
            canonicalRepoPath: canonicalRepoRoot,
            sessionId: input.sessionId,
            ownerPid,
            processStartTime,
            delegationTokenHash: null,
            delegatedWorktreePath: null,
            heartbeatAt: nowMs,
            expiresAt: nowMs + ttlMs,
          });
          return true;
        }),
      );
    }),
  );

  if (!acquired) {
    return fn();
  }

  let released = false;
  let hbInFlight: Promise<unknown> | null = null;
  const hbTimer = setInterval(
    () => {
      if (released || hbInFlight !== null) return;
      hbInFlight = heartbeatRepoLease({
        canonicalRepoRoot,
        dbPath: input.dbPath,
        sessionId: input.sessionId,
        ownerPid,
        processStartTime,
        ttlMs,
      })
        .catch(() => undefined)
        .finally(() => {
          hbInFlight = null;
        });
    },
    Math.max(1_000, Math.floor(ttlMs / 3)),
  );
  hbTimer.unref();

  try {
    return await fn();
  } finally {
    released = true;
    clearInterval(hbTimer);
    if (hbInFlight !== null) {
      await hbInFlight;
    }
    await releaseRepoLease({
      canonicalRepoRoot,
      dbPath: input.dbPath,
      sessionId: input.sessionId,
      ownerPid,
      processStartTime,
    }).catch(() => undefined);
  }
}
