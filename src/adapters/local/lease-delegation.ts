import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  mkdtempSync,
  openSync,
  readSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import type { StoredRepoLeaseRow } from "../../core/index.ts";
import { isInsideRoot, resolveNativeRealPath } from "../../host/support/fs-safe.ts";

export const LEASE_TOKEN_FILE_ENV = "BELAY_LEASE_TOKEN_FILE";
const MAX_DELEGATION_TOKEN_BYTES = 256;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/u;
const O_NOFOLLOW = fsConstants.O_NOFOLLOW ?? 0;
const O_NONBLOCK = fsConstants.O_NONBLOCK ?? 0;

export interface IterationLeaseToken {
  readonly tokenFile: string;
  readonly tokenDir: string;
  readonly delegationTokenHash: string;
  readonly delegatedWorktreePath: string;
  cleanup(): void;
}

/**
 * Provisions a random 256-bit delegation token in a `0o600` file inside a `0o700`
 * temp directory for one `belay-loop` iteration. Only the SHA-256 hash is stored
 * in SQLite; the plaintext token is delivered strictly via `BELAY_LEASE_TOKEN_FILE`.
 */
export function createIterationLeaseToken(worktreePath: string): IterationLeaseToken {
  const token = randomBytes(32).toString("hex");
  const delegationTokenHash = createHash("sha256").update(token, "utf8").digest("hex");
  const delegatedWorktreePath = resolveNativeRealPath(worktreePath);
  const tokenDir = mkdtempSync(path.join(os.tmpdir(), "belay-lease-"));
  const tokenFile = path.join(tokenDir, "lease.token");

  let cleaned = false;
  const onProcessExit = (): void => {
    cleanup();
  };
  const cleanup = (): void => {
    if (cleaned) return;
    cleaned = true;
    process.off("exit", onProcessExit);
    try {
      rmSync(tokenDir, { recursive: true, force: true });
    } catch {
      /* best effort */
    }
  };

  try {
    chmodSync(tokenDir, 0o700);
    writeFileSync(tokenFile, token, { encoding: "utf8", flag: "wx", mode: 0o600 });
    chmodSync(tokenFile, 0o600);
    process.once("exit", onProcessExit);
  } catch (err) {
    cleanup();
    throw err;
  }

  return {
    tokenFile,
    tokenDir,
    delegationTokenHash,
    delegatedWorktreePath,
    cleanup,
  };
}

function readVerifiedTokenFile(tokenFile: string): string | null {
  if (tokenFile.length === 0 || tokenFile.includes("\0")) {
    return null;
  }
  let fd: number;
  try {
    fd = openSync(tokenFile, fsConstants.O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  } catch {
    return null;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size <= 0 || stat.size > MAX_DELEGATION_TOKEN_BYTES) {
      return null;
    }
    if (process.platform !== "win32") {
      if (typeof process.getuid === "function" && stat.uid !== process.getuid()) {
        return null;
      }
      if ((stat.mode & 0o777) !== 0o600) {
        return null;
      }
    }
    const buf = Buffer.allocUnsafe(MAX_DELEGATION_TOKEN_BYTES + 1);
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, null);
      if (n === 0) break;
      total += n;
    }
    if (total === 0 || total > MAX_DELEGATION_TOKEN_BYTES) {
      return null;
    }
    const token = buf.subarray(0, total).toString("utf8").trim();
    return token.length > 0 ? token : null;
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

/**
 * Authorizes a child worker under an active `belay-loop` lease ONLY when:
 * - `allowDelegation !== false`
 * - the lease is unexpired and carries non-null `delegationTokenHash` + `delegatedWorktreePath`
 * - `BELAY_LEASE_TOKEN_FILE` references a non-symlink `0o600` owner-only regular file
 * - SHA-256(token) matches `delegationTokenHash` in constant time
 * - `repoPath` (and optional `targetPath` for `pre-edit`) resolves strictly inside `delegatedWorktreePath`
 */
export function isDelegatedLeaseAuthorized(
  row: StoredRepoLeaseRow,
  input: {
    readonly sessionId?: string | undefined;
    readonly repoPath?: string | undefined;
    readonly targetPath?: string | undefined;
    readonly allowDelegation?: boolean | undefined;
    readonly nowMs: number;
  },
): boolean {
  if (input.allowDelegation === false) return false;
  if (row.delegationTokenHash === null || row.delegatedWorktreePath === null) return false;
  if (row.expiresAt < input.nowMs) return false;
  if (input.sessionId !== undefined && row.sessionId !== input.sessionId) return false;
  if (input.repoPath === undefined || input.repoPath.trim().length === 0) return false;

  const expectedHex = row.delegationTokenHash.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(expectedHex)) return false;

  const tokenFile = process.env[LEASE_TOKEN_FILE_ENV];
  if (tokenFile === undefined || tokenFile.length === 0) return false;
  const token = readVerifiedTokenFile(tokenFile);
  if (token === null) return false;

  const presentedHex = createHash("sha256").update(token, "utf8").digest("hex");
  const expectedBuf = Buffer.from(expectedHex, "hex");
  const presentedBuf = Buffer.from(presentedHex, "hex");
  if (expectedBuf.length !== presentedBuf.length || !timingSafeEqual(expectedBuf, presentedBuf)) {
    return false;
  }

  if (!isInsideRoot(row.delegatedWorktreePath, input.repoPath)) return false;
  if (
    input.targetPath !== undefined &&
    !isInsideRoot(row.delegatedWorktreePath, input.targetPath)
  ) {
    return false;
  }
  return true;
}
