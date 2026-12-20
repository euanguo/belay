import { createHash, createPublicKey, sign, verify } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import path from "node:path";
import { z } from "zod";
import { canonicalJson, Sha256HexSchema } from "../../domain/index.ts";
import { writeFileAtomic } from "../../host/support/fs-safe.ts";
import {
  AUTHORITY_ACTION_KINDS,
  type AuthorityActionKind,
  type AuthorityDecision,
  type AuthorityPort,
} from "../../ports/index.ts";
import { loadTrustedKeys, resolveBelayKeysDir } from "./keys.ts";

const KEY_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,119}$/u;
const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/u;
const ED25519_SIGNATURE_BYTES = 64;
const CONSUMED_NONCES_FILENAME = "consumed-nonces.json";
const DEFAULT_MAX_TTL_MS = 60 * 60 * 1000;
const MAX_NONCE_STORE_BYTES = 4 * 1024 * 1024;
const LOCK_TIMEOUT_MS = 5_000;
const STALE_LOCK_MS = 30_000;
const O_NOFOLLOW = fsConstants.O_NOFOLLOW ?? 0;
const O_NONBLOCK = fsConstants.O_NONBLOCK ?? 0;

const AuthorityApprovalProofSchema = z.strictObject({
  keyId: z.string().regex(KEY_ID_PATTERN),
  action: z.enum(AUTHORITY_ACTION_KINDS),
  scopeDigest: Sha256HexSchema,
  nonce: z.string().trim().min(1).max(256),
  sessionId: z.string().trim().min(1).max(128).optional(),
  repoPath: z.string().trim().min(1).max(4096).optional(),
  expiresAt: z.number().int().positive(),
  signature: z.string().trim().min(1).max(512),
});
export type AuthorityApprovalProof = z.infer<typeof AuthorityApprovalProofSchema>;

export interface LocalAuthorityPortOptions {
  readonly keysDir?: string;
  readonly consumedNoncesPath?: string;
  readonly nowMs?: () => number;
  readonly maxTtlMs?: number;
}

const ConsumedNoncesFileSchema = z.strictObject({
  nonces: z.record(Sha256HexSchema, z.number().int().nonnegative()),
});

function sha256Hex(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function proofWithoutSignature(
  proof: Omit<AuthorityApprovalProof, "signature"> | AuthorityApprovalProof,
): Omit<AuthorityApprovalProof, "signature"> {
  const { signature: _omitted, ...rest } = proof as AuthorityApprovalProof;
  return rest;
}

/** Signs an `AuthorityApprovalProof` payload (excluding `signature`) using an Ed25519 private key. */
export function signAuthorityProof(
  proof: Omit<AuthorityApprovalProof, "signature">,
  privateKeyPem: string,
): AuthorityApprovalProof {
  const base = AuthorityApprovalProofSchema.omit({ signature: true }).parse(
    proofWithoutSignature(proof),
  );
  const sig = sign(null, Buffer.from(canonicalJson(base), "utf8"), privateKeyPem);
  return AuthorityApprovalProofSchema.parse({
    ...base,
    signature: sig.toString("base64"),
  });
}

function deny(reason: string): AuthorityDecision {
  return { granted: false, actorKind: "untrusted_agent", reason };
}

function getErrnoCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function readBoundedFromFd(fd: number, maxBytes: number): string {
  const buf = Buffer.allocUnsafe(Math.min(maxBytes + 1, 64 * 1024));
  const chunks: Buffer[] = [];
  let total = 0;
  while (true) {
    const n = readSync(fd, buf, 0, buf.length, null);
    if (n === 0) break;
    total += n;
    if (total > maxBytes) {
      throw new Error(`UNTRUSTED_NONCE_STORE: consumed-nonces file exceeds ${maxBytes} bytes`);
    }
    chunks.push(Buffer.from(buf.subarray(0, n)));
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

function readLockPid(lockPath: string): number | null {
  let fd: number;
  try {
    fd = openSync(lockPath, fsConstants.O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  } catch {
    return null;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size <= 0 || stat.size > 64) {
      return null;
    }
    const text = readBoundedFromFd(fd, 64).trim();
    if (!/^\d+$/u.test(text)) {
      return null;
    }
    const pid = Number.parseInt(text, 10);
    return Number.isSafeInteger(pid) && pid > 0 ? pid : null;
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return getErrnoCode(err) !== "ESRCH";
  }
}

function tryBreakStaleLock(lockPath: string): void {
  let stat: ReturnType<typeof lstatSync>;
  try {
    stat = lstatSync(lockPath);
  } catch (err) {
    if (getErrnoCode(err) === "ENOENT") {
      return;
    }
    throw err;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error("UNTRUSTED_NONCE_STORE: nonce lock file must be a regular non-symlink file");
  }
  if (Date.now() - stat.mtimeMs <= STALE_LOCK_MS) {
    return;
  }
  const pid = readLockPid(lockPath);
  if (pid === null || isProcessAlive(pid)) {
    return;
  }
  try {
    const reStat = lstatSync(lockPath);
    if (reStat.ino === stat.ino && !reStat.isSymbolicLink()) {
      unlinkSync(lockPath);
    }
  } catch (err) {
    if (getErrnoCode(err) !== "ENOENT") {
      throw err;
    }
  }
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

async function withNonceLock<T>(noncesPath: string, fn: () => T): Promise<T> {
  mkdirSync(path.dirname(noncesPath), { recursive: true, mode: 0o700 });
  const lockPath = `${noncesPath}.lock`;
  const lockFlags = fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | O_NOFOLLOW;
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  let delayMs = 5;

  while (true) {
    let fd: number;
    try {
      fd = openSync(lockPath, lockFlags, 0o600);
    } catch (err) {
      const code = getErrnoCode(err);
      if (code === "ELOOP") {
        throw new Error("UNTRUSTED_NONCE_STORE: nonce lock file must not be a symlink");
      }
      if (code !== "EEXIST") {
        throw err;
      }
      tryBreakStaleLock(lockPath);
      if (Date.now() >= deadline) {
        throw new Error(`NONCE_LOCK_TIMEOUT: could not acquire lock within ${LOCK_TIMEOUT_MS}ms`);
      }
      await sleepMs(delayMs + Math.floor(Math.random() * 10));
      delayMs = Math.min(50, delayMs * 2);
      continue;
    }

    try {
      writeSync(fd, `${process.pid}\n`);
    } finally {
      closeSync(fd);
    }
    try {
      return fn();
    } finally {
      try {
        unlinkSync(lockPath);
      } catch {
        /* lock already removed or unremovable during unwind */
      }
    }
  }
}

function loadConsumedNonces(filePath: string): Record<string, number> {
  let fd: number;
  try {
    fd = openSync(filePath, fsConstants.O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  } catch (err) {
    const code = getErrnoCode(err);
    if (code === "ENOENT") {
      return {};
    }
    if (code === "ELOOP") {
      throw new Error("UNTRUSTED_NONCE_STORE: consumed-nonces file must not be a symlink");
    }
    throw err;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error("UNTRUSTED_NONCE_STORE: consumed-nonces file must be a regular file");
    }
    if (process.platform !== "win32") {
      if (typeof process.getuid === "function" && stat.uid !== process.getuid()) {
        throw new Error("UNTRUSTED_NONCE_STORE: consumed-nonces file is not owned by current uid");
      }
      if ((stat.mode & 0o077) !== 0) {
        throw new Error("UNTRUSTED_NONCE_STORE: consumed-nonces file must have mode 0600");
      }
    }
    if (stat.size > MAX_NONCE_STORE_BYTES) {
      throw new Error(
        `UNTRUSTED_NONCE_STORE: consumed-nonces file exceeds ${MAX_NONCE_STORE_BYTES} bytes`,
      );
    }
    const raw = readBoundedFromFd(fd, MAX_NONCE_STORE_BYTES);
    const parsed = ConsumedNoncesFileSchema.parse(JSON.parse(raw));
    return { ...parsed.nonces };
  } finally {
    closeSync(fd);
  }
}

function saveConsumedNonces(filePath: string, nonces: Record<string, number>, now: number): void {
  const pruned: Record<string, number> = {};
  for (const [digest, expiresAt] of Object.entries(nonces)) {
    if (expiresAt > now) {
      pruned[digest.toLowerCase()] = expiresAt;
    }
  }
  mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  writeFileAtomic(filePath, `${JSON.stringify({ nonces: pruned }, null, 2)}\n`, { mode: 0o600 });
}

/**
 * Ed25519-backed local `AuthorityPort`.
 * Security invariants:
 * - Zero `isatty(0)` trust and zero unsigned self-approval.
 * - Rejects any keyring inside the target repository.
 * - Single-use replay guard persisted atomically with mode `0600`.
 */
export function createLocalAuthorityPort(options: LocalAuthorityPortOptions = {}): AuthorityPort {
  const nowFn = options.nowMs ?? (() => Date.now());
  let maxTtlMs = DEFAULT_MAX_TTL_MS;
  if (options.maxTtlMs !== undefined && Number.isFinite(options.maxTtlMs) && options.maxTtlMs > 0) {
    maxTtlMs = options.maxTtlMs;
  }
  const seenInProcess = new Set<string>();

  return {
    async authorize(
      action: AuthorityActionKind,
      context: {
        readonly sessionId?: string;
        readonly repoPath?: string;
        readonly scopeDigest: string;
        readonly nonce: string;
        readonly trustedChannel: boolean;
        readonly proof?: unknown;
      },
    ): Promise<AuthorityDecision> {
      const parsed = AuthorityApprovalProofSchema.safeParse(context.proof);
      if (!parsed.success) {
        return deny("MISSING_OR_INVALID_PROOF");
      }
      const proof = parsed.data;

      let keysDir: string;
      let trustedKeys: Record<string, string>;
      try {
        keysDir = resolveBelayKeysDir(options.keysDir, context.repoPath);
        trustedKeys = loadTrustedKeys(keysDir, context.repoPath);
      } catch (err) {
        return deny(err instanceof Error ? err.message : String(err));
      }

      if (!Object.hasOwn(trustedKeys, proof.keyId)) {
        return deny("UNKNOWN_KEY_ID");
      }
      const publicKeyPem = trustedKeys[proof.keyId];
      if (!publicKeyPem) {
        return deny("UNKNOWN_KEY_ID");
      }
      if (proof.action !== action) {
        return deny("ACTION_MISMATCH");
      }
      if (proof.scopeDigest.toLowerCase() !== context.scopeDigest.trim().toLowerCase()) {
        return deny("SCOPE_DIGEST_MISMATCH");
      }
      if (proof.nonce !== context.nonce) {
        return deny("NONCE_MISMATCH");
      }
      if (proof.sessionId !== undefined && proof.sessionId !== context.sessionId) {
        return deny("SESSION_MISMATCH");
      }
      if (proof.repoPath !== undefined) {
        if (context.repoPath === undefined) {
          return deny("REPO_PATH_MISMATCH");
        }
        if (path.resolve(proof.repoPath) !== path.resolve(context.repoPath)) {
          return deny("REPO_PATH_MISMATCH");
        }
      }
      const now = nowFn();
      if (proof.expiresAt <= now) {
        return deny("PROOF_EXPIRED");
      }
      if (proof.expiresAt - now > maxTtlMs) {
        return deny("PROOF_TTL_EXCEEDED");
      }

      const encoded = proof.signature.trim();
      if (!BASE64_PATTERN.test(encoded) || encoded.length % 4 !== 0) {
        return deny("INVALID_SIGNATURE");
      }
      const sigBytes = Buffer.from(encoded, "base64");
      if (sigBytes.length !== ED25519_SIGNATURE_BYTES || sigBytes.toString("base64") !== encoded) {
        return deny("INVALID_SIGNATURE");
      }

      const canonicalPayload = canonicalJson(proofWithoutSignature(proof));
      try {
        const keyObj = createPublicKey(publicKeyPem);
        if (keyObj.asymmetricKeyType !== "ed25519") {
          return deny("INVALID_SIGNATURE");
        }
        const ok = verify(null, Buffer.from(canonicalPayload, "utf8"), keyObj, sigBytes);
        if (!ok) {
          return deny("INVALID_SIGNATURE");
        }
      } catch {
        return deny("INVALID_SIGNATURE");
      }

      const nonceDigest = sha256Hex(canonicalJson({ keyId: proof.keyId, nonce: proof.nonce }));
      if (seenInProcess.has(nonceDigest)) {
        return deny("NONCE_REPLAYED");
      }
      const noncesPath = options.consumedNoncesPath ?? path.join(keysDir, CONSUMED_NONCES_FILENAME);
      try {
        const consumed = await withNonceLock(noncesPath, () => {
          const persisted = loadConsumedNonces(noncesPath);
          const existingExpiry = Object.hasOwn(persisted, nonceDigest)
            ? persisted[nonceDigest]
            : undefined;
          if (existingExpiry !== undefined && existingExpiry > now) {
            return false;
          }
          persisted[nonceDigest] = proof.expiresAt;
          saveConsumedNonces(noncesPath, persisted, now);
          return true;
        });
        if (!consumed) {
          seenInProcess.add(nonceDigest);
          return deny("NONCE_REPLAYED");
        }
      } catch (err) {
        return deny(err instanceof Error ? err.message : String(err));
      }
      seenInProcess.add(nonceDigest);

      return {
        granted: true,
        actorKind: "signed_artifact",
        actorId: proof.keyId,
        challengeDigest: sha256Hex(canonicalPayload),
      };
    },
  };
}
