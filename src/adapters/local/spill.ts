import { randomBytes } from "node:crypto";
import { chmodSync, lstatSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import path from "node:path";
import { redactSecrets } from "../../core/index.ts";
import { isInsideRoot, writeFileAtomic } from "../../host/support/fs-safe.ts";
import type { SpillPort, SpillWriteResult } from "../../ports/index.ts";

const DEFAULT_MAX_SPILL_FILES = 50;
const SPILL_PREVIEW_CHARS = 240;
const MAX_SPILL_STEM_CHARS = 64;

function ensureSpillsDir(belayDataDir: string): string {
  const baseDir = path.resolve(belayDataDir);
  const spillsDir = path.join(baseDir, "spills");
  try {
    const stat = lstatSync(spillsDir);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new Error(`INVALID_SPILL_DIR: spills path must be a real directory (${spillsDir})`);
    }
    if (process.platform !== "win32") {
      if (typeof process.getuid === "function" && stat.uid !== process.getuid()) {
        throw new Error(
          `INVALID_SPILL_DIR: spills directory is not owned by current uid (${spillsDir})`,
        );
      }
      if ((stat.mode & 0o077) !== 0) {
        chmodSync(spillsDir, 0o700);
      }
    }
  } catch (err) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? (err as { code?: unknown }).code
        : undefined;
    if (code !== "ENOENT") {
      throw err;
    }
    mkdirSync(spillsDir, { recursive: true, mode: 0o700 });
    chmodSync(spillsDir, 0o700);
  }
  return spillsDir;
}

/**
 * Validates and sanitizes a logical spill name.
 * Explicitly rejects path separators, NUL bytes, and `..` traversal attempts.
 */
function sanitizeSpillName(rawName: string): string {
  const trimmed = rawName.trim();
  if (
    trimmed.length === 0 ||
    trimmed.includes("\0") ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("..")
  ) {
    throw new Error(`INVALID_SPILL_NAME: unsafe spill name ${JSON.stringify(rawName)}`);
  }
  const stem = trimmed
    .replace(/[^a-zA-Z0-9._-]+/gu, "-")
    .replace(/^[.-]+|[.-]+$/gu, "")
    .slice(0, MAX_SPILL_STEM_CHARS);
  if (stem.length === 0) {
    throw new Error(`INVALID_SPILL_NAME: empty spill name after sanitization`);
  }
  return stem;
}

function buildPreview(content: string): string {
  const trimmed = redactSecrets(content).trim();
  if (trimmed.length <= SPILL_PREVIEW_CHARS) {
    return trimmed;
  }
  return `${trimmed.slice(0, SPILL_PREVIEW_CHARS - 3)}...`;
}

function pruneOldSpillsSync(belayDataDir: string, maxFiles = DEFAULT_MAX_SPILL_FILES): number {
  const spillsDir = path.join(path.resolve(belayDataDir), "spills");
  let entries: string[];
  try {
    const stat = lstatSync(spillsDir);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      return 0;
    }
    entries = readdirSync(spillsDir);
  } catch {
    return 0;
  }

  const files: {
    readonly fullPath: string;
    readonly name: string;
    readonly mtimeMs: number;
  }[] = [];
  for (const entry of entries) {
    if (entry.startsWith(".")) continue;
    const fullPath = path.join(spillsDir, entry);
    try {
      const stat = lstatSync(fullPath);
      if (stat.isSymbolicLink() || !stat.isFile()) continue;
      files.push({ fullPath, name: entry, mtimeMs: stat.mtimeMs });
    } catch {
      /* ignore disappearing files */
    }
  }

  const keep =
    Number.isFinite(maxFiles) && maxFiles >= 1 ? Math.trunc(maxFiles) : DEFAULT_MAX_SPILL_FILES;
  if (files.length <= keep) {
    return 0;
  }
  files.sort((a, b) => b.mtimeMs - a.mtimeMs || a.name.localeCompare(b.name));
  let pruned = 0;
  for (const file of files.slice(keep)) {
    rmSync(file.fullPath, { force: true });
    pruned += 1;
  }
  return pruned;
}

/**
 * Local `SpillPort` writing mode-`0600` files atomically under `<belayDataDir>/spills/`
 * (expected to be `<commonGitDir>/belay/spills/`, outside the tracked repository tree).
 */
export function createLocalSpillPort(belayDataDir: string): SpillPort {
  return {
    async writeSpill(name: string, content: string): Promise<SpillWriteResult> {
      const spillsDir = ensureSpillsDir(belayDataDir);
      const stem = sanitizeSpillName(name);
      const filename = `${stem}-${Date.now()}-${randomBytes(4).toString("hex")}.txt`;
      const targetPath = path.join(spillsDir, filename);
      if (!isInsideRoot(spillsDir, targetPath)) {
        throw new Error(`INVALID_SPILL_NAME: resolved spill path escapes spills directory`);
      }
      writeFileAtomic(targetPath, content, { mode: 0o600 });
      pruneOldSpillsSync(belayDataDir, DEFAULT_MAX_SPILL_FILES);
      return {
        path: targetPath,
        bytes: Buffer.byteLength(content, "utf8"),
        preview: buildPreview(content),
      };
    },

    async pruneOldSpills(maxFiles = DEFAULT_MAX_SPILL_FILES): Promise<number> {
      return pruneOldSpillsSync(belayDataDir, maxFiles);
    },
  };
}
