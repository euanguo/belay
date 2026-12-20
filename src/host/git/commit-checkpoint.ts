import { rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { BELAY_BRANDING, type CheckpointRecord } from "../../domain/index.ts";
import type {
  LocalCommitInput,
  LocalCommitResult,
  PrepareCheckpointInput,
  RollbackToShaInput,
} from "../../ports/index.ts";
import { assertRepoStateClean, writeRepoAnchors } from "../support/repo-state.ts";
import { matchesAnyGlob, normalizeRepoRelPath } from "../support/scope.ts";
import { readHeadSha, resolveMainRepositoryRoot } from "./inspect.ts";
import { assertValidGitRef, runGit } from "./run-git.ts";

/**
 * Local-only commit, checkpoint, and rollback physics.
 *
 * Guarantees: hooks never execute (`core.hooksPath=<empty>` + `--no-verify`),
 * signing never blocks (`--no-gpg-sign`), nothing is ever pushed, and scoped
 * `localCommit({ paths })` uses a temporary `GIT_INDEX_FILE` so unrelated
 * staged changes in the real index are never clobbered.
 */

function sanitizeRefLabel(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/gu, "-")
    .replace(/^-+|-+$/gu, "")
    .slice(0, 64);
  return cleaned.length > 0 ? cleaned : "checkpoint";
}

function validateScopedPatterns(paths: readonly string[]): string[] {
  if (paths.length === 0) {
    throw new Error(
      "EMPTY_PATHS: explicit empty paths[] is refused; omit paths for an unscoped commit",
    );
  }
  const normalized: string[] = [];
  for (const raw of paths) {
    const trimmed = raw.trim();
    if (trimmed.length === 0 || trimmed.startsWith(":") || path.isAbsolute(trimmed)) {
      throw new Error(`INVALID_COMMIT_PATH: ${JSON.stringify(raw)}`);
    }
    const norm = normalizeRepoRelPath(trimmed);
    if (norm.length === 0 || norm.startsWith("..")) {
      throw new Error(`INVALID_COMMIT_PATH: ${JSON.stringify(raw)}`);
    }
    normalized.push(norm);
  }
  return normalized;
}

function splitNullEntries(raw: string): string[] {
  return raw
    .split("\0")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

/**
 * Creates a local ref under `${BELAY_BRANDING.refPrefix}/checkpoints/...`
 * capturing the current working tree state without mutating the working tree,
 * real index, stash stack, or pushing.
 */
export async function prepareCheckpoint(input: PrepareCheckpointInput): Promise<CheckpointRecord> {
  const main = await resolveMainRepositoryRoot(input.repoPath);
  const headSha = await readHeadSha(main.repoRoot);
  if (headSha === null) {
    throw new Error("NO_HEAD_COMMIT: create an initial commit before checkpointing");
  }

  const label = input.label?.trim() || "manual";
  const createdAt = Date.now();
  const checkpointId = `chk_${createdAt.toString(36)}_${sanitizeRefLabel(label).slice(0, 24)}`;
  const refName = assertValidGitRef(`${BELAY_BRANDING.refPrefix}/checkpoints/${checkpointId}`);

  const stash = await runGit({
    cwd: main.repoRoot,
    subcommand: "stash",
    args: ["create", `belay checkpoint: ${label}`],
    timeoutMs: 120_000,
    allowNonZeroExit: true,
  });
  const sha =
    stash.exitCode === 0 && stash.stdout.trim().length > 0 ? stash.stdout.trim() : headSha;

  await runGit({
    cwd: main.repoRoot,
    subcommand: "update-ref",
    args: [refName, sha],
  });

  const dataDir = input.hostDataDir ?? main.belayDataDir;
  writeRepoAnchors(dataDir, main.repoRoot, { checkpointSha: sha });

  return { checkpointId, refName, sha, label, createdAt };
}

/** Hard-resets HEAD to a verified local commit SHA after checking repo state is clean. */
export async function rollbackToSha(
  input: RollbackToShaInput,
): Promise<{ readonly headSha: string }> {
  const main = await resolveMainRepositoryRoot(input.repoPath);
  await assertRepoStateClean(main.repoRoot);
  const safeSha = assertValidGitRef(input.targetSha);
  const typeRes = await runGit({
    cwd: main.repoRoot,
    subcommand: "cat-file",
    args: ["-t", safeSha],
    allowNonZeroExit: true,
  });
  if (typeRes.exitCode !== 0 || typeRes.stdout.trim() !== "commit") {
    throw new Error(`INVALID_CHECKPOINT: ${input.targetSha} is not a commit object`);
  }
  await runGit({
    cwd: main.repoRoot,
    subcommand: "reset",
    args: ["--hard", safeSha],
    timeoutMs: 120_000,
  });
  const headSha = await readHeadSha(main.repoRoot);
  if (headSha === null) {
    throw new Error("ROLLBACK_FAILED: HEAD unreadable after reset");
  }
  return { headSha };
}

async function listCandidateChangedPaths(
  repoRoot: string,
  headSha: string | null,
): Promise<string[]> {
  const changed = new Set<string>();
  if (headSha !== null) {
    const tracked = await runGit({
      cwd: repoRoot,
      subcommand: "diff",
      args: ["--name-only", "-z", "--no-renames", "HEAD", "--"],
      timeoutMs: 60_000,
    });
    for (const file of splitNullEntries(tracked.stdout)) {
      changed.add(normalizeRepoRelPath(file));
    }
  } else {
    const [cached, worktree] = await Promise.all([
      runGit({
        cwd: repoRoot,
        subcommand: "diff",
        args: ["--cached", "--name-only", "-z", "--no-renames", "--"],
        timeoutMs: 60_000,
      }),
      runGit({
        cwd: repoRoot,
        subcommand: "diff",
        args: ["--name-only", "-z", "--no-renames", "--"],
        timeoutMs: 60_000,
      }),
    ]);
    for (const file of [...splitNullEntries(cached.stdout), ...splitNullEntries(worktree.stdout)]) {
      changed.add(normalizeRepoRelPath(file));
    }
  }
  const untracked = await runGit({
    cwd: repoRoot,
    subcommand: "ls-files",
    args: ["-z", "--others", "--exclude-standard"],
    timeoutMs: 60_000,
    allowNonZeroExit: true,
  });
  if (untracked.exitCode === 0) {
    for (const file of splitNullEntries(untracked.stdout)) {
      changed.add(normalizeRepoRelPath(file));
    }
  }
  return [...changed].filter((p) => p.length > 0).sort();
}

/**
 * Commits locally with `expectedHeadSha` optimistic locking and optional scoped
 * `paths[]` slicing via a temporary `GIT_INDEX_FILE` so unrelated staged changes
 * in the real index are left untouched.
 */
export async function localCommit(input: LocalCommitInput): Promise<LocalCommitResult> {
  const message = input.message.trim();
  if (message.length === 0) {
    throw new Error("EMPTY_COMMIT_MESSAGE: commit message must be non-empty");
  }
  const main = await resolveMainRepositoryRoot(input.repoPath);
  await assertRepoStateClean(main.repoRoot);

  const parentSha = await readHeadSha(main.repoRoot);
  if (input.expectedHeadSha !== undefined) {
    const expected = input.expectedHeadSha.trim().toLowerCase();
    const actual = parentSha?.toLowerCase() ?? null;
    if (expected !== actual) {
      throw new Error(
        `STALE_HEAD: expected ${input.expectedHeadSha}, found ${parentSha ?? "unborn"}`,
      );
    }
  }

  if (input.paths === undefined) {
    await runGit({ cwd: main.repoRoot, subcommand: "add", args: ["-A"], timeoutMs: 120_000 });
    const stagedRes = await runGit({
      cwd: main.repoRoot,
      subcommand: "diff",
      args: ["--cached", "--name-only", "-z", "--no-renames", "--"],
    });
    const staged = splitNullEntries(stagedRes.stdout).map((p) => normalizeRepoRelPath(p));
    if (staged.length === 0) {
      throw new Error("NOTHING_TO_COMMIT: no staged changes available for local commit");
    }
    await runGit({
      cwd: main.repoRoot,
      subcommand: "commit",
      args: ["-m", message],
      timeoutMs: 120_000,
    });
    const sha = await readHeadSha(main.repoRoot);
    if (sha === null) {
      throw new Error("COMMIT_FAILED: HEAD unreadable after commit");
    }
    return { sha, parentSha, paths: staged.sort() };
  }

  const patterns = validateScopedPatterns(input.paths);
  const candidates = await listCandidateChangedPaths(main.repoRoot, parentSha);
  const matchedFiles = candidates.filter((file) => matchesAnyGlob(file, patterns));
  if (matchedFiles.length === 0) {
    throw new Error("NOTHING_TO_COMMIT: no changed file matches the requested paths");
  }

  const tempIndex = path.join(
    os.tmpdir(),
    `belay-index-${process.pid}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}.idx`,
  );
  try {
    if (parentSha !== null) {
      await runGit({
        cwd: main.repoRoot,
        subcommand: "reset",
        args: ["--mixed", parentSha],
        gitIndexFile: tempIndex,
        timeoutMs: 60_000,
      });
    }
    await runGit({
      cwd: main.repoRoot,
      subcommand: "add",
      args: ["-A", "--", ...matchedFiles],
      gitIndexFile: tempIndex,
      timeoutMs: 120_000,
    });
    const stagedRes = await runGit({
      cwd: main.repoRoot,
      subcommand: "diff",
      args: ["--cached", "--name-only", "-z", "--no-renames", "--"],
      gitIndexFile: tempIndex,
    });
    const staged = splitNullEntries(stagedRes.stdout).map((p) => normalizeRepoRelPath(p));
    if (staged.length === 0) {
      throw new Error("NOTHING_TO_COMMIT: no staged changes match the requested paths");
    }
    const outOfScope = staged.filter((file) => !matchesAnyGlob(file, patterns));
    if (outOfScope.length > 0) {
      throw new Error(`PATH_OUT_OF_SCOPE: ${outOfScope.slice(0, 16).join(", ")}`);
    }
    await runGit({
      cwd: main.repoRoot,
      subcommand: "commit",
      args: ["-m", message],
      gitIndexFile: tempIndex,
      timeoutMs: 120_000,
    });
    const sha = await readHeadSha(main.repoRoot);
    if (sha === null) {
      throw new Error("COMMIT_FAILED: HEAD unreadable after commit");
    }
    // Sync only the committed paths into the real index so unrelated staged
    // files stay staged while newly committed/deleted files do not appear as
    // phantom staged reversals against the new HEAD.
    await runGit({
      cwd: main.repoRoot,
      subcommand: "reset",
      args: ["--", ...staged],
      timeoutMs: 60_000,
    });
    return { sha, parentSha, paths: staged.sort() };
  } finally {
    rmSync(tempIndex, { force: true });
    rmSync(`${tempIndex}.lock`, { force: true });
  }
}
