import assert from "node:assert/strict";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { execaSync } from "execa";
import { createLocalHostPort } from "../src/adapters/local/host.ts";
import {
  CheckpointRecordSchema,
  CommitRecordSchema,
  ReviewRoundRecordSchema,
  ReviewSeatRecordSchema,
  WorktreeRecordSchema,
} from "../src/domain/index.ts";
import { detectInProgressGitOperation, readHeadSha, runGit } from "../src/host/index.ts";
import type { SpillPort } from "../src/ports/index.ts";

function initTempRepo(): { base: string; repo: string; dataDir: string } {
  const base = mkdtempSync(path.join(os.tmpdir(), "belay-wt-snap-"));
  const repo = path.join(base, "repo");
  const dataDir = path.join(base, "host-data");
  mkdirSync(repo, { recursive: true });
  mkdirSync(dataDir, { recursive: true });
  execaSync("git", ["init", "-b", "main"], { cwd: repo });
  execaSync("git", ["config", "user.name", "Test User"], { cwd: repo });
  execaSync("git", ["config", "user.email", "test@example.invalid"], { cwd: repo });
  writeFileSync(path.join(repo, "README.md"), "# demo\n", "utf8");
  writeFileSync(path.join(repo, "run.sh"), "#!/bin/sh\necho hi\n", "utf8");
  chmodSync(path.join(repo, "run.sh"), 0o755);
  execaSync("git", ["add", "-A"], { cwd: repo });
  execaSync("git", ["commit", "-m", "initial"], { cwd: repo });
  return { base, repo, dataDir };
}

describe("review snapshots, worktrees, checkpoints, repo-state & diffs", () => {
  it("preserves 100755 executable bit, strips .git, blocks symlink escapes, and cleans up safely", async () => {
    const { base, repo, dataDir } = initTempRepo();
    const outsideDir = path.join(base, "outside");
    mkdirSync(outsideDir, { recursive: true });
    writeFileSync(path.join(outsideDir, "secret.txt"), "top-secret", "utf8");

    try {
      const host = createLocalHostPort({ hostDataDir: dataDir });
      // Add an untracked executable script too.
      const untrackedExec = path.join(repo, "bin.sh");
      writeFileSync(untrackedExec, "#!/bin/sh\necho untracked\n", "utf8");
      chmodSync(untrackedExec, 0o755);

      const snap = await host.createReviewSnapshot({
        repoPath: repo,
        roundId: "rvr_round00001",
        sessionId: "ses_abcdef123456",
      });

      assert.equal(existsSync(path.join(snap.snapshotPath, ".git")), false);
      const trackedMode = lstatSync(path.join(snap.snapshotPath, "run.sh")).mode & 0o777;
      assert.notEqual(trackedMode & 0o111, 0, "tracked script should retain execute bit");
      assert.equal(trackedMode & 0o222, 0, "tracked script should be read-only");

      const untrackedMode = lstatSync(path.join(snap.snapshotPath, "bin.sh")).mode & 0o777;
      assert.notEqual(untrackedMode & 0o111, 0, "untracked script should retain execute bit");
      assert.equal(untrackedMode & 0o222, 0, "untracked script should be read-only");

      // Verify schemas enforce nonceHash only (never plaintext nonce).
      const round = ReviewRoundRecordSchema.parse({
        roundId: "rvr_round00001",
        sessionId: "ses_abcdef123456",
        status: "running",
        isolationMode: "snapshot",
        snapshotPath: snap.snapshotPath,
        snapshotTreeSha: snap.snapshotTreeSha,
        headSha: snap.headSha,
        requiredSeats: ["seat-a"],
        summary: null,
        createdAt: Date.now(),
        finishedAt: null,
      });
      assert.equal(round.isolationMode, "snapshot");
      assert.throws(() =>
        ReviewSeatRecordSchema.parse({
          roundId: "rvr_round00001",
          seatKey: "seat-a",
          providerId: "pi",
          model: "test",
          status: "running",
          nonceHash: "a".repeat(64),
          nonce: "plaintext-forbidden",
          verdict: null,
          summary: null,
          submittedAt: null,
        }),
      );

      // Refuse cleanup outside snapshot root (prevents double-cascade / path traversal).
      await assert.rejects(
        () =>
          host.cleanupReviewSnapshot({
            repoPath: repo,
            snapshotPath: path.dirname(snap.snapshotPath),
          }),
        /SNAPSHOT_OUTSIDE_ROOT/u,
      );
      await assert.rejects(
        () =>
          host.cleanupReviewSnapshot({
            repoPath: repo,
            snapshotPath: outsideDir,
          }),
        /SNAPSHOT_OUTSIDE_ROOT/u,
      );

      // Refuse symlink escape placed inside snapshot root during cleanup.
      const fakeLink = path.join(path.dirname(snap.snapshotPath), "rvr_evil_link");
      symlinkSync(outsideDir, fakeLink);
      await assert.rejects(
        () => host.cleanupReviewSnapshot({ repoPath: repo, snapshotPath: fakeLink }),
        /SNAPSHOT_SYMLINK_ESCAPE/u,
      );
      assert.equal(existsSync(path.join(outsideDir, "secret.txt")), true);
      rmSync(fakeLink, { force: true });

      // Idempotent cleanup succeeds without touching sibling/outside dirs.
      const cleaned1 = await host.cleanupReviewSnapshot({
        repoPath: repo,
        snapshotPath: snap.snapshotPath,
        sessionId: "ses_abcdef123456",
        roundId: "rvr_round00001",
        deleteRef: true,
      });
      assert.equal(cleaned1.cleaned, true);
      assert.equal(existsSync(snap.snapshotPath), false);
      assert.equal(existsSync(path.join(outsideDir, "secret.txt")), true);

      const cleaned2 = await host.cleanupReviewSnapshot({
        repoPath: repo,
        snapshotPath: snap.snapshotPath,
      });
      assert.equal(cleaned2.cleaned, true);

      // Untracked symlink escaping repo must fail closed.
      symlinkSync(path.join(outsideDir, "secret.txt"), path.join(repo, "escape.txt"));
      await assert.rejects(
        () => host.createReviewSnapshot({ repoPath: repo, roundId: "rvr_escape0001" }),
        /SNAPSHOT_SYMLINK_ESCAPE/u,
      );
      rmSync(path.join(repo, "escape.txt"), { force: true });

      // Prune stale snapshot while preserving active round.
      const stale = await host.createReviewSnapshot({ repoPath: repo, roundId: "rvr_stale00001" });
      const active = await host.createReviewSnapshot({ repoPath: repo, roundId: "rvr_active0001" });
      const oldTime = new Date(Date.now() - 60_000);
      chmodSync(stale.snapshotPath, 0o700);
      utimesSync(stale.snapshotPath, oldTime, oldTime);
      const pruned = await host.pruneReviewSnapshots({
        maxAgeMs: 10_000,
        activeRoundIds: ["rvr_active0001"],
      });
      assert.equal(pruned.prunedCount, 1);
      assert.equal(existsSync(stale.snapshotPath), false);
      assert.equal(existsSync(active.snapshotPath), true);
      await host.cleanupReviewSnapshot({ repoPath: repo, snapshotPath: active.snapshotPath });
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("enforces STALE_HEAD on mergeWorktree and handles worktree lifecycle cleanly", async () => {
    const { base, repo, dataDir } = initTempRepo();
    try {
      const host = createLocalHostPort({ hostDataDir: dataDir });
      const initialHead = await readHeadSha(repo);
      assert.ok(initialHead);

      const wt = await host.createWorktree({
        repoPath: repo,
        sessionId: "ses_wt12345678",
        label: "slice-a",
      });
      const parsedWt = WorktreeRecordSchema.parse({
        worktreeId: "wtr_abcdef123456",
        sessionId: "ses_wt12345678",
        repoPath: repo,
        worktreePath: wt.worktreePath,
        branch: wt.branch,
        baseSha: wt.baseSha,
        headSha: wt.headSha,
        status: "active",
        createdAt: Date.now(),
        updatedAt: Date.now(),
      });
      assert.equal(parsedWt.status, "active");

      writeFileSync(path.join(wt.worktreePath, "feature.txt"), "from slice\n", "utf8");
      await host.localCommit({
        repoPath: wt.worktreePath,
        message: "feat: slice commit",
        paths: ["feature.txt"],
      });

      // Advance main branch so expectedHeadSha becomes stale.
      writeFileSync(path.join(repo, "main-only.txt"), "advance\n", "utf8");
      execaSync("git", ["add", "main-only.txt"], { cwd: repo });
      execaSync("git", ["commit", "-m", "advance main"], { cwd: repo });
      const advancedHead = await readHeadSha(repo);
      assert.ok(advancedHead && advancedHead !== initialHead);

      await assert.rejects(
        () =>
          host.mergeWorktree({
            repoPath: repo,
            worktreePath: wt.worktreePath,
            message: "merge slice-a",
            expectedHeadSha: initialHead,
          }),
        /STALE_HEAD/u,
      );

      // Merge succeeds with current HEAD and reverse-merge self-heal.
      const merged = await host.mergeWorktree({
        repoPath: repo,
        worktreePath: wt.worktreePath,
        message: "merge slice-a",
        expectedHeadSha: advancedHead,
      });
      assert.equal(merged.merged, true);
      assert.ok(merged.headSha);
      assert.equal(existsSync(path.join(repo, "feature.txt")), true);

      const cleaned = await host.cleanupWorktree({
        repoPath: repo,
        worktreePath: wt.worktreePath,
        deleteBranch: true,
      });
      assert.equal(cleaned.cleaned, true);
      assert.equal(cleaned.branchDeleted, true);
      assert.equal(existsSync(wt.worktreePath), false);
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("handles prepareCheckpoint, scoped localCommit without clobbering staged files, rollback, and STALE_HEAD", async () => {
    const { base, repo, dataDir } = initTempRepo();
    try {
      const host = createLocalHostPort({ hostDataDir: dataDir });
      const baseHead = await readHeadSha(repo);
      assert.ok(baseHead);

      writeFileSync(path.join(repo, "a.txt"), "slice a\n", "utf8");
      writeFileSync(path.join(repo, "b.txt"), "slice b\n", "utf8");
      writeFileSync(path.join(repo, "c.txt"), "pre-staged c\n", "utf8");
      execaSync("git", ["add", "c.txt"], { cwd: repo });

      const chk = CheckpointRecordSchema.parse(
        await host.prepareCheckpoint({ repoPath: repo, label: "before-slice" }),
      );
      assert.match(chk.refName, /^refs\/belay\/checkpoints\//u);

      // Stale expectedHeadSha must fail.
      await assert.rejects(
        () =>
          host.localCommit({
            repoPath: repo,
            message: "bad head",
            paths: ["a.txt"],
            expectedHeadSha: "0".repeat(40),
          }),
        /STALE_HEAD/u,
      );

      // Scoped commit of a.txt must NOT commit b.txt or clobber staged c.txt!
      const committed = await host.localCommit({
        repoPath: repo,
        message: "feat: commit only a",
        paths: ["a.txt"],
        expectedHeadSha: baseHead,
      });
      const parsedCommit = CommitRecordSchema.parse({
        commitId: "cmt_abcdef123456",
        sessionId: "ses_abcdef123456",
        repoPath: repo,
        sha: committed.sha,
        parentSha: committed.parentSha,
        message: "feat: commit only a",
        paths: committed.paths,
        gateLedgerId: null,
        createdAt: Date.now(),
      });
      assert.deepEqual(parsedCommit.paths, ["a.txt"]);

      const showRes = await runGit({
        cwd: repo,
        subcommand: "show",
        args: ["--name-only", "--format=", "HEAD"],
      });
      assert.equal(showRes.stdout.trim(), "a.txt");

      const cachedRes = await runGit({
        cwd: repo,
        subcommand: "diff",
        args: ["--cached", "--name-only"],
      });
      assert.equal(cachedRes.stdout.trim(), "c.txt");
      assert.equal(readFileSync(path.join(repo, "b.txt"), "utf8"), "slice b\n");

      // Rollback cleanly restores baseHead.
      const rolled = await host.rollbackToSha({ repoPath: repo, targetSha: baseHead });
      assert.equal(rolled.headSha, baseHead);
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("detects in-progress git operations and returns bounded normalized diffs", async () => {
    const { base, repo, dataDir } = initTempRepo();
    try {
      const host = createLocalHostPort({ hostDataDir: dataDir });
      const clean = await detectInProgressGitOperation(repo);
      assert.equal(clean.inProgress, false);

      const gitDir = path.join(repo, ".git");
      const markers: Array<[string, string]> = [
        ["MERGE_HEAD", "merge"],
        ["CHERRY_PICK_HEAD", "cherry_pick"],
        ["BISECT_LOG", "bisect"],
        ["rebase-merge", "rebase"],
      ];
      for (const [marker, expected] of markers) {
        const markerPath = path.join(gitDir, marker);
        if (marker === "rebase-merge") mkdirSync(markerPath);
        else writeFileSync(markerPath, "deadbeef\n", "utf8");
        const detected = await detectInProgressGitOperation(repo);
        assert.equal(detected.inProgress, true);
        assert.equal(detected.operation, expected);
        rmSync(markerPath, { recursive: true, force: true });
      }
      const amDir = path.join(gitDir, "rebase-apply");
      mkdirSync(amDir);
      writeFileSync(path.join(amDir, "applying"), "1\n", "utf8");
      const amDetected = await detectInProgressGitOperation(repo);
      assert.equal(amDetected.inProgress, true);
      assert.equal(amDetected.operation, "am");
      rmSync(amDir, { recursive: true, force: true });

      const baseSha = await readHeadSha(repo);
      assert.ok(baseSha);
      writeFileSync(path.join(repo, "README.md"), "# demo\nline two\nline three\n", "utf8");
      writeFileSync(path.join(repo, "extra.txt"), "new untracked\n", "utf8");

      const diff = await host.readDiff({
        repoPath: repo,
        base: "head",
        mode: "inline",
        maxPatchChars: 20,
      });
      assert.equal(diff.truncated, true);
      assert.deepEqual(diff.filesChanged, ["README.md", "extra.txt"]);
      assert.equal(diff.fileSummaries.find((f) => f.path === "README.md")?.additions, 2);
      assert.equal(diff.fileSummaries.find((f) => f.path === "extra.txt")?.status, "untracked");

      execaSync("git", ["add", "README.md"], { cwd: repo });
      execaSync("git", ["commit", "-m", "update readme"], { cwd: repo });
      const headSha = await readHeadSha(repo);
      assert.ok(headSha);

      const treeDiff = await host.readTreeDiff({
        repoPath: repo,
        fromTreeSha: baseSha,
        toTreeSha: headSha,
      });
      assert.deepEqual(treeDiff.filesChanged, ["README.md"]);
      assert.equal(treeDiff.fileSummaries[0]?.status, "modified");
      assert.equal(treeDiff.fileSummaries[0]?.additions, 2);

      // Type-level check verifying SpillPort contract.
      const spill: SpillPort = {
        writeSpill: async (name, content) => ({
          path: path.join(dataDir, name),
          bytes: Buffer.byteLength(content, "utf8"),
          preview: content.slice(0, 80),
        }),
      };
      const spillRes = await spill.writeSpill("diff.txt", treeDiff.patch);
      assert.ok(spillRes.bytes > 0);
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });
});
