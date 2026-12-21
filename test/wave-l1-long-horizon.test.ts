import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { createLocalHostPort, createLocalHostRouter } from "../src/adapters/local/host.ts";
import { createLocalClock, createLocalHash } from "../src/adapters/local/runtime.ts";
import { openLocalSqlite } from "../src/adapters/local/sqlite.ts";
import {
  BelayServiceError,
  createBelayStores,
  createGateService,
  createSessionService,
  createWorkspaceService,
} from "../src/core/index.ts";
import {
  type ArtifactFingerprint,
  type BelayConfig,
  canonicalJson,
  DEFAULT_BELAY_CONFIG,
  EMPTY_SUBMODULE_DIGEST,
  extractCanonicalTreeAnchor,
  type ReviewFindingRecord,
} from "../src/domain/index.ts";
import { captureArtifactFingerprint, hashCanonicalJson } from "../src/host/index.ts";
import { reduceReviewRound } from "../src/kernel/index.ts";
import type { HostJobSnapshot, HostPort } from "../src/ports/index.ts";

const CLI_BIN = path.resolve("dist/cli/index.js");
const A_SHA = "a".repeat(40);

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function digestOf(fp: ArtifactFingerprint): string {
  return sha256(canonicalJson(extractCanonicalTreeAnchor(fp)));
}

function makeTempDir(prefix: string): string {
  return realpathSync(mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function runGit(cwd: string, args: readonly string[]): string {
  return execFileSync("git", ["-c", "protocol.file.allow=always", ...args], {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

function initRepo(repo: string, files: Readonly<Record<string, string>>): void {
  mkdirSync(repo, { recursive: true });
  runGit(repo, ["init", "-b", "main"]);
  runGit(repo, ["config", "user.name", "Belay Test"]);
  runGit(repo, ["config", "user.email", "test@example.invalid"]);
  for (const [relPath, content] of Object.entries(files)) {
    const full = path.join(repo, relPath);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content, "utf8");
  }
  runGit(repo, ["add", "-A"]);
  runGit(repo, ["commit", "--no-verify", "-m", "chore: initial"]);
}

function writeRepoFile(repo: string, relPath: string, content: string): void {
  const full = path.join(repo, relPath);
  mkdirSync(path.dirname(full), { recursive: true });
  writeFileSync(full, content, "utf8");
}

function countLooseObjects(repo: string): number {
  const objectsDir = path.join(repo, ".git", "objects");
  let count = 0;
  for (const entry of readdirSync(objectsDir)) {
    if (entry.length !== 2) continue;
    const dir = path.join(objectsDir, entry);
    if (!statSync(dir).isDirectory()) continue;
    for (const file of readdirSync(dir)) {
      if (statSync(path.join(dir, file)).isFile()) count += 1;
    }
  }
  return count;
}

function readOptional(filePath: string): string | null {
  try {
    return readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

function makeFp(
  headSha: string | null,
  tag = "clean",
  options: { readonly dirty?: boolean } = {},
): ArtifactFingerprint {
  return {
    headSha,
    treeSha: headSha !== null ? sha256(`tree:${headSha}:${tag}`).slice(0, 40) : null,
    statusDigest: sha256(`status:${tag}`),
    untrackedDigest: sha256(`untracked:${tag}`),
    ignoredDigest: sha256(`ignored:${tag}`),
    gitMetaDigest: sha256(`meta:${tag}`),
    dirty: options.dirty ?? tag !== "clean",
    ...(headSha !== null
      ? { worktreeTreeSha: sha256(`worktree:${headSha}:${tag}`).slice(0, 40) }
      : { worktreeTreeSha: "4b825dc642cb6eb9a060e54bf8d69288fbee4904" }),
    submoduleDigest: EMPTY_SUBMODULE_DIGEST,
  };
}

function permissiveConfig(overrides: Partial<BelayConfig> = {}): BelayConfig {
  return {
    ...DEFAULT_BELAY_CONFIG,
    gates: {},
    commitGateTier: "none",
    finishGateTier: "none",
    ...overrides,
  };
}

interface FakeHostState {
  setFp(fp: ArtifactFingerprint): void;
  getFp(): ArtifactFingerprint;
  setConfig(config: BelayConfig): void;
  setBranch(branch: string | null): void;
  setBranchForRepo(repoPath: string, branch: string): void;
  clearPostCommitDirty(): void;
  getJobCalls(): number;
}

/** In-memory HostPort double for deterministic service-level assertions. */
function createFakeHost(initialConfig: BelayConfig = permissiveConfig()): {
  readonly host: HostPort;
  readonly state: FakeHostState;
} {
  let fp = makeFp(A_SHA, "clean");
  let config = initialConfig;
  let currentBranch: string | null = "main";
  const branchByRepo = new Map<string, string>();
  let postCommitDirty = false;
  let postCommitFp: ArtifactFingerprint | null = null;
  let jobCalls = 0;
  let jobSeq = 0;
  const jobs = new Map<string, HostJobSnapshot>();
  let now = 1_000;

  const host: HostPort = {
    ...createLocalHostPort(),
    captureFingerprint: async () => (postCommitDirty && postCommitFp !== null ? postCommitFp : fp),
    readCurrentBranch: async ({ repoPath }) => branchByRepo.get(repoPath) ?? currentBranch,
    loadTrustedConfig: async () => ({ config, dirty: false }),
    evaluateAntiGoodhart: async (input) => ({
      baseRef: input.baseRef ?? null,
      findings: [],
      hasBlocking: false,
      degradedLanguages: [],
    }),
    hostJobStart: async ({ ledgerId }) => {
      jobCalls += 1;
      jobSeq += 1;
      now += 1;
      const jobId = `job_${jobSeq}`;
      jobs.set(jobId, {
        jobId,
        ledgerId,
        status: "passed",
        progressPct: 100,
        exitCode: 0,
        outputTail: "",
        logPath: `/tmp/${jobId}.log`,
        startedAt: now,
        finishedAt: now + 1,
        timedOut: false,
        commandResults: [{ command: "npm test", exitCode: 0, durationMs: 1, timedOut: false }],
      });
      return { jobId };
    },
    hostJobStatus: async ({ jobId }) => {
      const snapshot = jobs.get(jobId);
      if (snapshot === undefined) throw new Error(`missing job ${jobId}`);
      return snapshot;
    },
    hostJobCancel: async ({ jobId }) => {
      jobs.delete(jobId);
      return { cancelled: true };
    },
    createWorktree: async ({ sessionId, label }) => {
      const worktreePath = `/tmp/wt/${sessionId}/${label}`;
      const branch = `belay/${sessionId}/${label}`;
      branchByRepo.set(worktreePath, branch);
      return {
        worktreePath,
        branch,
        baseSha: fp.headSha ?? A_SHA,
        headSha: fp.headSha ?? A_SHA,
      };
    },
    mergeWorktree: async () => ({ merged: true, headSha: "c".repeat(40), conflicts: [] }),
    cleanupWorktree: async () => ({ cleaned: true, branchDeleted: true }),
    localCommit: async ({ paths, expectedHeadSha }) => {
      now += 1;
      if (paths !== undefined) {
        postCommitDirty = true;
        postCommitFp = {
          ...fp,
          headSha: "e".repeat(40),
          dirty: true,
          statusDigest: sha256(`partial:${now}`),
        };
      }
      return {
        sha: "e".repeat(40),
        parentSha: expectedHeadSha ?? fp.headSha,
        paths: paths !== undefined ? [...paths] : ["src/x.ts"],
      };
    },
  };

  return {
    host,
    state: {
      setFp: (next) => {
        fp = next;
        postCommitDirty = false;
        postCommitFp = null;
      },
      getFp: () => fp,
      setConfig: (next) => {
        config = next;
      },
      setBranch: (branch) => {
        currentBranch = branch;
      },
      setBranchForRepo: (repoPath, branch) => {
        branchByRepo.set(repoPath, branch);
      },
      clearPostCommitDirty: () => {
        postCommitDirty = false;
        postCommitFp = null;
      },
      getJobCalls: () => jobCalls,
    },
  };
}

function createServiceHarness(initialConfig: BelayConfig = permissiveConfig()) {
  const handle = openLocalSqlite(":memory:");
  const stores = createBelayStores(handle.db);
  stores.init();
  const { host, state } = createFakeHost(initialConfig);
  const ctx = {
    stores,
    hostRouter: createLocalHostRouter(host),
    clock: createLocalClock(),
    hash: createLocalHash(),
  };
  return {
    stores,
    state,
    sessions: createSessionService(ctx),
    gates: createGateService({ ...ctx, pollIntervalMs: 1, sleep: async () => undefined }),
    workspace: createWorkspaceService(ctx),
    close: () => handle.close(),
  };
}

async function expectServiceCode(fn: () => Promise<unknown>, code: string): Promise<void> {
  await assert.rejects(fn, (err: unknown) => err instanceof BelayServiceError && err.code === code);
}

function makeFinding(input: {
  readonly key: string;
  readonly sessionId: string;
  readonly roundId?: string;
  readonly severity?: ReviewFindingRecord["severity"];
  readonly status?: ReviewFindingRecord["status"];
  readonly updatedAt?: number;
}): ReviewFindingRecord {
  const status = input.status ?? "open";
  return {
    findingKey: input.key,
    sessionId: input.sessionId,
    roundId: input.roundId ?? "rvr_00000001",
    defectClass: "auth_scope_escalation",
    severity: input.severity ?? "P1",
    status,
    title: `Finding ${input.key}`,
    detail: "Deterministic long-horizon fixture.",
    file: null,
    line: null,
    symbol: null,
    evidence: [],
    raisedBy: ["s1"],
    raisedByLenses: ["general"],
    corroboratedCount: 1,
    corroboratedLensCount: 1,
    disputeCount: 0,
    disputeReason: null,
    closureProof: status === "closed" ? "verified fixed" : null,
    closedBy: status === "closed" ? "s1" : null,
    updatedAt: input.updatedAt ?? 1,
  };
}

function runCli(
  args: readonly string[],
  cwd: string,
): { readonly status: number | null; readonly stdout: string; readonly stderr: string } {
  const res = spawnSync(process.execPath, [CLI_BIN, ...args], {
    cwd,
    encoding: "utf8",
    timeout: 60_000,
  });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

function parseHookStop(repo: string): {
  readonly decision: string;
  readonly blockers?: readonly string[];
} {
  const res = runCli(["hook", "stop", "--repo", repo], repo);
  assert.equal(res.status, 0, res.stderr);
  return JSON.parse(res.stdout) as { decision: string; blockers?: readonly string[] };
}

describe("Wave L1: Refined Option 2A content anchor", () => {
  it("keeps treeContentDigest stable across dirty tree → guarded commit → amend with zero .git/objects writes", async () => {
    const base = makeTempDir("belay-l1-anchor-");
    const repo = path.join(base, "repo");
    const handle = openLocalSqlite(":memory:");
    try {
      initRepo(repo, {
        ".gitignore": "ignored.txt\n",
        ".belay/config.json": `${JSON.stringify(
          {
            gates: { fast: ['node -e "process.exit(0)"'] },
            commitGateTier: "fast",
            finishGateTier: "none",
          },
          null,
          2,
        )}\n`,
        "src/app.ts": "export const value = 1;\n",
      });
      const stores = createBelayStores(handle.db);
      stores.init();
      const host = createLocalHostPort({ hostDataDir: path.join(base, "host") });
      const ctx = {
        stores,
        hostRouter: createLocalHostRouter(host),
        clock: createLocalClock(),
        hash: createLocalHash(),
      };
      const sessions = createSessionService(ctx);
      const gates = createGateService({ ...ctx, pollIntervalMs: 10 });
      const workspace = createWorkspaceService(ctx);
      const headSha = runGit(repo, ["rev-parse", "HEAD"]);
      const session = sessions.init({
        repoPath: repo,
        targetBranch: "main",
        title: "Option 2A",
        baseSha: headSha,
      });

      const cleanFp = await captureArtifactFingerprint(repo);
      assert.equal(cleanFp.dirty, false);
      assert.equal(cleanFp.worktreeTreeSha, cleanFp.treeSha);
      assert.equal(cleanFp.submoduleDigest, EMPTY_SUBMODULE_DIGEST);

      writeRepoFile(repo, "src/app.ts", "export const value = 2;\n");
      writeRepoFile(repo, "src/untracked.ts", "export const extra = true;\n");
      writeRepoFile(repo, "ignored.txt", "ignored payload\n");

      // Read-only capture on a dirty tree must never write loose objects, ORIG_HEAD, or reflogs.
      const origHeadPath = path.join(repo, ".git", "ORIG_HEAD");
      const reflogPath = path.join(repo, ".git", "logs", "HEAD");
      const origHeadBefore = readOptional(origHeadPath);
      const reflogBefore = readOptional(reflogPath);
      const looseBefore = countLooseObjects(repo);
      const dirtyFp = await captureArtifactFingerprint(repo);
      const looseAfter = countLooseObjects(repo);
      assert.equal(looseAfter, looseBefore);
      assert.equal(readOptional(origHeadPath), origHeadBefore);
      assert.equal(readOptional(reflogPath), reflogBefore);
      assert.equal(
        Buffer.byteLength(readOptional(reflogPath) ?? "", "utf8"),
        Buffer.byteLength(reflogBefore ?? "", "utf8"),
      );
      assert.equal(dirtyFp.dirty, true);
      assert.notEqual(dirtyFp.worktreeTreeSha, dirtyFp.treeSha);
      assert.equal(dirtyFp.submoduleDigest, EMPTY_SUBMODULE_DIGEST);

      // Passing a subdirectory still anchors the complete repository tree.
      const subdirFp = await captureArtifactFingerprint(path.join(repo, "src"));
      assert.equal(subdirFp.worktreeTreeSha, dirtyFp.worktreeTreeSha);
      assert.equal(digestOf(subdirFp), digestOf(dirtyFp));
      assert.equal(subdirFp.untrackedDigest, dirtyFp.untrackedDigest);

      // Ignored-only changes never move the content anchor.
      writeRepoFile(repo, "ignored.txt", "different ignored payload\n");
      const ignoredOnlyFp = await captureArtifactFingerprint(repo);
      assert.equal(ignoredOnlyFp.worktreeTreeSha, dirtyFp.worktreeTreeSha);
      assert.equal(digestOf(ignoredOnlyFp), digestOf(dirtyFp));

      const gate = await gates.run({
        sessionId: session.sessionId,
        repoPath: repo,
        tier: "fast",
        waitSec: 30,
      });
      assert.equal(gate.ledger.status, "passed");
      assert.equal(gate.ledger.treeContentDigest, digestOf(dirtyFp));

      const preCommitFp = await captureArtifactFingerprint(repo);
      const preCommitDigest = digestOf(preCommitFp);
      const committed = await workspace.commit({
        sessionId: session.sessionId,
        repoPath: repo,
        message: "feat: commit tested dirty bytes",
      });
      assert.equal(committed.commit.sha, runGit(repo, ["rev-parse", "HEAD"]));
      assert.equal(committed.commit.gateLedgerId, gate.ledger.ledgerId);

      const postCommitFp = await captureArtifactFingerprint(repo);
      assert.equal(postCommitFp.dirty, false);
      assert.equal(postCommitFp.worktreeTreeSha, preCommitFp.worktreeTreeSha);
      assert.equal(postCommitFp.treeSha, preCommitFp.worktreeTreeSha);
      assert.equal(digestOf(postCommitFp), preCommitDigest);
      assert.equal(
        stores.ledger.getSessionById(session.sessionId)?.waveBaseSha,
        committed.commit.sha,
      );

      // The same fresh gate is reused on the clean committed tree.
      const reused = await gates.run({
        sessionId: session.sessionId,
        repoPath: repo,
        tier: "fast",
      });
      assert.equal(reused.reused, true);
      assert.equal(reused.ledger.ledgerId, gate.ledger.ledgerId);

      // Equal-tree amend rewrites HEAD only; gate freshness and digest survive.
      runGit(repo, ["commit", "--amend", "--no-verify", "-m", "chore: amended message"]);
      assert.notEqual(runGit(repo, ["rev-parse", "HEAD"]), committed.commit.sha);
      const amendedFp = await captureArtifactFingerprint(repo);
      assert.equal(digestOf(amendedFp), preCommitDigest);
      const reusedAfterAmend = await gates.run({
        sessionId: session.sessionId,
        repoPath: repo,
        tier: "fast",
      });
      assert.equal(reusedAfterAmend.reused, true);
      assert.equal(reusedAfterAmend.ledger.ledgerId, gate.ledger.ledgerId);
    } finally {
      handle.close();
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("changes submoduleDigest and treeContentDigest for dirty tracked and untracked submodule files", async () => {
    const base = makeTempDir("belay-l1-submodule-");
    const subRepo = path.join(base, "lib");
    const superRepo = path.join(base, "app");
    try {
      initRepo(subRepo, { "lib.txt": "clean\n" });
      initRepo(superRepo, { "README.md": "# super\n" });
      runGit(superRepo, ["submodule", "add", subRepo, "deps/lib"]);
      runGit(superRepo, ["commit", "--no-verify", "-m", "chore: add submodule"]);

      const cleanFirst = await captureArtifactFingerprint(superRepo);
      const cleanSecond = await captureArtifactFingerprint(superRepo);
      assert.equal(cleanFirst.dirty, false);
      assert.notEqual(cleanFirst.submoduleDigest, EMPTY_SUBMODULE_DIGEST);
      assert.equal(cleanSecond.submoduleDigest, cleanFirst.submoduleDigest);
      assert.equal(digestOf(cleanSecond), digestOf(cleanFirst));

      // Dirty tracked file inside the submodule.
      writeRepoFile(superRepo, "deps/lib/lib.txt", "dirty tracked\n");
      const dirtyTracked = await captureArtifactFingerprint(superRepo);
      assert.equal(dirtyTracked.dirty, true);
      assert.notEqual(dirtyTracked.submoduleDigest, cleanFirst.submoduleDigest);
      assert.notEqual(digestOf(dirtyTracked), digestOf(cleanFirst));

      // Untracked file inside the submodule also changes the anchor.
      runGit(path.join(superRepo, "deps", "lib"), ["checkout", "--", "lib.txt"]);
      writeRepoFile(superRepo, "deps/lib/untracked.txt", "new submodule file\n");
      const dirtyUntracked = await captureArtifactFingerprint(superRepo);
      assert.equal(dirtyUntracked.dirty, true);
      assert.notEqual(dirtyUntracked.submoduleDigest, cleanFirst.submoduleDigest);
      assert.notEqual(digestOf(dirtyUntracked), digestOf(cleanFirst));
      assert.notEqual(dirtyUntracked.submoduleDigest, dirtyTracked.submoduleDigest);

      // Unstaged submodule pointer move: dirty-tree anchor must equal the post-commit anchor.
      runGit(path.join(superRepo, "deps", "lib"), ["checkout", "--", "lib.txt"]);
      rmSync(path.join(superRepo, "deps", "lib", "untracked.txt"), { force: true });
      runGit(path.join(superRepo, "deps", "lib"), ["config", "user.name", "Belay Test"]);
      runGit(path.join(superRepo, "deps", "lib"), ["config", "user.email", "test@example.invalid"]);
      writeRepoFile(superRepo, "deps/lib/lib.txt", "next submodule commit\n");
      runGit(path.join(superRepo, "deps", "lib"), ["add", "-A"]);
      runGit(path.join(superRepo, "deps", "lib"), ["commit", "--no-verify", "-m", "sub: advance"]);
      const pointerDirty = await captureArtifactFingerprint(superRepo);
      assert.equal(pointerDirty.dirty, true);
      const pointerDirtyDigest = digestOf(pointerDirty);
      runGit(superRepo, ["add", "--", "deps/lib"]);
      runGit(superRepo, ["commit", "--no-verify", "-m", "chore: bump submodule pointer"]);
      const pointerCommitted = await captureArtifactFingerprint(superRepo);
      assert.equal(pointerCommitted.dirty, false);
      assert.equal(digestOf(pointerCommitted), pointerDirtyDigest);
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });
});

describe("Wave L1: multi-wave session & two-tier contract", () => {
  it("closes a P1 from an uncommitted same-HEAD fix, then commits and advances waveBaseSha", async () => {
    const base = makeTempDir("belay-l1-deadlock-");
    const repo = path.join(base, "repo");
    const handle = openLocalSqlite(":memory:");
    try {
      initRepo(repo, {
        ".belay/config.json": `${JSON.stringify({ gates: {}, commitGateTier: "none", finishGateTier: "none" }, null, 2)}\n`,
        "src/app.ts": "export const guard = false;\n",
      });
      const stores = createBelayStores(handle.db);
      stores.init();
      const host = createLocalHostPort({ hostDataDir: path.join(base, "host") });
      const ctx = {
        stores,
        hostRouter: createLocalHostRouter(host),
        clock: createLocalClock(),
        hash: createLocalHash(),
      };
      const sessions = createSessionService(ctx);
      const workspace = createWorkspaceService(ctx);
      const headSha = runGit(repo, ["rev-parse", "HEAD"]);
      const session = sessions.init({
        repoPath: repo,
        targetBranch: "main",
        title: "Catch-22",
        baseSha: headSha,
      });
      assert.equal(session.waveBaseSha, headSha);

      const findingKey = "auth-scope-escalation:src/app.ts";
      stores.review.upsertFindings(
        [makeFinding({ key: findingKey, sessionId: session.sessionId })],
        1,
      );

      const createdTree = digestOf(await captureArtifactFingerprint(repo));
      writeRepoFile(repo, "src/app.ts", "export const guard = true;\n");
      const fixedTree = digestOf(await captureArtifactFingerprint(repo));
      assert.notEqual(fixedTree, createdTree);

      const round2 = reduceReviewRound({
        sessionId: session.sessionId,
        roundId: "rvr_round00002",
        roundHeadSha: headSha,
        roundTreeContentDigest: fixedTree,
        findingCreatedHeadShas: { [findingKey]: headSha },
        findingCreatedTreeContentDigests: { [findingKey]: createdTree },
        existing: stores.review.listFindings({ sessionId: session.sessionId }),
        requiredSeats: ["s1"],
        seatStatuses: { s1: "submitted" },
        submissions: [
          {
            seatKey: "s1",
            findings: [],
            closures: [{ findingKey, proof: "uncommitted fix verified against new tree bytes" }],
          },
        ],
        now: 2,
      });
      assert.equal(round2.rejectedClosures.length, 0);
      assert.equal(round2.findings[0]?.status, "closed");
      stores.review.upsertFindings(round2.upserts, 3, "rvr_round00002");

      const committed = await workspace.commit({
        sessionId: session.sessionId,
        repoPath: repo,
        message: "fix: close p1 before commit",
      });
      assert.equal(committed.commit.sha, runGit(repo, ["rev-parse", "HEAD"]));
      assert.equal(
        stores.ledger.getSessionById(session.sessionId)?.waveBaseSha,
        committed.commit.sha,
      );

      // Same-tree re-review after the commit still cannot re-close a fresh open finding.
      const committedTree = digestOf(await captureArtifactFingerprint(repo));
      const nextKey = "auth-scope-escalation:src/other.ts";
      stores.review.upsertFindings(
        [makeFinding({ key: nextKey, sessionId: session.sessionId, updatedAt: 4 })],
        4,
      );
      const staleRound = reduceReviewRound({
        sessionId: session.sessionId,
        roundId: "rvr_round00003",
        roundHeadSha: committed.commit.sha,
        roundTreeContentDigest: committedTree,
        findingCreatedHeadShas: { [nextKey]: committed.commit.sha },
        findingCreatedTreeContentDigests: { [nextKey]: committedTree },
        existing: stores.review.listFindings({ sessionId: session.sessionId }),
        requiredSeats: ["s1"],
        seatStatuses: { s1: "submitted" },
        submissions: [
          {
            seatKey: "s1",
            findings: [],
            closures: [{ findingKey: nextKey, proof: "no byte changed but claiming closure" }],
          },
        ],
        now: 5,
      });
      assert.equal(staleRound.rejectedClosures[0]?.reason, "stale_head_closure");
      assert.equal(
        staleRound.findings.find((finding) => finding.findingKey === nextKey)?.status,
        "open",
      );
    } finally {
      handle.close();
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("advances waveBaseSha and persists a belay_commits row on worktree merge", async () => {
    const h = createServiceHarness();
    try {
      const session = h.sessions.init({
        repoPath: "/repo",
        targetBranch: "main",
        title: "Merge wave",
        baseSha: A_SHA,
      });
      assert.equal(session.waveBaseSha, A_SHA);
      const wt = await h.workspace.worktreeCreate({
        sessionId: session.sessionId,
        repoPath: "/repo",
        label: "slice-a",
      });
      const merged = await h.workspace.worktreeMerge({
        sessionId: session.sessionId,
        worktreeId: wt.worktreeId,
      });
      assert.equal(merged.merge.merged, true);
      assert.equal(merged.merge.headSha, "c".repeat(40));
      assert.equal(h.stores.ledger.getSessionById(session.sessionId)?.waveBaseSha, "c".repeat(40));
      const commits = h.stores.workspace.listCommits(session.sessionId);
      const mergeCommit = commits.find((commit) => commit.sha === "c".repeat(40));
      assert.ok(mergeCommit);
      assert.equal(mergeCommit.branch, "main");
      assert.equal(mergeCommit.gateLedgerId, null);
      assert.equal(mergeCommit.parentSha, A_SHA);
      assert.equal(mergeCommit.message, "chore(belay): merge slice-a");
    } finally {
      h.close();
    }
  });

  it("sorts findings in SQL before LIMIT and surfaces active P0 past 250 closed findings", async () => {
    const h = createServiceHarness();
    try {
      const session = h.sessions.init({
        repoPath: "/repo",
        targetBranch: "main",
        title: "Findings starvation",
        baseSha: A_SHA,
      });
      const closed = Array.from({ length: 250 }, (_, index) =>
        makeFinding({
          key: `closed-${String(index).padStart(3, "0")}`,
          sessionId: session.sessionId,
          status: "closed",
          severity: "P3",
          updatedAt: 1,
        }),
      );
      const critical = makeFinding({
        key: "zz-critical-p0",
        sessionId: session.sessionId,
        severity: "P0",
        status: "open",
        updatedAt: 2,
      });
      h.stores.review.upsertFindings([...closed, critical], 2);

      const listed = h.stores.review.listFindings({ sessionId: session.sessionId });
      assert.equal(listed.length, 200);
      assert.ok(listed.some((finding) => finding.findingKey === "zz-critical-p0"));
      assert.equal(listed[0]?.findingKey, "zz-critical-p0");

      const unresolved = h.stores.review.listUnresolvedFindings(session.sessionId);
      assert.deepEqual(
        unresolved.map((finding) => finding.findingKey),
        ["zz-critical-p0"],
      );

      const live = await h.sessions.inspectLiveStatus({ sessionId: session.sessionId });
      assert.equal(live.openBlockingFindings, 1);
      assert.equal(live.auditStatus, "open_blocking_findings");
    } finally {
      h.close();
    }
  });

  it("enforces commitGateTier on main commits, bypasses slice worktrees, and nulls gateLedgerId on partial dirty commits", async () => {
    const config = permissiveConfig({
      gates: { fast: ["npm test"] },
      commitGateTier: "fast",
      finishGateTier: "none",
    });
    const h = createServiceHarness(config);
    try {
      const session = h.sessions.init({
        repoPath: "/repo",
        targetBranch: "main",
        title: "Commit tier",
        baseSha: A_SHA,
      });
      const cleanFp = h.state.getFp();

      await expectServiceCode(
        () => h.workspace.commit({ sessionId: session.sessionId, repoPath: "/repo", message: "x" }),
        "STALE_GATE",
      );

      const gate = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 2,
      });
      assert.equal(gate.ledger.status, "passed");
      const committed = await h.workspace.commit({
        sessionId: session.sessionId,
        repoPath: "/repo",
        message: "feat: gated main commit",
      });
      assert.equal(committed.commit.gateLedgerId, gate.ledger.ledgerId);
      assert.equal(
        h.stores.ledger.getSessionById(session.sessionId)?.waveBaseSha,
        committed.commit.sha,
      );

      // Partial-path commit leaves the tree dirty -> no gate claim.
      const dirtyFp = makeFp(A_SHA, "dirty", { dirty: true });
      h.state.setFp(dirtyFp);
      const dirtyGate = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 2,
      });
      assert.equal(dirtyGate.ledger.status, "passed");
      const partial = await h.workspace.commit({
        sessionId: session.sessionId,
        repoPath: "/repo",
        message: "feat: partial slice",
        paths: ["src/a.ts"],
      });
      assert.equal(partial.commit.gateLedgerId, null);
      h.state.clearPostCommitDirty();
      h.state.setFp(cleanFp);

      // Slice worktree commits bypass the main-branch gate requirement.
      const wt = await h.workspace.worktreeCreate({
        sessionId: session.sessionId,
        repoPath: "/repo",
        label: "slice",
      });
      const waveBaseBeforeWt = h.stores.ledger.getSessionById(session.sessionId)?.waveBaseSha;
      const wtCommit = await h.workspace.commit({
        sessionId: session.sessionId,
        repoPath: wt.worktreePath,
        message: "feat: slice commit",
      });
      assert.equal(wtCommit.commit.branch, wt.branch);
      assert.equal(
        h.stores.ledger.getSessionById(session.sessionId)?.waveBaseSha,
        waveBaseBeforeWt,
      );

      // Unconfigured fast gate tier skips the requirement entirely, but a gate produced for a
      // different tree must NOT be falsely attributed to this commit.
      h.state.setFp(makeFp(A_SHA, "ungated", { dirty: false }));
      h.state.setConfig(permissiveConfig({ gates: {}, commitGateTier: "fast" }));
      const ungated = await h.workspace.commit({
        sessionId: session.sessionId,
        repoPath: "/repo",
        message: "feat: unconfigured gate tier",
      });
      assert.equal(ungated.commit.sha, "e".repeat(40));
      assert.equal(ungated.commit.gateLedgerId, null);

      // With commitGateTier="none", a fresh passed gate on the exact current tree may still
      // be linked; a mismatched tree may not.
      h.state.setConfig(
        permissiveConfig({ gates: { fast: ["npm test"] }, commitGateTier: "none" }),
      );
      h.state.setFp(makeFp("b".repeat(40), "matched", { dirty: false }));
      const matchedGate = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 2,
      });
      const matched = await h.workspace.commit({
        sessionId: session.sessionId,
        repoPath: "/repo",
        message: "feat: matched tree gate",
      });
      assert.equal(matched.commit.gateLedgerId, matchedGate.ledger.ledgerId);
    } finally {
      h.close();
    }
  });

  it("blocks finish(completed) and hook stop until a fresh milestone gate passes", async () => {
    const base = makeTempDir("belay-l1-finish-tier-");
    const repo = path.join(base, "repo");
    const dbPath = path.join(repo, ".git", "belay", "belay.db");
    const config = {
      requireAcceptanceScenarios: true,
      commitGateTier: "none",
      finishGateTier: "milestone",
      gates: { milestone: ['node -e "process.exit(0)"'] },
    };
    try {
      initRepo(repo, {
        ".belay/config.json": `${JSON.stringify(config, null, 2)}\n`,
        "src/app.ts": "export const ready = true;\n",
      });
      assert.equal(runCli(["init", "--repo", repo, "--title", "finish tier"], repo).status, 0);

      const handle = openLocalSqlite(dbPath);
      const stores = createBelayStores(handle.db);
      const session = stores.ledger.getLatestSession(repo);
      assert.ok(session);
      const fp = await captureArtifactFingerprint(repo);
      stores.ledger.putScenario({
        scenarioId: "SCN-TIER",
        sessionId: session.sessionId,
        repoPath: repo,
        title: "Fresh tier scenario",
        expectedProducer: "ci",
        requiredChecks: ["ok"],
        verdict: "BLOCKED",
        lastReceiptDigest: null,
        updatedAt: Date.now(),
      });
      const receipt = {
        scenarioId: "SCN-TIER",
        producer: "ci",
        candidateSha: fp.headSha ?? A_SHA,
        treeFingerprintDigest: hashCanonicalJson(fp),
        artifactDigest: hashCanonicalJson("artifact:SCN-TIER"),
        controlPassed: true,
        checks: { ok: true },
        durationMs: 1,
      };
      stores.ledger.recordReceiptAndVerdict({
        sessionId: session.sessionId,
        scenarioId: "SCN-TIER",
        receiptDigest: hashCanonicalJson(receipt),
        receipt,
        verdict: "PASS",
        treeContentDigest: hashCanonicalJson(extractCanonicalTreeAnchor(fp)),
        nowMs: Date.now(),
      });

      const missingGate = parseHookStop(repo);
      assert.equal(missingGate.decision, "deny");
      assert.ok(
        missingGate.blockers?.some((b) =>
          b.includes(`${session.sessionId}:missing_gate:milestone`),
        ),
      );

      const host = createLocalHostPort({ hostDataDir: path.dirname(dbPath) });
      const ctx = {
        stores,
        hostRouter: createLocalHostRouter(host),
        clock: createLocalClock(),
        hash: createLocalHash(),
      };
      const sessions = createSessionService(ctx);
      const gates = createGateService({ ...ctx, pollIntervalMs: 10 });
      const live = await sessions.inspectLiveStatus({ sessionId: session.sessionId });
      assert.deepEqual(live.missingRequiredGateTiers, ["milestone"]);
      await expectServiceCode(
        () => sessions.finish({ sessionId: session.sessionId, status: "completed" }),
        "STALE_GATE",
      );

      const gate = await gates.run({
        sessionId: session.sessionId,
        repoPath: repo,
        tier: "milestone",
        waitSec: 30,
      });
      assert.equal(gate.ledger.status, "passed");
      assert.equal(parseHookStop(repo).decision, "allow");

      const finished = await sessions.finish({
        sessionId: session.sessionId,
        status: "completed",
      });
      assert.equal(finished.session.status, "completed");
      handle.close();
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("fails closed on a missing configured finish gate even when scenarios are optional", async () => {
    const base = makeTempDir("belay-l1-finish-optional-");
    const repo = path.join(base, "repo");
    const dbPath = path.join(repo, ".git", "belay", "belay.db");
    const config = {
      requireAcceptanceScenarios: false,
      commitGateTier: "none",
      finishGateTier: "milestone",
      gates: { milestone: ['node -e "process.exit(0)"'] },
    };
    try {
      initRepo(repo, {
        ".belay/config.json": `${JSON.stringify(config, null, 2)}\n`,
        "src/app.ts": "export const optional = true;\n",
      });
      assert.equal(
        runCli(["init", "--repo", repo, "--title", "optional scenarios"], repo).status,
        0,
      );

      const handle = openLocalSqlite(dbPath);
      try {
        const stores = createBelayStores(handle.db);
        const session = stores.ledger.getLatestSession(repo);
        assert.ok(session);
        const host = createLocalHostPort({ hostDataDir: path.dirname(dbPath) });
        const ctx = {
          stores,
          hostRouter: createLocalHostRouter(host),
          clock: createLocalClock(),
          hash: createLocalHash(),
        };
        const sessions = createSessionService(ctx);
        const gates = createGateService({ ...ctx, pollIntervalMs: 10 });

        const live = await sessions.inspectLiveStatus({ sessionId: session.sessionId });
        assert.equal(live.requireAcceptanceScenarios, false);
        assert.deepEqual(live.missingRequiredGateTiers, ["milestone"]);
        assert.equal(live.auditStatus, "stale_gate");

        const missingGate = parseHookStop(repo);
        assert.equal(missingGate.decision, "deny");
        assert.ok(
          missingGate.blockers?.some((b) =>
            b.includes(`${session.sessionId}:missing_gate:milestone`),
          ),
        );
        assert.equal(
          missingGate.blockers?.some((b) => b.includes(":no_scenarios")),
          false,
        );

        await expectServiceCode(
          () => sessions.finish({ sessionId: session.sessionId, status: "completed" }),
          "STALE_GATE",
        );

        const gate = await gates.run({
          sessionId: session.sessionId,
          repoPath: repo,
          tier: "milestone",
          waitSec: 30,
        });
        assert.equal(gate.ledger.status, "passed");
        assert.equal(parseHookStop(repo).decision, "allow");
        const finished = await sessions.finish({
          sessionId: session.sessionId,
          status: "completed",
        });
        assert.equal(finished.session.status, "completed");
      } finally {
        handle.close();
      }
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });
});
