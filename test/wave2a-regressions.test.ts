import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { execaSync } from "execa";
import { createLocalHostPort } from "../src/adapters/local/host.ts";
import { openLocalSqlite } from "../src/adapters/local/sqlite.ts";
import {
  BelayServiceError,
  createBelayStores,
  createGateService,
  createReviewService,
  createSessionService,
  createWorkspaceService,
} from "../src/core/index.ts";
import {
  type AntiGoodhartReport,
  type ArtifactFingerprint,
  type BelayConfig,
  canonicalJson,
  DEFAULT_BELAY_CONFIG,
  extractCanonicalTreeAnchor,
} from "../src/domain/index.ts";
import {
  isJobIdentityTrusted,
  type JobMeta,
  pruneJobFiles,
  pruneJobLogs,
  readJobMeta,
  writeJobMeta,
  writeJobPid,
} from "../src/host/gates/detached-job-store.ts";
import { createHostJobManager, jobPaths, readHeadSha, runGit } from "../src/host/index.ts";
import {
  deriveCanonicalFindingKey,
  evaluateCommitReadiness,
  isBlockingFinding,
  NON_DEFERRABLE_VIOLATIONS,
  reduceReviewRound,
} from "../src/kernel/index.ts";
import type {
  ClockPort,
  HashPort,
  HostJobSnapshot,
  HostPort,
  HostRouter,
  VerifierPort,
  VerifierSpawnRequest,
} from "../src/ports/index.ts";

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function makeFp(headSha: string | null, tag = "clean", dirty = false): ArtifactFingerprint {
  return {
    headSha,
    treeSha: headSha ? sha256(`tree:${headSha}:${tag}`).slice(0, 40) : null,
    statusDigest: sha256(`status:${tag}`),
    untrackedDigest: sha256(`untracked:${tag}`),
    ignoredDigest: sha256(`ignored:${tag}`),
    gitMetaDigest: sha256(`meta:${tag}`),
    dirty,
  };
}

function initTempRepo(): { base: string; repo: string; dataDir: string } {
  const base = mkdtempSync(path.join(os.tmpdir(), "belay-w2a-reg-"));
  const repo = path.join(base, "repo");
  const dataDir = path.join(base, "host-data");
  mkdirSync(repo, { recursive: true });
  mkdirSync(dataDir, { recursive: true });
  execaSync("git", ["init", "-b", "main"], { cwd: repo });
  execaSync("git", ["config", "user.name", "Test User"], { cwd: repo });
  execaSync("git", ["config", "user.email", "test@example.invalid"], { cwd: repo });
  writeFileSync(path.join(repo, "README.md"), "# demo\n", "utf8");
  execaSync("git", ["add", "-A"], { cwd: repo });
  execaSync("git", ["commit", "-m", "initial"], { cwd: repo });
  return { base, repo, dataDir };
}

async function expectServiceError(
  fn: () => unknown | Promise<unknown>,
  code: string,
): Promise<void> {
  let caught: unknown;
  try {
    await fn();
  } catch (err) {
    caught = err;
  }
  assert.ok(
    caught instanceof BelayServiceError,
    `expected BelayServiceError(${code}), got ${String(caught)}`,
  );
  assert.equal(caught.code, code);
}

function createServiceHarness() {
  const sqlite = openLocalSqlite(":memory:");
  const stores = createBelayStores(sqlite.db);
  stores.init();

  const now = 2_000;
  let seq = 0;
  const clock: ClockPort = {
    nowMs: () => now,
    nowIso: () => new Date(now).toISOString(),
  };
  const hash: HashPort = {
    sha256Hex: sha256,
    randomId: (prefix) => {
      seq += 1;
      return `${prefix}_${String(seq).padStart(8, "0")}`;
    },
    randomTokenHex: () => {
      seq += 1;
      return sha256(`tok:${seq}`);
    },
  };

  const fpByPath = new Map<string, ArtifactFingerprint>();
  let defaultFp = makeFp("a".repeat(40), "v1");
  let activeBranch: string | null = "main";
  let trustedConfig: BelayConfig = {
    ...DEFAULT_BELAY_CONFIG,
    protectedBranches: ["main"],
    gates: { fast: ["npm test"], milestone: ["npm run check"] },
    // Generic harness: two-tier gate requirements are exercised by dedicated Wave L1 tests.
    commitGateTier: "none",
    finishGateTier: "none",
  };
  let configDirty = false;
  let auditReport: AntiGoodhartReport = {
    baseRef: "a".repeat(40),
    findings: [],
    hasBlocking: false,
    degradedLanguages: [],
  };
  let cancelReturns = true;
  let jobStatusAfterCancel: HostJobSnapshot["status"] = "passed";
  const jobs = new Map<string, HostJobSnapshot>();
  const cleanupCalls: Array<{ readonly deleteRef?: boolean }> = [];
  const spawned: VerifierSpawnRequest[] = [];
  let jobSeq = 0;

  const host: HostPort = {
    captureFingerprint: async ({ repoPath }) => fpByPath.get(repoPath) ?? defaultFp,
    readCurrentBranch: async () => activeBranch,
    loadTrustedConfig: async () => ({ config: trustedConfig, dirty: configDirty }),
    evaluateAntiGoodhart: async () => auditReport,
    listSkills: async () => [],
    resolveSkillBundles: async () => [],
    auditSkillDirectory: async () => [],
    hostJobStart: async ({ ledgerId }) => {
      jobSeq += 1;
      const jobId = `job_${String(jobSeq).padStart(24, "0")}`;
      jobs.set(jobId, {
        jobId,
        ledgerId,
        status: "running",
        progressPct: 10,
        exitCode: null,
        outputTail: "",
        startedAt: now,
        timedOut: false,
        commandResults: [],
      });
      return { jobId };
    },
    hostJobStatus: async ({ jobId }) => {
      const snap = jobs.get(jobId);
      if (!snap) throw new Error(`missing job ${jobId}`);
      return snap;
    },
    hostJobCancel: async ({ jobId }) => {
      if (!cancelReturns) {
        const snap = jobs.get(jobId);
        if (snap) {
          jobs.set(jobId, {
            ...snap,
            status: jobStatusAfterCancel,
            exitCode: jobStatusAfterCancel === "passed" ? 0 : 1,
            finishedAt: now + 5,
            progressPct: 100,
          });
        }
      }
      return { cancelled: cancelReturns };
    },
    createReviewSnapshot: async ({ roundId }) => ({
      snapshotPath: `/tmp/snapshots/${roundId}`,
      headSha: defaultFp.headSha ?? "a".repeat(40),
      snapshotTreeSha: "b".repeat(40),
      snapshotDigest: sha256(`snap:${roundId}`),
      skippedUntrackedCount: 0,
    }),
    cleanupReviewSnapshot: async (input) => {
      cleanupCalls.push({
        ...(input.deleteRef !== undefined ? { deleteRef: input.deleteRef } : {}),
      });
      return { cleaned: true };
    },
    pruneReviewSnapshots: async () => ({ prunedCount: 0 }),
    createWorktree: async ({ sessionId, label }) => ({
      worktreePath: `/tmp/wt/${sessionId}/${label}`,
      branch: `belay/${sessionId}/${label}`,
      baseSha: defaultFp.headSha ?? "a".repeat(40),
      headSha: defaultFp.headSha ?? "a".repeat(40),
    }),
    mergeWorktree: async () => ({ merged: true, headSha: "c".repeat(40), conflicts: [] }),
    cleanupWorktree: async () => ({ cleaned: true, branchDeleted: true }),
    prepareCheckpoint: async () => ({
      checkpointId: "chk_1",
      refName: "refs/belay/checkpoints/chk_1",
      sha: "d".repeat(40),
      label: "manual",
      createdAt: now,
    }),
    rollbackToSha: async ({ targetSha }) => ({ headSha: targetSha }),
    localCommit: async ({ paths }) => ({
      sha: "e".repeat(40),
      parentSha: defaultFp.headSha,
      paths: paths ? [...paths] : ["src/x.ts"],
    }),
    readDiff: async () => ({
      stat: "",
      patch: "",
      filesChanged: [],
      fileSummaries: [],
      truncated: false,
    }),
    readTreeDiff: async () => ({
      stat: "",
      patch: "",
      filesChanged: [],
      fileSummaries: [],
      truncated: false,
    }),
    readBoundedTextFile: async () => ({
      content: "",
      truncated: false,
      bytes: 0,
      totalBytes: 0,
      contentSha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }),
    verifyTreeInvariant: async (input) => {
      const reasons: string[] = [];
      if (defaultFp.treeSha === null) {
        reasons.push("repository HEAD is unborn (no tree SHA)");
      } else if (defaultFp.treeSha.toLowerCase() !== input.expectedTreeSha.toLowerCase()) {
        reasons.push(
          `treeSha mismatch: expected ${input.expectedTreeSha}, got ${defaultFp.treeSha}`,
        );
      }
      if (defaultFp.dirty) {
        reasons.push("working tree is dirty (staged, unstaged, or untracked changes present)");
      }
      return {
        ok: reasons.length === 0,
        expectedTreeSha: input.expectedTreeSha,
        actualTreeSha: defaultFp.treeSha,
        dirty: defaultFp.dirty,
        untrackedCount: 0,
        actualTreeContentDigest: sha256(canonicalJson(extractCanonicalTreeAnchor(defaultFp))),
        reasons,
      };
    },
  };

  const verifier: VerifierPort = {
    spawnSeat: async (req) => {
      spawned.push(req);
      return { actorId: `act_${req.seatKey}`, providerId: req.providerId, model: req.model };
    },
    send: async () => undefined,
    get: async (actorId) => ({ actorId, status: "running", output: null }),
    stop: async () => undefined,
  };

  const hostRouter: HostRouter = {
    forHost: () => host,
    resolveDefaultHostId: async () => "local",
  };
  const ctx = { stores, hostRouter, clock, hash, verifier };

  return {
    sqlite,
    stores,
    sessions: createSessionService(ctx),
    gates: createGateService({ ...ctx, pollIntervalMs: 1, sleep: async () => undefined }),
    reviews: createReviewService(ctx),
    workspace: createWorkspaceService(ctx),
    spawned,
    cleanupCalls,
    setFp: (fp: ArtifactFingerprint, repoPath?: string) => {
      if (repoPath !== undefined) fpByPath.set(repoPath, fp);
      else defaultFp = fp;
    },
    setBranch: (branch: string | null) => {
      activeBranch = branch;
    },
    setConfig: (config: BelayConfig, dirty = false) => {
      trustedConfig = config;
      configDirty = dirty;
    },
    setAudit: (report: AntiGoodhartReport) => {
      auditReport = report;
    },
    setCancelBehavior: (
      cancelled: boolean,
      terminalStatus: HostJobSnapshot["status"] = "passed",
    ) => {
      cancelReturns = cancelled;
      jobStatusAfterCancel = terminalStatus;
    },
    close: () => sqlite.close(),
  };
}

describe("Wave 2A P0/P1/P2/P3 adversarial regressions", () => {
  it("P0-1: blocks premature closure persistence while round is running and blocks finish/commit", async () => {
    const h = createServiceHarness();
    try {
      const session = h.sessions.init({ repoPath: "/repo", targetBranch: "main", title: "P0-1" });
      h.stores.ledger.putScenario({
        scenarioId: "SCN-1",
        sessionId: session.sessionId,
        repoPath: "/repo",
        title: "pass",
        expectedProducer: "e2e",
        requiredChecks: ["ok"],
        verdict: "PASS",
        lastReceiptDigest: null,
        updatedAt: 1,
      });
      h.stores.review.createRoundWithSeats(
        {
          roundId: "rvr_00000001",
          sessionId: session.sessionId,
          repoPath: "/repo",
          status: "failed",
          isolationMode: "snapshot",
          snapshotPath: null,
          snapshotTreeSha: null,
          headSha: "1".repeat(40),
          treeFingerprintDigest: sha256("fp1"),
          treeContentDigest: sha256("content-fp1"),
          minBlockingSeverity: "P1",
          requiredSeats: ["s1"],
          rubricVersion: "v1",
          softTimeoutMin: 10,
          hardTimeoutMin: 30,
          summary: null,
          createdAt: 1,
          finishedAt: 2,
          updatedAt: 2,
        },
        [],
      );
      h.stores.review.upsertFindings(
        [
          {
            findingKey: "p0-open",
            sessionId: session.sessionId,
            roundId: "rvr_00000001",
            defectClass: "auth_scope_escalation",
            severity: "P0",
            status: "open",
            title: "Open P0",
            detail: "Still open",
            file: "src/auth.ts",
            line: 10,
            symbol: "check",
            evidence: [],
            raisedBy: ["s1"],
            disputeCount: 0,
            disputeReason: null,
            closureProof: null,
            closedBy: null,
            updatedAt: 2,
          },
        ],
        2,
      );

      const started = await h.reviews.start({
        sessionId: session.sessionId,
        repoPath: "/repo",
        seats: [
          { seatKey: "s1", providerId: "pi", model: "m1" },
          { seatKey: "s2", providerId: "codex", model: "m2" },
        ],
      });
      const tok1 = h.spawned[0]?.nonce ?? "";
      assert.equal(tok1.length, 64);

      await h.reviews.submitSeat({
        token: tok1,
        submission: {
          roundId: started.round.roundId,
          seatKey: "s1",
          verdict: "pass",
          summary: "claiming fixed",
          findings: [],
          closures: [{ findingKey: "p0-open", proof: "fixed on new head sha" }],
        },
      });

      // Finding MUST still be open while seat s2 has not submitted.
      assert.equal(h.stores.review.getFinding(session.sessionId, "p0-open")?.status, "open");
      await expectServiceError(
        () => h.sessions.finish({ sessionId: session.sessionId, status: "completed" }),
        "REVIEW_ROUND_RUNNING",
      );
      await expectServiceError(
        () =>
          h.workspace.commit({ sessionId: session.sessionId, repoPath: "/repo", message: "try" }),
        "REVIEW_ROUND_RUNNING",
      );
      assert.equal(h.stores.review.listRounds(session.sessionId, "running").length, 1);

      // Cancel passes deleteRef: true and still keeps finding open.
      await h.reviews.cancel({ sessionId: session.sessionId, roundId: started.round.roundId });
      assert.equal(h.stores.review.getFinding(session.sessionId, "p0-open")?.status, "open");
      assert.equal(h.cleanupCalls[0]?.deleteRef, true);
    } finally {
      h.close();
    }
  });

  it("P0-2: worktreeMerge enforces branch match, clean slice, Anti-Goodhart, and open findings", async () => {
    const h = createServiceHarness();
    try {
      const session = h.sessions.init({ repoPath: "/repo", targetBranch: "main", title: "P0-2" });
      const wt = await h.workspace.worktreeCreate({
        sessionId: session.sessionId,
        repoPath: "/repo",
        label: "slice",
      });

      h.setBranch("other");
      await expectServiceError(
        () =>
          h.workspace.worktreeMerge({ sessionId: session.sessionId, worktreeId: wt.worktreeId }),
        "BRANCH_MISMATCH",
      );
      h.setBranch(null);
      await expectServiceError(
        () =>
          h.workspace.worktreeMerge({ sessionId: session.sessionId, worktreeId: wt.worktreeId }),
        "BRANCH_MISMATCH",
      );
      h.setBranch("main");

      h.setFp(makeFp("a".repeat(40), "dirty", true), wt.worktreePath);
      await expectServiceError(
        () =>
          h.workspace.worktreeMerge({ sessionId: session.sessionId, worktreeId: wt.worktreeId }),
        "WORKTREE_DIRTY",
      );
      h.setFp(makeFp("a".repeat(40), "clean", false), wt.worktreePath);

      h.setAudit({
        baseRef: wt.baseSha,
        hasBlocking: true,
        degradedLanguages: [],
        findings: [
          {
            ruleId: "protected_path",
            severity: "P0",
            path: ".belay/config.json",
            evidence: "modified",
            suggestion: "revert",
          },
        ],
      });
      await expectServiceError(
        () =>
          h.workspace.worktreeMerge({ sessionId: session.sessionId, worktreeId: wt.worktreeId }),
        "PROTECTED_VIOLATION",
      );
      h.setAudit({ baseRef: wt.baseSha, hasBlocking: false, degradedLanguages: [], findings: [] });

      h.stores.review.upsertFindings(
        [
          {
            findingKey: "open-p1",
            sessionId: session.sessionId,
            roundId: "rvr_00000001",
            defectClass: "auth_scope_escalation",
            severity: "P1",
            status: "disputed",
            title: "Disputed P1",
            detail: "Must still block",
            file: "src/a.ts",
            line: 1,
            symbol: null,
            evidence: [],
            raisedBy: ["s1"],
            disputeCount: 1,
            disputeReason: "disputing p1 finding",
            closureProof: null,
            closedBy: null,
            updatedAt: 1,
          },
        ],
        1,
      );
      // P2-7: disputed P1 also blocks worktree merge and commit!
      await expectServiceError(
        () =>
          h.workspace.worktreeMerge({ sessionId: session.sessionId, worktreeId: wt.worktreeId }),
        "OPEN_BLOCKING_FINDINGS",
      );
      assert.equal(isBlockingFinding({ severity: "P1", status: "disputed" }), true);
    } finally {
      h.close();
    }
  });

  it("P1-1 & P3-4: rejects finish(completed) on 0 scenarios, running gate, or failed tier gate", async () => {
    const h = createServiceHarness();
    try {
      const session = h.sessions.init({ repoPath: "/repo", targetBranch: "main", title: "P1-1" });
      // Default requireAcceptanceScenarios=false: zero scenarios is a verified clean session.
      assert.equal(h.sessions.status({ sessionId: session.sessionId }).auditStatus, "verified");
      const liveDefault = await h.sessions.inspectLiveStatus({ sessionId: session.sessionId });
      assert.equal(liveDefault.requireAcceptanceScenarios, false);
      assert.deepEqual(liveDefault.missingRequiredGateTiers, []);

      // Strict repos opt in: zero scenarios is unverified and finish fails closed.
      const strictConfig: BelayConfig = {
        ...DEFAULT_BELAY_CONFIG,
        protectedBranches: ["main"],
        gates: { fast: ["npm test"], milestone: ["npm run check"] },
        commitGateTier: "none",
        finishGateTier: "none",
        requireAcceptanceScenarios: true,
      };
      h.setConfig(strictConfig, false);
      const liveStrict = await h.sessions.inspectLiveStatus({ sessionId: session.sessionId });
      assert.equal(liveStrict.requireAcceptanceScenarios, true);
      assert.equal(liveStrict.auditStatus, "unverified_commit");
      await expectServiceError(
        () => h.sessions.finish({ sessionId: session.sessionId, status: "completed" }),
        "SCENARIOS_INCOMPLETE",
      );
      h.setConfig({ ...strictConfig, requireAcceptanceScenarios: false }, false);

      h.stores.ledger.putScenario({
        scenarioId: "SCN-1",
        sessionId: session.sessionId,
        repoPath: "/repo",
        title: "ok",
        expectedProducer: "ci",
        requiredChecks: ["ok"],
        verdict: "PASS",
        lastReceiptDigest: null,
        updatedAt: 1,
      });
      const gate = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 0,
      });
      await expectServiceError(
        () => h.sessions.finish({ sessionId: session.sessionId, status: "completed" }),
        "GATE_RUNNING",
      );
      h.stores.workspace.updateGateLedger({
        ledgerId: gate.ledger.ledgerId,
        status: "failed",
        finishedAt: 10,
        updatedAt: 10,
      });
      await expectServiceError(
        () => h.sessions.finish({ sessionId: session.sessionId, status: "completed" }),
        "GATE_FAILED",
      );
    } finally {
      h.close();
    }
  });

  it("P1-2 & P2-7: enforces same-round self-closure ban, prior-round consensus/head checks, and hash-suffixed keys", () => {
    // Long paths sharing a 56-char prefix must derive distinct canonical keys.
    const longPrefix = `src/${"a".repeat(60)}`;
    const k1 = deriveCanonicalFindingKey({
      defectClass: "auth_scope_escalation",
      file: `${longPrefix}/alpha.ts`,
      line: 10,
    });
    const k2 = deriveCanonicalFindingKey({
      defectClass: "auth_scope_escalation",
      file: `${longPrefix}/beta.ts`,
      line: 10,
    });
    assert.notEqual(k1, k2);

    const critKey = deriveCanonicalFindingKey({
      defectClass: "auth_scope_escalation",
      file: "src/auth.ts",
    });

    const r1 = reduceReviewRound({
      sessionId: "ses_abcdef123456",
      roundId: "rvr_00000001",
      roundHeadSha: "1".repeat(40),
      existing: [],
      requiredSeats: ["a", "b"],
      seatStatuses: { a: "submitted", b: "submitted" },
      now: 1,
      submissions: [
        {
          seatKey: "a",
          findings: [
            {
              findingKey: "forged-explicit-key",
              defectClass: "auth_scope_escalation",
              severity: "P0",
              title: "Critical bug",
              detail: "Details here",
              file: "src/auth.ts",
            },
          ],
          closures: [{ findingKey: critKey, proof: "self closing in same round" }],
        },
        { seatKey: "b", findings: [], closures: [] },
      ],
    });
    assert.equal(r1.findings[0]?.findingKey, critKey);
    assert.equal(r1.rejectedClosures[0]?.reason, "same_round_self_closure");
    assert.equal(r1.findings[0]?.status, "open");

    // Non-raiser solo closure in round 2 rejected (insufficient_closure_consensus).
    const r2NonRaiser = reduceReviewRound({
      sessionId: "ses_abcdef123456",
      roundId: "rvr_00000002",
      roundHeadSha: "2".repeat(40),
      findingCreatedHeadShas: { [critKey]: "1".repeat(40) },
      existing: r1.findings,
      requiredSeats: ["a", "b"],
      seatStatuses: { a: "submitted", b: "submitted" },
      now: 2,
      submissions: [
        { seatKey: "a", findings: [], closures: [] },
        {
          seatKey: "b",
          findings: [],
          closures: [{ findingKey: critKey, proof: "seat b thinks it is fixed" }],
        },
      ],
    });
    assert.equal(r2NonRaiser.rejectedClosures[0]?.reason, "insufficient_closure_consensus");

    // Same headSha P0 closure rejected (stale_head_closure).
    const r2StaleHead = reduceReviewRound({
      sessionId: "ses_abcdef123456",
      roundId: "rvr_00000002",
      roundHeadSha: "1".repeat(40),
      findingCreatedHeadShas: { [critKey]: "1".repeat(40) },
      existing: r1.findings,
      requiredSeats: ["a", "b"],
      seatStatuses: { a: "submitted", b: "submitted" },
      now: 2,
      submissions: [
        {
          seatKey: "a",
          findings: [],
          closures: [{ findingKey: critKey, proof: "claiming fixed on same head" }],
        },
        {
          seatKey: "b",
          findings: [],
          closures: [{ findingKey: critKey, proof: "seat b concurs same head" }],
        },
      ],
    });
    assert.equal(r2StaleHead.rejectedClosures[0]?.reason, "stale_head_closure");

    // Multi-seat unanimous closure on new headSha passes even without original raiser in requiredSeats.
    const r2Consensus = reduceReviewRound({
      sessionId: "ses_abcdef123456",
      roundId: "rvr_00000002",
      roundHeadSha: "2".repeat(40),
      findingCreatedHeadShas: { [critKey]: "1".repeat(40) },
      existing: r1.findings,
      requiredSeats: ["b", "c"],
      seatStatuses: { b: "submitted", c: "submitted" },
      now: 3,
      submissions: [
        {
          seatKey: "b",
          findings: [],
          closures: [{ findingKey: critKey, proof: "verified fixed by seat b" }],
        },
        {
          seatKey: "c",
          findings: [],
          closures: [{ findingKey: critKey, proof: "verified fixed by seat c" }],
        },
      ],
    });
    assert.equal(r2Consensus.roundStatus, "passed");
    assert.equal(r2Consensus.findings[0]?.status, "closed");
  });

  it("P1-3: detects inplace mutation BEFORE consuming seat 1 submission or persisting closures", async () => {
    const h = createServiceHarness();
    try {
      const session = h.sessions.init({ repoPath: "/repo", targetBranch: "main", title: "P1-3" });
      h.stores.review.upsertFindings(
        [
          {
            findingKey: "keep-open",
            sessionId: session.sessionId,
            roundId: "rvr_00000000",
            defectClass: "auth_scope_escalation",
            severity: "P0",
            status: "open",
            title: "Keep open",
            detail: "Must not close",
            file: "src/a.ts",
            line: 1,
            symbol: null,
            evidence: [],
            raisedBy: ["s1"],
            disputeCount: 0,
            disputeReason: null,
            closureProof: null,
            closedBy: null,
            updatedAt: 1,
          },
        ],
        1,
      );
      const started = await h.reviews.start({
        sessionId: session.sessionId,
        repoPath: "/repo",
        isolationMode: "inplace",
        seats: [
          { seatKey: "s1", providerId: "pi", model: "m1" },
          { seatKey: "s2", providerId: "codex", model: "m2" },
        ],
      });
      h.setFp(makeFp("a".repeat(40), "mutated", true));
      await expectServiceError(
        () =>
          h.reviews.submitSeat({
            token: h.spawned[0]?.nonce ?? "",
            submission: {
              roundId: started.round.roundId,
              seatKey: "s1",
              verdict: "pass",
              summary: "mutated",
              findings: [
                {
                  defectClass: "auth_scope_escalation",
                  severity: "P1",
                  title: "Injected finding",
                  detail: "Should not persist",
                },
              ],
              closures: [{ findingKey: "keep-open", proof: "attempting premature close" }],
            },
          }),
        "READONLY_VIOLATION",
      );
      assert.equal(h.stores.review.getFinding(session.sessionId, "keep-open")?.status, "open");
      assert.equal(h.stores.review.listFindings({ sessionId: session.sessionId }).length, 1);
      const seats = h.stores.review.listSeats(started.round.roundId);
      assert.ok(seats.every((seat) => seat.nonceHash === null && seat.status === "failed"));
    } finally {
      h.close();
    }
  });

  it("P1-4, P1-5, P1-6, P1-7, P2-1: debt canonicalization, dirty config, cross-session wash, commandsDigest & safe cancel", async () => {
    const h = createServiceHarness();
    try {
      assert.ok((NON_DEFERRABLE_VIOLATIONS as readonly string[]).includes("test_deleted"));
      const s1 = h.sessions.init({ repoPath: "/repo", targetBranch: "main", title: "S1" });
      const s2 = h.sessions.init({ repoPath: "/repo", targetBranch: "main", title: "S2" });

      // P1-4: variants of test_skipped/path must all be rejected.
      h.setAudit({
        baseRef: "a".repeat(40),
        hasBlocking: true,
        degradedLanguages: [],
        findings: [
          {
            ruleId: "test_skipped",
            severity: "P0",
            path: "test/auth.test.ts",
            line: 14,
            evidence: "it.skip",
            suggestion: "unskip",
          },
        ],
      });
      for (const variant of [
        "./test/auth.test.ts",
        "test/auth.test.ts:14",
        "test_skipped ",
        "test_skipped:./test/auth.test.ts",
        "test_deleted",
      ]) {
        await expectServiceError(
          () =>
            h.workspace.debtAdd({
              sessionId: s1.sessionId,
              repoPath: "/repo",
              kind: "deferred_gate",
              scopeRef: variant,
              reason: "bypass attempt over variant",
            }),
          variant === "test_deleted" ? "RULE_NOT_DEFERRABLE" : "P0_NOT_DEFERRABLE",
        );
      }
      h.setAudit({
        baseRef: "a".repeat(40),
        hasBlocking: false,
        degradedLanguages: [],
        findings: [],
      });

      // P1-5: gate.run fails closed on dirty .belay/config.json.
      h.setConfig({ ...DEFAULT_BELAY_CONFIG, gates: { fast: ["npm test"] } }, true);
      await expectServiceError(
        () => h.gates.run({ sessionId: s1.sessionId, repoPath: "/repo", tier: "fast" }),
        "PROTECTED_CONFIG_DIRTY",
      );
      h.setConfig({ ...DEFAULT_BELAY_CONFIG, gates: { fast: ["npm test"] } }, false);

      // P1-7: debtResolve(deferred_gate) rejects ledger with mismatched commandsDigest.
      const gate = await h.gates.run({
        sessionId: s1.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 0,
      });
      h.stores.workspace.updateGateLedger({
        ledgerId: gate.ledger.ledgerId,
        status: "passed",
        finishedAt: 50,
        updatedAt: 50,
      });
      const gateDebt = await h.workspace.debtAdd({
        sessionId: s1.sessionId,
        repoPath: "/repo",
        kind: "deferred_gate",
        scopeRef: "fast",
        reason: "wait for trusted gate",
      });
      h.setConfig({ ...DEFAULT_BELAY_CONFIG, gates: { fast: ["npm run real-test"] } }, false);
      await expectServiceError(
        () =>
          h.workspace.debtResolve({
            sessionId: s1.sessionId,
            debtId: gateDebt.debtId,
            repoPath: "/repo",
            evidenceId: gate.ledger.ledgerId,
          }),
        "EVIDENCE_VERIFICATION_FAILED",
      );
      h.setConfig({ ...DEFAULT_BELAY_CONFIG, gates: { fast: ["npm test"] } }, false);

      // P1-6: cross-session deferred_review wash blocked by open finding in originSessionId.
      h.stores.review.upsertFindings(
        [
          {
            findingKey: "origin-p1",
            sessionId: s1.sessionId,
            roundId: "rvr_00000001",
            defectClass: "lifecycle_and_lock_seams",
            severity: "P1",
            status: "open",
            title: "Origin P1",
            detail: "Open in s1",
            file: "src/lock.ts",
            line: 5,
            symbol: null,
            evidence: [],
            raisedBy: ["s1"],
            disputeCount: 0,
            disputeReason: null,
            closureProof: null,
            closedBy: null,
            updatedAt: 1,
          },
        ],
        1,
      );
      const revDebt = await h.workspace.debtAdd({
        sessionId: s1.sessionId,
        repoPath: "/repo",
        kind: "deferred_review",
        scopeRef: "origin-p1",
        reason: "defer non-p0 review item",
      });
      const s2Round = await h.reviews.start({
        sessionId: s2.sessionId,
        repoPath: "/repo",
        seats: [{ seatKey: "s1", providerId: "pi", model: "m1" }],
      });
      await h.reviews.submitSeat({
        token: h.spawned[0]?.nonce ?? "",
        submission: {
          roundId: s2Round.round.roundId,
          seatKey: "s1",
          verdict: "pass",
          summary: "clean in s2",
          findings: [],
          closures: [],
        },
      });
      await expectServiceError(
        () =>
          h.workspace.debtResolve({
            sessionId: s2.sessionId,
            debtId: revDebt.debtId,
            repoPath: "/repo",
            evidenceId: s2Round.round.roundId,
          }),
        "EVIDENCE_VERIFICATION_FAILED",
      );

      // P2-1: cancel() refreshes terminal passed status instead of overwriting to cancelled.
      h.setCancelBehavior(false, "passed");
      const running = await h.gates.run({
        sessionId: s1.sessionId,
        repoPath: "/repo",
        tier: "fast",
        force: true,
        waitSec: 0,
      });
      const refreshed = await h.gates.cancel({
        sessionId: s1.sessionId,
        ledgerId: running.ledger.ledgerId,
      });
      assert.equal(refreshed.status, "passed");
    } finally {
      h.close();
    }
  });

  it("P2-8: rejects wildcard justification without path", () => {
    const decision = evaluateCommitReadiness({
      message: "feat: excuse",
      repoPath: "/repo",
      targetBranch: "main",
      actualHeadSha: "a".repeat(40),
      antiGoodhart: {
        baseRef: "a".repeat(40),
        hasBlocking: true,
        degradedLanguages: [],
        findings: [
          {
            ruleId: "silent_catch",
            severity: "P1",
            path: "src/foo.ts",
            evidence: "empty catch",
            suggestion: "handle error",
          },
        ],
      },
      justifications: [
        { ruleId: "silent_catch", path: "   ", reason: "trying blank wildcard excuse" },
      ],
    });
    assert.equal(decision.ok, false);
    assert.equal(decision.code, "ANTI_GOODHART_FAILED");
  });

  it("P0-2/P1-8/P2-6/P2-8: host merge dirty rejection, single-parent checkpoint, literal [id].ts, run_base diff", async () => {
    const { base, repo, dataDir } = initTempRepo();
    try {
      const host = createLocalHostPort({ hostDataDir: dataDir });
      const baseHead = await readHeadSha(repo);
      assert.ok(baseHead);

      // P2-6: localCommit literal pathspec avoids globbing [id].ts to i.ts.
      const routesDir = path.join(repo, "src/routes");
      mkdirSync(routesDir, { recursive: true });
      writeFileSync(path.join(routesDir, "[id].ts"), "export const id = 1;\n", "utf8");
      writeFileSync(path.join(routesDir, "i.ts"), "export const i = 1;\n", "utf8");
      const committed = await host.localCommit({
        repoPath: repo,
        message: "feat: route literal",
        paths: ["src/routes/[id].ts"],
        expectedHeadSha: baseHead,
      });
      assert.deepEqual(committed.paths, ["src/routes/[id].ts"]);
      assert.equal(existsSync(path.join(routesDir, "i.ts")), true);

      // P1-8: prepareCheckpoint produces a clean single-parent commit, not a stash merge.
      writeFileSync(path.join(repo, "dirty.txt"), "wip\n", "utf8");
      const chk = await host.prepareCheckpoint({ repoPath: repo, label: "single-parent" });
      const parentRes = await runGit({
        cwd: repo,
        subcommand: "show",
        args: ["--no-patch", "--format=%P", chk.sha],
      });
      const parents = parentRes.stdout.trim().split(/\s+/u).filter(Boolean);
      assert.equal(parents.length, 1);
      assert.equal(parents[0], committed.sha);

      // rollbackToSha rejects raw git stash create merge commit (needs tracked modification).
      writeFileSync(path.join(repo, "README.md"), "# demo changed\n", "utf8");
      const stashRes = await runGit({
        cwd: repo,
        subcommand: "stash",
        args: ["create", "bad-stash"],
      });
      const stashSha = stashRes.stdout.trim();
      assert.ok(stashSha.length > 0);
      await assert.rejects(
        () => host.rollbackToSha({ repoPath: repo, targetSha: stashSha }),
        /INVALID_CHECKPOINT/u,
      );
      execaSync("git", ["checkout", "--", "README.md"], { cwd: repo });

      // P0-2: mergeWorktree fails closed on dirty/untracked slice worktree.
      execaSync("git", ["clean", "-fd"], { cwd: repo });
      const wt = await host.createWorktree({
        repoPath: repo,
        sessionId: "ses_dirty123456",
        label: "dirty-slice",
      });
      writeFileSync(path.join(wt.worktreePath, "untracked.txt"), "nope\n", "utf8");
      await assert.rejects(
        () =>
          host.mergeWorktree({
            repoPath: repo,
            worktreePath: wt.worktreePath,
            message: "should fail",
          }),
        /WORKTREE_DIRTY/u,
      );
      await host.cleanupWorktree({
        repoPath: repo,
        worktreePath: wt.worktreePath,
        deleteBranch: true,
      });

      // P2-8: readDiff supports explicit baseSha for run_base without pre-existing anchor file.
      const diff = await host.readDiff({
        repoPath: repo,
        base: "run_base",
        baseSha: baseHead,
        mode: "stat",
      });
      assert.deepEqual(diff.filesChanged, ["src/routes/[id].ts"]);

      // P1-5: loadTrustedConfig flags dirty .belay/config.json and returns ref-pinned defaults.
      mkdirSync(path.join(repo, ".belay"), { recursive: true });
      writeFileSync(
        path.join(repo, ".belay/config.json"),
        JSON.stringify({ maxDeferredDebtPerBranch: 99, protectedBranches: [] }),
        "utf8",
      );
      const trusted = await host.loadTrustedConfig({ repoPath: repo, baseRef: committed.sha });
      assert.equal(trusted.dirty, true);
      assert.equal(
        trusted.config.maxDeferredDebtPerBranch,
        DEFAULT_BELAY_CONFIG.maxDeferredDebtPerBranch,
      );
      assert.equal(canonicalJson(trusted.config), canonicalJson(DEFAULT_BELAY_CONFIG));
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("P1-9/P1-10/P2-3: rejects traversal jobId, untrusted null lstart, and corrupt .done.json deadlock", () => {
    const dataDir = mkdtempSync(path.join(os.tmpdir(), "belay-job-reg-"));
    try {
      assert.throws(() => jobPaths(dataDir, "../../etc/passwd"), /INVALID_JOB_ID/u);

      const posixMeta: JobMeta = {
        version: 1,
        jobId: "job_0123456789abcdef01234567",
        ledgerId: "gtl_abcdef123456",
        repoPath: dataDir,
        pid: process.pid,
        pgid: null,
        startToken: "tok",
        startedAt: Date.now(),
        processStartTime: null,
        commands: ["true"],
        logPath: null,
        timeoutSec: 30,
        finishedAt: null,
        timedOut: false,
      };
      if (process.platform !== "win32") {
        assert.equal(
          isJobIdentityTrusted(
            posixMeta,
            {
              version: 1,
              jobId: posixMeta.jobId,
              ledgerId: posixMeta.ledgerId,
              heartbeatAt: Date.now(),
              currentIndex: 0,
              progressPct: 0,
              outputTail: "",
              commandResults: [],
            },
            Date.now(),
          ),
          false,
        );
      }

      const paths = jobPaths(dataDir, posixMeta.jobId);
      mkdirSync(paths.jobsDir, { recursive: true });
      writeFileSync(paths.metaPath, JSON.stringify(posixMeta), "utf8");
      writeFileSync(paths.donePath, "{truncated", "utf8");

      const mgr = createHostJobManager({ hostDataDir: dataDir });
      try {
        const snap = mgr.status({ jobId: posixMeta.jobId });
        assert.equal(snap.status, "failed");
        assert.match(snap.outputTail, /corrupt/u);
      } finally {
        mgr.dispose();
      }

      // P2-2: pruneJobFiles/pruneJobLogs skip active jobs lacking .done.json,
      // and readJobMeta overlays .pid.json + .runtime.json without parent/child race.
      const activeId = "job_111111111111111111111111";
      const doneId = "job_222222222222222222222222";
      const activePaths = jobPaths(dataDir, activeId);
      const donePaths = jobPaths(dataDir, doneId);
      writeJobMeta(dataDir, { ...posixMeta, jobId: activeId, pid: null });
      writeJobPid(dataDir, activeId, 4242, "Mon Jan 1 00:00:00 2026");
      writeFileSync(
        activePaths.runtimePath,
        JSON.stringify({ pid: 4242, pgid: null, pgidStartTime: null }),
        "utf8",
      );
      const mergedMeta = readJobMeta(dataDir, activeId);
      assert.equal(mergedMeta?.pid, 4242);
      assert.equal(mergedMeta?.processStartTime, "Mon Jan 1 00:00:00 2026");
      assert.equal(mergedMeta?.pgid, null);

      mkdirSync(path.dirname(activePaths.logPath), { recursive: true });
      writeFileSync(activePaths.logPath, "active log\n", "utf8");
      writeJobMeta(dataDir, { ...posixMeta, jobId: doneId });
      writeFileSync(donePaths.donePath, JSON.stringify({ status: "passed", exitCode: 0 }), "utf8");
      writeFileSync(donePaths.logPath, "done log\n", "utf8");
      pruneJobFiles(dataDir, 0);
      pruneJobLogs(dataDir, 0);
      assert.equal(existsSync(activePaths.metaPath), true);
      assert.equal(existsSync(activePaths.logPath), true);
      assert.equal(existsSync(donePaths.metaPath), false);
      assert.equal(existsSync(donePaths.logPath), false);
    } finally {
      rmSync(dataDir, { recursive: true, force: true });
    }
  });
});
