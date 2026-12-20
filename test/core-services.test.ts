import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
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
} from "../src/domain/index.ts";
import type {
  AuthorityPort,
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

function makeFp(headSha: string | null, tag = "clean"): ArtifactFingerprint {
  return {
    headSha,
    treeSha: headSha ? sha256(`tree:${headSha}:${tag}`).slice(0, 40) : null,
    statusDigest: sha256(`status:${tag}`),
    untrackedDigest: sha256(`untracked:${tag}`),
    ignoredDigest: sha256(`ignored:${tag}`),
    gitMetaDigest: sha256(`meta:${tag}`),
    dirty: tag !== "clean",
  };
}

function createHarness(options?: {
  readonly withVerifier?: boolean;
  readonly spawnFailOnSeat?: string;
  readonly withAuthority?: boolean;
  readonly authorityGranted?: boolean;
}) {
  const sqlite = openLocalSqlite(":memory:");
  const stores = createBelayStores(sqlite.db);
  stores.init();

  let now = 1_000;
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
  };

  let currentFp = makeFp("a".repeat(40), "clean");
  let currentBranch: string | null = "main";
  let trustedConfig: BelayConfig = {
    ...DEFAULT_BELAY_CONFIG,
    protectedBranches: ["main"],
    gates: {
      fast: ["npm test"],
      milestone: ["npm run check"],
      holdout: ["npm run test:holdout"],
    },
  };
  let configDirty = false;
  let auditReport: AntiGoodhartReport = {
    baseRef: currentFp.headSha,
    findings: [],
    hasBlocking: false,
    degradedLanguages: [],
  };
  let nextJobStatus: HostJobSnapshot["status"] = "passed";
  let jobCalls = 0;
  let mergeBehavior: "ok" | "stale" | "conflict" = "ok";
  let commitBehavior: "ok" | "stale" = "ok";
  const cleanedSnapshots: string[] = [];
  const cancelledJobs: string[] = [];
  const stoppedActors: string[] = [];
  const spawnedRequests: VerifierSpawnRequest[] = [];
  let jobSeq = 0;
  const jobs = new Map<string, HostJobSnapshot>();

  const host: HostPort = {
    captureFingerprint: async () => currentFp,
    readCurrentBranch: async () => currentBranch,
    loadTrustedConfig: async () => ({ config: trustedConfig, dirty: configDirty }),
    evaluateAntiGoodhart: async () => auditReport,
    listSkills: async () => [],
    resolveSkillBundles: async () => [],
    auditSkillDirectory: async () => [],
    hostJobStart: async ({ ledgerId }) => {
      jobCalls += 1;
      jobSeq += 1;
      const jobId = `job_${jobSeq}`;
      jobs.set(jobId, {
        jobId,
        ledgerId,
        status: nextJobStatus,
        progressPct: nextJobStatus === "running" ? 50 : 100,
        exitCode: nextJobStatus === "passed" ? 0 : 1,
        outputTail: "",
        logPath: `/tmp/${jobId}.log`,
        startedAt: now,
        ...(nextJobStatus === "running" ? {} : { finishedAt: now + 10 }),
        timedOut: nextJobStatus === "timed_out",
        commandResults: [
          {
            command: "npm test",
            exitCode: nextJobStatus === "passed" ? 0 : 1,
            durationMs: 10,
            timedOut: false,
          },
        ],
      });
      return { jobId };
    },
    hostJobStatus: async ({ jobId }) => {
      const snap = jobs.get(jobId);
      if (!snap) throw new Error(`missing job ${jobId}`);
      return snap;
    },
    hostJobCancel: async ({ jobId }) => {
      cancelledJobs.push(jobId);
      return { cancelled: true };
    },
    createReviewSnapshot: async ({ roundId }) => ({
      snapshotPath: `/tmp/snapshots/${roundId}`,
      headSha: currentFp.headSha ?? "a".repeat(40),
      snapshotTreeSha: "b".repeat(40),
      snapshotDigest: sha256(`snap:${roundId}`),
      skippedUntrackedCount: 0,
    }),
    cleanupReviewSnapshot: async ({ snapshotPath }) => {
      cleanedSnapshots.push(snapshotPath);
      return { cleaned: true };
    },
    pruneReviewSnapshots: async () => ({ prunedCount: 0 }),
    createWorktree: async ({ sessionId, label }) => ({
      worktreePath: `/tmp/wt/${sessionId}/${label}`,
      branch: `belay/${sessionId}/${label}`,
      baseSha: currentFp.headSha ?? "a".repeat(40),
      headSha: currentFp.headSha ?? "a".repeat(40),
    }),
    mergeWorktree: async ({ expectedHeadSha }) => {
      if (mergeBehavior === "stale") {
        throw new Error(`STALE_HEAD: expected ${expectedHeadSha}, found ${currentFp.headSha}`);
      }
      if (mergeBehavior === "conflict") {
        return { merged: false, headSha: null, conflicts: ["src/a.ts"] };
      }
      return { merged: true, headSha: "c".repeat(40), conflicts: [] };
    },
    cleanupWorktree: async () => ({ cleaned: true, branchDeleted: true }),
    prepareCheckpoint: async ({ label }) => ({
      checkpointId: "chk_1",
      refName: "refs/belay/checkpoints/chk_1",
      sha: "d".repeat(40),
      label: label ?? "manual",
      createdAt: now,
    }),
    rollbackToSha: async ({ targetSha }) => ({ headSha: targetSha }),
    localCommit: async ({ message, paths, expectedHeadSha }) => {
      if (commitBehavior === "stale") {
        throw new Error(`STALE_HEAD: expected ${expectedHeadSha}, found ${currentFp.headSha}`);
      }
      assert.ok(message.length > 0);
      return {
        sha: "e".repeat(40),
        parentSha: currentFp.headSha,
        paths: paths ? [...paths] : ["src/x.ts"],
      };
    },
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
  };

  const hostRouter: HostRouter = {
    forHost: () => host,
    resolveDefaultHostId: async (preferred) => preferred ?? "local",
  };

  const verifier: VerifierPort | undefined =
    options?.withVerifier === false
      ? undefined
      : {
          spawnSeat: async (req) => {
            if (options?.spawnFailOnSeat === req.seatKey) {
              throw new Error(`spawn boom for ${req.seatKey}`);
            }
            spawnedRequests.push(req);
            return {
              actorId: `actor_${req.seatKey}`,
              providerId: req.providerId,
              model: req.model,
            };
          },
          send: async () => undefined,
          get: async (actorId) => ({ actorId, status: "running", output: null }),
          stop: async (actorId) => {
            stoppedActors.push(actorId);
          },
        };

  const authority: AuthorityPort | undefined = options?.withAuthority
    ? {
        authorize: async () => ({
          granted: options.authorityGranted === true,
          actorKind: options.authorityGranted ? "signed_artifact" : "untrusted_agent",
          actorId: "human-key-1",
          ...(options.authorityGranted ? {} : { reason: "invalid proof" }),
        }),
      }
    : undefined;

  const ctx = {
    stores,
    hostRouter,
    clock,
    hash,
    ...(verifier !== undefined ? { verifier } : {}),
    ...(authority !== undefined ? { authority } : {}),
  };

  return {
    sqlite,
    stores,
    sessions: createSessionService(ctx),
    gates: createGateService({ ...ctx, pollIntervalMs: 1, sleep: async () => undefined }),
    reviews: createReviewService({ ...ctx, maxDisputesPerSession: 2 }),
    workspace: createWorkspaceService(ctx),
    state: {
      setNow: (ms: number) => {
        now = ms;
      },
      setFp: (fp: ArtifactFingerprint) => {
        currentFp = fp;
      },
      getFp: () => currentFp,
      setBranch: (branch: string | null) => {
        currentBranch = branch;
      },
      setTrustedConfig: (config: BelayConfig, dirty = false) => {
        trustedConfig = config;
        configDirty = dirty;
      },
      setAudit: (report: AntiGoodhartReport) => {
        auditReport = report;
      },
      setNextJobStatus: (status: HostJobSnapshot["status"]) => {
        nextJobStatus = status;
      },
      getJobCalls: () => jobCalls,
      setMergeBehavior: (b: "ok" | "stale" | "conflict") => {
        mergeBehavior = b;
      },
      setCommitBehavior: (b: "ok" | "stale") => {
        commitBehavior = b;
      },
      cleanedSnapshots,
      cancelledJobs,
      stoppedActors,
      spawnedRequests,
    },
    close: () => sqlite.close(),
  };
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

describe("Core services", () => {
  it("stores nonce_hash ONLY in DB, accepts single-use submit, and rejects forgery/replay", async () => {
    const h = createHarness();
    try {
      const session = h.sessions.init({
        repoPath: "/repo",
        targetBranch: "main",
        title: "Review sec",
      });
      const started = await h.reviews.start({
        sessionId: session.sessionId,
        repoPath: "/repo",
        isolationMode: "snapshot",
        seats: [
          { seatKey: "s1", providerId: "pi", model: "m1" },
          { seatKey: "s2", providerId: "codex", model: "m2" },
        ],
      });
      assert.equal(h.state.spawnedRequests.length, 2);
      const token1 = h.state.spawnedRequests[0]?.nonce ?? "";
      const token2 = h.state.spawnedRequests[1]?.nonce ?? "";
      assert.ok(token1.length > 10 && token2.length > 10 && token1 !== token2);

      // Raw SQLite inspection: plaintext token MUST NOT appear anywhere in seats, rounds, or events.
      const rawSeats = h.sqlite.db.prepare("SELECT * FROM belay_review_seats").all() as Record<
        string,
        unknown
      >[];
      const rawRounds = h.sqlite.db.prepare("SELECT * FROM belay_review_rounds").all();
      const rawEvents = h.sqlite.db.prepare("SELECT * FROM belay_events").all();
      const serialized = JSON.stringify({ rawSeats, rawRounds, rawEvents });
      assert.equal(serialized.includes(token1), false);
      assert.equal(serialized.includes(token2), false);
      assert.equal(rawSeats[0]?.nonce_hash, sha256(token1));
      assert.equal(rawSeats[1]?.nonce_hash, sha256(token2));

      // Forged token and mismatched seatKey fail with INVALID_SEAT_TOKEN.
      await expectServiceError(
        () =>
          h.reviews.submitSeat({
            token: "forged_token_value",
            submission: {
              roundId: started.round.roundId,
              seatKey: "s1",
              verdict: "pass",
              summary: "forged",
              findings: [],
              closures: [],
            },
          }),
        "INVALID_SEAT_TOKEN",
      );
      await expectServiceError(
        () =>
          h.reviews.submitSeat({
            token: token1,
            submission: {
              roundId: started.round.roundId,
              seatKey: "s2",
              verdict: "pass",
              summary: "wrong seat",
              findings: [],
              closures: [],
            },
          }),
        "INVALID_SEAT_TOKEN",
      );

      // Valid submission consumes nonce_hash immediately and sets it NULL.
      const res1 = await h.reviews.submitSeat({
        token: token1,
        submission: {
          roundId: started.round.roundId,
          seatKey: "s1",
          verdict: "pass",
          summary: "looks clean",
          findings: [],
          closures: [],
        },
      });
      assert.equal(res1.seat.hasActiveToken, false);
      const seat1Row = h.sqlite.db
        .prepare(
          "SELECT nonce_hash, status FROM belay_review_seats WHERE round_id = ? AND seat_key = 's1'",
        )
        .get(started.round.roundId) as Record<string, unknown>;
      assert.equal(seat1Row.nonce_hash, null);
      assert.equal(seat1Row.status, "submitted");

      // Replay fails with INVALID_SEAT_TOKEN.
      await expectServiceError(
        () =>
          h.reviews.submitSeat({
            token: token1,
            submission: {
              roundId: started.round.roundId,
              seatKey: "s1",
              verdict: "pass",
              summary: "replay",
              findings: [],
              closures: [],
            },
          }),
        "INVALID_SEAT_TOKEN",
      );
    } finally {
      h.close();
    }
  });

  it("deduplicates overlapping findings across 2 seats, preserves P0, cleans snapshot, and enforces dispute limits", async () => {
    const h = createHarness();
    try {
      const session = h.sessions.init({
        repoPath: "/repo",
        targetBranch: "main",
        title: "2-seat settle",
      });
      const started = await h.reviews.start({
        sessionId: session.sessionId,
        repoPath: "/repo",
        isolationMode: "snapshot",
        seats: [
          { seatKey: "s1", providerId: "pi", model: "m1" },
          { seatKey: "s2", providerId: "codex", model: "m2" },
        ],
      });
      const token1 = h.state.spawnedRequests[0]?.nonce ?? "";
      const token2 = h.state.spawnedRequests[1]?.nonce ?? "";

      await h.reviews.submitSeat({
        token: token1,
        submission: {
          roundId: started.round.roundId,
          seatKey: "s1",
          verdict: "fail",
          summary: "P1 issue",
          findings: [
            {
              defectClass: "auth_scope_escalation",
              severity: "P1",
              title: "Auth leak",
              detail: "Short detail",
              file: "src/api.ts",
              symbol: "handleAuth",
            },
          ],
          closures: [],
        },
      });
      assert.equal(h.state.cleanedSnapshots.length, 0);

      const settled = await h.reviews.submitSeat({
        token: token2,
        submission: {
          roundId: started.round.roundId,
          seatKey: "s2",
          verdict: "fail",
          summary: "P0 escalation",
          findings: [
            {
              defectClass: "auth_scope_escalation",
              severity: "P0",
              title: "Auth bypass",
              detail: "Much longer detailed explanation of cross-tenant bypass",
              file: "./src/api.ts",
              symbol: "handleAuth",
              evidence: "line 42 skips check",
            },
          ],
          closures: [],
        },
      });
      assert.equal(settled.round.status, "failed");
      assert.equal(h.state.cleanedSnapshots.length, 1);

      const findings = h.reviews.findings({ sessionId: session.sessionId });
      assert.equal(findings.length, 1);
      assert.equal(findings[0]?.severity, "P0");
      assert.deepEqual(findings[0]?.raisedBy.sort(), ["s1", "s2"]);

      const key = findings[0]?.findingKey ?? "";
      await expectServiceError(
        () => h.reviews.dispute({ sessionId: session.sessionId, findingKey: key, reason: "short" }),
        "INVALID_INPUT",
      );
      const d1 = h.reviews.dispute({
        sessionId: session.sessionId,
        findingKey: key,
        reason: "First dispute explanation text",
      });
      assert.equal(d1.status, "disputed");
      assert.equal(d1.severity, "P0");
      h.reviews.dispute({
        sessionId: session.sessionId,
        findingKey: key,
        reason: "Second dispute explanation text",
      });
      await expectServiceError(
        () =>
          h.reviews.dispute({
            sessionId: session.sessionId,
            findingKey: key,
            reason: "Third dispute exceeds limit",
          }),
        "DISPUTE_LIMIT_REACHED",
      );

      // Disputed P0 STILL blocks session.finish("completed")!
      h.stores.ledger.putScenario({
        scenarioId: "SCN-REV",
        sessionId: session.sessionId,
        repoPath: "/repo",
        title: "Review scenario",
        expectedProducer: "e2e",
        requiredChecks: ["ok"],
        verdict: "PASS",
        lastReceiptDigest: null,
        updatedAt: 1000,
      });
      await expectServiceError(
        () => h.sessions.finish({ sessionId: session.sessionId, status: "completed" }),
        "OPEN_BLOCKING_FINDINGS",
      );
    } finally {
      h.close();
    }
  });

  it("enforces NO_SEAT_PROVIDER, rolls back on spawn failure, detects inplace READONLY_VIOLATION", async () => {
    const noVer = createHarness({ withVerifier: false });
    try {
      const s = noVer.sessions.init({ repoPath: "/repo", targetBranch: "main", title: "No ver" });
      await expectServiceError(
        () =>
          noVer.reviews.start({
            sessionId: s.sessionId,
            repoPath: "/repo",
            seats: [{ seatKey: "s1", providerId: "pi", model: "m" }],
          }),
        "NO_SEAT_PROVIDER",
      );
    } finally {
      noVer.close();
    }

    const failSpawn = createHarness({ spawnFailOnSeat: "s2" });
    try {
      const s = failSpawn.sessions.init({
        repoPath: "/repo",
        targetBranch: "main",
        title: "Rollback",
      });
      await expectServiceError(
        () =>
          failSpawn.reviews.start({
            sessionId: s.sessionId,
            repoPath: "/repo",
            seats: [
              { seatKey: "s1", providerId: "pi", model: "m1" },
              { seatKey: "s2", providerId: "codex", model: "m2" },
            ],
          }),
        "SEAT_SPAWN_FAILED",
      );
      assert.deepEqual(failSpawn.state.stoppedActors, ["actor_s1"]);
      assert.equal(failSpawn.state.cleanedSnapshots.length, 1);
      assert.equal(failSpawn.stores.review.listRounds(s.sessionId, "cancelled").length, 1);
    } finally {
      failSpawn.close();
    }

    const inplace = createHarness();
    try {
      const s = inplace.sessions.init({
        repoPath: "/repo",
        targetBranch: "main",
        title: "Inplace",
      });
      const started = await inplace.reviews.start({
        sessionId: s.sessionId,
        repoPath: "/repo",
        isolationMode: "inplace",
        seats: [{ seatKey: "s1", providerId: "pi", model: "m1" }],
      });
      inplace.state.setFp(makeFp("a".repeat(40), "mutated"));
      await expectServiceError(
        () =>
          inplace.reviews.submitSeat({
            token: inplace.state.spawnedRequests[0]?.nonce ?? "",
            submission: {
              roundId: started.round.roundId,
              seatKey: "s1",
              verdict: "pass",
              summary: "ok",
              findings: [],
              closures: [],
            },
          }),
        "READONLY_VIOLATION",
      );
      assert.equal(inplace.reviews.status({ sessionId: s.sessionId }).round.status, "failed");
    } finally {
      inplace.close();
    }
  });

  it("enforces full session.finish guards, cancels running rounds, and warns on active worktrees", async () => {
    const h = createHarness();
    try {
      const session = h.sessions.init({
        repoPath: "/repo",
        targetBranch: "main",
        title: "Finish guards",
      });
      h.stores.ledger.putScenario({
        scenarioId: "SCN-1",
        sessionId: session.sessionId,
        repoPath: "/repo",
        title: "Login works",
        expectedProducer: "e2e",
        requiredChecks: ["ok"],
        verdict: "BLOCKED",
        lastReceiptDigest: null,
        updatedAt: 1000,
      });
      await h.reviews.start({
        sessionId: session.sessionId,
        repoPath: "/repo",
        seats: [{ seatKey: "s1", providerId: "pi", model: "m1" }],
      });

      // Rejected finish("completed") MUST NOT cancel active rounds.
      await expectServiceError(
        () => h.sessions.finish({ sessionId: session.sessionId, status: "completed" }),
        "SCENARIOS_INCOMPLETE",
      );
      assert.equal(h.stores.review.listRounds(session.sessionId, "running").length, 1);

      // Mark scenario PASS; running review round still blocks completion (never silently cancelled).
      h.stores.ledger.updateScenarioVerdict({
        sessionId: session.sessionId,
        scenarioId: "SCN-1",
        verdict: "PASS",
        nowMs: 1001,
      });
      await expectServiceError(
        () => h.sessions.finish({ sessionId: session.sessionId, status: "completed" }),
        "REVIEW_ROUND_RUNNING",
      );
      assert.equal(h.stores.review.listRounds(session.sessionId, "running").length, 1);

      // Pause cancels the running round and warns on active worktrees.
      await h.workspace.worktreeCreate({
        sessionId: session.sessionId,
        repoPath: "/repo",
        label: "s1",
      });
      const paused = await h.sessions.finish({ sessionId: session.sessionId, status: "paused" });
      assert.equal(paused.session.status, "paused");
      assert.equal(paused.cancelledRoundIds.length, 1);
      assert.equal(h.state.cleanedSnapshots.length, 1);
      assert.deepEqual(h.state.stoppedActors, ["actor_s1"]);
      assert.ok(paused.warnings.some((w) => w.includes("Active uncleaned worktree")));

      // Add P1 finding -> blocks completion.
      h.stores.review.upsertFindings(
        [
          {
            findingKey: "p1-open",
            sessionId: session.sessionId,
            roundId: "rvr_00000001",
            defectClass: "lifecycle_and_lock_seams",
            severity: "P1",
            status: "open",
            title: "Open P1",
            detail: "Needs fix",
            file: null,
            line: null,
            symbol: null,
            evidence: [],
            raisedBy: ["s1"],
            disputeCount: 0,
            disputeReason: null,
            closureProof: null,
            closedBy: null,
            updatedAt: 1002,
          },
        ],
        1002,
      );
      await expectServiceError(
        () => h.sessions.finish({ sessionId: session.sessionId, status: "completed" }),
        "OPEN_BLOCKING_FINDINGS",
      );

      // Close P1, add branch debt -> blocks completion.
      h.stores.review.upsertFindings(
        [
          {
            findingKey: "p1-open",
            sessionId: session.sessionId,
            roundId: "rvr_00000001",
            defectClass: "lifecycle_and_lock_seams",
            severity: "P1",
            status: "closed",
            title: "Open P1",
            detail: "Needs fix",
            file: null,
            line: null,
            symbol: null,
            evidence: [],
            raisedBy: ["s1"],
            disputeCount: 0,
            disputeReason: null,
            closureProof: "fixed and retested",
            closedBy: "s1",
            updatedAt: 1003,
          },
        ],
        1003,
      );
      h.stores.ledger.putDebt({
        debtId: "dbt_000001",
        repoPath: "/repo",
        targetBranch: "main",
        originSessionId: session.sessionId,
        kind: "deferred_gate",
        scopeRef: "milestone",
        reason: "temporarily deferred gate",
        createdAt: 1004,
        resolvedBy: null,
        resolvedAt: null,
      });
      await expectServiceError(
        () => h.sessions.finish({ sessionId: session.sessionId, status: "completed" }),
        "OPEN_BRANCH_DEBT",
      );

      // Resolve debt and complete cleanly (still warns on uncleaned worktree).
      h.stores.ledger.resolveDebt("dbt_000001", "gtl_mock", 1005);
      const completed = await h.sessions.finish({
        sessionId: session.sessionId,
        status: "completed",
      });
      assert.equal(completed.session.status, "completed");
      assert.ok(completed.warnings.length > 0);
      assert.equal(h.sessions.status({ sessionId: session.sessionId }).auditStatus, "verified");
    } finally {
      h.close();
    }
  });

  it("handles gate caching/cancel, workspace merge/commit guards, and verified debt add/resolve", async () => {
    const h = createHarness({ withAuthority: true, authorityGranted: false });
    const config: BelayConfig = {
      ...DEFAULT_BELAY_CONFIG,
      protectedBranches: ["main"],
      gates: {
        fast: ["npm test"],
        milestone: ["npm run check"],
        holdout: ["npm run test:holdout"],
      },
    };
    h.state.setTrustedConfig(config, false);
    try {
      const session = h.sessions.init({
        repoPath: "/repo",
        targetBranch: "main",
        title: "Workspace",
      });
      h.state.setTrustedConfig({ ...config, gates: {} }, false);
      await expectServiceError(
        () =>
          h.gates.run({
            sessionId: session.sessionId,
            repoPath: "/repo",
            tier: "fast",
          }),
        "GATE_COMMANDS_EMPTY",
      );
      h.state.setTrustedConfig(config, false);

      // Run fast gate, verify fresh reuse, verify force re-runs.
      const g1 = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 2,
      });
      assert.equal(g1.reused, false);
      assert.equal(g1.ledger.status, "passed");
      const g2 = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
      });
      assert.equal(g2.reused, true);
      assert.equal(h.state.getJobCalls(), 1);
      const g3 = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        force: true,
        waitSec: 2,
      });
      assert.equal(g3.reused, false);
      assert.equal(h.state.getJobCalls(), 2);

      // Cancel running gate.
      h.state.setNextJobStatus("running");
      const runningGate = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "milestone",
      });
      const cancelled = await h.gates.cancel({
        sessionId: session.sessionId,
        ledgerId: runningGate.ledger.ledgerId,
      });
      assert.equal(cancelled.status, "cancelled");
      assert.equal(h.state.cancelledJobs.length, 1);

      // Checkpoint & rollback.
      const cp = await h.workspace.checkpoint({ sessionId: session.sessionId, repoPath: "/repo" });
      const rolled = await h.workspace.rollback({
        sessionId: session.sessionId,
        repoPath: "/repo",
      });
      assert.equal(rolled.headSha, cp.sha);

      // debtAdd derives P0 from live finding and rejects deferral.
      h.stores.review.upsertFindings(
        [
          {
            findingKey: "crit-p0",
            sessionId: session.sessionId,
            roundId: "rvr_00000001",
            defectClass: "auth_scope_escalation",
            severity: "P0",
            status: "open",
            title: "Critical P0",
            detail: "Must never defer",
            file: "src/auth.ts",
            line: 10,
            symbol: null,
            evidence: [],
            raisedBy: ["s1"],
            disputeCount: 0,
            disputeReason: null,
            closureProof: null,
            closedBy: null,
            updatedAt: 1000,
          },
        ],
        1000,
      );
      await expectServiceError(
        () =>
          h.workspace.debtAdd({
            sessionId: session.sessionId,
            repoPath: "/repo",
            kind: "deferred_review",
            scopeRef: "crit-p0",
            reason: "try deferring P0 finding",
          }),
        "P0_NOT_DEFERRABLE",
      );

      // debtAdd derives non-deferrable rule from live audit.
      h.state.setAudit({
        baseRef: "a".repeat(40),
        hasBlocking: true,
        degradedLanguages: [],
        findings: [
          {
            ruleId: "test_skipped",
            severity: "P1",
            path: "test/app.test.ts",
            evidence: "it.skip",
            suggestion: "unskip",
          },
        ],
      });
      await expectServiceError(
        () =>
          h.workspace.debtAdd({
            sessionId: session.sessionId,
            repoPath: "/repo",
            kind: "deferred_gate",
            scopeRef: "test/app.test.ts",
            reason: "try deferring skipped test",
          }),
        "RULE_NOT_DEFERRABLE",
      );

      // Commit guard blocks test_skipped even before calling host.localCommit.
      await expectServiceError(
        () =>
          h.workspace.commit({
            sessionId: session.sessionId,
            repoPath: "/repo",
            message: "bad commit",
          }),
        "ANTI_GOODHART_FAILED",
      );

      // Clear blocking finding & audit so commit + worktreeMerge + debtResolve can run.
      h.state.setAudit({
        baseRef: "a".repeat(40),
        hasBlocking: false,
        degradedLanguages: [],
        findings: [],
      });
      h.stores.review.upsertFindings(
        [
          {
            findingKey: "crit-p0",
            sessionId: session.sessionId,
            roundId: "rvr_00000001",
            defectClass: "auth_scope_escalation",
            severity: "P0",
            status: "closed",
            title: "Critical P0",
            detail: "Must never defer",
            file: "src/auth.ts",
            line: 10,
            symbol: null,
            evidence: [],
            raisedBy: ["s1"],
            disputeCount: 0,
            disputeReason: null,
            closureProof: "resolved and verified",
            closedBy: "s1",
            updatedAt: 1001,
          },
        ],
        1001,
      );

      h.state.setCommitBehavior("stale");
      await expectServiceError(
        () =>
          h.workspace.commit({
            sessionId: session.sessionId,
            repoPath: "/repo",
            message: "stale commit",
            expectedHeadSha: "a".repeat(40),
          }),
        "STALE_HEAD",
      );
      h.state.setCommitBehavior("ok");
      const committed = await h.workspace.commit({
        sessionId: session.sessionId,
        repoPath: "/repo",
        message: "good commit",
        paths: ["src/x.ts"],
        expectedHeadSha: "a".repeat(40),
      });
      assert.equal(committed.commit.branch, "main");
      assert.equal(h.stores.workspace.listCommits(session.sessionId).length, 1);

      // Add gate debt and verify worktreeMerge blocks on OPEN_BRANCH_DEBT.
      const gateDebt = await h.workspace.debtAdd({
        sessionId: session.sessionId,
        repoPath: "/repo",
        kind: "deferred_gate",
        scopeRef: "fast",
        reason: "offline flake needs rerun",
      });
      const wt = await h.workspace.worktreeCreate({
        sessionId: session.sessionId,
        repoPath: "/repo",
        label: "slice-1",
      });
      await expectServiceError(
        () =>
          h.workspace.worktreeMerge({ sessionId: session.sessionId, worktreeId: wt.worktreeId }),
        "OPEN_BRANCH_DEBT",
      );

      // Denied authority proof fails with AUTHORITY_REQUIRED.
      await expectServiceError(
        () =>
          h.workspace.debtResolve({
            sessionId: session.sessionId,
            debtId: gateDebt.debtId,
            repoPath: "/repo",
            authorityProof: { fake: true },
          }),
        "AUTHORITY_REQUIRED",
      );

      // Wrong tier gate ledger fails verification; matching passed gate resolves!
      await expectServiceError(
        () =>
          h.workspace.debtResolve({
            sessionId: session.sessionId,
            debtId: gateDebt.debtId,
            repoPath: "/repo",
            evidenceId: cancelled.ledgerId,
          }),
        "EVIDENCE_VERIFICATION_FAILED",
      );

      // Stale fingerprint fails debtResolve.
      const savedFp = h.state.getFp();
      h.state.setFp(makeFp("a".repeat(40), "drifted"));
      await expectServiceError(
        () =>
          h.workspace.debtResolve({
            sessionId: session.sessionId,
            debtId: gateDebt.debtId,
            repoPath: "/repo",
            evidenceId: g1.ledger.ledgerId,
          }),
        "EVIDENCE_VERIFICATION_FAILED",
      );
      h.state.setFp(savedFp);

      const resolvedGate = await h.workspace.debtResolve({
        sessionId: session.sessionId,
        debtId: gateDebt.debtId,
        repoPath: "/repo",
        evidenceId: g1.ledger.ledgerId,
      });
      assert.equal(resolvedGate.resolvedBy, g1.ledger.ledgerId);

      // deferred_review requires passed review round bound to current HEAD + fingerprint + 0 open blocking findings.
      const revDebt = await h.workspace.debtAdd({
        sessionId: session.sessionId,
        repoPath: "/repo",
        kind: "deferred_review",
        scopeRef: "minor-style",
        reason: "wait for clean review round",
      });
      const revStart = await h.reviews.start({
        sessionId: session.sessionId,
        repoPath: "/repo",
        seats: [{ seatKey: "s1", providerId: "pi", model: "m1" }],
      });
      const revSettled = await h.reviews.submitSeat({
        token: h.state.spawnedRequests[0]?.nonce ?? "",
        submission: {
          roundId: revStart.round.roundId,
          seatKey: "s1",
          verdict: "pass",
          summary: "clean pass",
          findings: [],
          closures: [],
        },
      });
      assert.equal(revSettled.round.status, "passed");

      // Stale HEAD rejected.
      h.state.setFp(makeFp("9".repeat(40), "v1"));
      await expectServiceError(
        () =>
          h.workspace.debtResolve({
            sessionId: session.sessionId,
            debtId: revDebt.debtId,
            repoPath: "/repo",
            evidenceId: revStart.round.roundId,
          }),
        "EVIDENCE_VERIFICATION_FAILED",
      );
      h.state.setFp(savedFp);

      const resolvedRev = await h.workspace.debtResolve({
        sessionId: session.sessionId,
        debtId: revDebt.debtId,
        repoPath: "/repo",
        evidenceId: revStart.round.roundId,
      });
      assert.equal(resolvedRev.resolvedBy, revStart.round.roundId);

      // deferred_scenario verifies PASS receipt bound to current HEAD & fingerprint.
      const fpDigest = sha256(canonicalJson(savedFp));
      const scnDebt = await h.workspace.debtAdd({
        sessionId: session.sessionId,
        repoPath: "/repo",
        kind: "deferred_scenario",
        scopeRef: "SCN-X",
        reason: "wait for e2e receipt pass",
      });
      const receiptDigest = sha256("receipt-ok");
      h.stores.ledger.recordReceiptAndVerdict({
        sessionId: session.sessionId,
        receiptDigest,
        receipt: {
          scenarioId: "SCN-X",
          producer: "e2e",
          candidateSha: savedFp.headSha ?? "",
          treeFingerprintDigest: fpDigest,
          artifactDigest: sha256("art"),
          controlPassed: true,
          checks: { ok: true },
          durationMs: 20,
        },
        verdict: "PASS",
        nowMs: 1010,
      });
      await h.workspace.debtResolve({
        sessionId: session.sessionId,
        debtId: scnDebt.debtId,
        repoPath: "/repo",
        evidenceId: receiptDigest,
      });

      // Worktree merge enforces STALE_HEAD, then succeeds & cleans up.
      h.state.setMergeBehavior("stale");
      await expectServiceError(
        () =>
          h.workspace.worktreeMerge({
            sessionId: session.sessionId,
            worktreeId: wt.worktreeId,
            expectedHeadSha: "a".repeat(40),
          }),
        "STALE_HEAD",
      );
      h.state.setMergeBehavior("ok");
      const merged = await h.workspace.worktreeMerge({
        sessionId: session.sessionId,
        worktreeId: wt.worktreeId,
        expectedHeadSha: "a".repeat(40),
      });
      assert.equal(merged.worktree.status, "merged");
      const cleaned = await h.workspace.worktreeCleanup({
        sessionId: session.sessionId,
        worktreeId: wt.worktreeId,
        deleteBranch: true,
      });
      assert.equal(cleaned.worktree.status, "cleaned");

      // DEBT_CAP_REACHED enforced when active branch debts hit maxDeferredDebtPerBranch.
      const tightConfig: BelayConfig = { ...config, maxDeferredDebtPerBranch: 1 };
      h.state.setTrustedConfig(tightConfig, false);
      await h.workspace.debtAdd({
        sessionId: session.sessionId,
        repoPath: "/repo",
        kind: "deferred_gate",
        scopeRef: "milestone",
        reason: "first allowed deferred gate",
      });
      await expectServiceError(
        () =>
          h.workspace.debtAdd({
            sessionId: session.sessionId,
            repoPath: "/repo",
            kind: "deferred_gate",
            scopeRef: "holdout",
            reason: "second exceeds branch debt cap",
          }),
        "DEBT_CAP_REACHED",
      );
    } finally {
      h.close();
    }
  });

  it("allows debtResolve manual waiver only when AuthorityPort grants", async () => {
    const h = createHarness({ withAuthority: true, authorityGranted: true });
    try {
      const session = h.sessions.init({ repoPath: "/repo", targetBranch: "main", title: "Waive" });
      const debt = await h.workspace.debtAdd({
        sessionId: session.sessionId,
        repoPath: "/repo",
        kind: "deferred_gate",
        scopeRef: "milestone",
        reason: "deferred pending manual waiver",
      });
      const resolved = await h.workspace.debtResolve({
        sessionId: session.sessionId,
        debtId: debt.debtId,
        repoPath: "/repo",
        authorityProof: { signature: "valid" },
      });
      assert.match(resolved.resolvedBy, /^authority:signed_artifact:/u);
      assert.ok(resolved.debt.resolvedAt !== null);
    } finally {
      h.close();
    }
  });
});
