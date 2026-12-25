import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { createLocalHostPort } from "../src/adapters/local/host.ts";
import { createLocalHash } from "../src/adapters/local/runtime.ts";
import { openLocalSqlite } from "../src/adapters/local/sqlite.ts";
import {
  BelayServiceError,
  createBelayStores,
  createBreakerService,
  createDecisionService,
  createGateService,
  createLifecycleService,
  createReviewService,
  createSessionService,
  DEFAULT_GATE_WAIT_SEC,
  formatAciError,
  formatResumeCapsule,
  gateResultErrorSignature,
  getBelayToolActionUsage,
  type LifecyclePolicy,
  type LifecycleService,
  MAX_NOTIFY_ATTEMPTS,
  resolveGateWaitSec,
} from "../src/core/index.ts";
import {
  type ArtifactFingerprint,
  type AutoArchiveSeatsPolicy,
  type BelayConfig,
  DEFAULT_BELAY_CONFIG,
  EMPTY_SUBMODULE_DIGEST,
  type GateStatus,
  type ReviewFindingRecord,
  type ReviewRoundStatus,
  type ReviewSeatStatus,
} from "../src/domain/index.ts";
import { buildResumeCapsuleData, utf8ByteLength } from "../src/kernel/index.ts";
import {
  SessionDecisionAddSchema,
  SessionDecisionListSchema,
  SessionFinishSchema,
  SessionInitSchema,
  SessionListSchema,
  SessionResumeSchema,
  SessionSkillsSchema,
  SessionStatusSchema,
  SubmitReviewToolSchema,
  toMcpJsonSchema,
  VerifyAcceptRunSchema,
  VerifyAcceptVerifySchema,
  VerifyAuditSchema,
  VerifyGateCancelSchema,
  VerifyGateRunSchema,
  VerifyGateStatusSchema,
  VerifyScenarioAddSchema,
  VerifyScenarioListSchema,
} from "../src/mcp/schemas.ts";
import {
  ReviewCancelSchema,
  ReviewDisputeSchema,
  ReviewFindingsSchema,
  ReviewStartSchema,
  ReviewStatusSchema,
  WorkspaceCheckpointSchema,
  WorkspaceCommitSchema,
  WorkspaceDebtAddSchema,
  WorkspaceDebtListSchema,
  WorkspaceFingerprintSchema,
  WorkspaceRollbackSchema,
  WorkspaceVerifyTreeSchema,
  WorkspaceWorktreeCleanupSchema,
  WorkspaceWorktreeCreateSchema,
  WorkspaceWorktreeListSchema,
  WorkspaceWorktreeMergeSchema,
} from "../src/mcp/schemas-ops.ts";
import type {
  BelayLifecycleNotification,
  ClockPort,
  HostJobSnapshot,
  HostPort,
  HostRouter,
  NotificationPort,
  TimerPort,
  VerifierPort,
  VerifierSpawnRequest,
} from "../src/ports/index.ts";

const A_SHA = "a".repeat(40);
const B_SHA = "b".repeat(40);
const MCP_BIN = path.resolve("dist/mcp/index.js");

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function makeFp(headSha: string | null = A_SHA, tag = "clean"): ArtifactFingerprint {
  return {
    headSha,
    treeSha: headSha !== null ? sha256(`tree:${headSha}:${tag}`).slice(0, 40) : null,
    statusDigest: sha256(`status:${tag}`),
    untrackedDigest: sha256(`untracked:${tag}`),
    ignoredDigest: sha256(`ignored:${tag}`),
    gitMetaDigest: sha256(`meta:${tag}`),
    dirty: tag !== "clean",
    worktreeTreeSha:
      headSha !== null
        ? sha256(`worktree:${headSha}:${tag}`).slice(0, 40)
        : "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
    submoduleDigest: EMPTY_SUBMODULE_DIGEST,
  };
}

class FakeClock implements ClockPort {
  private t: number;

  constructor(startMs = 1_000) {
    this.t = startMs;
  }

  nowMs(): number {
    return this.t;
  }

  nowIso(): string {
    return new Date(this.t).toISOString();
  }

  advance(ms: number): void {
    this.t += ms;
  }

  set(ms: number): void {
    this.t = ms;
  }
}

interface ScheduledTimer {
  readonly id: number;
  readonly at: number;
  readonly callback: () => void;
  cleared: boolean;
}

class FakeTimers implements TimerPort {
  private seq = 0;
  private readonly clock: FakeClock;
  private readonly entries = new Map<number, ScheduledTimer>();

  constructor(clock: FakeClock) {
    this.clock = clock;
  }

  setTimeout(callback: () => void, ms: number): unknown {
    this.seq += 1;
    this.entries.set(this.seq, {
      id: this.seq,
      at: this.clock.nowMs() + ms,
      callback,
      cleared: false,
    });
    return this.seq;
  }

  clearTimeout(handle: unknown): void {
    if (typeof handle !== "number") return;
    const entry = this.entries.get(handle);
    if (entry !== undefined) entry.cleared = true;
  }

  /** Fires every non-cleared timer whose deadline falls inside the advanced window. */
  advance(ms: number): void {
    const target = this.clock.nowMs() + ms;
    while (true) {
      let next: ScheduledTimer | null = null;
      for (const entry of this.entries.values()) {
        if (entry.cleared || entry.at > target) continue;
        if (next === null || entry.at < next.at || (entry.at === next.at && entry.id < next.id)) {
          next = entry;
        }
      }
      if (next === null) break;
      this.entries.delete(next.id);
      this.clock.set(Math.max(this.clock.nowMs(), next.at));
      next.callback();
    }
    this.clock.set(target);
  }

  pendingCount(): number {
    let count = 0;
    for (const entry of this.entries.values()) {
      if (!entry.cleared) count += 1;
    }
    return count;
  }
}

function toolText(result: unknown): string {
  if (typeof result !== "object" || result === null) return "";
  const content = (result as { readonly content?: unknown }).content;
  if (!Array.isArray(content)) return "";
  const first = content[0] as { readonly type?: string; readonly text?: string } | undefined;
  return first?.text ?? "";
}

function toolIsError(result: unknown): boolean {
  if (typeof result !== "object" || result === null) return false;
  return (result as { readonly isError?: unknown }).isError === true;
}

async function flushAsync(): Promise<void> {
  await new Promise<void>((resolve) => {
    setTimeout(resolve, 0);
  });
}

interface FakeVerifier {
  readonly instance: VerifierPort;
  readonly spawned: VerifierSpawnRequest[];
  readonly sent: Array<{ readonly actorId: string; readonly prompt: string }>;
  readonly stopped: string[];
  readonly archived: string[];
  readonly releasedWorkspaces: Array<{
    readonly sessionId: string;
    readonly roundId: string;
    readonly repoPath: string;
    readonly snapshotPath: string | null;
    readonly actorIds: readonly string[];
  }>;
  readonly liveness: Map<string, "running" | "idle" | "error" | "missing">;
  readonly getThrows: Set<string>;
  setArchiveThrows(value: boolean): void;
  setReleaseThrows(value: boolean): void;
  setFailSpawnAt(callNumber: number | null): void;
}

function createFakeVerifier(options: {
  readonly tokensSurviveRestart?: boolean;
  readonly events?: string[];
}): FakeVerifier {
  const spawned: VerifierSpawnRequest[] = [];
  const sent: Array<{ readonly actorId: string; readonly prompt: string }> = [];
  const stopped: string[] = [];
  const archived: string[] = [];
  const releasedWorkspaces: FakeVerifier["releasedWorkspaces"] = [];
  const liveness = new Map<string, "running" | "idle" | "error" | "missing">();
  const getThrows = new Set<string>();
  let archiveThrows = false;
  let releaseThrows = false;
  let failSpawnAt: number | null = null;
  let spawnAttempts = 0;
  const instance: VerifierPort = {
    tokensSurviveRestart: options.tokensSurviveRestart === true,
    spawnSeat: async (req) => {
      spawnAttempts += 1;
      if (failSpawnAt !== null && spawnAttempts === failSpawnAt) {
        throw new Error("seat spawn boom");
      }
      spawned.push(req);
      return {
        actorId: `actor_${spawned.length}`,
        providerId: req.providerId,
        model: req.model,
      };
    },
    send: async (actorId, prompt) => {
      sent.push({ actorId, prompt });
    },
    get: async (actorId) => {
      if (getThrows.has(actorId)) throw new Error(`verifier transport down: ${actorId}`);
      return { actorId, status: liveness.get(actorId) ?? "running", output: null };
    },
    stop: async (actorId) => {
      options.events?.push(`stop:${actorId}`);
      stopped.push(actorId);
    },
    archiveSeat: async (actorId) => {
      if (archiveThrows) throw new Error("archive transport down");
      options.events?.push(`archive:${actorId}`);
      archived.push(actorId);
    },
    releaseReviewWorkspace: async (req) => {
      options.events?.push(`release:${req.roundId}`);
      if (releaseThrows) throw new Error("release workspace down");
      releasedWorkspaces.push(req);
    },
  };
  return {
    instance,
    spawned,
    sent,
    stopped,
    archived,
    releasedWorkspaces,
    liveness,
    getThrows,
    setArchiveThrows: (value: boolean) => {
      archiveThrows = value;
    },
    setReleaseThrows: (value: boolean) => {
      releaseThrows = value;
    },
    setFailSpawnAt: (callNumber: number | null) => {
      failSpawnAt = callNumber;
    },
  };
}

interface FakeNotifier {
  readonly instance: NotificationPort;
  readonly attempts: BelayLifecycleNotification[];
  readonly delivered: BelayLifecycleNotification[];
  failNext(count: number): void;
  setPermanent(value: boolean): void;
}

function createFakeNotifier(): FakeNotifier {
  const attempts: BelayLifecycleNotification[] = [];
  const delivered: BelayLifecycleNotification[] = [];
  let failRemaining = 0;
  let permanent = false;
  return {
    instance: {
      notifyParent: async (event) => {
        attempts.push(event);
        if (failRemaining > 0) {
          failRemaining -= 1;
          throw new Error("transport down");
        }
        if (permanent) return { permanentFailure: true };
        delivered.push(event);
        return undefined;
      },
    },
    attempts,
    delivered,
    failNext: (count: number) => {
      failRemaining = count;
    },
    setPermanent: (value: boolean) => {
      permanent = value;
    },
  };
}

interface JobCompletion {
  readonly afterMs: number | null;
  readonly status: GateStatus;
}

interface HarnessOptions {
  readonly tokensSurviveRestart?: boolean;
  readonly autoArchiveReviewSeats?: AutoArchiveSeatsPolicy;
  readonly withNotifier?: boolean;
  readonly withTimers?: boolean;
}

function createHarness(options: HarnessOptions = {}) {
  const sqlite = openLocalSqlite(":memory:");
  const stores = createBelayStores(sqlite.db);
  stores.init();
  const clock = new FakeClock();
  const timers = new FakeTimers(clock);
  const hash = createLocalHash();
  const notifier = createFakeNotifier();
  const events: string[] = [];
  const verifier = createFakeVerifier({
    ...(options.tokensSurviveRestart !== undefined
      ? { tokensSurviveRestart: options.tokensSurviveRestart }
      : {}),
    events,
  });
  let fp = makeFp();
  let hostOffline = false;
  let jobCompletion: JobCompletion = { afterMs: 0, status: "passed" };
  let jobSeq = 0;
  const jobs = new Map<string, { readonly ledgerId: string; readonly startedAt: number }>();
  const cleanedSnapshots: string[] = [];

  const config: BelayConfig = {
    ...DEFAULT_BELAY_CONFIG,
    gates: {
      fast: ["npm test"],
      milestone: ["npm run check"],
      holdout: ["npm run holdout"],
    },
    commitGateTier: "none",
    finishGateTier: "none",
  };

  function resolveJobStatus(startedAt: number): GateStatus | null {
    if (jobCompletion.afterMs === null) return "running";
    return clock.nowMs() - startedAt >= jobCompletion.afterMs ? jobCompletion.status : "running";
  }

  const host: HostPort = {
    ...createLocalHostPort(),
    captureFingerprint: async () => {
      if (hostOffline) throw new Error("HOST_OFFLINE: fingerprint unavailable");
      return fp;
    },
    readCurrentBranch: async () => "main",
    loadTrustedConfig: async () => ({ config, dirty: false }),
    evaluateAntiGoodhart: async (input) => ({
      baseRef: input.baseRef ?? null,
      findings: [],
      hasBlocking: false,
      degradedLanguages: [],
    }),
    listSkills: async () => [],
    resolveSkillBundles: async () => [],
    auditSkillDirectory: async () => [],
    hostJobStart: async ({ ledgerId }) => {
      jobSeq += 1;
      const jobId = `job_${jobSeq}`;
      jobs.set(jobId, { ledgerId, startedAt: clock.nowMs() });
      return { jobId };
    },
    hostJobStatus: async ({ jobId }): Promise<HostJobSnapshot> => {
      const job = jobs.get(jobId);
      if (job === undefined) throw new Error(`HOST_ERROR: unknown job ${jobId}`);
      const status = resolveJobStatus(job.startedAt);
      const running = status === null || status === "running";
      const failed = status === "failed" || status === "timed_out";
      let exitCode: number | null = 0;
      if (running) exitCode = null;
      else if (failed) exitCode = 1;
      return {
        jobId,
        ledgerId: job.ledgerId,
        status: running ? "running" : status,
        progressPct: running ? 10 : 100,
        exitCode,

        outputTail: "",
        logPath: `/tmp/${jobId}.log`,
        startedAt: job.startedAt,
        ...(running ? {} : { finishedAt: clock.nowMs() }),
        timedOut: status === "timed_out",
        commandResults: running
          ? []
          : [
              {
                command: "npm test",
                exitCode: failed ? 1 : 0,
                durationMs: 5,
                timedOut: status === "timed_out",
                ...(failed ? { failureExcerpt: "1 failing test" } : {}),
              },
            ],
      };
    },
    hostJobCancel: async ({ jobId }) => {
      jobs.delete(jobId);
      return { cancelled: true };
    },
    createReviewSnapshot: async ({ roundId }) => ({
      snapshotPath: `/snapshots/${roundId}`,
      headSha: fp.headSha ?? A_SHA,
      snapshotTreeSha: B_SHA,
      snapshotDigest: sha256(`snapshot:${roundId}`),
      snapshotTreeContentDigest: sha256(`snapshot-content:${roundId}`),
      skippedUntrackedCount: 0,
    }),
    cleanupReviewSnapshot: async ({ snapshotPath }) => {
      events.push(`cleanup:${snapshotPath}`);
      cleanedSnapshots.push(snapshotPath);
      return { cleaned: true };
    },
    pruneReviewSnapshots: async () => ({ prunedCount: 0 }),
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
      contentSha256: sha256(""),
    }),
  };

  const hostRouter: HostRouter = {
    forHost: () => host,
    resolveDefaultHostId: async () => "local",
  };

  const lifecycleState: {
    policy: LifecyclePolicy;
    hostId: string | undefined;
    throwPolicy: boolean;
  } = {
    policy: {
      ...(options.autoArchiveReviewSeats !== undefined
        ? { autoArchiveReviewSeats: options.autoArchiveReviewSeats }
        : {}),
      notifyParentOnAsyncSettle: true,
    },
    hostId: undefined,
    throwPolicy: false,
  };
  const gateTerminals: string[] = [];
  const reviewTerminals: string[] = [];
  const seatTerminals: Array<{ readonly seatKey: string; readonly status: string }> = [];
  const breaker = createBreakerService({ stores, hostRouter, clock, hash });

  const wiredNotifier = options.withNotifier === false ? undefined : notifier.instance;
  const wiredTimers = options.withTimers === false ? undefined : timers;

  const lifecycle: LifecycleService = createLifecycleService({
    stores,
    hostRouter,
    clock,
    hash,
    verifier: verifier.instance,
    ...(wiredNotifier !== undefined ? { notifier: wiredNotifier } : {}),
    ...(wiredTimers !== undefined ? { timers: wiredTimers } : {}),
    resolveLifecyclePolicy: () => {
      if (lifecycleState.throwPolicy) throw new Error("config load failed");
      return lifecycleState.policy;
    },
    ...(lifecycleState.hostId !== undefined ? { resolveHostId: () => lifecycleState.hostId } : {}),
    resolveMinBlockingSeverity: () => "P1",
    onGateTerminal: async (ledger) => {
      gateTerminals.push(ledger.ledgerId);
      await breaker.evaluate({
        sessionId: ledger.sessionId,
        errorSignature: gateResultErrorSignature(ledger),
        ...(ledger.treeContentDigest !== null ? { progressDigest: ledger.treeContentDigest } : {}),
      });
    },
    onReviewTerminal: (round) => {
      events.push(`terminal:${round.roundId}`);
      reviewTerminals.push(round.roundId);
    },
    onSeatTerminal: (seat) => {
      seatTerminals.push({ seatKey: seat.seatKey, status: seat.status });
    },
  });

  const gates = createGateService({
    stores,
    hostRouter,
    clock,
    hash,
    verifier: verifier.instance,
    ...(wiredNotifier !== undefined ? { notifier: wiredNotifier } : {}),
    pollIntervalMs: 5,
    sleep: async (ms) => {
      clock.advance(ms);
    },
  });
  const sessions = createSessionService({ stores, hostRouter, clock, hash });
  const reviews = createReviewService({
    stores,
    hostRouter,
    clock,
    hash,
    verifier: verifier.instance,
  });
  const decision = createDecisionService({
    stores,
    hostRouter,
    clock,
    hash,
    verifier: verifier.instance,
  });

  return {
    stores,
    clock,
    timers,
    notifier,
    verifier,
    host,
    hostRouter,
    config,
    gates,
    sessions,
    reviews,
    decision,
    lifecycle,
    lifecycleState,
    breaker,
    cleanedSnapshots,
    events,
    gateTerminals,
    reviewTerminals,
    seatTerminals,
    setFp: (next: ArtifactFingerprint) => {
      fp = next;
    },
    setJobCompletion: (completion: JobCompletion) => {
      jobCompletion = completion;
    },
    setHostOffline: (value: boolean) => {
      hostOffline = value;
    },
    restartLifecycle: (): LifecycleService =>
      createLifecycleService({
        stores,
        hostRouter,
        clock,
        hash,
        verifier: verifier.instance,
        ...(wiredNotifier !== undefined ? { notifier: wiredNotifier } : {}),
        ...(wiredTimers !== undefined ? { timers: wiredTimers } : {}),
        resolveLifecyclePolicy: () => lifecycleState.policy,
        resolveMinBlockingSeverity: () => "P1",
      }),
    close: () => sqlite.close(),
  };
}

function initSession(h: ReturnType<typeof createHarness>, title = "L3") {
  return h.sessions.init({ repoPath: "/repo", targetBranch: "main", title });
}

async function startRound(
  h: ReturnType<typeof createHarness>,
  sessionId: string,
  seats: readonly string[],
  timeouts: {
    readonly softTimeoutMin?: number;
    readonly hardTimeoutMin?: number;
    readonly isolationMode?: "snapshot" | "inplace";
  } = {},
) {
  return h.reviews.start({
    sessionId,
    repoPath: "/repo",
    seats: seats.map((seatKey) => ({ seatKey, providerId: "pi", model: "m1" })),
    ...(timeouts.softTimeoutMin !== undefined ? { softTimeoutMin: timeouts.softTimeoutMin } : {}),
    ...(timeouts.hardTimeoutMin !== undefined ? { hardTimeoutMin: timeouts.hardTimeoutMin } : {}),
    ...(timeouts.isolationMode !== undefined ? { isolationMode: timeouts.isolationMode } : {}),
  });
}

function settleRoundManually(
  h: ReturnType<typeof createHarness>,
  roundId: string,
  roundStatus: ReviewRoundStatus,
  seatStatuses: Readonly<Record<string, ReviewSeatStatus>>,
): void {
  const now = h.clock.nowMs();
  for (const [seatKey, status] of Object.entries(seatStatuses)) {
    h.stores.review.updateSeatStatus({
      roundId,
      seatKey,
      status,
      clearNonce: status !== "running",
      updatedAt: now,
    });
  }
  h.stores.review.updateRoundStatus({
    roundId,
    status: roundStatus,
    summary: `status=${roundStatus}`,
    settledAt: now,
    updatedAt: now,
  });
}

/** Extracts only top-level `name` params from a 1-line usage signature. */
function topLevelUsageParams(usage: string): string[] {
  const open = usage.indexOf("(");
  const close = usage.lastIndexOf(")");
  if (open < 0 || close <= open) return [];
  const body = usage.slice(open, close + 1);
  const params: string[] = [];
  let depth = 0;
  for (let index = 0; index < body.length; index += 1) {
    const char = body[index];
    if (char === "{" || char === "[") {
      depth += 1;
      continue;
    }
    if (char === "}" || char === "]") {
      depth -= 1;
      continue;
    }
    if (depth !== 0 || char === undefined || !/[A-Za-z_]/u.test(char)) continue;
    let name = "";
    let cursor = index;
    while (cursor < body.length && /[A-Za-z0-9_]/u.test(body[cursor] ?? "")) {
      name += body[cursor] ?? "";
      cursor += 1;
    }
    const prev = body.slice(0, index).trimEnd().at(-1);
    if (prev === "(" || prev === ",") params.push(name);
    index = cursor - 1;
  }
  return params;
}

function makeFindingRecord(input: {
  readonly key: string;
  readonly sessionId: string;
  readonly roundId: string;
  readonly severity?: "P0" | "P1" | "P2" | "P3";
  readonly status?: "open" | "closed";
}): ReviewFindingRecord {
  return {
    findingKey: input.key,
    sessionId: input.sessionId,
    roundId: input.roundId,
    defectClass: "auth",
    severity: input.severity ?? "P1",
    status: input.status ?? "open",
    title: `finding ${input.key}`,
    detail: "deterministic l3 fixture",
    file: null,
    line: null,
    symbol: null,
    evidence: [],
    raisedBy: ["s1"],
    disputeCount: 0,
    disputeReason: null,
    closureProof: null,
    closedBy: null,
    updatedAt: 1,
  };
}

function makeTempDir(prefix: string): string {
  return realpathSync(mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function initRepo(repo: string): void {
  execFileSync("git", ["init", "-b", "main"], { cwd: repo, stdio: "ignore" });
  execFileSync("git", ["config", "user.name", "Belay Test"], { cwd: repo, stdio: "ignore" });
  execFileSync("git", ["config", "user.email", "test@example.invalid"], {
    cwd: repo,
    stdio: "ignore",
  });
  writeFileSync(path.join(repo, "README.md"), "# l3 mcp fixture\n", "utf8");
  execFileSync("git", ["add", "--", "README.md"], { cwd: repo, stdio: "ignore" });
  execFileSync("git", ["commit", "--no-verify", "-m", "init"], { cwd: repo, stdio: "ignore" });
}

describe("Wave L3: smart gate waitSec, lifecycle wakeups, watchdog, resume & ACI", () => {
  it("defaults fast=25s / milestone=10s / holdout=0s and honors explicit waitSec: 0", async () => {
    assert.deepEqual(DEFAULT_GATE_WAIT_SEC, { fast: 25, milestone: 10, holdout: 0 });
    assert.equal(resolveGateWaitSec("fast", undefined), 25);
    assert.equal(resolveGateWaitSec("milestone", undefined), 10);
    assert.equal(resolveGateWaitSec("holdout", undefined), 0);
    assert.equal(resolveGateWaitSec("fast", 0), 0);
    assert.equal(resolveGateWaitSec("fast", 7), 7);

    const h = createHarness();
    try {
      const session = initSession(h, "smart-wait");
      // Fast gate finishes at 20s: the 25s sync window must catch it.
      h.setJobCompletion({ afterMs: 20_000, status: "passed" });
      const startedFast = h.clock.nowMs();
      const fast = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
      });
      assert.equal(fast.ledger.status, "passed");
      assert.equal(fast.reused, false);
      assert.equal(fast.asyncWakeup, false);
      assert.equal(h.clock.nowMs() - startedFast, 20_000);

      // Milestone gate never finishes inside the 10s window.
      h.setJobCompletion({ afterMs: null, status: "passed" });
      const startedMilestone = h.clock.nowMs();
      const milestone = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "milestone",
      });
      assert.equal(milestone.ledger.status, "running");
      assert.equal(milestone.asyncWakeup, true);
      assert.equal(h.clock.nowMs() - startedMilestone, 10_000);

      // Explicit waitSec: 0 never blocks.
      const startedZero = h.clock.nowMs();
      const immediate = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        force: true,
        waitSec: 0,
      });
      assert.equal(immediate.ledger.status, "running");
      assert.equal(immediate.asyncWakeup, true);
      assert.equal(h.clock.nowMs(), startedZero);

      // Holdout never blocks by default.
      const startedHoldout = h.clock.nowMs();
      const holdout = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "holdout",
      });
      assert.equal(holdout.ledger.status, "running");
      assert.equal(h.clock.nowMs(), startedHoldout);
    } finally {
      h.close();
    }
  });

  it("stamps sync gate completions (zero duplicate wakeups) and wakes exactly once for async settles", async () => {
    const h = createHarness();
    try {
      const session = initSession(h, "gate-notify");
      h.setJobCompletion({ afterMs: 0, status: "passed" });
      const sync = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
      });
      assert.equal(sync.ledger.status, "passed");
      assert.notEqual(
        h.stores.workspace.getGateLedger(sync.ledger.ledgerId)?.notifiedAt ?? null,
        null,
      );
      const syncReconcile = await h.lifecycle.reconcileGate({
        sessionId: session.sessionId,
        ledgerId: sync.ledger.ledgerId,
      });
      assert.equal(syncReconcile.notified, false);
      assert.equal(h.notifier.delivered.length, 0);

      h.setJobCompletion({ afterMs: null, status: "failed" });
      const asyncRun = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        force: true,
        waitSec: 0,
      });
      assert.equal(asyncRun.ledger.status, "running");
      assert.equal(asyncRun.asyncWakeup, true);
      assert.equal(
        h.stores.workspace.getGateLedger(asyncRun.ledger.ledgerId)?.notifiedAt ?? null,
        null,
      );

      h.setJobCompletion({ afterMs: 0, status: "failed" });
      const [left, right] = await Promise.all([
        h.lifecycle.reconcileGate({
          sessionId: session.sessionId,
          ledgerId: asyncRun.ledger.ledgerId,
        }),
        h.lifecycle.reconcileGate({
          sessionId: session.sessionId,
          ledgerId: asyncRun.ledger.ledgerId,
        }),
      ]);
      assert.equal(Number(left.notified) + Number(right.notified), 1);
      assert.equal(h.notifier.delivered.length, 1);
      const event = h.notifier.delivered[0];
      assert.ok(event !== undefined);
      assert.equal(event.kind, "gate_settled");
      assert.equal(event.status, "failed");
      assert.equal(event.auditStatus, "gate_failed");
      assert.match(event.formattedText, /^\[belay_gate\] gtl_/u);
      assert.match(event.formattedText, /tier=fast status=failed/u);
      assert.match(event.formattedText, /^next: /mu);
      assert.match(event.formattedText, /^log: /mu);
      assert.ok(h.gateTerminals.includes(asyncRun.ledger.ledgerId));

      const again = await h.lifecycle.reconcileGate({
        sessionId: session.sessionId,
        ledgerId: asyncRun.ledger.ledgerId,
      });
      assert.equal(again.notified, false);
      assert.equal(h.notifier.delivered.length, 1);
    } finally {
      h.close();
    }
  });

  it("releases transient notify failures (bounded to 3) and keeps permanent failures claimed", async () => {
    const h = createHarness();
    try {
      const session = initSession(h, "transient");
      h.setJobCompletion({ afterMs: null, status: "passed" });
      const run = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 0,
      });
      h.setJobCompletion({ afterMs: 0, status: "passed" });

      h.notifier.failNext(1);
      const first = await h.lifecycle.reconcileGate({
        sessionId: session.sessionId,
        ledgerId: run.ledger.ledgerId,
      });
      assert.equal(first.notified, false);
      assert.equal(h.stores.workspace.getGateLedger(run.ledger.ledgerId)?.notifiedAt ?? null, null);

      const second = await h.lifecycle.reconcileGate({
        sessionId: session.sessionId,
        ledgerId: run.ledger.ledgerId,
      });
      assert.equal(second.notified, true);
      assert.equal(h.notifier.delivered.length, 1);
      assert.equal(h.notifier.attempts.length, 2);

      const third = await h.lifecycle.reconcileGate({
        sessionId: session.sessionId,
        ledgerId: run.ledger.ledgerId,
      });
      assert.equal(third.notified, false);
      assert.equal(h.notifier.attempts.length, 2);
    } finally {
      h.close();
    }

    const bounded = createHarness();
    try {
      const session = initSession(bounded, "bounded");
      bounded.setJobCompletion({ afterMs: null, status: "passed" });
      const run = await bounded.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 0,
      });
      bounded.setJobCompletion({ afterMs: 0, status: "passed" });
      bounded.notifier.failNext(10);
      for (let attempt = 0; attempt < MAX_NOTIFY_ATTEMPTS + 2; attempt += 1) {
        await bounded.lifecycle.reconcileGate({
          sessionId: session.sessionId,
          ledgerId: run.ledger.ledgerId,
        });
      }
      assert.equal(bounded.notifier.attempts.length, MAX_NOTIFY_ATTEMPTS);
      assert.notEqual(
        bounded.stores.workspace.getGateLedger(run.ledger.ledgerId)?.notifiedAt ?? null,
        null,
      );
    } finally {
      bounded.close();
    }

    const permanent = createHarness();
    try {
      const session = initSession(permanent, "permanent");
      permanent.setJobCompletion({ afterMs: null, status: "passed" });
      const run = await permanent.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 0,
      });
      permanent.setJobCompletion({ afterMs: 0, status: "passed" });
      permanent.notifier.setPermanent(true);
      const first = await permanent.lifecycle.reconcileGate({
        sessionId: session.sessionId,
        ledgerId: run.ledger.ledgerId,
      });
      const second = await permanent.lifecycle.reconcileGate({
        sessionId: session.sessionId,
        ledgerId: run.ledger.ledgerId,
      });
      assert.equal(first.notified, false);
      assert.equal(second.notified, false);
      assert.equal(permanent.notifier.attempts.length, 1);
      assert.notEqual(
        permanent.stores.workspace.getGateLedger(run.ledger.ledgerId)?.notifiedAt ?? null,
        null,
      );
    } finally {
      permanent.close();
    }
  });

  it("claims without sending when repo policy disables parent async wakeups", async () => {
    const h = createHarness();
    try {
      const session = initSession(h, "notify-off");
      h.setJobCompletion({ afterMs: null, status: "passed" });
      const run = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 0,
      });
      h.setJobCompletion({ afterMs: 0, status: "passed" });
      h.lifecycleState.policy = {
        ...h.lifecycleState.policy,
        notifyParentOnAsyncSettle: false,
      };
      const off = await h.lifecycle.reconcileGate({
        sessionId: session.sessionId,
        ledgerId: run.ledger.ledgerId,
      });
      assert.equal(off.notified, false);
      assert.equal(h.notifier.attempts.length, 0);
      assert.notEqual(
        h.stores.workspace.getGateLedger(run.ledger.ledgerId)?.notifiedAt ?? null,
        null,
      );

      h.lifecycleState.policy = {
        ...h.lifecycleState.policy,
        notifyParentOnAsyncSettle: true,
      };
      const on = await h.lifecycle.reconcileGate({
        sessionId: session.sessionId,
        ledgerId: run.ledger.ledgerId,
      });
      assert.equal(on.notified, false);
      assert.equal(h.notifier.attempts.length, 0);
    } finally {
      h.close();
    }
  });

  it("applies the archiveSeat policy matrix and swallows archive errors into warnings", async () => {
    const policies: ReadonlyArray<{
      readonly policy: AutoArchiveSeatsPolicy;
      readonly expected: readonly string[];
    }> = [
      { policy: "all", expected: ["actor_1", "actor_2"] },
      { policy: "clean_only", expected: ["actor_1"] },
      { policy: "never", expected: [] },
    ];
    for (const { policy, expected } of policies) {
      const h = createHarness({ autoArchiveReviewSeats: policy });
      try {
        const session = initSession(h, `archive-${policy}`);
        const round = await startRound(h, session.sessionId, ["s1", "s2"]);
        settleRoundManually(h, round.round.roundId, "passed", {
          s1: "submitted",
          s2: "failed",
        });
        const result = await h.lifecycle.onReviewRoundSettled(round.round.roundId);
        assert.equal(result.round.status, "passed");
        assert.deepEqual(h.verifier.archived, [...expected], `policy=${policy}`);
        assert.equal(result.warnings.length, 0);
        assert.equal(result.notified, true);
        assert.equal(h.notifier.delivered.length, 1);
        assert.equal(h.notifier.delivered[0]?.kind, "review_settled");
        assert.match(h.notifier.delivered[0]?.formattedText ?? "", /^\[belay_review\] rvr_/u);
        assert.ok(h.reviewTerminals.includes(round.round.roundId));
        assert.deepEqual(
          h.seatTerminals.map((seat) => seat.seatKey),
          ["s1", "s2"],
        );
        assert.ok(h.cleanedSnapshots.includes(`/snapshots/${round.round.roundId}`));
      } finally {
        h.close();
      }
    }

    const failing = createHarness({ autoArchiveReviewSeats: "all" });
    try {
      const session = initSession(failing, "archive-error");
      const round = await startRound(failing, session.sessionId, ["s1"]);
      settleRoundManually(failing, round.round.roundId, "passed", { s1: "submitted" });
      failing.verifier.setArchiveThrows(true);
      const result = await failing.lifecycle.onReviewRoundSettled(round.round.roundId);
      assert.equal(result.warnings.length, 1);
      assert.match(result.warnings[0] ?? "", /Failed to archive review seat "s1"/u);
      assert.equal(result.notified, true);
      assert.equal(failing.notifier.delivered.length, 1);
    } finally {
      failing.close();
    }
  });

  it("dedupes concurrent review settlement wakeups to exactly one delivery", async () => {
    const h = createHarness();
    try {
      const session = initSession(h, "review-dedup");
      const round = await startRound(h, session.sessionId, ["s1", "s2"]);
      settleRoundManually(h, round.round.roundId, "passed", {
        s1: "submitted",
        s2: "submitted",
      });
      const [left, right] = await Promise.all([
        h.lifecycle.onReviewRoundSettled(round.round.roundId),
        h.lifecycle.onReviewRoundSettled(round.round.roundId),
      ]);
      assert.equal(Number(left.notified) + Number(right.notified), 1);
      assert.equal(h.notifier.delivered.length, 1);
      assert.equal(h.stores.review.listSeats(round.round.roundId).length, 2);
    } finally {
      h.close();
    }
  });

  it("runs the pure watchdog: soft reminder, hard fail-closed, snapshot/seat cleanup and wakeup", async () => {
    const h = createHarness();
    try {
      const session = initSession(h, "watchdog");
      const round = await startRound(h, session.sessionId, ["s1"], {
        softTimeoutMin: 1,
        hardTimeoutMin: 2,
      });
      h.lifecycle.scheduleRoundWatchdog(round.round);
      assert.equal(h.timers.pendingCount(), 2);

      h.timers.advance(60_000);
      await flushAsync();
      assert.equal(h.verifier.sent.length, 1);
      assert.match(h.verifier.sent[0]?.prompt ?? "", /belay_soft_timeout/u);
      assert.equal(h.stores.review.getRound(round.round.roundId)?.status, "running");

      h.timers.advance(60_000);
      await flushAsync();
      const timedOut = h.stores.review.getRound(round.round.roundId);
      assert.equal(timedOut?.status, "failed");
      assert.equal(
        timedOut?.summary,
        `Review round ${round.round.roundId} hard-timed out after 2m.`,
      );
      assert.ok(
        h.stores.ledger
          .listEvents(session.sessionId, 50)
          .some((event) => event.eventType === "review_round_timed_out"),
      );
      assert.ok(h.verifier.stopped.includes("actor_1"));
      assert.ok(h.cleanedSnapshots.includes(`/snapshots/${round.round.roundId}`));
      assert.ok(h.verifier.archived.includes("actor_1"));
      assert.equal(
        h.notifier.delivered.filter((event) => event.kind === "review_settled").length,
        1,
      );
      assert.equal(h.timers.pendingCount(), 0);

      const second = await startRound(h, session.sessionId, ["s2"], {
        softTimeoutMin: 1,
        hardTimeoutMin: 2,
      });
      h.lifecycle.scheduleRoundWatchdog(second.round);
      assert.equal(h.timers.pendingCount(), 2);
      h.lifecycle.clearRoundWatchdog(second.round.roundId);
      assert.equal(h.timers.pendingCount(), 0);

      h.lifecycle.scheduleRoundWatchdog(second.round);
      assert.equal(h.timers.pendingCount(), 2);
      h.lifecycle.dispose();
      assert.equal(h.timers.pendingCount(), 0);
    } finally {
      h.close();
    }
  });

  it("reconcileRunning recovers finished host gates, feeds onGateTerminal, and wakes once", async () => {
    const h = createHarness();
    try {
      const session = initSession(h, "recover-gate");
      h.setJobCompletion({ afterMs: null, status: "passed" });
      const run = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 0,
      });
      assert.equal(run.ledger.status, "running");
      assert.deepEqual(
        h.stores.workspace.listRunningGateLedgers().map((l) => l.ledgerId),
        [run.ledger.ledgerId],
      );

      h.setJobCompletion({ afterMs: 0, status: "passed" });
      const result = await h.lifecycle.reconcileRunning();
      assert.equal(result.gates, 1);
      assert.equal(result.notified, 1);
      assert.deepEqual(h.gateTerminals, [run.ledger.ledgerId]);
      assert.equal(h.stores.workspace.getGateLedger(run.ledger.ledgerId)?.status, "passed");
      assert.equal(h.notifier.delivered.length, 1);
      assert.match(h.notifier.delivered[0]?.formattedText ?? "", /status=passed/u);

      const again = await h.lifecycle.reconcileRunning();
      assert.equal(again.gates, 0);
      assert.equal(h.notifier.delivered.length, 1);
    } finally {
      h.close();
    }
  });

  it("reconcileRunning fails pre-restart rounds closed when tokens do not survive restart", async () => {
    const h = createHarness({ tokensSurviveRestart: false });
    try {
      const session = initSession(h, "restart-false");
      const round = await startRound(h, session.sessionId, ["s1"], {
        softTimeoutMin: 1,
        hardTimeoutMin: 30,
      });
      const previousNotified = h.notifier.delivered.length;
      const restarted = h.restartLifecycle();
      try {
        const result = await restarted.reconcileRunning();
        assert.equal(result.roundsSettled, 1);
        assert.equal(result.roundsRearmed, 0);
        const updated = h.stores.review.getRound(round.round.roundId);
        assert.equal(updated?.status, "failed");
        assert.equal(updated?.summary, "Server restarted — review seat token invalidated.");
        const [seat] = h.stores.review.listSeats(round.round.roundId);
        assert.equal(seat?.status, "failed");
        assert.equal(seat?.nonceHash, null);
        assert.ok(h.verifier.stopped.includes("actor_1"));
        assert.ok(h.cleanedSnapshots.includes(`/snapshots/${round.round.roundId}`));
        assert.ok(h.verifier.archived.includes("actor_1"));
        assert.ok(
          h.stores.ledger
            .listEvents(session.sessionId, 50)
            .some((event) => event.eventType === "review_round_reconciled_failed"),
        );
        assert.equal(h.notifier.delivered.length, previousNotified + 1);
        assert.equal(h.notifier.delivered[previousNotified]?.kind, "review_settled");
        assert.match(h.notifier.delivered[previousNotified]?.formattedText ?? "", /status=failed/u);
        assert.equal(h.timers.pendingCount(), 0);
      } finally {
        restarted.dispose();
      }
    } finally {
      h.close();
    }
  });

  it("reconcileRunning conservatively fails dead seats and re-arms timers for surviving actors", async () => {
    const dead = createHarness({ tokensSurviveRestart: true });
    try {
      const session = initSession(dead, "restart-dead");
      const round = await startRound(dead, session.sessionId, ["s1"], {
        softTimeoutMin: 1,
        hardTimeoutMin: 30,
      });
      dead.verifier.liveness.set("actor_1", "missing");
      const result = await dead.lifecycle.reconcileRunning();
      assert.equal(result.roundsSettled, 1);
      const updated = dead.stores.review.getRound(round.round.roundId);
      assert.equal(updated?.status, "failed");
      assert.equal(updated?.summary, "Review round reconciled: no live seat remains.");
      assert.equal(
        dead.notifier.delivered.filter((event) => event.kind === "review_settled").length,
        1,
      );
    } finally {
      dead.close();
    }

    const alive = createHarness({ tokensSurviveRestart: true });
    try {
      const session = initSession(alive, "restart-alive");
      const round = await startRound(alive, session.sessionId, ["s1", "s2"], {
        softTimeoutMin: 1,
        hardTimeoutMin: 30,
      });
      // A half-timed-out round is NOT auto-failed while one actor is still working.
      alive.verifier.liveness.set("actor_1", "idle");
      alive.verifier.liveness.set("actor_2", "running");
      const result = await alive.lifecycle.reconcileRunning();
      assert.equal(result.roundsRearmed, 1);
      assert.equal(result.roundsSettled, 0);
      assert.equal(alive.stores.review.getRound(round.round.roundId)?.status, "running");
      assert.equal(alive.stores.review.getSeat(round.round.roundId, "s1")?.status, "failed");
      assert.equal(alive.stores.review.getSeat(round.round.roundId, "s2")?.status, "running");
      assert.deepEqual(alive.verifier.stopped, ["actor_1"]);
      assert.equal(alive.timers.pendingCount(), 2);
      assert.equal(alive.notifier.delivered.length, 0);
    } finally {
      alive.close();
    }
  });

  it("builds resume capsules with signoff none/approved, wave_base, and strict byte caps", async () => {
    const h = createHarness();
    try {
      const session = initSession(h, "resume");
      h.stores.ledger.putSession({
        sessionId: session.sessionId,
        repoPath: "/repo",
        targetBranch: "main",
        title: "Resume capsule",
        status: "active",
        baseSha: A_SHA,
        waveBaseSha: B_SHA,
        checkpointSha: null,
        createdAt: 1,
        updatedAt: 1,
      });
      const concise = await h.decision.buildResume({ sessionId: session.sessionId });
      assert.match(concise, /^signoff: none$/mu);
      assert.match(concise, /^wave_base: bbbbbbbbbbbb$/mu);
      assert.ok(utf8ByteLength(concise) <= 1_500);

      const approved = await h.decision.buildResume({
        sessionId: session.sessionId,
        signoffStatus: "approved",
      });
      assert.match(approved, /^signoff: approved$/mu);

      const detailed = await h.decision.buildResume({
        sessionId: session.sessionId,
        format: "detailed",
      });
      assert.ok(utf8ByteLength(detailed) <= 4_000);

      const capSession = h.sessions.init({
        repoPath: "/repo",
        targetBranch: "main",
        title: "Decision cap",
      });
      let lastWarning: string | null = null;
      for (let index = 0; index < 100; index += 1) {
        lastWarning = h.decision.add({
          sessionId: capSession.sessionId,
          actorKind: "agent",
          decision: {
            kind: "decision",
            outcome: "accepted",
            reversibility: "two_way",
            title: `cap ${index}`,
            rationale: "cap rationale",
          },
        }).warning;
      }
      assert.ok(lastWarning !== null);
      assert.match(lastWarning, /soft cap 100, hard cap 250/u);
      for (let index = 100; index < 250; index += 1) {
        h.decision.add({
          sessionId: capSession.sessionId,
          actorKind: "agent",
          decision: {
            kind: "decision",
            outcome: "accepted",
            reversibility: "two_way",
            title: `cap ${index}`,
            rationale: "cap rationale",
          },
        });
      }
      await assert.rejects(
        async () =>
          h.decision.add({
            sessionId: capSession.sessionId,
            actorKind: "agent",
            decision: {
              kind: "decision",
              outcome: "accepted",
              reversibility: "two_way",
              title: "beyond cap",
              rationale: "hard cap reached",
            },
          }),
        (error: unknown) =>
          error instanceof BelayServiceError && error.code === "DECISION_CAP_REACHED",
      );
      const capped = await h.decision.buildResume({ sessionId: capSession.sessionId });
      assert.ok(utf8ByteLength(capped) <= 1_500);
      const finding = (
        key: string,
        severity: "P0" | "P1",
        status: "open" | "closed",
      ): ReviewFindingRecord => ({
        findingKey: key,
        sessionId: "ses_l3kernel01",
        roundId: "rvr_l3kernel01",
        defectClass: "auth",
        severity,
        status,
        title: `title ${key}`,
        detail: "detail",
        file: null,
        line: null,
        symbol: null,
        evidence: [],
        raisedBy: ["s1"],
        disputeCount: 0,
        disputeReason: null,
        closureProof: null,
        closedBy: null,
        updatedAt: 1,
      });
      const data = buildResumeCapsuleData({
        session: {
          sessionId: "ses_l3kernel01",
          title: "kernel capsule",
          status: "active",
          targetBranch: "main",
          repoPath: "/repo",
          baseSha: A_SHA,
          waveBaseSha: B_SHA,
          checkpointSha: null,
          headSha: A_SHA,
        },
        auditStatus: "open_blocking_findings",
        scenarioCounts: { total: 0, pass: 0, stale: 0, fail: 0, blocked: 0 },
        staleScenarioIds: [],
        staleGateTiers: [],
        protectedViolations: [],
        effectiveMinBlockingSeverity: "P1",
        breaker: null,
        totalIterations: 0,
        signoffStatus: "none",
        findings: [
          finding("P0-alpha", "P0", "open"),
          finding("P1-beta", "P1", "open"),
          finding("old-closed", "P1", "closed"),
        ],
        scenarios: [],
        openDebts: [],
        activeRounds: [],
        activeWorktrees: [],
        decisions: [],
      });
      assert.equal(data.tier1.waveBaseSha, B_SHA.slice(0, 12));
      assert.ok(
        data.tier2.next.includes("fix 2 open/disputed blocking finding(s): P0:P0-alpha,P1:P1-beta"),
        data.tier2.next,
      );
      const kernelText = await formatResumeCapsule({ data, spillName: "l3-kernel" });
      assert.match(
        kernelText,
        /^next: fix 2 open\/disputed blocking finding\(s\): P0:P0-alpha,P1:P1-beta$/mu,
      );
      assert.ok(utf8ByteLength(kernelText) <= 1_500);
    } finally {
      h.close();
    }
  });

  it("appends one usage line and matches every action signature to its real Zod schema", () => {
    const usage = getBelayToolActionUsage("belay_session", "finish");
    assert.ok(usage !== undefined);
    assert.equal(
      usage,
      'belay_session(action="finish", status="completed"|"paused"|"abandoned", sessionId?, summary?)',
    );
    const invalid = formatAciError(
      new BelayServiceError("INVALID_INPUT", "invalid finish payload"),
      usage,
    );
    assert.equal(
      invalid,
      'error: INVALID_INPUT\nhint: invalid finish payload\nusage: belay_session(action="finish", status="completed"|"paused"|"abandoned", sessionId?, summary?)',
    );
    const zodLike = formatAciError(
      { issues: [{ path: ["status"], message: "Invalid option" }] },
      usage,
    );
    assert.match(zodLike, /^error: INVALID_INPUT$/mu);
    assert.match(zodLike, /\nusage: belay_session\(action="finish"/u);

    const nonValidation = formatAciError(
      new BelayServiceError("GATE_NOT_FOUND", "missing ledger"),
      usage,
    );
    assert.doesNotMatch(nonValidation, /usage:/u);

    const schemaByTool: Readonly<Record<string, Readonly<Record<string, unknown>>>> = {
      belay_session: {
        init: SessionInitSchema,
        status: SessionStatusSchema,
        list: SessionListSchema,
        finish: SessionFinishSchema,
        skills: SessionSkillsSchema,
        resume: SessionResumeSchema,
        decision_add: SessionDecisionAddSchema,
        decision_list: SessionDecisionListSchema,
      },
      belay_verify: {
        audit: VerifyAuditSchema,
        gate_run: VerifyGateRunSchema,
        gate_status: VerifyGateStatusSchema,
        gate_cancel: VerifyGateCancelSchema,
        scenario_add: VerifyScenarioAddSchema,
        scenario_list: VerifyScenarioListSchema,
        accept_run: VerifyAcceptRunSchema,
        accept_verify: VerifyAcceptVerifySchema,
      },
      belay_review: {
        start: ReviewStartSchema,
        status: ReviewStatusSchema,
        cancel: ReviewCancelSchema,
        findings: ReviewFindingsSchema,
        dispute: ReviewDisputeSchema,
      },
      belay_workspace: {
        fingerprint: WorkspaceFingerprintSchema,
        checkpoint: WorkspaceCheckpointSchema,
        rollback: WorkspaceRollbackSchema,
        worktree_create: WorkspaceWorktreeCreateSchema,
        worktree_list: WorkspaceWorktreeListSchema,
        worktree_merge: WorkspaceWorktreeMergeSchema,
        worktree_cleanup: WorkspaceWorktreeCleanupSchema,
        commit: WorkspaceCommitSchema,
        verify_tree: WorkspaceVerifyTreeSchema,
        debt_add: WorkspaceDebtAddSchema,
        debt_list: WorkspaceDebtListSchema,
      },
    };
    for (const [tool, actions] of Object.entries(schemaByTool)) {
      for (const [action, schema] of Object.entries(actions)) {
        const signature = getBelayToolActionUsage(tool, action);
        assert.ok(signature !== undefined, `${tool}/${action} usage`);
        assert.equal(signature.includes("\n"), false, `${tool}/${action} stays 1-line`);
        assert.ok(signature.startsWith(`${tool}(action="${action}"`), `${tool}/${action} prefix`);
        const json = toMcpJsonSchema(schema as Parameters<typeof toMcpJsonSchema>[0]);
        const properties = (json.properties ?? {}) as Readonly<Record<string, unknown>>;
        const required = Array.isArray(json.required) ? (json.required as string[]) : [];
        const params = topLevelUsageParams(signature);
        for (const param of params) {
          assert.ok(
            Object.hasOwn(properties, param),
            `${tool}/${action}: phantom param "${param}"`,
          );
        }
        for (const requirement of required) {
          assert.ok(
            params.includes(requirement),
            `${tool}/${action}: missing required "${requirement}"`,
          );
        }
      }
    }

    const submitUsage = getBelayToolActionUsage("belay_submit_review");
    assert.ok(submitUsage !== undefined);
    const submitParams = topLevelUsageParams(submitUsage);
    const submitJson = toMcpJsonSchema(SubmitReviewToolSchema);
    const submitProperties = (submitJson.properties ?? {}) as Record<string, unknown>;
    const submitRequired = Array.isArray(submitJson.required)
      ? (submitJson.required as string[])
      : [];
    for (const param of submitParams) {
      assert.ok(Object.hasOwn(submitProperties, param), `submit phantom param "${param}"`);
    }
    for (const requirement of submitRequired) {
      assert.ok(submitParams.includes(requirement), `submit missing required "${requirement}"`);
    }

    const fallback =
      'belay_session(action="init"|"status"|"list"|"finish"|"skills"|"resume"|"decision_add"|"decision_list", ...)';
    assert.equal(getBelayToolActionUsage("belay_session"), fallback);
    assert.equal(getBelayToolActionUsage("belay_session", "nope"), fallback);
    assert.equal(getBelayToolActionUsage("unknown_tool", "status"), undefined);
  });

  it("self-heals end-to-end over MCP stdio: wrong field, real field, bogus and missing action", async () => {
    const repo = makeTempDir("belay-l3-mcp-");
    initRepo(repo);
    const client = new Client({ name: "belay-l3", version: "0.1.0" }, { capabilities: {} });
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [MCP_BIN, "--repo", repo],
      stderr: "pipe",
    });
    try {
      await client.connect(transport);

      const wrongField = await client.callTool({
        name: "belay_session",
        arguments: { action: "finish", finishStatus: "completed" },
      });
      assert.equal(toolIsError(wrongField), true);
      const wrongText = toolText(wrongField);
      assert.match(wrongText, /^error: INVALID_INPUT$/mu);
      const usageLines = wrongText.split("\n").filter((line) => line.startsWith("usage:"));
      assert.equal(usageLines.length, 1);
      assert.ok(
        wrongText.includes(
          'usage: belay_session(action="finish", status="completed"|"paused"|"abandoned", sessionId?, summary?)',
        ),
      );
      // The Zod hint may echo the rejected key; the canonical usage line must never do so.
      assert.equal(usageLines[0]?.includes("finishStatus") ?? false, false);

      // Following the hint must be schema-valid: it reaches NO_SESSION, not INVALID_INPUT.
      const realField = await client.callTool({
        name: "belay_session",
        arguments: { action: "finish", status: "completed" },
      });
      const realText = toolText(realField);
      assert.match(realText, /^error: NO_SESSION$/mu);
      assert.doesNotMatch(realText, /INVALID_INPUT|usage:/u);

      const bogus = await client.callTool({
        name: "belay_session",
        arguments: { action: "bogus" },
      });
      assert.equal(toolIsError(bogus), true);
      assert.ok(
        toolText(bogus).includes(
          'usage: belay_session(action="init"|"status"|"list"|"finish"|"skills"|"resume"|"decision_add"|"decision_list", ...)',
        ),
      );

      const missing = await client.callTool({ name: "belay_session", arguments: {} });
      assert.equal(toolIsError(missing), true);
      assert.ok(toolText(missing).includes('usage: belay_session(action="init"|"status"'));
    } finally {
      await client.close();
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("feeds the interactive breaker at most once per terminal gate (P0-1)", async () => {
    const repeated = createHarness();
    try {
      const session = initSession(repeated, "gate-repeat");
      repeated.setJobCompletion({ afterMs: null, status: "failed" });
      const run = await repeated.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 0,
      });
      repeated.setJobCompletion({ afterMs: 0, status: "failed" });
      for (let poll = 0; poll < 3; poll += 1) {
        await repeated.lifecycle.reconcileGate({
          sessionId: session.sessionId,
          ledgerId: run.ledger.ledgerId,
        });
      }
      assert.equal(repeated.gateTerminals.length, 1);
      assert.equal(repeated.notifier.delivered.length, 1);
      const state = repeated.breaker.readState(session.sessionId);
      assert.equal(state.status, "CLOSED");
      assert.equal(state.consecutiveSameErrorCount, 1);
      assert.notEqual(state.tripReason, "REPEATED_ERROR_LIMIT");
    } finally {
      repeated.close();
    }

    const sync = createHarness();
    try {
      const session = initSession(sync, "gate-sync-repeat");
      sync.setJobCompletion({ afterMs: 0, status: "failed" });
      const run = await sync.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
      });
      assert.equal(run.ledger.status, "failed");
      assert.notEqual(run.ledger.notifiedAt ?? null, null);
      assert.notEqual(run.ledger.terminalHandledAt ?? null, null);
      // The breaker wrapper feeds the synchronous result exactly once (as in MCP/BB).
      await sync.breaker.evaluate({
        sessionId: session.sessionId,
        errorSignature: gateResultErrorSignature(run.ledger),
        ...(run.ledger.treeContentDigest !== null
          ? { progressDigest: run.ledger.treeContentDigest }
          : {}),
      });
      const feedsBefore = sync.gateTerminals.length;
      await sync.lifecycle.reconcileGate({
        sessionId: session.sessionId,
        ledgerId: run.ledger.ledgerId,
      });
      await sync.lifecycle.reconcileGate({
        sessionId: session.sessionId,
        ledgerId: run.ledger.ledgerId,
      });
      assert.equal(sync.gateTerminals.length, feedsBefore);
      const state = sync.breaker.readState(session.sessionId);
      assert.equal(state.status, "CLOSED");
      assert.equal(state.consecutiveSameErrorCount, 1);
      assert.equal(sync.notifier.delivered.length, 0);
    } finally {
      sync.close();
    }

    const transient = createHarness();
    try {
      const session = initSession(transient, "gate-transient");
      transient.setJobCompletion({ afterMs: null, status: "failed" });
      const run = await transient.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 0,
      });
      transient.setJobCompletion({ afterMs: 0, status: "failed" });
      transient.notifier.failNext(2);
      for (let poll = 0; poll < 3; poll += 1) {
        await transient.lifecycle.reconcileGate({
          sessionId: session.sessionId,
          ledgerId: run.ledger.ledgerId,
        });
      }
      assert.equal(transient.gateTerminals.length, 1);
      assert.equal(transient.notifier.attempts.length, 3);
      assert.equal(transient.notifier.delivered.length, 1);
      const state = transient.breaker.readState(session.sessionId);
      assert.equal(state.status, "CLOSED");
      assert.equal(state.consecutiveSameErrorCount, 1);
    } finally {
      transient.close();
    }

    const silent = createHarness({ withNotifier: false });
    try {
      const session = initSession(silent, "gate-no-notifier");
      silent.setJobCompletion({ afterMs: null, status: "failed" });
      const run = await silent.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 0,
      });
      silent.setJobCompletion({ afterMs: 0, status: "failed" });
      for (let poll = 0; poll < 3; poll += 1) {
        await silent.lifecycle.reconcileGate({
          sessionId: session.sessionId,
          ledgerId: run.ledger.ledgerId,
        });
      }
      assert.equal(silent.gateTerminals.length, 1);
      assert.equal(silent.breaker.readState(session.sessionId).consecutiveSameErrorCount, 1);
      assert.equal(silent.notifier.attempts.length, 0);
      assert.equal(
        silent.stores.workspace.getGateLedger(run.ledger.ledgerId)?.notifiedAt ?? null,
        null,
      );
    } finally {
      silent.close();
    }
  });

  it("runs review settle side effects exactly once across repeats and transient retries (P1-1)", async () => {
    const h = createHarness();
    try {
      const session = initSession(h, "review-once");
      const round = await startRound(h, session.sessionId, ["s1", "s2"]);
      settleRoundManually(h, round.round.roundId, "passed", {
        s1: "submitted",
        s2: "submitted",
      });
      h.notifier.failNext(1);
      await Promise.all([
        h.lifecycle.onReviewRoundSettled(round.round.roundId),
        h.lifecycle.onReviewRoundSettled(round.round.roundId),
      ]);
      await h.lifecycle.onReviewRoundSettled(round.round.roundId);

      assert.equal(h.seatTerminals.length, 2);
      assert.deepEqual(h.verifier.archived, ["actor_1", "actor_2"]);
      assert.equal(h.cleanedSnapshots.length, 1);
      assert.equal(h.reviewTerminals.length, 1);
      assert.equal(h.notifier.delivered.length, 1);
      assert.equal(h.notifier.attempts.length, 2);
      const stored = h.stores.review.getRound(round.round.roundId);
      assert.notEqual(stored?.notifiedAt ?? null, null);
      assert.notEqual(stored?.terminalHandledAt ?? null, null);
    } finally {
      h.close();
    }
  });

  it("keeps a running round's watchdog armed when settle is called speculatively (P1-2)", async () => {
    const h = createHarness();
    try {
      const session = initSession(h, "watchdog-preserved");
      const round = await startRound(h, session.sessionId, ["s1"], {
        softTimeoutMin: 1,
        hardTimeoutMin: 2,
      });
      assert.equal(h.lifecycle.scheduleRoundWatchdog(round.round), true);
      assert.equal(h.timers.pendingCount(), 2);
      const result = await h.lifecycle.onReviewRoundSettled(round.round.roundId);
      assert.equal(result.notified, false);
      assert.equal(h.timers.pendingCount(), 2);
      assert.equal(h.stores.review.getRound(round.round.roundId)?.status, "running");
      h.lifecycle.dispose();
      assert.equal(h.timers.pendingCount(), 0);
    } finally {
      h.close();
    }
  });

  it("survives a throwing lifecycle policy resolver without burning claims (P1-3)", async () => {
    const h = createHarness();
    try {
      const session = initSession(h, "policy-throws");
      h.setJobCompletion({ afterMs: null, status: "passed" });
      const run = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 0,
      });
      h.setJobCompletion({ afterMs: 0, status: "passed" });
      h.lifecycleState.throwPolicy = true;

      const gate = await h.lifecycle.reconcileGate({
        sessionId: session.sessionId,
        ledgerId: run.ledger.ledgerId,
      });
      assert.equal(gate.notified, true);
      assert.equal(h.notifier.delivered.length, 1);
      assert.notEqual(
        h.stores.workspace.getGateLedger(run.ledger.ledgerId)?.notifiedAt ?? null,
        null,
      );

      const round = await startRound(h, session.sessionId, ["s1"]);
      settleRoundManually(h, round.round.roundId, "passed", { s1: "submitted" });
      const settled = await h.lifecycle.onReviewRoundSettled(round.round.roundId);
      assert.equal(settled.warnings.length, 0);
      assert.ok(h.verifier.archived.includes("actor_1"));
      assert.equal(settled.notified, true);
      assert.equal(h.notifier.delivered.filter((e) => e.kind === "review_settled").length, 1);
    } finally {
      h.close();
    }
  });

  it("keeps cancelled gates neutral and rejects non-finite waitSec (P2-4/P3-7)", async () => {
    const h = createHarness();
    try {
      const session = initSession(h, "cancelled-neutral");
      h.setJobCompletion({ afterMs: null, status: "passed" });
      const run = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 0,
      });
      const cancelled = await h.gates.cancel({
        sessionId: session.sessionId,
        ledgerId: run.ledger.ledgerId,
      });
      assert.equal(cancelled.status, "cancelled");
      for (let poll = 0; poll < 3; poll += 1) {
        const res = await h.lifecycle.reconcileGate({
          sessionId: session.sessionId,
          ledgerId: run.ledger.ledgerId,
        });
        assert.equal(res.notified, false);
      }
      assert.equal(h.gateTerminals.length, 0);
      assert.equal(h.notifier.attempts.length, 0);
      assert.equal(h.breaker.readState(session.sessionId).status, "CLOSED");
      assert.equal(h.stores.workspace.getGateLedger(run.ledger.ledgerId)?.notifiedAt ?? null, null);
      assert.throws(
        () => resolveGateWaitSec("fast", Number.NaN),
        (error: unknown) => error instanceof BelayServiceError && error.code === "INVALID_INPUT",
      );
      assert.throws(
        () => resolveGateWaitSec("fast", Number.POSITIVE_INFINITY),
        (error: unknown) => error instanceof BelayServiceError && error.code === "INVALID_INPUT",
      );
      assert.throws(
        () => resolveGateWaitSec("fast", Number.NEGATIVE_INFINITY),
        (error: unknown) => error instanceof BelayServiceError && error.code === "INVALID_INPUT",
      );
    } finally {
      h.close();
    }
  });

  it("honors elapsed hard timeouts in reconcileRunning with accurate telemetry (P2-4)", async () => {
    const h = createHarness({ tokensSurviveRestart: true });
    try {
      const session = initSession(h, "hard-timeout-reconcile");
      const round = await startRound(h, session.sessionId, ["s1"], {
        softTimeoutMin: 1,
        hardTimeoutMin: 2,
      });
      h.clock.advance(3 * 60_000);
      const result = await h.lifecycle.reconcileRunning();
      assert.equal(result.roundsSettled, 1);
      assert.equal(result.notified, 1);
      assert.equal(h.stores.review.getRound(round.round.roundId)?.status, "failed");
      assert.equal(h.notifier.delivered.length, 1);
      assert.match(h.notifier.delivered[0]?.formattedText ?? "", /hard-timed out|status=failed/u);
      assert.ok(
        h.stores.ledger
          .listEvents(session.sessionId, 50)
          .some((event) => event.eventType === "review_round_timed_out"),
      );
      assert.equal(h.timers.pendingCount(), 0);
    } finally {
      h.close();
    }
  });

  it("conservatively fails seats when the verifier liveness probe throws (P3-6)", async () => {
    const h = createHarness({ tokensSurviveRestart: true });
    try {
      const session = initSession(h, "verifier-throws");
      const round = await startRound(h, session.sessionId, ["s1"], {
        softTimeoutMin: 1,
        hardTimeoutMin: 30,
      });
      h.verifier.getThrows.add("actor_1");
      const result = await h.lifecycle.reconcileRunning();
      assert.equal(result.roundsSettled, 1);
      assert.equal(result.notified, 1);
      assert.equal(h.stores.review.getSeat(round.round.roundId, "s1")?.status, "failed");
      assert.equal(h.stores.review.getRound(round.round.roundId)?.status, "failed");
    } finally {
      h.close();
    }
  });

  it("reports roundsRearmed 0 and skips watchdog arming without a TimerPort (P2-2)", async () => {
    const h = createHarness({ tokensSurviveRestart: true, withTimers: false });
    try {
      const session = initSession(h, "no-timers");
      const round = await startRound(h, session.sessionId, ["s1"], {
        softTimeoutMin: 1,
        hardTimeoutMin: 30,
      });
      assert.equal(h.lifecycle.scheduleRoundWatchdog(round.round), false);
      const result = await h.lifecycle.reconcileRunning();
      assert.equal(result.roundsRearmed, 0);
      assert.equal(result.roundsSettled, 0);
      assert.equal(h.stores.review.getRound(round.round.roundId)?.status, "running");
      assert.equal(h.timers.pendingCount(), 0);
    } finally {
      h.close();
    }
  });

  it("falls back to open_blocking_findings on an offline audit (P3-4)", async () => {
    const h = createHarness();
    try {
      const session = initSession(h, "offline-audit");
      const round = await startRound(h, session.sessionId, ["s1"]);
      h.stores.review.upsertFindings(
        [
          makeFindingRecord({
            key: "offline-p1",
            sessionId: session.sessionId,
            roundId: round.round.roundId,
            severity: "P1",
            status: "open",
          }),
        ],
        h.clock.nowMs(),
      );
      h.setJobCompletion({ afterMs: null, status: "failed" });
      const run = await h.gates.run({
        sessionId: session.sessionId,
        repoPath: "/repo",
        tier: "fast",
        waitSec: 0,
      });
      h.setJobCompletion({ afterMs: 0, status: "failed" });
      h.setHostOffline(true);
      const result = await h.lifecycle.reconcileGate({
        sessionId: session.sessionId,
        ledgerId: run.ledger.ledgerId,
      });
      assert.equal(result.notified, true);
      assert.equal(h.notifier.delivered[0]?.auditStatus, "open_blocking_findings");
    } finally {
      h.close();
    }
  });

  it("hard-caps the concise resume capsule with extreme spill paths (P2-5)", async () => {
    const findings = Array.from({ length: 6 }, (_, index) =>
      makeFindingRecord({
        key: `spill-p1-${index}`,
        sessionId: "ses_l3spill001",
        roundId: "rvr_l3spill001",
        severity: index < 2 ? "P0" : "P1",
        status: "open",
      }),
    );
    const decisions = Array.from({ length: 24 }, (_, index) => ({
      decisionId: `dec_spill${String(index).padStart(5, "0")}`,
      sessionId: "ses_l3spill001",
      seq: index + 1,
      kind: "decision" as const,
      outcome: "accepted" as const,
      reversibility: "one_way" as const,
      actorKind: "agent" as const,
      title: `decision ${index}`,
      rationale: "spill rationale",
      evidenceRef: null,
      supersedesId: null,
      headSha: null,
      createdAt: 1,
    }));
    const data = buildResumeCapsuleData({
      session: {
        sessionId: "ses_l3spill001",
        title: "测".repeat(80),
        status: "active",
        targetBranch: "测".repeat(60),
        repoPath: `/repo/${"测".repeat(60)}`,
        baseSha: A_SHA,
        waveBaseSha: B_SHA,
        checkpointSha: null,
        headSha: A_SHA,
      },
      auditStatus: "open_blocking_findings",
      scenarioCounts: { total: 0, pass: 0, stale: 0, fail: 0, blocked: 0 },
      staleScenarioIds: [],
      staleGateTiers: [],
      protectedViolations: [],
      effectiveMinBlockingSeverity: "P1",
      breaker: null,
      totalIterations: 0,
      signoffStatus: "none",
      findings,
      scenarios: [],
      openDebts: [],
      activeRounds: [],
      activeWorktrees: [],
      decisions,
    });
    const longPath = `/tmp/${"p".repeat(1200)}/resume.txt`;
    const concise = await formatResumeCapsule({
      data,
      format: "concise",
      spillPort: {
        writeSpill: async (_name, content) => ({
          path: longPath,
          bytes: content.length,
          preview: "",
        }),
      },
      spillName: "l3-extreme-spill",
    });
    assert.ok(utf8ByteLength(concise) <= 1_500, `bytes=${utf8ByteLength(concise)}`);
    assert.equal(Buffer.byteLength(concise, "utf8"), utf8ByteLength(concise));
    assert.match(concise, /spill: /u);

    const detailed = await formatResumeCapsule({
      data,
      format: "detailed",
      spillPort: {
        writeSpill: async (_name, content) => ({
          path: `/tmp/${"d".repeat(3500)}/resume.txt`,
          bytes: content.length,
          preview: "",
        }),
      },
      spillName: "l3-extreme-detailed",
    });
    assert.ok(utf8ByteLength(detailed) <= 4_000, `bytes=${utf8ByteLength(detailed)}`);
  });

  it("releases review workspaces once after archive and snapshot cleanup across settle, timeout, and restart", async () => {
    // 1. Normal settle: strict order archive -> cleanup -> release -> onReviewTerminal, idempotent on replay.
    const normal = createHarness();
    try {
      const session = initSession(normal, "release-normal");
      const round = await startRound(normal, session.sessionId, ["s1", "s2"]);
      settleRoundManually(normal, round.round.roundId, "passed", {
        s1: "submitted",
        s2: "submitted",
      });
      const first = await normal.lifecycle.onReviewRoundSettled(round.round.roundId);
      const second = await normal.lifecycle.onReviewRoundSettled(round.round.roundId);
      assert.equal(first.warnings.length, 0);
      assert.equal(second.warnings.length, 0);
      assert.equal(normal.verifier.releasedWorkspaces.length, 1);
      assert.deepEqual(normal.verifier.releasedWorkspaces[0], {
        sessionId: session.sessionId,
        roundId: round.round.roundId,
        repoPath: "/repo",
        snapshotPath: `/snapshots/${round.round.roundId}`,
        actorIds: ["actor_1", "actor_2"],
      });
      assert.deepEqual(normal.events, [
        "archive:actor_1",
        "archive:actor_2",
        `cleanup:/snapshots/${round.round.roundId}`,
        `release:${round.round.roundId}`,
        `terminal:${round.round.roundId}`,
      ]);
    } finally {
      normal.close();
    }

    // 2. Hard timeout triggers releaseReviewWorkspace exactly once in order.
    const timedOut = createHarness();
    try {
      const session = initSession(timedOut, "release-timeout");
      const round = await startRound(timedOut, session.sessionId, ["s1"], {
        softTimeoutMin: 1,
        hardTimeoutMin: 2,
      });
      timedOut.lifecycle.scheduleRoundWatchdog(round.round);
      timedOut.timers.advance(120_000);
      await flushAsync();
      assert.equal(timedOut.verifier.releasedWorkspaces.length, 1);
      assert.equal(timedOut.verifier.releasedWorkspaces[0]?.roundId, round.round.roundId);
      assert.deepEqual(timedOut.events, [
        "stop:actor_1",
        "archive:actor_1",
        `cleanup:/snapshots/${round.round.roundId}`,
        `release:${round.round.roundId}`,
        `terminal:${round.round.roundId}`,
      ]);
    } finally {
      timedOut.close();
    }

    // 3. Restart reconcile (tokensSurviveRestart: false) releases workspace once after archive and cleanup.
    const restartedHarness = createHarness({ tokensSurviveRestart: false });
    try {
      const session = initSession(restartedHarness, "release-restart");
      const round = await startRound(restartedHarness, session.sessionId, ["s1"]);
      const restarted = restartedHarness.restartLifecycle();
      try {
        await restarted.reconcileRunning();
        await restarted.reconcileRunning();
        assert.equal(restartedHarness.verifier.releasedWorkspaces.length, 1);
        assert.equal(restartedHarness.verifier.releasedWorkspaces[0]?.roundId, round.round.roundId);
        assert.deepEqual(restartedHarness.events, [
          "stop:actor_1",
          "archive:actor_1",
          `cleanup:/snapshots/${round.round.roundId}`,
          `release:${round.round.roundId}`,
        ]);
      } finally {
        restarted.dispose();
      }
    } finally {
      restartedHarness.close();
    }
  });

  it("skips releaseReviewWorkspace for inplace rounds and warns without blocking settlement on release error", async () => {
    const inplace = createHarness();
    try {
      const session = initSession(inplace, "release-inplace");
      const round = await startRound(inplace, session.sessionId, ["s1"], {
        isolationMode: "inplace",
      });
      assert.equal(round.round.snapshotPath, null);
      settleRoundManually(inplace, round.round.roundId, "passed", { s1: "submitted" });
      const res = await inplace.lifecycle.onReviewRoundSettled(round.round.roundId);
      assert.equal(res.warnings.length, 0);
      assert.equal(inplace.verifier.releasedWorkspaces.length, 0);
      assert.equal(inplace.cleanedSnapshots.length, 0);
      assert.ok(inplace.reviewTerminals.includes(round.round.roundId));
    } finally {
      inplace.close();
    }

    const failing = createHarness();
    try {
      const session = initSession(failing, "release-throws");
      const round = await startRound(failing, session.sessionId, ["s1"]);
      settleRoundManually(failing, round.round.roundId, "passed", { s1: "submitted" });
      failing.verifier.setReleaseThrows(true);
      const res = await failing.lifecycle.onReviewRoundSettled(round.round.roundId);
      assert.equal(res.warnings.length, 1);
      assert.equal(
        res.warnings[0],
        `Failed to release review workspace "/snapshots/${round.round.roundId}": release workspace down`,
      );
      assert.ok(failing.reviewTerminals.includes(round.round.roundId));
      assert.equal(res.notified, true);
      assert.equal(failing.notifier.delivered.length, 1);
    } finally {
      failing.close();
    }
  });

  it("archives spawned seats and releases snapshot workspace when rollbackReviewStart handles partial spawn failure", async () => {
    const h = createHarness();
    try {
      const session = initSession(h, "rollback-partial");
      h.verifier.setFailSpawnAt(2);
      await assert.rejects(
        () => startRound(h, session.sessionId, ["s1", "s2"]),
        (error: unknown) =>
          error instanceof BelayServiceError && error.code === "SEAT_SPAWN_FAILED",
      );
      const [round] = h.stores.review.listRounds(session.sessionId);
      assert.ok(round !== undefined);
      assert.equal(round.status, "cancelled");
      assert.deepEqual(h.verifier.stopped, ["actor_1"]);
      assert.deepEqual(h.cleanedSnapshots, [`/snapshots/${round.roundId}`]);
      assert.deepEqual(h.verifier.archived, ["actor_1"]);
      assert.equal(h.verifier.releasedWorkspaces.length, 1);
      assert.deepEqual(h.verifier.releasedWorkspaces[0]?.actorIds, ["actor_1"]);
      assert.deepEqual(h.events, [
        "stop:actor_1",
        `cleanup:/snapshots/${round.roundId}`,
        "archive:actor_1",
        `release:${round.roundId}`,
      ]);
    } finally {
      h.close();
    }

    const tolerant = createHarness();
    try {
      const session = initSession(tolerant, "rollback-errors-swallowed");
      tolerant.verifier.setFailSpawnAt(2);
      tolerant.verifier.setArchiveThrows(true);
      tolerant.verifier.setReleaseThrows(true);
      await assert.rejects(
        () => startRound(tolerant, session.sessionId, ["s1", "s2"]),
        (error: unknown) =>
          error instanceof BelayServiceError && error.code === "SEAT_SPAWN_FAILED",
      );
    } finally {
      tolerant.close();
    }
  });

  it("stops arming watchdogs or reconciling after dispose and skips wakeup on cancelled hard timeout", async () => {
    const h = createHarness({ tokensSurviveRestart: true });
    try {
      const session = initSession(h, "dispose-guards");
      const r1 = await startRound(h, session.sessionId, ["s1"], {
        softTimeoutMin: 1,
        hardTimeoutMin: 30,
      });
      const r2 = await startRound(h, session.sessionId, ["s2"], {
        softTimeoutMin: 1,
        hardTimeoutMin: 30,
      });
      h.lifecycle.dispose();
      assert.equal(h.lifecycle.scheduleRoundWatchdog(r1.round), false);
      assert.equal(h.timers.pendingCount(), 0);
      const reconciled = await h.lifecycle.reconcileRunning();
      assert.equal(reconciled.gates, 0);
      assert.equal(reconciled.roundsSettled, 0);
      assert.equal(reconciled.roundsRearmed, 0);
      assert.equal(h.timers.pendingCount(), 0);

      // Cancelled round colliding with handleHardTimeout returns neutral without extra wakeup.
      const race = createHarness();
      try {
        const raceSession = initSession(race, "hard-timeout-cancelled");
        const raceRound = await startRound(race, raceSession.sessionId, ["s1"], {
          softTimeoutMin: 1,
          hardTimeoutMin: 2,
        });
        const originalFail = race.stores.review.failRoundAndClearNonces;
        race.stores.review.failRoundAndClearNonces = (roundId, summary, nowMs) => {
          race.stores.review.cancelRoundAndSeats(roundId, "cancelled_mid_flight", nowMs);
          return originalFail(roundId, summary, nowMs);
        };
        const outcome = await race.lifecycle.handleHardTimeout(raceRound.round.roundId);
        assert.deepEqual(outcome, { settled: false, notified: false });
        assert.equal(race.verifier.stopped.length, 0);
        assert.equal(race.notifier.delivered.length, 0);
        assert.equal(race.stores.review.getRound(raceRound.round.roundId)?.status, "cancelled");
      } finally {
        race.close();
      }
      assert.equal(h.stores.review.getRound(r2.round.roundId)?.status, "running");
    } finally {
      h.close();
    }
  });
});
