import path from "node:path";
import {
  createLocalHostPort,
  createLocalHostRouter,
  isBelayConfigDirty,
  loadBelayConfig,
} from "../adapters/local/host.ts";
import { acquireRepoLease, DEFAULT_LEASE_TTL_MS } from "../adapters/local/lease.ts";
import {
  createIterationLeaseToken,
  type IterationLeaseToken,
  LEASE_TOKEN_FILE_ENV,
} from "../adapters/local/lease-delegation.ts";
import { createLocalClock, createLocalHash } from "../adapters/local/runtime.ts";
import {
  type SpawnedTemplateProcess,
  spawnDetachedTemplateProcess,
} from "../adapters/local/subprocess-verifier.ts";
import { resolveRepoContext } from "../cli/shared.ts";
import {
  createBelayStores,
  createDecisionService,
  createWorkspaceService,
  type StoredWorktreeRecord,
} from "../core/index.ts";
import { readHeadSha } from "../host/index.ts";
import type { CircuitBreakerState } from "../kernel/index.ts";
import { computeNormalizedWorktreeDiffHash, formatLoopError, loadBreakerState } from "./control.ts";
import {
  advanceLoopBreaker,
  buildWorkerPrompt,
  commitAndVerifyWorktree,
  findNextUnmergedScenario,
  isLeaseHeartbeatLost,
  recordRevertedIterationDecision,
  resolveLoopResumeCapsule,
  resolveLoopWorkerTemplate,
  revalidateScenariosOnFinalTree,
  runLoopCleanup,
} from "./iteration.ts";

type LoopRunStatus =
  | "ALL_SCENARIOS_PASSED"
  | "CIRCUIT_BREAKER_TRIPPED"
  | "MAX_ITERATIONS_REACHED"
  | "NO_SCENARIOS"
  | "INTERRUPTED";

export interface RunBelayLoopOptions {
  readonly repoPath?: string;
  readonly workerTemplate: string;
  readonly maxIterations?: number;
  readonly leaseTtlMs?: number;
}

interface LoopIterationSummary {
  readonly iteration: number;
  readonly scenarioId: string;
  readonly workerExitCode: number | null;
  readonly acceptVerdict: string | null;
  readonly merged: boolean;
  readonly error: string | null;
  readonly progressDigest: string | null;
  readonly breakerStatus: CircuitBreakerState["status"];
}

export interface RunBelayLoopResult {
  readonly status: LoopRunStatus;
  readonly sessionId: string;
  readonly iterationsRun: number;
  readonly iterations: readonly LoopIterationSummary[];
  readonly breaker: CircuitBreakerState;
  readonly signal: NodeJS.Signals | null;
  readonly message: string;
}

function makeLoopResult(
  status: LoopRunStatus,
  sessionId: string,
  iterations: readonly LoopIterationSummary[],
  breaker: CircuitBreakerState,
  signal: NodeJS.Signals | null,
  message: string,
): RunBelayLoopResult {
  return {
    status,
    sessionId,
    iterationsRun: iterations.length,
    iterations,
    breaker,
    signal,
    message,
  };
}

/**
 * Minimal Mode B fresh-context loop:
 *   acquire lease -> pick next non-PASS (or unmerged) scenario -> fresh isolated worktree ->
 *   provision scoped delegation token -> run worker template -> commit locally FIRST ->
 *   verify receipt on clean commit (`candidateSha === commitSha`) -> merge to targetBranch
 *   -> promote PASS strictly after merge -> cleanup worktree -> advance CircuitBreaker.
 */
export async function runBelayLoop(options: RunBelayLoopOptions): Promise<RunBelayLoopResult> {
  const maxIterations = options.maxIterations ?? 10;
  if (!Number.isInteger(maxIterations) || maxIterations < 1 || maxIterations > 1000) {
    throw new Error("INVALID_INPUT: maxIterations must be an integer between 1 and 1000");
  }
  const ctx = await resolveRepoContext(options.repoPath);
  if (!ctx.isGitRepo) {
    throw new Error("NOT_GIT_REPOSITORY: belay loop requires a git repository");
  }

  const { openLocalSqlite } = await import("../adapters/local/sqlite.ts");
  const handle = openLocalSqlite(ctx.dbPath);
  const clock = createLocalClock();
  const hash = createLocalHash();
  const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
  const hostRouter = createLocalHostRouter(host);
  const stores = createBelayStores(handle.db);
  stores.init();
  const serviceCtx = { stores, hostRouter, clock, hash };
  const workspace = createWorkspaceService(serviceCtx);
  const decisionService = createDecisionService(serviceCtx);

  const abortController = new AbortController();
  let capturedSessionId: string | null = null;
  let lease: Awaited<ReturnType<typeof acquireRepoLease>> | null = null;
  let heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  let heartbeatInFlight: Promise<unknown> | null = null;
  let leaseLostError: Error | null = null;
  let shuttingDown = false;
  let receivedSignal: NodeJS.Signals | null = null;
  let activeProc: SpawnedTemplateProcess | null = null;
  let activeStopPromise: Promise<void> | null = null;
  let activeWorktree: StoredWorktreeRecord | null = null;
  let activeLeaseToken: IterationLeaseToken | null = null;

  const stopActiveProc = (): void => {
    if (activeProc !== null && activeStopPromise === null) {
      activeStopPromise = activeProc.stop();
    }
  };
  const onSignal = (sig: NodeJS.Signals): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    receivedSignal = sig;
    abortController.abort(sig);
    stopActiveProc();
  };
  const onSigint = () => onSignal("SIGINT");
  const onSigterm = () => onSignal("SIGTERM");

  try {
    const session = stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
    if (!session) throw new Error("NO_SESSION: run `belay init` first.");
    capturedSessionId = session.sessionId;
    const activeBranch = await host.readCurrentBranch({ repoPath: ctx.repoPath });
    if (activeBranch !== session.targetBranch) {
      throw new Error(
        `BRANCH_MISMATCH: active branch is "${activeBranch ?? "(detached)"}", expected "${session.targetBranch}".`,
      );
    }
    const config = loadBelayConfig(ctx.repoPath);
    const workerTemplate = resolveLoopWorkerTemplate(config, options.workerTemplate);

    const leaseTtlMs = options.leaseTtlMs ?? DEFAULT_LEASE_TTL_MS;
    lease = await acquireRepoLease({
      canonicalRepoRoot: ctx.canonicalRepoRoot,
      dbPath: ctx.dbPath,
      sessionId: session.sessionId,
      ownerPid: process.pid,
      ttlMs: leaseTtlMs,
    });
    const activeLease = lease;
    heartbeatTimer = setInterval(
      () => {
        if (heartbeatInFlight !== null || leaseLostError !== null) return;
        heartbeatInFlight = activeLease
          .heartbeat(leaseTtlMs)
          .catch((err: unknown) => {
            if (leaseLostError === null) leaseLostError = isLeaseHeartbeatLost(err);
            abortController.abort(leaseLostError);
            stopActiveProc();
          })
          .finally(() => {
            heartbeatInFlight = null;
          });
      },
      Math.max(1_000, Math.floor(leaseTtlMs / 3)),
    );
    heartbeatTimer.unref();

    process.on("SIGINT", onSigint);
    process.on("SIGTERM", onSigterm);

    const clearDelegationAndToken = async (): Promise<void> => {
      const tok = activeLeaseToken;
      activeLeaseToken = null;
      if (tok !== null) tok.cleanup();
      await activeLease.setDelegation(null).catch(() => undefined);
    };
    const cleanupActiveWorktree = async (): Promise<void> => {
      const sp = activeStopPromise;
      const wt = activeWorktree;
      activeStopPromise = null;
      activeWorktree = null;
      if (sp !== null) activeProc = null;
      await runLoopCleanup({
        stopPromise: sp,
        worktree: wt,
        sessionId: session.sessionId,
        workspace,
      });
    };

    const iterations: LoopIterationSummary[] = [];
    let breaker = loadBreakerState(
      stores.loop.getLoopState(session.sessionId)?.stateJson ?? null,
      clock.nowMs(),
    );
    const verifyFinalTree = async (total: number): Promise<RunBelayLoopResult | null> => {
      const reval = await revalidateScenariosOnFinalTree({
        stores,
        host,
        clock,
        repoPath: ctx.repoPath,
        session,
        canonicalRepoRoot: ctx.canonicalRepoRoot,
        dbPath: ctx.dbPath,
      });
      if (!reval.allPassed) return null;
      return makeLoopResult(
        "ALL_SCENARIOS_PASSED",
        session.sessionId,
        iterations,
        breaker,
        null,
        `All ${total} scenario(s) passed.`,
      );
    };

    for (let iter = 1; iter <= maxIterations; iter += 1) {
      if (shuttingDown) break;
      if (leaseLostError !== null) throw leaseLostError;

      const targetHeadSha = await readHeadSha(ctx.repoPath);
      if (targetHeadSha === null) {
        throw new Error("UNBORN_HEAD: belay loop requires an initial commit on targetBranch");
      }
      if (await isBelayConfigDirty(ctx.repoPath, session.baseSha ?? targetHeadSha)) {
        throw new Error(
          "PROTECTED_CONFIG_DIRTY: .belay/config.json is untracked, ignored, symlinked, or modified since baseSha",
        );
      }
      breaker = loadBreakerState(
        stores.loop.getLoopState(session.sessionId)?.stateJson ?? null,
        clock.nowMs(),
      );
      if (breaker.status === "TRIPPED") {
        return makeLoopResult(
          "CIRCUIT_BREAKER_TRIPPED",
          session.sessionId,
          iterations,
          breaker,
          null,
          `Circuit breaker is TRIPPED (${breaker.tripReason ?? "unknown"}): ${breaker.tripDetail ?? ""}`,
        );
      }
      const pick = await findNextUnmergedScenario(
        stores,
        session.sessionId,
        ctx.repoPath,
        session.targetBranch,
        clock.nowMs(),
      );
      if (pick.total === 0) {
        return makeLoopResult(
          "NO_SCENARIOS",
          session.sessionId,
          iterations,
          breaker,
          null,
          "No acceptance scenarios registered; run `belay scenario add` first.",
        );
      }
      const nextScenario = pick.next;
      if (nextScenario === null) {
        const finalized = await verifyFinalTree(pick.total);
        if (finalized !== null) return finalized;
        continue;
      }
      const wtLabel = `loop-${nextScenario.scenarioId.replace(/[^a-zA-Z0-9_-]/gu, "-")}-${iter}-${hash.randomId("w").slice(-6)}`;
      const wt = await workspace.worktreeCreate({
        sessionId: session.sessionId,
        repoPath: ctx.repoPath,
        label: wtLabel,
        baseRef: targetHeadSha,
      });
      activeWorktree = wt;

      let workerExitCode: number | null = null;
      let acceptVerdict: string | null = null;
      let merged = false;
      let iterError: string | null = null;
      let diffHash = hash.sha256Hex("empty");

      try {
        if (shuttingDown || leaseLostError !== null) break;
        const leaseToken = createIterationLeaseToken(wt.worktreePath);
        activeLeaseToken = leaseToken;
        await activeLease.setDelegation({
          delegationTokenHash: leaseToken.delegationTokenHash,
          delegatedWorktreePath: leaseToken.delegatedWorktreePath,
        });
        const resumeCapsule = await resolveLoopResumeCapsule(decisionService, {
          sessionId: session.sessionId,
          minBlockingSeverity: config.minBlockingSeverity,
        });
        const proc = spawnDetachedTemplateProcess({
          template: workerTemplate,
          sandboxPath: wt.worktreePath,
          prompt: buildWorkerPrompt({
            sessionId: session.sessionId,
            worktreePath: wt.worktreePath,
            scenario: nextScenario,
            iteration: iter,
            resumeCapsule,
          }),
          includeSeatTokenEnv: false,
          extraEnv: { [LEASE_TOKEN_FILE_ENV]: leaseToken.tokenFile },
        });
        activeProc = proc;
        const procRes = await proc.wait();
        if (activeStopPromise !== null) {
          await activeStopPromise;
          activeStopPromise = null;
        }
        activeProc = null;
        await clearDelegationAndToken();
        workerExitCode = procRes.exitCode;
        if (shuttingDown) break;
        if (leaseLostError !== null) throw leaseLostError;

        diffHash = await computeNormalizedWorktreeDiffHash(
          wt.worktreePath,
          wt.baseSha,
          hash.sha256Hex,
        );
        if (procRes.timedOut) {
          iterError = `WORKER_TIMEOUT: template "${options.workerTemplate}" exceeded ${workerTemplate.timeoutSec}s`;
          stores.ledger.updateScenarioVerdict({
            sessionId: session.sessionId,
            scenarioId: nextScenario.scenarioId,
            verdict: "BLOCKED",
            nowMs: clock.nowMs(),
          });
        } else if (procRes.exitCode !== 0) {
          const tail = procRes.output.trim().slice(-240);
          iterError = `WORKER_EXIT_NONZERO: exit=${procRes.exitCode ?? "signal"}${tail ? ` ${tail}` : ""}`;
          stores.ledger.updateScenarioVerdict({
            sessionId: session.sessionId,
            scenarioId: nextScenario.scenarioId,
            verdict: "FAIL",
            nowMs: clock.nowMs(),
          });
        } else {
          const outcome = await commitAndVerifyWorktree({
            stores,
            host,
            workspace,
            clock,
            config,
            session,
            wt,
            scenario: nextScenario,
            iteration: iter,
            targetHeadSha,
            canonicalRepoRoot: ctx.canonicalRepoRoot,
            dbPath: ctx.dbPath,
            cancelSignal: abortController.signal,
            isLeaseLost: () => leaseLostError !== null,
          });
          acceptVerdict = outcome.acceptVerdict;
          merged = outcome.merged;
          iterError = outcome.error;
        }
      } catch (err) {
        if (shuttingDown) break;
        if (leaseLostError !== null) throw leaseLostError;
        iterError = formatLoopError(err);
      } finally {
        await clearDelegationAndToken();
        await cleanupActiveWorktree();
      }
      if (shuttingDown) break;
      if (leaseLostError !== null) throw leaseLostError;

      await recordRevertedIterationDecision(decisionService, {
        sessionId: session.sessionId,
        scenarioId: nextScenario.scenarioId,
        iteration: iter,
        merged,
        error: iterError,
        headSha: targetHeadSha,
      });
      const adv = advanceLoopBreaker({
        stores,
        session,
        breaker,
        diffHash,
        iterError,
        hash,
        clock,
        minBlockingSeverity: config.minBlockingSeverity,
      });
      breaker = adv.breaker;
      const { progressDigest } = adv;
      iterations.push({
        iteration: iter,
        scenarioId: nextScenario.scenarioId,
        workerExitCode,
        acceptVerdict,
        merged,
        error: iterError,
        progressDigest,
        breakerStatus: breaker.status,
      });
      if (breaker.status === "TRIPPED") {
        return makeLoopResult(
          "CIRCUIT_BREAKER_TRIPPED",
          session.sessionId,
          iterations,
          breaker,
          null,
          `Circuit breaker tripped (${breaker.tripReason ?? "unknown"}): ${breaker.tripDetail ?? ""}`,
        );
      }
    }

    if (shuttingDown) {
      return makeLoopResult(
        "INTERRUPTED",
        session.sessionId,
        iterations,
        breaker,
        receivedSignal,
        `Loop interrupted by ${receivedSignal ?? "signal"}; cleaned up active worktree and released lease.`,
      );
    }
    if (leaseLostError !== null) throw leaseLostError;
    const finalPick = await findNextUnmergedScenario(
      stores,
      session.sessionId,
      ctx.repoPath,
      session.targetBranch,
      clock.nowMs(),
    );
    if (finalPick.total > 0 && finalPick.next === null) {
      const finalized = await verifyFinalTree(finalPick.total);
      if (finalized !== null) return finalized;
    }
    return makeLoopResult(
      "MAX_ITERATIONS_REACHED",
      session.sessionId,
      iterations,
      breaker,
      null,
      `Reached maxIterations=${maxIterations} with remaining non-PASS scenarios.`,
    );
  } finally {
    process.off("SIGINT", onSigint);
    process.off("SIGTERM", onSigterm);
    if (heartbeatTimer !== null) clearInterval(heartbeatTimer);
    if (activeLeaseToken !== null) {
      activeLeaseToken.cleanup();
      activeLeaseToken = null;
    }
    if (activeProc !== null) {
      await activeProc.stop();
      activeProc = null;
    }
    const wt = activeWorktree;
    activeWorktree = null;
    const sp = activeStopPromise;
    activeStopPromise = null;
    await runLoopCleanup({
      stopPromise: sp,
      worktree: wt,
      sessionId: capturedSessionId,
      workspace,
    });
    if (heartbeatInFlight !== null) {
      await heartbeatInFlight;
    }
    if (lease !== null) {
      await lease.release().catch(() => undefined);
    }
    handle.close();
  }
}
