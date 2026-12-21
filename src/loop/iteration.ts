import { runRegisteredProducerAccept } from "../adapters/local/accept.ts";
import type {
  BelayStores,
  DecisionService,
  StoredWorktreeRecord,
  WorkspaceService,
} from "../core/index.ts";
import {
  type AcceptanceScenario,
  type BelayConfig,
  extractCanonicalTreeAnchor,
  type MinBlockingSeverity,
  type SessionRecord,
} from "../domain/index.ts";
import { hashCanonicalJson, readHeadSha, runGit } from "../host/index.ts";
import {
  type CircuitBreakerState,
  computeProgressDigest,
  evaluateCircuitBreaker,
  evaluateCommitReadiness,
  isBlockingFinding,
  normalizeErrorSignature,
} from "../kernel/index.ts";
import type { ClockPort, HashPort, HostPort } from "../ports/index.ts";
import { formatLoopError } from "./control.ts";

export function buildWorkerPrompt(input: {
  readonly sessionId: string;
  readonly worktreePath: string;
  readonly scenario: AcceptanceScenario;
  readonly iteration: number;
  readonly resumeCapsule?: string | null;
}): string {
  return [
    `# Belay Mode B Worker Task (iteration ${input.iteration})`,
    `session_id: ${input.sessionId}`,
    `worktree_path: ${input.worktreePath}`,
    `scenario_id: ${input.scenario.scenarioId}`,
    `title: ${input.scenario.title}`,
    `expected_producer: ${input.scenario.expectedProducer}`,
    `required_checks: ${input.scenario.requiredChecks.join(", ")}`,
    "",
    "Make the minimal code change strictly inside worktree_path so the scenario passes.",
    "Do NOT modify .belay/** or protected files. Leave edits in the worktree (or commit on the slice branch).",
    "",
    "## Resume Capsule (Dead-End Guard)",
    input.resumeCapsule !== undefined &&
    input.resumeCapsule !== null &&
    input.resumeCapsule.trim().length > 0
      ? input.resumeCapsule
      : "none",
  ].join("\n");
}

export async function resolveLoopResumeCapsule(
  decisionService: DecisionService,
  input: { readonly sessionId: string; readonly minBlockingSeverity: MinBlockingSeverity },
): Promise<string | null> {
  try {
    return await decisionService.buildResume({
      sessionId: input.sessionId,
      format: "concise",
      minBlockingSeverity: input.minBlockingSeverity,
    });
  } catch {
    return null;
  }
}

export async function recordRevertedIterationDecision(
  decisionService: DecisionService,
  input: {
    readonly sessionId: string;
    readonly scenarioId: string;
    readonly iteration: number;
    readonly merged: boolean;
    readonly error: string | null;
    readonly headSha: string | null;
  },
): Promise<void> {
  if (input.merged && input.error === null) return;
  try {
    await decisionService.add({
      sessionId: input.sessionId,
      actorKind: "system",
      ...(input.headSha !== null ? { headSha: input.headSha } : {}),
      decision: {
        kind: "experiment",
        outcome: "reverted",
        reversibility: "two_way",
        title: `Loop ${input.iteration} reverted ${input.scenarioId}`.slice(0, 120),
        rationale: `Iteration failed and rolled back: ${input.error ?? "not merged"}`.slice(0, 600),
        evidenceRef: {
          kind: "test",
          ref: `loop-iteration:${input.scenarioId}:${input.iteration}`.slice(0, 256),
        },
      },
    });
  } catch {
    /* decision bookkeeping must never fail the loop */
  }
}

/**
 * Verifies that a `PASS` scenario's last receipt `candidateSha` is actually
 * merged into `targetBranch` so unmerged crashes can never be falsely skipped.
 */
async function isScenarioReceiptMerged(input: {
  readonly stores: BelayStores;
  readonly repoPath: string;
  readonly targetBranch: string;
  readonly scenario: AcceptanceScenario;
}): Promise<boolean> {
  if (input.scenario.verdict !== "PASS") {
    return false;
  }
  if (input.scenario.lastReceiptDigest === null) {
    return false;
  }
  const receipt = input.stores.ledger.getReceiptByDigest(input.scenario.lastReceiptDigest);
  if (receipt === null) {
    return false;
  }
  const res = await runGit({
    cwd: input.repoPath,
    subcommand: "merge-base",
    args: ["--is-ancestor", receipt.candidateSha, input.targetBranch],
    allowNonZeroExit: true,
  });
  return res.exitCode === 0;
}

export async function findNextUnmergedScenario(
  stores: BelayStores,
  sessionId: string,
  repoPath: string,
  targetBranch: string,
  nowMs: number,
): Promise<{ readonly total: number; readonly next: AcceptanceScenario | null }> {
  const scenarios = stores.ledger.listScenarios(sessionId);
  for (const s of scenarios) {
    if (s.verdict !== "PASS") {
      return { total: scenarios.length, next: s };
    }
    const merged = await isScenarioReceiptMerged({ stores, repoPath, targetBranch, scenario: s });
    if (!merged) {
      stores.ledger.updateScenarioVerdict({
        sessionId,
        scenarioId: s.scenarioId,
        verdict: "BLOCKED",
        nowMs,
      });
      return { total: scenarios.length, next: { ...s, verdict: "BLOCKED" } };
    }
  }
  return { total: scenarios.length, next: null };
}

export async function revalidateScenariosOnFinalTree(input: {
  readonly stores: BelayStores;
  readonly host: HostPort;
  readonly clock: ClockPort;
  readonly repoPath: string;
  readonly session: SessionRecord;
  readonly canonicalRepoRoot: string;
  readonly dbPath: string;
}): Promise<{ readonly allPassed: boolean; readonly failedScenarioIds: readonly string[] }> {
  const scenarios = input.stores.ledger.listScenarios(input.session.sessionId);
  if (scenarios.length === 0) {
    return { allPassed: true, failedScenarioIds: [] };
  }
  const finalFp = await input.host.captureFingerprint({ repoPath: input.repoPath });
  const finalTreeContentDigest = hashCanonicalJson(
    extractCanonicalTreeAnchor(finalFp),
  ).toLowerCase();
  const failedScenarioIds: string[] = [];
  for (const scenario of scenarios) {
    if (scenario.verdict !== "PASS") {
      failedScenarioIds.push(scenario.scenarioId);
      continue;
    }
    const receipt =
      scenario.lastReceiptDigest !== null
        ? input.stores.ledger.getReceiptByDigest(scenario.lastReceiptDigest)
        : null;
    if (receipt?.treeContentDigest?.toLowerCase() === finalTreeContentDigest) continue;
    try {
      const res = await runRegisteredProducerAccept({
        ledger: input.stores.ledger,
        sessionId: input.session.sessionId,
        sessionBaseSha: input.session.baseSha,
        repoPath: input.repoPath,
        isGitRepo: true,
        scenarioId: scenario.scenarioId,
        producerId: scenario.expectedProducer,
        canonicalRepoRoot: input.canonicalRepoRoot,
        dbPath: input.dbPath,
        ownerPid: process.pid,
      });
      if (res.assessment.verdict !== "PASS") {
        failedScenarioIds.push(scenario.scenarioId);
      }
    } catch {
      input.stores.ledger.updateScenarioVerdict({
        sessionId: input.session.sessionId,
        scenarioId: scenario.scenarioId,
        verdict: "BLOCKED",
        nowMs: input.clock.nowMs(),
      });
      failedScenarioIds.push(scenario.scenarioId);
    }
  }
  return { allPassed: failedScenarioIds.length === 0, failedScenarioIds };
}

export function advanceLoopBreaker(input: {
  readonly stores: BelayStores;
  readonly session: SessionRecord;
  readonly breaker: CircuitBreakerState;
  readonly diffHash: string;
  readonly iterError: string | null;
  readonly hash: HashPort;
  readonly clock: ClockPort;
  readonly minBlockingSeverity?: MinBlockingSeverity;
}): { readonly breaker: CircuitBreakerState; readonly progressDigest: string } {
  const { stores, session, hash, clock } = input;
  const updated = stores.ledger.listScenarios(session.sessionId);
  const passedScenarioIds = updated.filter((s) => s.verdict === "PASS").map((s) => s.scenarioId);
  const openBlockingKeys = [
    ...stores.review
      .listFindings({ sessionId: session.sessionId })
      .filter((f) => isBlockingFinding(f, input.minBlockingSeverity ?? "P1"))
      .map((f) => `finding:${f.findingKey}`),
    ...stores.ledger
      .listDebts({
        repoPath: session.repoPath,
        targetBranch: session.targetBranch,
        onlyOpen: true,
      })
      .map((d) => `debt:${d.debtId}`),
    ...updated
      .filter((s) => s.verdict !== "PASS")
      .map((s) => `scenario:${s.scenarioId}:${s.verdict}`),
  ];
  const progressDigest = computeProgressDigest(
    { passedScenarioIds, openBlockingKeys, normalizedDiffAndUntrackedHash: input.diffHash },
    hash.sha256Hex,
  );
  const nextBreaker = evaluateCircuitBreaker(input.breaker, {
    progressDigest,
    passedScenarioIds,
    errorSignature: input.iterError !== null ? normalizeErrorSignature(input.iterError) : null,
    nowMs: clock.nowMs(),
  });
  stores.loop.putLoopState({
    sessionId: session.sessionId,
    stateJson: JSON.stringify(nextBreaker),
    updatedAt: nextBreaker.updatedAt,
  });
  return { breaker: nextBreaker, progressDigest };
}

export function resolveLoopWorkerTemplate(
  config: BelayConfig,
  templateName: string,
): NonNullable<BelayConfig["verifierTemplates"]>[string] {
  const templates = config.verifierTemplates;
  const workerTemplate =
    templates !== undefined && Object.hasOwn(templates, templateName)
      ? templates[templateName]
      : undefined;
  if (workerTemplate === undefined) {
    throw new Error(
      `TEMPLATE_NOT_FOUND: worker template "${templateName}" is not configured in .belay/config.json#verifierTemplates`,
    );
  }
  return workerTemplate;
}

export function isLeaseHeartbeatLost(err: unknown): Error {
  return err instanceof Error ? err : new Error(String(err));
}

export async function runLoopCleanup(input: {
  readonly stopPromise: Promise<void> | null;
  readonly worktree: StoredWorktreeRecord | null;
  readonly sessionId: string | null;
  readonly workspace: WorkspaceService;
}): Promise<void> {
  if (input.stopPromise !== null) {
    await input.stopPromise;
  }
  if (input.worktree === null || input.sessionId === null) return;
  await input.workspace
    .worktreeCleanup({
      sessionId: input.sessionId,
      worktreeId: input.worktree.worktreeId,
      deleteBranch: true,
      force: true,
    })
    .catch(() => undefined);
}

/**
 * Commits worker changes locally FIRST inside the isolated slice worktree,
 * runs the registered acceptance producer on the clean committed tree
 * (`candidateSha === commitSha`) with `deferPassPromotion: true`, merges into
 * `targetBranch` only on PASS, and atomically records PASS strictly AFTER merge.
 */
export async function commitAndVerifyWorktree(input: {
  readonly stores: BelayStores;
  readonly host: HostPort;
  readonly workspace: WorkspaceService;
  readonly clock: ClockPort;
  readonly config: BelayConfig;
  readonly session: SessionRecord;
  readonly wt: StoredWorktreeRecord;
  readonly scenario: AcceptanceScenario;
  readonly iteration: number;
  readonly targetHeadSha: string;
  readonly canonicalRepoRoot: string;
  readonly dbPath: string;
  readonly cancelSignal?: AbortSignal;
  readonly isLeaseLost?: () => boolean;
}): Promise<{
  readonly acceptVerdict: string | null;
  readonly merged: boolean;
  readonly error: string | null;
}> {
  const { stores, host, workspace, clock, config, session, wt, scenario, iteration } = input;
  const commitMessage = `feat(belay): loop ${scenario.scenarioId} iter ${iteration}`;
  const antiGoodhart = await host.evaluateAntiGoodhart({
    repoPath: wt.worktreePath,
    baseRef: wt.baseSha,
    config,
  });
  const wtFp = await host.captureFingerprint({ repoPath: wt.worktreePath });
  const readiness = evaluateCommitReadiness({
    message: commitMessage,
    repoPath: session.repoPath,
    targetBranch: wt.branch,
    protectedBranches: config.protectedBranches,
    ...(wtFp.headSha !== null ? { expectedHeadSha: wtFp.headSha } : {}),
    actualHeadSha: wtFp.headSha,
    antiGoodhart,
    minBlockingSeverity: config.minBlockingSeverity,
    reviewFindings: stores.review.listFindings({ sessionId: session.sessionId }),
    debts: stores.ledger.listDebts({
      repoPath: session.repoPath,
      targetBranch: session.targetBranch,
      onlyOpen: true,
    }),
  });
  if (!readiness.ok) {
    stores.ledger.updateScenarioVerdict({
      sessionId: session.sessionId,
      scenarioId: scenario.scenarioId,
      verdict: "BLOCKED",
      nowMs: clock.nowMs(),
    });
    return { acceptVerdict: null, merged: false, error: `${readiness.code}: ${readiness.message}` };
  }
  if (wtFp.dirty) {
    await host.localCommit({
      repoPath: wt.worktreePath,
      message: commitMessage,
      ...(wtFp.headSha !== null ? { expectedHeadSha: wtFp.headSha } : {}),
    });
  }
  const commitSha = await readHeadSha(wt.worktreePath);
  const cleanFp = await host.captureFingerprint({ repoPath: wt.worktreePath });
  if (commitSha === null || cleanFp.dirty || cleanFp.headSha !== commitSha) {
    return {
      acceptVerdict: null,
      merged: false,
      error: "WORKTREE_NOT_CLEAN_AFTER_COMMIT: expected clean committed worktree before accept run",
    };
  }
  const acceptRes = await runRegisteredProducerAccept({
    ledger: stores.ledger,
    sessionId: session.sessionId,
    sessionBaseSha: wt.baseSha,
    repoPath: wt.worktreePath,
    isGitRepo: true,
    scenarioId: scenario.scenarioId,
    producerId: scenario.expectedProducer,
    canonicalRepoRoot: input.canonicalRepoRoot,
    dbPath: input.dbPath,
    ownerPid: process.pid,
    deferPassPromotion: true,
    ...(input.cancelSignal !== undefined ? { cancelSignal: input.cancelSignal } : {}),
  });
  const acceptVerdict = acceptRes.assessment.verdict;
  if (
    acceptVerdict === "PASS" &&
    acceptRes.receipt !== undefined &&
    acceptRes.receiptDigest !== undefined &&
    acceptRes.receipt.candidateSha === commitSha
  ) {
    if (input.isLeaseLost?.()) {
      stores.ledger.updateScenarioVerdict({
        sessionId: session.sessionId,
        scenarioId: scenario.scenarioId,
        verdict: "BLOCKED",
        nowMs: clock.nowMs(),
      });
      return {
        acceptVerdict,
        merged: false,
        error: "SESSION_LEASE_LOST: aborted before worktree merge",
      };
    }
    if (input.cancelSignal?.aborted) {
      return {
        acceptVerdict,
        merged: false,
        error: "PRODUCER_CANCELED: aborted before worktree merge",
      };
    }
    try {
      await workspace.worktreeMerge({
        sessionId: session.sessionId,
        worktreeId: wt.worktreeId,
        message: `chore(belay): merge loop ${scenario.scenarioId} iter ${iteration}`,
        expectedHeadSha: input.targetHeadSha,
      });
    } catch (err) {
      stores.ledger.updateScenarioVerdict({
        sessionId: session.sessionId,
        scenarioId: scenario.scenarioId,
        verdict: "BLOCKED",
        nowMs: clock.nowMs(),
      });
      return { acceptVerdict, merged: false, error: formatLoopError(err) };
    }
    const mergedFp = await host.captureFingerprint({ repoPath: session.repoPath });
    const mergedTreeContentDigest = hashCanonicalJson(
      extractCanonicalTreeAnchor(mergedFp),
    ).toLowerCase();
    const ancestor =
      mergedFp.headSha !== null
        ? await runGit({
            cwd: session.repoPath,
            subcommand: "merge-base",
            args: ["--is-ancestor", commitSha, mergedFp.headSha],
            allowNonZeroExit: true,
          })
        : null;
    if (
      mergedTreeContentDigest !== acceptRes.treeContentDigest.toLowerCase() ||
      ancestor === null ||
      ancestor.exitCode !== 0
    ) {
      stores.ledger.updateScenarioVerdict({
        sessionId: session.sessionId,
        scenarioId: scenario.scenarioId,
        verdict: "BLOCKED",
        nowMs: clock.nowMs(),
      });
      return {
        acceptVerdict,
        merged: false,
        error:
          "POST_MERGE_TREE_MISMATCH: merged target tree does not match verified acceptance receipt",
      };
    }
    stores.ledger.recordReceiptAndVerdict({
      sessionId: session.sessionId,
      scenarioId: scenario.scenarioId,
      receiptDigest: acceptRes.receiptDigest,
      receipt: acceptRes.receipt,
      verdict: "PASS",
      treeContentDigest: acceptRes.treeContentDigest,
      nowMs: clock.nowMs(),
    });
    return { acceptVerdict, merged: true, error: null };
  }
  const reasons =
    acceptVerdict === "PASS" ? ["CANDIDATE_SHA_MISMATCH"] : acceptRes.assessment.reasons;
  if (acceptVerdict === "PASS") {
    stores.ledger.updateScenarioVerdict({
      sessionId: session.sessionId,
      scenarioId: scenario.scenarioId,
      verdict: "BLOCKED",
      nowMs: clock.nowMs(),
    });
  }
  return {
    acceptVerdict,
    merged: false,
    error: `ACCEPT_${acceptVerdict}: ${reasons.join(",") || "unverified"}`,
  };
}
