import { realpathSync } from "node:fs";
import path from "node:path";
import { execa } from "execa";
import type { BelayLedger } from "../../core/index.ts";
import {
  type AcceptanceVerdict,
  type AcceptBenchmarkReport,
  type BenchmarkRequirement,
  type ExternalEvidenceReceipt,
  ExternalEvidenceReceiptSchema,
  extractCanonicalTreeAnchor,
} from "../../domain/index.ts";
import {
  captureArtifactFingerprint,
  hashArtifactFingerprint,
  hashCanonicalJson,
  isInsideRoot,
  readHeadSha,
  resolveMainRepositoryRoot,
  verifyReceiptSignature,
} from "../../host/index.ts";
import { assessExternalReceipt, evaluateBenchmarkRequirement } from "../../kernel/index.ts";
import {
  AcceptError,
  type AcceptReport,
  assertNotTrackedAndCheckIgnored,
  hashRegularFileNoFollow,
  MAX_RECEIPT_BYTES,
  parseAcceptReport,
  readRegularFileNoFollow,
} from "./accept-helpers.ts";
import { isBelayConfigDirty, loadBelayConfig } from "./host.ts";
import { loadTrustedKeys } from "./keys.ts";
import { createLocalClock, createLocalHash } from "./runtime.ts";

function mergeBenchmarkAssessment(
  verdict: AcceptanceVerdict,
  reasons: readonly string[],
  requirement: BenchmarkRequirement | undefined,
  benchmark: AcceptBenchmarkReport | undefined,
): {
  readonly verdict: AcceptanceVerdict;
  readonly reasons: readonly string[];
  readonly benchmarkFailed: boolean;
} {
  if (requirement === undefined) {
    return { verdict, reasons, benchmarkFailed: false };
  }
  const result = evaluateBenchmarkRequirement(requirement, benchmark);
  if (result.ok) {
    return { verdict, reasons, benchmarkFailed: false };
  }
  return {
    verdict: verdict === "FAIL" || result.verdict === "FAIL" ? "FAIL" : "BLOCKED",
    reasons: [...reasons, ...result.reasons],
    benchmarkFailed: true,
  };
}

export interface RunRegisteredProducerAcceptInput {
  readonly ledger: BelayLedger;
  readonly sessionId: string;
  readonly sessionBaseSha: string | null;
  readonly repoPath: string;
  readonly isGitRepo: boolean;
  readonly scenarioId: string;
  readonly producerId: string;
  readonly artifactPath?: string;
  readonly canonicalRepoRoot?: string;
  readonly dbPath?: string;
  readonly ownerPid?: number;
  readonly deferPassPromotion?: boolean;
  readonly cancelSignal?: AbortSignal;
}

export interface RunRegisteredProducerAcceptResult {
  readonly receiptDigest?: string;
  readonly receipt?: ExternalEvidenceReceipt;
  readonly assessment: {
    readonly verdict: AcceptanceVerdict;
    readonly reasons: readonly string[];
  };
  readonly exitCode: number;
  readonly malformedOutput: boolean;
  readonly treeContentDigest: string;
}

export interface VerifySignedReceiptAcceptInput {
  readonly ledger: BelayLedger;
  readonly sessionId: string;
  readonly repoPath: string;
  readonly scenarioId: string;
  readonly receiptPath: string;
  readonly artifactPath?: string;
  readonly keysDir?: string;
}

export interface VerifySignedReceiptAcceptResult {
  readonly receiptDigest: string;
  readonly signatureValid: boolean;
  readonly assessment: {
    readonly verdict: AcceptanceVerdict;
    readonly reasons: readonly string[];
  };
  readonly receipt: ExternalEvidenceReceipt;
}

/**
 * Shared hardened Wave 1 acceptance producer runner used by BOTH CLI `accept run`
 * and MCP `belay_verify(accept_run)` so zero security drift exists between surfaces.
 */
export async function runRegisteredProducerAccept(
  input: RunRegisteredProducerAcceptInput,
): Promise<RunRegisteredProducerAcceptResult> {
  const scenario = input.ledger
    .listScenarios(input.sessionId)
    .find((item) => item.scenarioId === input.scenarioId);
  if (!scenario) {
    throw new AcceptError(
      "SCENARIO_NOT_FOUND",
      `Scenario '${input.scenarioId}' not found in session ${input.sessionId}`,
    );
  }

  const markVerdict = (verdict: "FAIL" | "BLOCKED"): void => {
    input.ledger.updateScenarioVerdict({
      sessionId: input.sessionId,
      scenarioId: scenario.scenarioId,
      verdict,
      nowMs: createLocalClock().nowMs(),
    });
  };

  let leaseDbPath = input.dbPath;
  let leaseCanonicalRoot = input.canonicalRepoRoot;
  if ((leaseDbPath === undefined || leaseCanonicalRoot === undefined) && input.isGitRepo) {
    const main = await resolveMainRepositoryRoot(input.repoPath);
    leaseDbPath ??= main.dbPath;
    leaseCanonicalRoot ??=
      path.basename(main.commonGitDir) === ".git"
        ? path.dirname(main.commonGitDir)
        : realpathSync(main.commonGitDir);
  }

  const execute = async (): Promise<RunRegisteredProducerAcceptResult> => {
    const headSha = input.isGitRepo ? await readHeadSha(input.repoPath) : null;
    if (
      input.isGitRepo &&
      (await isBelayConfigDirty(input.repoPath, input.sessionBaseSha ?? headSha))
    ) {
      const fp = await captureArtifactFingerprint(input.repoPath);
      const now = createLocalClock().nowMs();
      input.ledger.appendEvent({
        eventId: createLocalHash().randomId("evt"),
        sessionId: input.sessionId,
        eventType: "protected_violation",
        payload: {
          repoPath: input.repoPath,
          headSha: fp.headSha,
          treeContentDigest: hashCanonicalJson(extractCanonicalTreeAnchor(fp)),
          paths: [".belay/config.json"],
          source: "accept",
          blockedAt: now,
        },
        nowMs: now,
      });
      markVerdict("BLOCKED");
      throw new AcceptError(
        "PROTECTED_CONFIG_DIRTY",
        ".belay/config.json is untracked, ignored, symlinked, or modified since baseSha",
      );
    }

    const config = loadBelayConfig(input.repoPath);
    const producer = Object.hasOwn(config.producers, input.producerId)
      ? config.producers[input.producerId]
      : undefined;
    const cmdBin = producer?.command[0];
    if (!producer || !cmdBin) {
      throw new AcceptError(
        "PRODUCER_NOT_REGISTERED",
        `Producer '${input.producerId}' is not registered in .belay/config.json`,
      );
    }
    const producerCwd = producer.cwd ? path.resolve(input.repoPath, producer.cwd) : input.repoPath;
    if (!isInsideRoot(input.repoPath, producerCwd)) {
      throw new AcceptError("INVALID_PRODUCER_CWD", "Producer cwd escapes repository root");
    }

    if (input.artifactPath !== undefined && producer.artifactPath !== undefined) {
      throw new AcceptError(
        "ARTIFACT_OVERRIDE_FORBIDDEN",
        "Cannot override producer-configured artifactPath via --artifact",
      );
    }

    const rawArtifact = producer.artifactPath ?? input.artifactPath;
    const rawReport = producer.reportPath;
    const excludeIgnoredPaths: string[] = [];
    let absArtifact: string | undefined;
    if (rawArtifact !== undefined) {
      const checked = await assertNotTrackedAndCheckIgnored(
        input.repoPath,
        rawArtifact,
        producer.artifactPath !== undefined ? "producer.artifactPath" : "--artifact",
      );
      absArtifact = checked.absPath;
      if (checked.ignoredRel !== null) excludeIgnoredPaths.push(checked.ignoredRel);
    }
    let absReport: string | undefined;
    if (rawReport !== undefined) {
      const checked = await assertNotTrackedAndCheckIgnored(
        input.repoPath,
        rawReport,
        "producer.reportPath",
      );
      absReport = checked.absPath;
      if (checked.ignoredRel !== null) excludeIgnoredPaths.push(checked.ignoredRel);
    }

    const preFp = await captureArtifactFingerprint(input.repoPath, { excludeIgnoredPaths });
    const treeContentDigest = hashCanonicalJson(extractCanonicalTreeAnchor(preFp));
    if (preFp.headSha === null) {
      throw new AcceptError(
        "UNBORN_HEAD",
        "Cannot record acceptance receipt on an unborn repository",
      );
    }
    if (input.cancelSignal?.aborted) {
      throw new AcceptError("PRODUCER_CANCELED", `Producer '${input.producerId}' canceled`);
    }

    const started = Date.now();
    const producerEnv: NodeJS.ProcessEnv = { ...process.env };
    delete producerEnv.BELAY_SEAT_TOKEN;
    delete producerEnv.BELAY_SEAT_TOKEN_FILE;
    delete producerEnv.BELAY_LEASE_TOKEN_FILE;
    const execResult = await execa(cmdBin, producer.command.slice(1), {
      cwd: producerCwd,
      env: producerEnv,
      extendEnv: false,
      shell: false,
      reject: false,
      timeout: (producer.timeoutSec ?? 120) * 1000,
      ...(input.cancelSignal !== undefined ? { cancelSignal: input.cancelSignal } : {}),
    });
    const durationMs = Math.max(0, Date.now() - started);
    if (execResult.isCanceled || input.cancelSignal?.aborted) {
      throw new AcceptError("PRODUCER_CANCELED", `Producer '${input.producerId}' canceled`);
    }
    if (execResult.timedOut) {
      markVerdict("BLOCKED");
      throw new AcceptError("PRODUCER_TIMEOUT", `Producer '${input.producerId}' timed out`);
    }

    const postFp = await captureArtifactFingerprint(input.repoPath, { excludeIgnoredPaths });
    const preDigest = hashArtifactFingerprint(preFp);
    const postDigest = hashArtifactFingerprint(postFp);
    if (preDigest !== postDigest) {
      markVerdict("BLOCKED");
      throw new AcceptError(
        "TREE_DRIFTED_DURING_RUN",
        "Repository files mutated while producer was executing",
      );
    }

    const exitCode = execResult.exitCode ?? 1;
    const stdout = typeof execResult.stdout === "string" ? execResult.stdout : "";
    let report: AcceptReport;
    try {
      report = parseAcceptReport(absReport, stdout);
    } catch (err) {
      if (exitCode !== 0) {
        markVerdict("FAIL");
        return {
          assessment: {
            verdict: "FAIL",
            reasons: ["PRODUCER_EXIT_NONZERO", "MALFORMED_ACCEPT_OUTPUT"],
          },
          exitCode,
          malformedOutput: true,
          treeContentDigest,
        };
      }
      markVerdict("BLOCKED");
      throw err;
    }

    let artifactDigest: string;
    if (absArtifact !== undefined) {
      try {
        artifactDigest = hashRegularFileNoFollow(absArtifact, "ARTIFACT_MISSING", "Artifact file", [
          input.repoPath,
        ]);
      } catch (err) {
        markVerdict("BLOCKED");
        throw err;
      }
    } else {
      artifactDigest = hashCanonicalJson(report);
    }

    const checks = exitCode === 0 ? report.checks : { ...report.checks, producer_exit_zero: false };
    const receipt = ExternalEvidenceReceiptSchema.parse({
      scenarioId: scenario.scenarioId,
      producer: input.producerId,
      candidateSha: preFp.headSha,
      treeFingerprintDigest: preDigest,
      artifactDigest,
      controlPassed: report.controlPassed,
      checks,
      durationMs,
      ...(absReport !== undefined ? { logPath: absReport } : {}),
      ...(report.benchmark !== undefined ? { benchmark: report.benchmark } : {}),
    });
    const assessment = assessExternalReceipt(receipt, {
      scenarioId: scenario.scenarioId,
      expectedProducer: scenario.expectedProducer,
      candidateSha: preFp.headSha,
      treeFingerprintDigest: preDigest,
      artifactDigest,
      requiredChecks: scenario.requiredChecks,
      trustVerified: true,
    });
    let finalVerdict: AcceptanceVerdict =
      exitCode !== 0 && assessment.verdict !== "PASS" ? "FAIL" : assessment.verdict;
    let finalReasons: string[] =
      finalVerdict === assessment.verdict
        ? [...assessment.reasons]
        : ["PRODUCER_EXIT_NONZERO", ...assessment.reasons];
    const merged = mergeBenchmarkAssessment(
      finalVerdict,
      finalReasons,
      scenario.benchmarkRequirement,
      report.benchmark,
    );
    finalVerdict = merged.verdict;
    finalReasons = [...merged.reasons];
    const finalAssessment = { verdict: finalVerdict, reasons: finalReasons };
    if (merged.benchmarkFailed) {
      markVerdict(finalVerdict === "FAIL" ? "FAIL" : "BLOCKED");
    }
    const receiptDigest = hashCanonicalJson(receipt);
    if (!(input.deferPassPromotion === true && finalVerdict === "PASS")) {
      input.ledger.recordReceiptAndVerdict({
        sessionId: input.sessionId,
        scenarioId: scenario.scenarioId,
        receiptDigest,
        receipt,
        verdict: finalVerdict,
        treeContentDigest,
        nowMs: createLocalClock().nowMs(),
      });
    }

    return {
      receiptDigest,
      receipt,
      assessment: finalAssessment,
      exitCode,
      malformedOutput: false,
      treeContentDigest,
    };
  };

  if (leaseDbPath !== undefined && leaseCanonicalRoot !== undefined) {
    const { withScopedRepoLease } = await import("./lease.ts");
    try {
      return await withScopedRepoLease(
        {
          canonicalRepoRoot: leaseCanonicalRoot,
          dbPath: leaseDbPath,
          sessionId: input.sessionId,
          ownerPid: input.ownerPid ?? process.pid,
          repoPath: input.repoPath,
          allowDelegation: true,
        },
        execute,
      );
    } catch (err) {
      if (err instanceof AcceptError) {
        throw err;
      }
      const rawMsg = err instanceof Error ? err.message : String(err);
      if (rawMsg.startsWith("SESSION_LEASE_HELD")) {
        throw new AcceptError("SESSION_LEASE_HELD", rawMsg.replace(/^SESSION_LEASE_HELD:\s*/u, ""));
      }
      throw err;
    }
  }
  return execute();
}

/**
 * Shared hardened Wave 1 signed-receipt verifier used by BOTH CLI `accept verify`
 * and MCP `belay_verify(accept_verify)`.
 */
export async function verifySignedReceiptAccept(
  input: VerifySignedReceiptAcceptInput,
): Promise<VerifySignedReceiptAcceptResult> {
  const receiptPath = path.resolve(input.receiptPath);
  const receiptRaw = readRegularFileNoFollow(
    receiptPath,
    "RECEIPT_NOT_FOUND",
    "Receipt file",
    MAX_RECEIPT_BYTES,
    [input.repoPath],
  );
  const receipt = ExternalEvidenceReceiptSchema.parse(JSON.parse(receiptRaw));
  const trustedKeys = loadTrustedKeys(input.keysDir, input.repoPath);
  const sigCheck = verifyReceiptSignature(receipt, trustedKeys);
  const fp = await captureArtifactFingerprint(input.repoPath);
  const headSha = await readHeadSha(input.repoPath);
  const fpDigest = hashArtifactFingerprint(fp);
  let expectedArtifactDigest = receipt.artifactDigest;
  if (input.artifactPath !== undefined) {
    const absArtifact = path.resolve(input.artifactPath);
    expectedArtifactDigest = hashRegularFileNoFollow(
      absArtifact,
      "ARTIFACT_MISSING",
      "Artifact file",
      [input.repoPath],
    );
  }

  const scenario = input.ledger
    .listScenarios(input.sessionId)
    .find((item) => item.scenarioId === input.scenarioId);
  if (!scenario) {
    throw new AcceptError(
      "SCENARIO_NOT_FOUND",
      `Scenario '${input.scenarioId}' not found in session ${input.sessionId}`,
    );
  }

  const assessment = assessExternalReceipt(receipt, {
    scenarioId: scenario.scenarioId,
    expectedProducer: scenario.expectedProducer,
    candidateSha: headSha ?? "0".repeat(40),
    treeFingerprintDigest: fpDigest,
    artifactDigest: expectedArtifactDigest,
    requiredChecks: scenario.requiredChecks,
    trustVerified: sigCheck.valid && headSha !== null,
  });
  const merged = mergeBenchmarkAssessment(
    assessment.verdict,
    assessment.reasons,
    scenario.benchmarkRequirement,
    receipt.benchmark,
  );
  const finalAssessment = { verdict: merged.verdict, reasons: merged.reasons };
  const receiptDigest = hashCanonicalJson(receipt);
  const rejectWithoutPersist =
    finalAssessment.reasons.includes("UNTRUSTED_RECEIPT_SOURCE") ||
    finalAssessment.reasons.includes("SCENARIO_ID_MISMATCH");
  if (!rejectWithoutPersist) {
    input.ledger.recordReceiptAndVerdict({
      sessionId: input.sessionId,
      scenarioId: scenario.scenarioId,
      receiptDigest,
      receipt,
      verdict: finalAssessment.verdict,
      treeContentDigest: hashCanonicalJson(extractCanonicalTreeAnchor(fp)),
      nowMs: createLocalClock().nowMs(),
    });
  }

  return {
    receiptDigest,
    signatureValid: sigCheck.valid,
    assessment: finalAssessment,
    receipt,
  };
}
