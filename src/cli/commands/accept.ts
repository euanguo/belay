import { readFileSync } from "node:fs";
import path from "node:path";
import type { Command } from "commander";
import { execa } from "execa";
import { isBelayConfigDirty, loadBelayConfig } from "../../adapters/local/host.ts";
import { loadTrustedKeys } from "../../adapters/local/keys.ts";
import { createLocalClock } from "../../adapters/local/runtime.ts";
import { ExternalEvidenceReceiptSchema } from "../../domain/index.ts";
import {
  captureArtifactFingerprint,
  hashArtifactFingerprint,
  hashCanonicalJson,
  hashFileSha256,
  isInsideRoot,
  readHeadSha,
  verifyReceiptSignature,
} from "../../host/index.ts";
import { assessExternalReceipt } from "../../kernel/index.ts";
import { CliError, openLedgerLazy, resolveRepoContext } from "../shared.ts";
import {
  type AcceptReport,
  assertNotTrackedAndCheckIgnored,
  assertRegularNonSymlinkFile,
  parseAcceptReport,
} from "./accept-helpers.ts";

export function registerAcceptCommands(program: Command): void {
  const accept = program
    .command("accept")
    .description("Run registered acceptance producers and verify signed receipts");

  accept
    .command("run")
    .description("Execute a registered producer from .belay/config.json and record verdict")
    .requiredOption("--scenario <id>", "Scenario ID")
    .requiredOption("--producer <id>", "Registered producer ID in .belay/config.json")
    .option("--repo <path>", "Repository path")
    .option("--artifact <path>", "Artifact file path (must be inside repo and not tracked)")
    .option("--json", "Emit JSON output")
    .action(
      async (opts: {
        scenario: string;
        producer: string;
        repo?: string;
        artifact?: string;
        json?: boolean;
      }) => {
        const ctx = await resolveRepoContext(opts.repo);
        const opened = await openLedgerLazy(ctx.dbPath);
        try {
          const session = opened.ledger.getLatestSession(ctx.canonicalRepoRoot);
          if (!session) {
            throw new CliError("NO_SESSION", "run `belay init` first.");
          }
          const scenario = opened.ledger
            .listScenarios(session.sessionId)
            .find((item) => item.scenarioId === opts.scenario);
          if (!scenario) {
            throw new CliError(
              "SCENARIO_NOT_FOUND",
              `Scenario '${opts.scenario}' not found in session ${session.sessionId}`,
            );
          }

          const markVerdict = (verdict: "FAIL" | "BLOCKED"): void => {
            opened.ledger.updateScenarioVerdict({
              sessionId: session.sessionId,
              scenarioId: scenario.scenarioId,
              verdict,
              nowMs: createLocalClock().nowMs(),
            });
          };

          const headSha = ctx.isGitRepo ? await readHeadSha(ctx.repoPath) : null;
          if (
            ctx.isGitRepo &&
            (await isBelayConfigDirty(ctx.repoPath, session.baseSha ?? headSha))
          ) {
            markVerdict("BLOCKED");
            throw new CliError(
              "PROTECTED_CONFIG_DIRTY",
              ".belay/config.json is untracked, ignored, symlinked, or modified since baseSha",
            );
          }

          const config = loadBelayConfig(ctx.repoPath);
          const producer = Object.hasOwn(config.producers, opts.producer)
            ? config.producers[opts.producer]
            : undefined;
          const cmdBin = producer?.command[0];
          if (!producer || !cmdBin) {
            throw new CliError(
              "PRODUCER_NOT_REGISTERED",
              `Producer '${opts.producer}' is not registered in .belay/config.json`,
            );
          }
          const producerCwd = producer.cwd
            ? path.resolve(ctx.repoPath, producer.cwd)
            : ctx.repoPath;
          if (!isInsideRoot(ctx.repoPath, producerCwd)) {
            throw new CliError("INVALID_PRODUCER_CWD", "Producer cwd escapes repository root");
          }

          if (opts.artifact !== undefined && producer.artifactPath !== undefined) {
            throw new CliError(
              "ARTIFACT_OVERRIDE_FORBIDDEN",
              "Cannot override producer-configured artifactPath via --artifact",
            );
          }

          const rawArtifact = producer.artifactPath ?? opts.artifact;
          const rawReport = producer.reportPath;
          const excludeIgnoredPaths: string[] = [];
          let absArtifact: string | undefined;
          if (rawArtifact !== undefined) {
            const checked = await assertNotTrackedAndCheckIgnored(
              ctx.repoPath,
              rawArtifact,
              producer.artifactPath !== undefined ? "producer.artifactPath" : "--artifact",
            );
            absArtifact = checked.absPath;
            if (checked.ignoredRel !== null) excludeIgnoredPaths.push(checked.ignoredRel);
          }
          let absReport: string | undefined;
          if (rawReport !== undefined) {
            const checked = await assertNotTrackedAndCheckIgnored(
              ctx.repoPath,
              rawReport,
              "producer.reportPath",
            );
            absReport = checked.absPath;
            if (checked.ignoredRel !== null) excludeIgnoredPaths.push(checked.ignoredRel);
          }

          const preFp = await captureArtifactFingerprint(ctx.repoPath, { excludeIgnoredPaths });
          if (preFp.headSha === null) {
            throw new CliError(
              "UNBORN_HEAD",
              "Cannot record acceptance receipt on an unborn repository",
            );
          }

          const started = Date.now();
          const execResult = await execa(cmdBin, producer.command.slice(1), {
            cwd: producerCwd,
            shell: false,
            reject: false,
            timeout: (producer.timeoutSec ?? 120) * 1000,
          });
          const durationMs = Math.max(0, Date.now() - started);
          if (execResult.timedOut) {
            markVerdict("BLOCKED");
            throw new CliError("PRODUCER_TIMEOUT", `Producer '${opts.producer}' timed out`);
          }

          const postFp = await captureArtifactFingerprint(ctx.repoPath, { excludeIgnoredPaths });
          const preDigest = hashArtifactFingerprint(preFp);
          const postDigest = hashArtifactFingerprint(postFp);
          if (preDigest !== postDigest) {
            markVerdict("BLOCKED");
            throw new CliError(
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
              const reasons = ["PRODUCER_EXIT_NONZERO", "MALFORMED_ACCEPT_OUTPUT"];
              if (opts.json) {
                console.log(
                  JSON.stringify({ assessment: { verdict: "FAIL", reasons }, exitCode }, null, 2),
                );
              } else {
                console.log(
                  `accept: scenario=${scenario.scenarioId} verdict=FAIL reasons=${reasons.join(",")}`,
                );
              }
              process.exitCode = 1;
              return;
            }
            markVerdict("BLOCKED");
            throw err;
          }

          let artifactDigest: string;
          if (absArtifact !== undefined) {
            try {
              assertRegularNonSymlinkFile(absArtifact, "ARTIFACT_MISSING", "Artifact file");
            } catch (err) {
              markVerdict("BLOCKED");
              throw err;
            }
            artifactDigest = hashFileSha256(absArtifact);
          } else {
            artifactDigest = hashCanonicalJson(report);
          }

          const checks =
            exitCode === 0 ? report.checks : { ...report.checks, producer_exit_zero: false };
          const receipt = ExternalEvidenceReceiptSchema.parse({
            scenarioId: scenario.scenarioId,
            producer: opts.producer,
            candidateSha: preFp.headSha,
            treeFingerprintDigest: preDigest,
            artifactDigest,
            controlPassed: report.controlPassed,
            checks,
            durationMs,
            ...(absReport !== undefined ? { logPath: absReport } : {}),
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
          const finalVerdict =
            exitCode !== 0 && assessment.verdict !== "PASS" ? "FAIL" : assessment.verdict;
          const finalAssessment =
            finalVerdict === assessment.verdict
              ? assessment
              : {
                  verdict: finalVerdict,
                  reasons: ["PRODUCER_EXIT_NONZERO", ...assessment.reasons],
                };
          const receiptDigest = hashCanonicalJson(receipt);
          opened.ledger.recordReceiptAndVerdict({
            sessionId: session.sessionId,
            scenarioId: scenario.scenarioId,
            receiptDigest,
            receipt,
            verdict: finalVerdict,
            nowMs: createLocalClock().nowMs(),
          });

          if (opts.json) {
            console.log(
              JSON.stringify({ receiptDigest, assessment: finalAssessment, receipt }, null, 2),
            );
          } else {
            console.log(
              `accept: scenario=${scenario.scenarioId} verdict=${finalVerdict} receipt=${receiptDigest}${
                finalAssessment.reasons.length > 0
                  ? ` reasons=${finalAssessment.reasons.join(",")}`
                  : ""
              }`,
            );
          }
          if (finalVerdict !== "PASS") {
            process.exitCode = 1;
          }
        } finally {
          opened.close();
        }
      },
    );

  accept
    .command("verify")
    .description("Verify a signed external evidence receipt against out-of-repo trusted keys")
    .requiredOption("--scenario <id>", "Scenario ID")
    .requiredOption("--receipt <path>", "Path to receipt JSON file")
    .option("--artifact <path>", "Optional artifact file to verify artifactDigest against")
    .option("--keys-dir <dir>", "Out-of-repo keys directory override")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(
      async (opts: {
        scenario: string;
        receipt: string;
        artifact?: string;
        keysDir?: string;
        repo?: string;
        json?: boolean;
      }) => {
        const ctx = await resolveRepoContext(opts.repo);
        const receiptPath = path.resolve(opts.receipt);
        assertRegularNonSymlinkFile(receiptPath, "RECEIPT_NOT_FOUND", "Receipt file");
        const receipt = ExternalEvidenceReceiptSchema.parse(
          JSON.parse(readFileSync(receiptPath, "utf8")),
        );
        const trustedKeys = loadTrustedKeys(opts.keysDir, ctx.repoPath);
        const sigCheck = verifyReceiptSignature(receipt, trustedKeys);
        const fp = await captureArtifactFingerprint(ctx.repoPath);
        const headSha = await readHeadSha(ctx.repoPath);
        const fpDigest = hashArtifactFingerprint(fp);
        let expectedArtifactDigest = receipt.artifactDigest;
        if (opts.artifact !== undefined) {
          const absArtifact = path.resolve(opts.artifact);
          assertRegularNonSymlinkFile(absArtifact, "ARTIFACT_MISSING", "Artifact file");
          expectedArtifactDigest = hashFileSha256(absArtifact);
        }

        const opened = await openLedgerLazy(ctx.dbPath);
        try {
          const session = opened.ledger.getLatestSession(ctx.canonicalRepoRoot);
          if (!session) {
            throw new CliError("NO_SESSION", "run `belay init` first.");
          }
          const scenario = opened.ledger
            .listScenarios(session.sessionId)
            .find((item) => item.scenarioId === opts.scenario);
          if (!scenario) {
            throw new CliError(
              "SCENARIO_NOT_FOUND",
              `Scenario '${opts.scenario}' not found in session ${session.sessionId}`,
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
          const receiptDigest = hashCanonicalJson(receipt);
          const rejectWithoutPersist =
            assessment.reasons.includes("UNTRUSTED_RECEIPT_SOURCE") ||
            assessment.reasons.includes("SCENARIO_ID_MISMATCH");
          if (!rejectWithoutPersist) {
            opened.ledger.recordReceiptAndVerdict({
              sessionId: session.sessionId,
              scenarioId: scenario.scenarioId,
              receiptDigest,
              receipt,
              verdict: assessment.verdict,
              nowMs: createLocalClock().nowMs(),
            });
          }

          if (opts.json) {
            console.log(
              JSON.stringify(
                { receiptDigest, signatureValid: sigCheck.valid, assessment, receipt },
                null,
                2,
              ),
            );
          } else {
            console.log(
              `verify: scenario=${scenario.scenarioId} verdict=${assessment.verdict} sig=${sigCheck.valid} receipt=${receiptDigest}${
                assessment.reasons.length > 0 ? ` reasons=${assessment.reasons.join(",")}` : ""
              }`,
            );
          }
          if (assessment.verdict !== "PASS") {
            process.exitCode = 1;
          }
        } finally {
          opened.close();
        }
      },
    );
}
