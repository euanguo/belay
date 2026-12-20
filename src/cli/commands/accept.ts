import type { Command } from "commander";
import {
  runRegisteredProducerAccept,
  verifySignedReceiptAccept,
} from "../../adapters/local/accept.ts";
import { CliError, openLedgerLazy, resolveRepoContext } from "../shared.ts";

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
          const res = await runRegisteredProducerAccept({
            ledger: opened.ledger,
            sessionId: session.sessionId,
            sessionBaseSha: session.baseSha,
            repoPath: ctx.repoPath,
            isGitRepo: ctx.isGitRepo,
            scenarioId: opts.scenario,
            producerId: opts.producer,
            ...(opts.artifact !== undefined ? { artifactPath: opts.artifact } : {}),
          });
          if (res.malformedOutput) {
            if (opts.json) {
              console.log(
                JSON.stringify({ assessment: res.assessment, exitCode: res.exitCode }, null, 2),
              );
            } else {
              console.log(
                `accept: scenario=${opts.scenario} verdict=FAIL reasons=${res.assessment.reasons.join(",")}`,
              );
            }
            process.exitCode = 1;
            return;
          }
          if (opts.json) {
            console.log(
              JSON.stringify(
                {
                  receiptDigest: res.receiptDigest,
                  assessment: res.assessment,
                  receipt: res.receipt,
                },
                null,
                2,
              ),
            );
          } else {
            console.log(
              `accept: scenario=${opts.scenario} verdict=${res.assessment.verdict} receipt=${res.receiptDigest}${
                res.assessment.reasons.length > 0
                  ? ` reasons=${res.assessment.reasons.join(",")}`
                  : ""
              }`,
            );
          }
          if (res.assessment.verdict !== "PASS") {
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
        const opened = await openLedgerLazy(ctx.dbPath);
        try {
          const session = opened.ledger.getLatestSession(ctx.canonicalRepoRoot);
          if (!session) {
            throw new CliError("NO_SESSION", "run `belay init` first.");
          }
          const res = await verifySignedReceiptAccept({
            ledger: opened.ledger,
            sessionId: session.sessionId,
            repoPath: ctx.repoPath,
            scenarioId: opts.scenario,
            receiptPath: opts.receipt,
            ...(opts.artifact !== undefined ? { artifactPath: opts.artifact } : {}),
            ...(opts.keysDir !== undefined ? { keysDir: opts.keysDir } : {}),
          });
          if (opts.json) {
            console.log(
              JSON.stringify(
                {
                  receiptDigest: res.receiptDigest,
                  signatureValid: res.signatureValid,
                  assessment: res.assessment,
                  receipt: res.receipt,
                },
                null,
                2,
              ),
            );
          } else {
            console.log(
              `verify: scenario=${opts.scenario} verdict=${res.assessment.verdict} sig=${res.signatureValid} receipt=${res.receiptDigest}${
                res.assessment.reasons.length > 0
                  ? ` reasons=${res.assessment.reasons.join(",")}`
                  : ""
              }`,
            );
          }
          if (res.assessment.verdict !== "PASS") {
            process.exitCode = 1;
          }
        } finally {
          opened.close();
        }
      },
    );
}
