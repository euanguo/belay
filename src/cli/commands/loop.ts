import type { Command } from "commander";
import { getLoopStatus, resetLoopBreaker } from "../../loop/control.ts";
import { CliError } from "../shared.ts";

/**
 * Registers Mode B fresh-context loop subcommands (`run`, `status`, `reset-breaker`).
 * Lazily imports `src/loop/runner.ts` so non-DB CLI commands emit zero `ExperimentalWarning`.
 */
export function registerLoopSubcommands(parent: Command): void {
  parent
    .command("run")
    .description("Run the minimal Mode B fresh-context loop over non-PASS scenarios")
    .requiredOption(
      "--worker-template <name>",
      "Trusted template name in .belay/config.json#verifierTemplates",
    )
    .option("--max-iterations <n>", "Maximum loop iterations", "10")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(
      async (opts: {
        workerTemplate: string;
        maxIterations?: string;
        repo?: string;
        json?: boolean;
      }) => {
        const maxIterations = Number(opts.maxIterations ?? "10");
        if (!Number.isInteger(maxIterations) || maxIterations < 1 || maxIterations > 1000) {
          throw new CliError(
            "INVALID_INPUT",
            "--max-iterations must be an integer between 1 and 1000.",
          );
        }
        const { runBelayLoop } = await import("../../loop/runner.ts");
        const result = await runBelayLoop({
          workerTemplate: opts.workerTemplate,
          maxIterations,
          ...(opts.repo !== undefined ? { repoPath: opts.repo } : {}),
        });
        if (opts.json) {
          console.log(JSON.stringify(result, null, 2));
        } else {
          console.log(
            [
              `loop: ${result.status} iterations=${result.iterationsRun} breaker=${result.breaker.status}${
                result.breaker.tripReason ? ` reason=${result.breaker.tripReason}` : ""
              }`,
              result.message,
            ].join("\n"),
          );
        }
        if (result.status === "INTERRUPTED") {
          process.exitCode = result.signal === "SIGINT" ? 130 : 143;
        } else if (result.status !== "ALL_SCENARIOS_PASSED") {
          process.exitCode = 1;
        }
      },
    );

  parent
    .command("status")
    .description("Show persisted CircuitBreaker state, scenario counts, and active lease")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { repo?: string; json?: boolean }) => {
      const status = await getLoopStatus(opts.repo);
      if (opts.json) {
        console.log(JSON.stringify(status, null, 2));
        return;
      }
      console.log(
        [
          `loop_status: session=${status.sessionId ?? "none"} branch=${status.targetBranch}`,
          `breaker: ${status.breaker.status}${status.breaker.tripReason ? ` reason=${status.breaker.tripReason}` : ""} no_progress=${status.breaker.consecutiveNoProgressCount} same_error=${status.breaker.consecutiveSameErrorCount} iters=${status.breaker.totalIterations}`,
          `scenarios: PASS=${status.scenarios.pass} FAIL=${status.scenarios.fail} BLOCKED=${status.scenarios.blocked} (total=${status.scenarios.total})`,
          `lease: ${status.lease ? `session=${status.lease.sessionId} pid=${status.lease.ownerPid} expires=${status.lease.expiresAt}` : "none"}`,
        ].join("\n"),
      );
    });

  parent
    .command("reset-breaker")
    .description("Reset a TRIPPED circuit breaker using a verified Ed25519 AuthorityPort proof")
    .requiredOption("--proof <jsonPath>", "Path to signed Ed25519 AuthorityApprovalProof JSON")
    .option("--keys-dir <dir>", "Out-of-repo keys directory override")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { proof: string; keysDir?: string; repo?: string; json?: boolean }) => {
      const result = await resetLoopBreaker({
        proofPath: opts.proof,
        ...(opts.keysDir !== undefined ? { keysDir: opts.keysDir } : {}),
        ...(opts.repo !== undefined ? { repoPath: opts.repo } : {}),
      });
      if (opts.json) {
        console.log(JSON.stringify(result, null, 2));
        return;
      }
      console.log(
        [
          `breaker: ${result.breaker.status} session=${result.sessionId} actor=${result.actorId ?? "unknown"}`,
          `interactive: ${result.interactiveBreaker?.status ?? "none"}`,
        ].join("\n"),
      );
    });
}

export function registerLoopCommands(program: Command): void {
  const loop = program
    .command("loop")
    .description("Run and control the minimal Mode B fresh-context loop");
  registerLoopSubcommands(loop);
}
