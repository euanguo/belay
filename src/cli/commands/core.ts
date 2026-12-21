import path from "node:path";
import type { Command } from "commander";
import { createLocalHostPort, createLocalHostRouter } from "../../adapters/local/host.ts";
import { createLocalClock, createLocalHash } from "../../adapters/local/runtime.ts";
import { createSessionService, formatSessionStatus } from "../../core/index.ts";
import { type BenchmarkRequirement, BenchmarkRequirementSchema } from "../../domain/index.ts";
import { readHeadSha } from "../../host/index.ts";
import { evaluateBranchPromotion } from "../../kernel/index.ts";
import { CliError, openLedgerLazy, openStoresLazy, resolveRepoContext } from "../shared.ts";
import { registerDebtCommands } from "./debt.ts";

function collectList(value: string, previous: string[]): string[] {
  return [...previous, value];
}

export function registerCoreCommands(program: Command): void {
  program
    .command("doctor")
    .description("Check local Belay runtime, repository, and shared ledger paths")
    .option("--repo <path>", "Repository path")
    .action(async (opts: { repo?: string }) => {
      const ctx = await resolveRepoContext(opts.repo);
      console.log(
        [
          "belay: ok",
          `node: ${process.version}`,
          `repo: ${ctx.repoPath}`,
          `canonical_repo: ${ctx.canonicalRepoRoot}`,
          `db: ${ctx.dbPath}`,
          `branch: ${ctx.branch}`,
          `git_repo: ${ctx.isGitRepo}`,
        ].join("\n"),
      );
    });

  program
    .command("init")
    .description("Initialize a Belay session in the shared ledger")
    .option("--repo <path>", "Repository path")
    .option("--branch <name>", "Target branch name")
    .option("--title <text>", "Session title")
    .action(async (opts: { repo?: string; branch?: string; title?: string }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const baseSha = ctx.isGitRepo ? await readHeadSha(ctx.repoPath) : null;
      const opened = await openLedgerLazy(ctx.dbPath);
      try {
        const clock = createLocalClock();
        const hash = createLocalHash();
        const now = clock.nowMs();
        const sessionId = hash.randomId("ses");
        const branch = opts.branch ?? ctx.branch;
        const title = opts.title ?? "Default session";
        opened.ledger.putSession({
          sessionId,
          repoPath: ctx.canonicalRepoRoot,
          targetBranch: branch,
          title,
          status: "active",
          baseSha,
          checkpointSha: null,
          createdAt: now,
          updatedAt: now,
        });
        opened.ledger.appendEvent({
          eventId: hash.randomId("evt"),
          sessionId,
          eventType: "session_initialized",
          payload: { branch, title, baseSha },
          nowMs: now,
        });
        console.log(
          `session: ${sessionId} [active] branch=${branch} base=${baseSha ?? "unborn"} db=${ctx.dbPath}`,
        );
      } finally {
        opened.close();
      }
    });

  program
    .command("status")
    .description("Show live session status, scenario verdicts, gates, violations, and debts")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { repo?: string; json?: boolean }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openStoresLazy(ctx.dbPath);
      try {
        const latest = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
        if (!latest) {
          throw new CliError("NO_SESSION", "run `belay init` first.");
        }
        const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
        const sessionService = createSessionService({
          stores: opened.stores,
          hostRouter: createLocalHostRouter(host),
          clock: createLocalClock(),
          hash: createLocalHash(),
        });
        const live = await sessionService.inspectLiveStatus({ sessionId: latest.sessionId });
        if (opts.json) {
          console.log(
            JSON.stringify(
              {
                session: live.session,
                auditStatus: live.auditStatus,
                scenarios: live.scenarioCounts,
                staleScenarioIds: live.staleScenarioIds,
                stale_gates: live.staleGateTiers,
                missing_required_gates: live.missingRequiredGateTiers,
                requireAcceptanceScenarios: live.requireAcceptanceScenarios,
                protected_violations: live.protectedViolations,
                blocking_findings: live.openBlockingFindings,
                open_debts: live.openDebts.length,
                openDebts: live.openDebts.length,
                openDebtRecords: live.openDebts,
                active_rounds: live.activeRounds.length,
                active_worktrees: live.activeWorktrees.length,
                breaker: live.breaker,
                hostId: live.hostId,
                liveTreeContentDigest: live.liveTreeContentDigest,
                liveTreeFingerprintDigest: live.liveTreeFingerprintDigest,
                effectiveMinBlockingSeverity: live.effectiveMinBlockingSeverity,
              },
              null,
              2,
            ),
          );
          return;
        }
        console.log(formatSessionStatus(live));
      } finally {
        opened.close();
      }
    });

  const scenario = program.command("scenario").description("Manage flat acceptance scenarios");
  scenario
    .command("add")
    .description("Register or update an acceptance scenario (default verdict BLOCKED)")
    .requiredOption("--id <id>", "Scenario ID")
    .requiredOption("--title <text>", "Scenario title")
    .requiredOption("--producer <name>", "Expected producer ID")
    .requiredOption("--checks <list>", "Comma-separated required check names")
    .option("--seam <text>", "Acceptance seam description")
    .option("--catches <item>", "Failure caught by this scenario (repeatable)", collectList, [])
    .option(
      "--misses <item>",
      "Blind spot not covered by this scenario (repeatable)",
      collectList,
      [],
    )
    .option("--benchmark-metric <name>", "Benchmark metric name")
    .option("--benchmark-direction <direction>", "lower | higher")
    .option("--benchmark-min-samples <int>", "Minimum required benchmark samples")
    .option("--benchmark-max-spread-pct <num>", "Maximum allowed benchmark spread percent")
    .option("--benchmark-allow-unchanged", "Allow unchanged benchmark status to pass")
    .option("--repo <path>", "Repository path")
    .action(
      async (opts: {
        id: string;
        title: string;
        producer: string;
        checks: string;
        seam?: string;
        catches: string[];
        misses: string[];
        benchmarkMetric?: string;
        benchmarkDirection?: string;
        benchmarkMinSamples?: string;
        benchmarkMaxSpreadPct?: string;
        benchmarkAllowUnchanged?: boolean;
        repo?: string;
      }) => {
        const ctx = await resolveRepoContext(opts.repo);
        const opened = await openLedgerLazy(ctx.dbPath);
        try {
          const session = opened.ledger.getLatestSession(ctx.canonicalRepoRoot);
          if (!session) {
            throw new CliError("NO_SESSION", "run `belay init` first.");
          }
          const requiredChecks = opts.checks
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean);
          const hasAnyBenchmark =
            opts.benchmarkMetric !== undefined ||
            opts.benchmarkDirection !== undefined ||
            opts.benchmarkMinSamples !== undefined ||
            opts.benchmarkMaxSpreadPct !== undefined ||
            opts.benchmarkAllowUnchanged === true;
          let benchmarkRequirement: BenchmarkRequirement | undefined;
          if (hasAnyBenchmark) {
            if (
              opts.benchmarkMetric === undefined ||
              opts.benchmarkDirection === undefined ||
              opts.benchmarkMinSamples === undefined
            ) {
              throw new CliError(
                "INVALID_INPUT",
                "Benchmark flags require --benchmark-metric, --benchmark-direction, and --benchmark-min-samples together.",
              );
            }
            benchmarkRequirement = BenchmarkRequirementSchema.parse({
              metric: opts.benchmarkMetric,
              direction: opts.benchmarkDirection,
              minSamples: Number(opts.benchmarkMinSamples),
              ...(opts.benchmarkMaxSpreadPct !== undefined
                ? { maxSpreadPct: Number(opts.benchmarkMaxSpreadPct) }
                : {}),
              ...(opts.benchmarkAllowUnchanged === true ? { allowUnchanged: true } : {}),
            });
          }
          opened.ledger.putScenario({
            scenarioId: opts.id,
            sessionId: session.sessionId,
            repoPath: ctx.canonicalRepoRoot,
            title: opts.title,
            expectedProducer: opts.producer,
            requiredChecks,
            ...(opts.seam !== undefined ? { seam: opts.seam } : {}),
            ...(opts.catches.length > 0 ? { catches: opts.catches } : {}),
            ...(opts.misses.length > 0 ? { misses: opts.misses } : {}),
            ...(benchmarkRequirement !== undefined ? { benchmarkRequirement } : {}),
            verdict: "BLOCKED",
            lastReceiptDigest: null,
            updatedAt: createLocalClock().nowMs(),
          });
          console.log(
            `scenario: ${opts.id} [BLOCKED] checks=${requiredChecks.join(",")}${
              benchmarkRequirement !== undefined
                ? ` benchmark=${benchmarkRequirement.metric}:${benchmarkRequirement.direction}:min${benchmarkRequirement.minSamples}`
                : ""
            }`,
          );
        } finally {
          opened.close();
        }
      },
    );

  scenario
    .command("list")
    .description("List acceptance scenarios for the active session")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { repo?: string; json?: boolean }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openLedgerLazy(ctx.dbPath);
      try {
        const session = opened.ledger.getLatestSession(ctx.canonicalRepoRoot);
        if (!session) {
          throw new CliError("NO_SESSION", "run `belay init` first.");
        }
        const scenarios = opened.ledger.listScenarios(session.sessionId);
        if (opts.json) {
          console.log(JSON.stringify(scenarios, null, 2));
          return;
        }
        console.log(`scenarios[${scenarios.length}]:`);
        for (const s of scenarios) {
          console.log(`  ${s.scenarioId} | ${s.verdict} | ${s.expectedProducer} | ${s.title}`);
        }
      } finally {
        opened.close();
      }
    });

  registerDebtCommands(program);

  program
    .command("promote-check")
    .description("Verify debt admission and live audit status for the target branch")
    .option("--repo <path>", "Repository path")
    .option("--branch <name>", "Target branch override")
    .action(async (opts: { repo?: string; branch?: string }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openStoresLazy(ctx.dbPath);
      try {
        const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
        const branch = opts.branch ?? session?.targetBranch;
        if (!branch) {
          throw new CliError("NO_SESSION", "run `belay init` or pass --branch <name>.");
        }
        const debts = opened.stores.ledger.listDebts({
          repoPath: ctx.canonicalRepoRoot,
          targetBranch: branch,
        });
        const promo = evaluateBranchPromotion({
          debts,
          repoPath: ctx.canonicalRepoRoot,
          targetBranch: branch,
        });
        const activeSession =
          opened.stores.ledger.listActiveSessions(ctx.canonicalRepoRoot)[0] ?? null;
        const sessionForStatus =
          activeSession ?? opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
        let auditStatus = promo.auditStatus;
        if (sessionForStatus !== null) {
          const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
          const sessionService = createSessionService({
            stores: opened.stores,
            hostRouter: createLocalHostRouter(host),
            clock: createLocalClock(),
            hash: createLocalHash(),
          });
          const live = await sessionService.inspectLiveStatus({
            sessionId: sessionForStatus.sessionId,
          });
          auditStatus = live.auditStatus;
        }
        console.log(
          `promote: allowed=${promo.allowed} debt_admission=${promo.allowed ? "admitted" : "blocked"} audit=${auditStatus}${
            promo.blockingDebtIds.length ? ` blocking=${promo.blockingDebtIds.join(",")}` : ""
          }`,
        );
        if (!promo.allowed) {
          process.exitCode = 1;
        }
      } finally {
        opened.close();
      }
    });
}
