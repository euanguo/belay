import type { Command } from "commander";
import { createLocalClock, createLocalHash } from "../../adapters/local/runtime.ts";
import { readHeadSha } from "../../host/index.ts";
import { evaluateBranchPromotion } from "../../kernel/index.ts";
import { CliError, openLedgerLazy, resolveRepoContext } from "../shared.ts";
import { registerDebtCommands } from "./debt.ts";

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
    .description("Show active session status, scenario verdicts, and open branch debt")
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
        const debts = opened.ledger.listDebts({
          repoPath: ctx.canonicalRepoRoot,
          targetBranch: session.targetBranch,
          onlyOpen: true,
        });
        const passCount = scenarios.filter((s) => s.verdict === "PASS").length;
        const failCount = scenarios.filter((s) => s.verdict === "FAIL").length;
        const blockedCount = scenarios.filter((s) => s.verdict === "BLOCKED").length;
        const promo = evaluateBranchPromotion({
          debts,
          repoPath: ctx.canonicalRepoRoot,
          targetBranch: session.targetBranch,
        });
        if (opts.json) {
          console.log(
            JSON.stringify(
              {
                session,
                auditStatus: promo.auditStatus,
                scenarios: { pass: passCount, fail: failCount, blocked: blockedCount },
                openDebts: debts.length,
              },
              null,
              2,
            ),
          );
          return;
        }
        console.log(
          [
            `session: ${session.sessionId} [${session.status}] audit=${promo.auditStatus} branch=${session.targetBranch}`,
            `scenarios: PASS=${passCount} FAIL=${failCount} BLOCKED=${blockedCount} (total=${scenarios.length})`,
            `open_debts: ${debts.length}`,
          ].join("\n"),
        );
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
    .option("--repo <path>", "Repository path")
    .action(
      async (opts: {
        id: string;
        title: string;
        producer: string;
        checks: string;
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
          opened.ledger.putScenario({
            scenarioId: opts.id,
            sessionId: session.sessionId,
            repoPath: ctx.canonicalRepoRoot,
            title: opts.title,
            expectedProducer: opts.producer,
            requiredChecks,
            verdict: "BLOCKED",
            lastReceiptDigest: null,
            updatedAt: createLocalClock().nowMs(),
          });
          console.log(`scenario: ${opts.id} [BLOCKED] checks=${requiredChecks.join(",")}`);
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
    .description("Verify zero open deferred debts remain on the target branch")
    .option("--repo <path>", "Repository path")
    .option("--branch <name>", "Target branch override")
    .action(async (opts: { repo?: string; branch?: string }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openLedgerLazy(ctx.dbPath);
      try {
        const session = opened.ledger.getLatestSession(ctx.canonicalRepoRoot);
        const branch = opts.branch ?? session?.targetBranch;
        if (!branch) {
          throw new CliError("NO_SESSION", "run `belay init` or pass --branch <name>.");
        }
        const debts = opened.ledger.listDebts({
          repoPath: ctx.canonicalRepoRoot,
          targetBranch: branch,
        });
        const promo = evaluateBranchPromotion({
          debts,
          repoPath: ctx.canonicalRepoRoot,
          targetBranch: branch,
        });
        console.log(
          `promote: allowed=${promo.allowed} audit=${promo.auditStatus}${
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
