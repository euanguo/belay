#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import path from "node:path";
import { createLocalClock, createLocalHash } from "../adapters/local/runtime.ts";
import { openLocalSqlite } from "../adapters/local/sqlite.ts";
import { createBelayLedger } from "../core/index.ts";
import { BELAY_BRANDING, DebtKindSchema, FindingSeveritySchema } from "../domain/index.ts";
import { assertDeferrable, evaluateBranchPromotion, openDebtsForBranch } from "../kernel/index.ts";

function parseArgs(argv: readonly string[]): {
  readonly positionals: string[];
  readonly flags: Map<string, string | true>;
} {
  const positionals: string[] = [];
  const flags = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === undefined) continue;
    if (token.startsWith("--")) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        flags.set(key, next);
        i += 1;
      } else {
        flags.set(key, true);
      }
    } else {
      positionals.push(token);
    }
  }
  return { positionals, flags };
}

function getFlag(flags: Map<string, string | true>, key: string): string | undefined {
  const value = flags.get(key);
  return typeof value === "string" ? value : undefined;
}

function detectBranch(repoPath: string): string {
  try {
    const out = execFileSync("git", ["branch", "--show-current"], {
      cwd: repoPath,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    return out || "HEAD";
  } catch {
    return "main";
  }
}

function printHelp(): void {
  console.log(
    [
      `${BELAY_BRANDING.displayName} (${BELAY_BRANDING.cliBin}) — minimal verification & anti-drift harness`,
      "",
      "Commands:",
      "  init [--branch <name>] [--title <text>]",
      "  status [--json]",
      "  scenario add --id <id> --title <text> --producer <name> --checks a,b",
      "  scenario list [--json]",
      "  debt add --kind deferred_review|deferred_gate|deferred_scenario --scope <ref> --reason <text> [--severity P1] [--rule <id>]",
      "  debt list [--all] [--json]",
      "  debt resolve --id <dbt_id> --by <evidence-ref>",
      "  promote-check [--branch <name>]",
      "  doctor",
    ].join("\n"),
  );
}

function main(): void {
  const { positionals, flags } = parseArgs(process.argv.slice(2));
  const [cmd, sub] = positionals;
  if (!cmd || cmd === "help" || flags.has("help") || flags.has("h")) {
    printHelp();
    return;
  }

  const repoPath = path.resolve(getFlag(flags, "repo") ?? process.cwd());
  const dbPath = path.join(repoPath, BELAY_BRANDING.dataDirName, BELAY_BRANDING.dbFileName);

  if (cmd === "doctor") {
    console.log(
      [
        `belay: ok`,
        `node: ${process.version}`,
        `repo: ${repoPath}`,
        `db: ${dbPath}`,
        `branch: ${detectBranch(repoPath)}`,
      ].join("\n"),
    );
    return;
  }

  const handle = openLocalSqlite(dbPath);
  try {
    const ledger = createBelayLedger(handle.db);
    ledger.init();
    const clock = createLocalClock();
    const hash = createLocalHash();

    if (cmd === "init") {
      const now = clock.nowMs();
      const sessionId = hash.randomId("ses");
      const branch = getFlag(flags, "branch") ?? detectBranch(repoPath);
      const title = getFlag(flags, "title") ?? "Default session";
      ledger.putSession({
        sessionId,
        repoPath,
        targetBranch: branch,
        title,
        status: "active",
        baseSha: null,
        checkpointSha: null,
        createdAt: now,
        updatedAt: now,
      });
      ledger.appendEvent({
        eventId: hash.randomId("evt"),
        sessionId,
        eventType: "session_initialized",
        payload: { branch, title },
        nowMs: now,
      });
      console.log(`session: ${sessionId} [active] branch=${branch} db=${dbPath}`);
      return;
    }

    const session = ledger.getLatestSession(repoPath);
    if (!session) {
      console.error("Error (NO_SESSION): run `belay init` first.");
      process.exitCode = 1;
      return;
    }

    if (cmd === "status") {
      const scenarios = ledger.listScenarios(session.sessionId);
      const debts = ledger.listDebts({
        repoPath,
        targetBranch: session.targetBranch,
        onlyOpen: true,
      });
      const passCount = scenarios.filter((s) => s.verdict === "PASS").length;
      const failCount = scenarios.filter((s) => s.verdict === "FAIL").length;
      const blockedCount = scenarios.filter((s) => s.verdict === "BLOCKED").length;
      const promo = evaluateBranchPromotion({
        debts,
        repoPath,
        targetBranch: session.targetBranch,
      });
      if (flags.has("json")) {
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
      return;
    }

    if (cmd === "scenario" && sub === "add") {
      const scenarioId = getFlag(flags, "id");
      const title = getFlag(flags, "title");
      const producer = getFlag(flags, "producer");
      const checksRaw = getFlag(flags, "checks");
      if (!scenarioId || !title || !producer || !checksRaw) {
        console.error(
          "Error (MISSING_ARGS): --id, --title, --producer, and --checks are required.",
        );
        process.exitCode = 1;
        return;
      }
      const requiredChecks = checksRaw
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      ledger.putScenario({
        scenarioId,
        sessionId: session.sessionId,
        repoPath,
        title,
        expectedProducer: producer,
        requiredChecks,
        verdict: "BLOCKED",
        lastReceiptDigest: null,
        updatedAt: clock.nowMs(),
      });
      console.log(`scenario: ${scenarioId} [BLOCKED] checks=${requiredChecks.join(",")}`);
      return;
    }

    if (cmd === "scenario" && sub === "list") {
      const scenarios = ledger.listScenarios(session.sessionId);
      if (flags.has("json")) {
        console.log(JSON.stringify(scenarios, null, 2));
        return;
      }
      console.log(`scenarios[${scenarios.length}]:`);
      for (const s of scenarios) {
        console.log(`  ${s.scenarioId} | ${s.verdict} | ${s.expectedProducer} | ${s.title}`);
      }
      return;
    }

    if (cmd === "debt" && sub === "add") {
      const rawKind = getFlag(flags, "kind");
      const scopeRef = getFlag(flags, "scope");
      const reason = getFlag(flags, "reason");
      if (!rawKind || !scopeRef || !reason) {
        console.error(
          "Error (MISSING_ARGS): --kind, --scope, and --reason (>=8 chars) are required.",
        );
        process.exitCode = 1;
        return;
      }
      const kind = DebtKindSchema.parse(rawKind);
      const rawSeverity = getFlag(flags, "severity");
      const severity = rawSeverity ? FindingSeveritySchema.parse(rawSeverity) : undefined;
      const violationRule = getFlag(flags, "rule");
      const active = openDebtsForBranch(
        ledger.listDebts({ repoPath, targetBranch: session.targetBranch }),
        repoPath,
        session.targetBranch,
      );
      const check = assertDeferrable({
        ...(severity ? { severity } : {}),
        ...(violationRule ? { violationRule } : {}),
        activeDebtCountOnBranch: active.length,
      });
      if (!check.allowed) {
        console.error(`Error (${check.code}): ${check.reason}`);
        process.exitCode = 1;
        return;
      }
      const debtId = hash.randomId("dbt");
      ledger.putDebt({
        debtId,
        repoPath,
        targetBranch: session.targetBranch,
        originSessionId: session.sessionId,
        kind,
        scopeRef,
        reason,
        createdAt: clock.nowMs(),
        resolvedBy: null,
        resolvedAt: null,
      });
      console.log(`debt: ${debtId} [${kind}] branch=${session.targetBranch}`);
      return;
    }

    if (cmd === "debt" && sub === "list") {
      const debts = ledger.listDebts({
        repoPath,
        targetBranch: session.targetBranch,
        onlyOpen: !flags.has("all"),
      });
      if (flags.has("json")) {
        console.log(JSON.stringify(debts, null, 2));
        return;
      }
      console.log(`debts[${debts.length}]:`);
      for (const d of debts) {
        console.log(
          `  ${d.debtId} | ${d.resolvedAt === null ? "open" : "resolved"} | ${d.kind} | ${d.scopeRef}`,
        );
      }
      return;
    }

    if (cmd === "debt" && sub === "resolve") {
      const debtId = getFlag(flags, "id");
      const by = getFlag(flags, "by");
      if (!debtId || !by) {
        console.error("Error (MISSING_ARGS): --id and --by are required.");
        process.exitCode = 1;
        return;
      }
      const updated = ledger.resolveDebt(debtId, by, clock.nowMs());
      if (!updated) {
        console.error(`Error (DEBT_NOT_OPEN): ${debtId} not found or already resolved.`);
        process.exitCode = 1;
        return;
      }
      console.log(`debt resolved: ${debtId} by=${by}`);
      return;
    }

    if (cmd === "promote-check") {
      const branch = getFlag(flags, "branch") ?? session.targetBranch;
      const debts = ledger.listDebts({ repoPath, targetBranch: branch });
      const promo = evaluateBranchPromotion({ debts, repoPath, targetBranch: branch });
      console.log(
        `promote: allowed=${promo.allowed} audit=${promo.auditStatus}${
          promo.blockingDebtIds.length ? ` blocking=${promo.blockingDebtIds.join(",")}` : ""
        }`,
      );
      if (!promo.allowed) process.exitCode = 1;
      return;
    }

    printHelp();
    process.exitCode = 2;
  } finally {
    handle.close();
  }
}

main();
