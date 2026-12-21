import { existsSync } from "node:fs";
import path from "node:path";
import { createLocalHostPort, createLocalHostRouter } from "../adapters/local/host.ts";
import { createLocalClock, createLocalHash } from "../adapters/local/runtime.ts";
import { createSessionService, hasFailedLatestTierGate } from "../core/index.ts";
import { openStoresLazy, resolveRepoContext } from "./shared.ts";

export interface HookStopOptions {
  readonly repo?: string;
  readonly session?: string;
}

interface HookStopOutput {
  readonly decision: "allow" | "deny";
  readonly reason?: string;
  readonly blockers?: readonly string[];
  readonly next?: string;
}

function emitHookStop(output: HookStopOutput): void {
  process.stdout.write(`${JSON.stringify(output)}\n`);
}

function errorMessage(error: unknown): string {
  return (error instanceof Error ? error.message : String(error))
    .replace(/\s+/gu, " ")
    .trim()
    .slice(0, 240);
}

export async function runHookStop(options: HookStopOptions = {}): Promise<void> {
  try {
    await runHookStopInner(options);
  } catch (error) {
    emitHookStop({
      decision: "deny",
      reason: `HOOK_STOP_ERROR: ${errorMessage(error)}`,
      blockers: ["hook_stop_error"],
      next: "fix the repository or ledger error, then re-run `belay hook stop`",
    });
  }
}

async function runHookStopInner(options: HookStopOptions): Promise<void> {
  const ctx = await resolveRepoContext(options.repo);
  if (!existsSync(ctx.dbPath)) {
    emitHookStop({ decision: "allow" });
    return;
  }

  let opened: Awaited<ReturnType<typeof openStoresLazy>>;
  try {
    opened = await openStoresLazy(ctx.dbPath);
  } catch (error) {
    emitHookStop({
      decision: "deny",
      reason: `LEDGER_CORRUPT: ${errorMessage(error)}`,
      blockers: ["ledger_unreadable"],
      next: "repair or remove belay.db, then re-run `belay status`",
    });
    return;
  }

  try {
    const explicitId = (options.session ?? process.env.BELAY_SESSION_ID)?.trim();
    let sessions: ReturnType<typeof opened.stores.ledger.listActiveSessions>;
    if (explicitId !== undefined && explicitId.length > 0) {
      const found = opened.stores.ledger.getSessionById(explicitId);
      if (found === null) {
        emitHookStop({
          decision: "deny",
          reason: `SESSION_NOT_FOUND: session "${explicitId}" does not exist`,
          blockers: ["session_not_found"],
          next: "pass an existing active --session id or unset BELAY_SESSION_ID",
        });
        return;
      }
      if (found.repoPath !== ctx.canonicalRepoRoot) {
        emitHookStop({
          decision: "deny",
          reason: `SESSION_REPO_MISMATCH: session "${explicitId}" belongs to another repository`,
          blockers: ["session_repo_mismatch"],
          next: "target an active session for this repository or unset BELAY_SESSION_ID",
        });
        return;
      }
      if (found.status !== "active") {
        emitHookStop({
          decision: "deny",
          reason: `SESSION_NOT_ACTIVE: session "${explicitId}" is "${found.status}", not active`,
          blockers: ["session_not_active"],
          next: "target an active session or unset BELAY_SESSION_ID",
        });
        return;
      }
      sessions = [found];
    } else {
      sessions = opened.stores.ledger.listActiveSessions(ctx.canonicalRepoRoot);
    }
    if (sessions.length === 0) {
      emitHookStop({ decision: "allow" });
      return;
    }

    const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
    const sessionService = createSessionService({
      stores: opened.stores,
      hostRouter: createLocalHostRouter(host),
      clock: createLocalClock(),
      hash: createLocalHash(),
    });
    const blockers: string[] = [];
    for (const session of sessions) {
      const sid = session.sessionId;
      let live: Awaited<ReturnType<typeof sessionService.inspectLiveStatus>>;
      try {
        live = await sessionService.inspectLiveStatus({ sessionId: sid });
      } catch (error) {
        blockers.push(`${sid}:status_error(${errorMessage(error)})`);
        continue;
      }
      if (live.breaker?.status === "TRIPPED") {
        blockers.push(`${sid}:breaker_tripped(${live.breaker.tripReason ?? "unknown"})`);
      }
      if (live.requireAcceptanceScenarios && live.scenarioCounts.total === 0) {
        blockers.push(`${sid}:no_scenarios`);
      }
      if (live.scenarioCounts.fail > 0 || live.scenarioCounts.blocked > 0) {
        blockers.push(
          `${sid}:scenarios_incomplete(FAIL=${live.scenarioCounts.fail},BLOCKED=${live.scenarioCounts.blocked})`,
        );
      }
      if (live.staleScenarioIds.length > 0) {
        blockers.push(`${sid}:stale_scenarios(${live.staleScenarioIds.join(",")})`);
      }
      if (live.staleGateTiers.length > 0) {
        blockers.push(`${sid}:stale_gates(${live.staleGateTiers.join(",")})`);
      }
      for (const tier of live.missingRequiredGateTiers) {
        blockers.push(`${sid}:missing_gate:${tier}`);
      }
      if (live.protectedViolations.length > 0) {
        blockers.push(`${sid}:protected_violation(${live.protectedViolations.join(",")})`);
      }
      if (live.openBlockingFindings > 0) {
        blockers.push(`${sid}:open_blocking_findings(${live.openBlockingFindings})`);
      }
      if (live.openDebts.length > 0) {
        blockers.push(`${sid}:open_debts(${live.openDebts.map((d) => d.debtId).join(",")})`);
      }
      if (live.activeRounds.length > 0) {
        blockers.push(
          `${sid}:running_rounds(${live.activeRounds.map((r) => r.roundId).join(",")})`,
        );
      }
      const gateLedgers = opened.stores.workspace.listGateLedgers(sid);
      if (hasFailedLatestTierGate(gateLedgers) || live.auditStatus === "gate_failed") {
        blockers.push(`${sid}:gate_failed`);
      }
      const runningGates = gateLedgers.filter((gate) => gate.status === "running");
      if (runningGates.length > 0) {
        blockers.push(`${sid}:running_gates(${runningGates.map((g) => g.ledgerId).join(",")})`);
      }
      const uncleanedWorktrees = opened.stores.workspace
        .listWorktrees(sid)
        .filter((worktree) => worktree.status === "active" || worktree.status === "merged");
      if (uncleanedWorktrees.length > 0) {
        blockers.push(
          `${sid}:active_worktrees(${uncleanedWorktrees
            .map((w) => `${w.worktreeId}[${w.status}]`)
            .join(",")})`,
        );
      }
    }

    if (blockers.length === 0) {
      emitHookStop({ decision: "allow" });
      return;
    }
    emitHookStop({
      decision: "deny",
      reason: `BELAY_STOP_BLOCKED: ${blockers.length} blocker(s)`,
      blockers,
      next: "resolve blockers, then re-run `belay status` or finish/cleanup the session",
    });
  } catch (error) {
    emitHookStop({
      decision: "deny",
      reason: `LEDGER_CORRUPT: ${errorMessage(error)}`,
      blockers: ["ledger_unreadable"],
      next: "repair or remove belay.db, then re-run `belay status`",
    });
  } finally {
    opened.close();
  }
}
