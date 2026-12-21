import {
  runRegisteredProducerAccept,
  verifySignedReceiptAccept,
} from "../adapters/local/accept.ts";
import { createLocalClock, createLocalHash } from "../adapters/local/runtime.ts";
import {
  BelayServiceError,
  formatKv,
  formatToonTable,
  recordProtectedViolation,
  recordProtectedViolationCleared,
} from "../core/index.ts";
import { extractCanonicalTreeAnchor } from "../domain/index.ts";
import { hashCanonicalJson } from "../host/index.ts";
import { resolveNativeRealPath } from "../host/support/fs-safe.ts";
import { emitAci, getAction, type HandlerContext, resolveSession } from "./handler-ctx.ts";
import {
  VerifyAcceptRunSchema,
  VerifyAcceptVerifySchema,
  VerifyAuditSchema,
  VerifyGateCancelSchema,
  VerifyGateRunSchema,
  VerifyGateStatusSchema,
  VerifyScenarioAddSchema,
  VerifyScenarioListSchema,
} from "./schemas.ts";

function normalizeRepoPath(targetPath: string): string {
  try {
    return resolveNativeRealPath(targetPath);
  } catch {
    return targetPath;
  }
}

export async function handleVerifyTool(ctx: HandlerContext, rawArgs: unknown): Promise<string> {
  const rt = await ctx.getRuntime();
  const action = getAction(rawArgs);
  if (action === "audit") {
    const args = VerifyAuditSchema.parse(rawArgs);
    const latest =
      args.sessionId !== undefined
        ? resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId)
        : (rt.stores.ledger.listActiveSessions(ctx.repoCtx.canonicalRepoRoot)[0] ??
          rt.stores.ledger.getLatestSession(ctx.repoCtx.canonicalRepoRoot));
    const baseRef = args.baseRef ?? latest?.baseSha ?? null;
    const trusted = await rt.host.loadTrustedConfig({ repoPath: ctx.repoCtx.repoPath, baseRef });
    const report = await rt.host.evaluateAntiGoodhart({
      repoPath: ctx.repoCtx.repoPath,
      baseRef,
      config: trusted.config,
      ...(args.scopeGlobs !== undefined ? { scopeGlobs: args.scopeGlobs } : {}),
      strictLangs: args.strictLangs === true,
    });
    if (latest !== null) {
      const fp = await rt.host.captureFingerprint({ repoPath: ctx.repoCtx.repoPath });
      const treeContentDigest = hashCanonicalJson(extractCanonicalTreeAnchor(fp));
      const violationCtx = {
        stores: rt.stores,
        clock: createLocalClock(),
        hash: createLocalHash(),
      };
      const protectedPaths = report.findings
        .filter((finding) => finding.ruleId === "protected_path")
        .map((finding) => finding.path);
      const isMainRepo =
        ctx.repoCtx.isGitRepo &&
        normalizeRepoPath(ctx.repoCtx.repoPath) ===
          normalizeRepoPath(ctx.repoCtx.canonicalRepoRoot);
      const canClear =
        isMainRepo &&
        args.baseRef === undefined &&
        args.scopeGlobs === undefined &&
        latest.status === "active";
      if (protectedPaths.length > 0) {
        recordProtectedViolation(violationCtx, {
          sessionId: latest.sessionId,
          repoPath: latest.repoPath,
          headSha: fp.headSha,
          treeContentDigest,
          paths: protectedPaths,
          source: "audit",
        });
      } else if (canClear) {
        recordProtectedViolationCleared(violationCtx, {
          sessionId: latest.sessionId,
          repoPath: latest.repoPath,
          headSha: fp.headSha,
          treeContentDigest,
          source: "audit",
        });
      }
    }
    const summary = formatKv([
      ["base", report.baseRef ?? "unborn"],
      ["has_blocking", report.hasBlocking],
      ["findings", report.findings.length],
      ["degraded_langs", report.degradedLanguages.join(",") || "none"],
    ]);
    const table = formatToonTable(
      "findings",
      ["severity", "rule", "path", "line", "evidence"],
      report.findings.map((f) => [f.severity, f.ruleId, f.path, f.line ?? "-", f.evidence]),
    );
    return emitAci(rt, "verify-audit", `${summary}\n${table}`, args.format);
  }
  if (action === "gate_run") {
    const args = VerifyGateRunSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const res = await rt.services.gate.run({
      sessionId: session.sessionId,
      repoPath: ctx.repoCtx.repoPath,
      tier: args.tier,
      ...(args.waitSec !== undefined ? { waitSec: args.waitSec } : {}),
      ...(args.force !== undefined ? { force: args.force } : {}),
    });
    return emitAci(
      rt,
      "gate-run",
      formatKv([
        ["ledger_id", res.ledger.ledgerId],
        ["tier", res.ledger.tier],
        ["status", res.ledger.status],
        ["reused", res.reused],
        ["async_wakeup", res.asyncWakeup],
        ["job_id", res.ledger.jobId],
        ["log_path", res.ledger.logPath],
      ]),
      args.format,
    );
  }
  if (action === "gate_status") {
    const args = VerifyGateStatusSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const before =
      args.ledgerId !== undefined
        ? rt.stores.workspace.getGateLedger(args.ledgerId)
        : rt.stores.workspace.getLatestGateLedger(session.sessionId);
    const wasRunning =
      before !== null && before.sessionId === session.sessionId && before.status === "running";
    const ledger = await rt.services.gate.status({
      sessionId: session.sessionId,
      ...(args.ledgerId !== undefined ? { ledgerId: args.ledgerId } : {}),
    });
    if (
      wasRunning &&
      (ledger.status === "passed" || ledger.status === "failed" || ledger.status === "timed_out")
    ) {
      // One observed running→terminal transition drives the terminal side-effect claim so the
      // interactive breaker is fed exactly once. `GATE_NOT_FOUND` still throws above, keeping
      // the Wave L2 read-only-poll invariant (a missing ledger never touches the breaker).
      try {
        await rt.lifecycle.reconcileGate({
          sessionId: session.sessionId,
          ledgerId: ledger.ledgerId,
        });
      } catch {
        /* a status poll must stay read-only even if a lifecycle side effect fails */
      }
    }
    const header = formatKv([
      ["ledger_id", ledger.ledgerId],
      ["tier", ledger.tier],
      ["status", ledger.status],
      ["job_id", ledger.jobId],
      ["log_path", ledger.logPath],
    ]);
    const table = formatToonTable(
      "commands",
      ["exit", "ms", "timed_out", "command"],
      ledger.commandResults.map((c) => [c.exitCode ?? "-", c.durationMs, c.timedOut, c.command]),
    );
    return emitAci(rt, "gate-status", `${header}\n${table}`, args.format);
  }
  if (action === "gate_cancel") {
    const args = VerifyGateCancelSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const ledger = await rt.services.gate.cancel({
      sessionId: session.sessionId,
      ledgerId: args.ledgerId,
    });
    return emitAci(
      rt,
      "gate-cancel",
      formatKv([
        ["ledger_id", ledger.ledgerId],
        ["status", ledger.status],
      ]),
      args.format,
    );
  }
  if (action === "scenario_add") {
    const args = VerifyScenarioAddSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    rt.stores.ledger.putScenario({
      scenarioId: args.scenarioId,
      sessionId: session.sessionId,
      repoPath: ctx.repoCtx.canonicalRepoRoot,
      title: args.title,
      expectedProducer: args.expectedProducer,
      requiredChecks: args.requiredChecks,
      ...(args.seam !== undefined ? { seam: args.seam } : {}),
      ...(args.catches !== undefined ? { catches: args.catches } : {}),
      ...(args.misses !== undefined ? { misses: args.misses } : {}),
      ...(args.benchmarkRequirement !== undefined
        ? { benchmarkRequirement: args.benchmarkRequirement }
        : {}),
      verdict: "BLOCKED",
      lastReceiptDigest: null,
      updatedAt: createLocalClock().nowMs(),
    });
    return emitAci(
      rt,
      "scenario-add",
      formatKv([
        ["scenario", args.scenarioId],
        ["verdict", "BLOCKED"],
        ["producer", args.expectedProducer],
        ["checks", args.requiredChecks.join(",")],
      ]),
      args.format,
    );
  }
  if (action === "scenario_list") {
    const args = VerifyScenarioListSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const scenarios = rt.stores.ledger.listScenarios(session.sessionId);
    return emitAci(
      rt,
      "scenario-list",
      formatToonTable(
        "scenarios",
        ["id", "verdict", "producer", "checks", "title"],
        scenarios.map((s) => [
          s.scenarioId,
          s.verdict,
          s.expectedProducer,
          s.requiredChecks.join("|"),
          s.title,
        ]),
      ),
      args.format,
    );
  }
  if (action === "accept_run") {
    const args = VerifyAcceptRunSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const res = await runRegisteredProducerAccept({
      ledger: rt.stores.ledger,
      sessionId: session.sessionId,
      sessionBaseSha: session.baseSha,
      repoPath: ctx.repoCtx.repoPath,
      isGitRepo: ctx.repoCtx.isGitRepo,
      scenarioId: args.scenarioId,
      producerId: args.producerId,
    });
    return emitAci(
      rt,
      "accept-run",
      formatKv([
        ["scenario", args.scenarioId],
        ["verdict", res.assessment.verdict],
        ["exit_code", res.exitCode],
        ["receipt", res.receiptDigest ?? "none"],
        ["reasons", res.assessment.reasons.join(",") || "none"],
      ]),
      args.format,
    );
  }
  if (action === "accept_verify") {
    const args = VerifyAcceptVerifySchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const res = await verifySignedReceiptAccept({
      ledger: rt.stores.ledger,
      sessionId: session.sessionId,
      repoPath: ctx.repoCtx.repoPath,
      scenarioId: args.scenarioId,
      receiptPath: args.receiptPath,
      ...(args.artifactPath !== undefined ? { artifactPath: args.artifactPath } : {}),
    });
    return emitAci(
      rt,
      "accept-verify",
      formatKv([
        ["scenario", args.scenarioId],
        ["verdict", res.assessment.verdict],
        ["signature_valid", res.signatureValid],
        ["receipt", res.receiptDigest],
        ["reasons", res.assessment.reasons.join(",") || "none"],
      ]),
      args.format,
    );
  }
  throw new BelayServiceError("INVALID_INPUT", `Unknown belay_verify action "${action}".`);
}
