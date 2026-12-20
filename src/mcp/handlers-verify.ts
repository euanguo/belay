import {
  runRegisteredProducerAccept,
  verifySignedReceiptAccept,
} from "../adapters/local/accept.ts";
import { createLocalClock } from "../adapters/local/runtime.ts";
import { BelayServiceError, formatKv, formatToonTable } from "../core/index.ts";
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

export async function handleVerifyTool(ctx: HandlerContext, rawArgs: unknown): Promise<string> {
  const rt = await ctx.getRuntime();
  const action = getAction(rawArgs);
  if (action === "audit") {
    const args = VerifyAuditSchema.parse(rawArgs);
    const latest =
      args.sessionId !== undefined
        ? resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId)
        : rt.stores.ledger.getLatestSession(ctx.repoCtx.canonicalRepoRoot);
    const baseRef = args.baseRef ?? latest?.baseSha ?? null;
    const trusted = await rt.host.loadTrustedConfig({ repoPath: ctx.repoCtx.repoPath, baseRef });
    const report = await rt.host.evaluateAntiGoodhart({
      repoPath: ctx.repoCtx.repoPath,
      baseRef,
      config: trusted.config,
      ...(args.scopeGlobs !== undefined ? { scopeGlobs: args.scopeGlobs } : {}),
      strictLangs: args.strictLangs === true,
    });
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
        ["job_id", res.ledger.jobId],
        ["log_path", res.ledger.logPath],
      ]),
      args.format,
    );
  }
  if (action === "gate_status") {
    const args = VerifyGateStatusSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const ledger = await rt.services.gate.status({
      sessionId: session.sessionId,
      ...(args.ledgerId !== undefined ? { ledgerId: args.ledgerId } : {}),
    });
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
