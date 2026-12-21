import {
  BelayServiceError,
  DEFAULT_RUBRIC_VERSION,
  formatKv,
  formatSessionStatus,
  formatToonTable,
} from "../core/index.ts";
import { DEFAULT_LENS_TAG } from "../domain/index.ts";
import { emitAci, getAction, type HandlerContext, resolveSession } from "./handler-ctx.ts";
import {
  SessionDecisionAddSchema,
  SessionDecisionListSchema,
  SessionFinishSchema,
  SessionInitSchema,
  SessionListSchema,
  SessionResumeSchema,
  SessionSkillsSchema,
  SessionStatusSchema,
  SubmitReviewToolSchema,
} from "./schemas.ts";
import {
  ReviewCancelSchema,
  ReviewDisputeSchema,
  ReviewFindingsSchema,
  ReviewStartSchema,
  ReviewStatusSchema,
} from "./schemas-ops.ts";

export async function handleSessionTool(ctx: HandlerContext, rawArgs: unknown): Promise<string> {
  const rt = await ctx.getRuntime();
  const action = getAction(rawArgs);
  if (action === "init") {
    const args = SessionInitSchema.parse(rawArgs);
    const fp = await rt.host.captureFingerprint({ repoPath: ctx.repoCtx.repoPath });
    const session = rt.services.session.init({
      repoPath: ctx.repoCtx.canonicalRepoRoot,
      targetBranch: args.targetBranch ?? ctx.repoCtx.branch,
      title: args.title,
      baseSha: fp.headSha,
    });
    return emitAci(
      rt,
      "session-init",
      formatKv([
        ["session", session.sessionId],
        ["status", session.status],
        ["branch", session.targetBranch],
        ["base_sha", session.baseSha ?? "unborn"],
        ["title", session.title],
      ]),
      args.format,
    );
  }
  if (action === "status") {
    const args = SessionStatusSchema.parse(rawArgs);
    const s = await rt.services.session.inspectLiveStatus({
      repoPath: ctx.repoCtx.canonicalRepoRoot,
      ...(args.sessionId !== undefined ? { sessionId: args.sessionId } : {}),
    });
    return emitAci(rt, "session-status", formatSessionStatus(s), args.format);
  }
  if (action === "list") {
    const args = SessionListSchema.parse(rawArgs);
    const sessions = rt.services.session.list({
      repoPath: ctx.repoCtx.canonicalRepoRoot,
      ...(args.limit !== undefined ? { limit: args.limit } : {}),
    });
    return emitAci(
      rt,
      "session-list",
      formatToonTable(
        "sessions",
        ["id", "status", "branch", "title"],
        sessions.map((s) => [s.sessionId, s.status, s.targetBranch, s.title]),
      ),
      args.format,
    );
  }
  if (action === "finish") {
    const args = SessionFinishSchema.parse(rawArgs);
    const res = await rt.services.session.finish({
      repoPath: ctx.repoCtx.canonicalRepoRoot,
      ...(args.sessionId !== undefined ? { sessionId: args.sessionId } : {}),
      status: args.status,
      ...(args.summary !== undefined ? { summary: args.summary } : {}),
    });
    return emitAci(
      rt,
      "session-finish",
      formatKv([
        ["session", res.session.sessionId],
        ["status", res.session.status],
        ["cancelled_rounds", res.cancelledRoundIds.length],
        ["warnings", res.warnings.length > 0 ? res.warnings.join(" | ") : "none"],
      ]),
      args.format,
    );
  }
  if (action === "resume") {
    const args = SessionResumeSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    return rt.services.decision.buildResume({
      sessionId: session.sessionId,
      format: args.format ?? "concise",
      ...(args.minBlockingSeverity !== undefined
        ? { minBlockingSeverity: args.minBlockingSeverity }
        : {}),
    });
  }
  if (action === "decision_add") {
    const args = SessionDecisionAddSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const fp = await rt.host.captureFingerprint({ repoPath: ctx.repoCtx.repoPath });
    const res = rt.services.decision.add({
      sessionId: session.sessionId,
      actorKind: "agent",
      decision: args.decision,
      headSha: fp.headSha,
    });
    return emitAci(
      rt,
      "session-decision-add",
      formatKv([
        ["decision", res.decision.decisionId],
        ["seq", res.decision.seq],
        ["kind", res.decision.kind],
        ["outcome", res.decision.outcome],
        ["reversibility", res.decision.reversibility],
        ["warning", res.warning ?? "none"],
      ]),
      args.format,
    );
  }
  if (action === "decision_list") {
    const args = SessionDecisionListSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const rows = rt.services.decision.list({
      sessionId: session.sessionId,
      ...(args.kind !== undefined ? { kind: args.kind } : {}),
      ...(args.outcome !== undefined ? { outcome: args.outcome } : {}),
      ...(args.reversibility !== undefined ? { reversibility: args.reversibility } : {}),
      ...(args.onlyActive !== undefined ? { onlyActive: args.onlyActive } : {}),
      ...(args.limit !== undefined ? { limit: args.limit } : {}),
    });
    return emitAci(
      rt,
      "session-decision-list",
      formatToonTable(
        "decisions",
        ["id", "seq", "kind", "outcome", "rev", "actor", "title"],
        rows.map((row) => [
          row.decisionId,
          row.seq,
          row.kind,
          row.outcome,
          row.reversibility,
          row.actorKind,
          row.title,
        ]),
      ),
      args.format,
    );
  }
  if (action === "skills") {
    const args = SessionSkillsSchema.parse(rawArgs);
    if (args.op === "list") {
      const skills = await rt.host.listSkills({
        repoPath: ctx.repoCtx.repoPath,
        ...(args.includeGlobal !== undefined ? { includeGlobal: args.includeGlobal } : {}),
      });
      return emitAci(
        rt,
        "skills-list",
        formatToonTable(
          "skills",
          ["name", "source", "root"],
          skills.map((s) => [s.name, s.source, s.rootDir]),
        ),
        args.format,
      );
    }
    if (args.dirPath !== undefined) {
      const findings = await rt.host.auditSkillDirectory({
        repoPath: ctx.repoCtx.repoPath,
        dirPath: args.dirPath,
      });
      return emitAci(
        rt,
        "skills-audit",
        formatToonTable(
          "findings",
          ["severity", "rule", "file", "evidence"],
          findings.map((f) => [f.severity, f.ruleId, f.file, f.evidence]),
        ),
        args.format,
      );
    }
    const skills = await rt.host.listSkills({
      repoPath: ctx.repoCtx.repoPath,
      ...(args.includeGlobal !== undefined ? { includeGlobal: args.includeGlobal } : {}),
    });
    const bundles = await rt.host.resolveSkillBundles({
      repoPath: ctx.repoCtx.repoPath,
      names: skills.map((s) => s.name),
    });
    const findings = bundles.flatMap((b) => b.auditFindings);
    return emitAci(
      rt,
      "skills-audit",
      formatToonTable(
        "findings",
        ["severity", "rule", "file", "evidence"],
        findings.map((f) => [f.severity, f.ruleId, f.file, f.evidence]),
      ),
      args.format,
    );
  }
  throw new BelayServiceError("INVALID_INPUT", `Unknown belay_session action "${action}".`);
}

export async function handleReviewTool(ctx: HandlerContext, rawArgs: unknown): Promise<string> {
  const rt = await ctx.getRuntime();
  const action = getAction(rawArgs);
  if (action === "start") {
    const args = ReviewStartSchema.parse(rawArgs);
    if (args.rubric !== undefined && args.rubric !== DEFAULT_RUBRIC_VERSION) {
      throw new BelayServiceError(
        "UNSUPPORTED_RUBRIC",
        `Unsupported review rubric "${args.rubric}". Supported: ${DEFAULT_RUBRIC_VERSION}.`,
      );
    }
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const seats = (args.seats ?? []).map((seat) => ({
      seatKey: seat.seatKey,
      ...(seat.providerId !== undefined ? { providerId: seat.providerId } : {}),
      ...(seat.model !== undefined ? { model: seat.model } : {}),
      ...(seat.reasoningLevel !== undefined ? { reasoningLevel: seat.reasoningLevel } : {}),
      ...(seat.templateId !== undefined ? { templateId: seat.templateId } : {}),
      ...(seat.lens !== undefined ? { lens: seat.lens } : {}),
      ...(seat.reviewGuidanceId !== undefined ? { reviewGuidanceId: seat.reviewGuidanceId } : {}),
      ...(seat.instructions !== undefined ? { instructions: seat.instructions } : {}),
      ...(seat.instructionsFile !== undefined ? { instructionsFile: seat.instructionsFile } : {}),
      ...(seat.skillNames !== undefined ? { skillNames: seat.skillNames } : {}),
    }));
    const res = await rt.services.review.start({
      sessionId: session.sessionId,
      repoPath: ctx.repoCtx.repoPath,
      seats,
      ...(args.rubric !== undefined ? { rubric: args.rubric } : {}),
      ...(args.isolationMode !== undefined ? { isolationMode: args.isolationMode } : {}),
      ...(args.mode !== undefined ? { mode: args.mode } : {}),
      ...(args.targetFindingKeys !== undefined
        ? { targetFindingKeys: args.targetFindingKeys }
        : {}),
      ...(args.softTimeoutMin !== undefined ? { softTimeoutMin: args.softTimeoutMin } : {}),
      ...(args.hardTimeoutMin !== undefined ? { hardTimeoutMin: args.hardTimeoutMin } : {}),
      ...(args.intent !== undefined ? { intent: args.intent } : {}),
      ...(args.diffBaseRef !== undefined ? { diffBaseRef: args.diffBaseRef } : {}),
      ...(args.diffScope !== undefined ? { diffScope: args.diffScope } : {}),
    });
    rt.lifecycle.scheduleRoundWatchdog(res.round);
    return emitAci(
      rt,
      "review-start",
      formatKv([
        ["round_id", res.round.roundId],
        ["mode", res.round.mode ?? "review"],
        ["status", res.round.status],
        ["rubric", res.round.rubricVersion],
        ["isolation", res.round.isolationMode],
        ["diff_scope", res.round.diffScope ?? "wave"],
        ["seats", res.seats.map((s) => `${s.seatKey}:${s.status}`).join(",")],
        ["warnings", res.warnings.length > 0 ? res.warnings.join(" | ") : "none"],
      ]),
      args.format,
    );
  }
  if (action === "status") {
    const args = ReviewStatusSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const res = rt.services.review.status({
      sessionId: session.sessionId,
      ...(args.roundId !== undefined ? { roundId: args.roundId } : {}),
    });
    const head = formatKv([
      ["round_id", res.round.roundId],
      ["mode", res.round.mode ?? "review"],
      ["status", res.round.status],
      ["isolation", res.round.isolationMode],
      ["summary", res.round.summary],
    ]);
    const table = formatToonTable(
      "seats",
      ["seat", "lens", "status", "verdict", "model"],
      res.seats.map((s) => [s.seatKey, s.lens, s.status, s.verdict ?? "-", s.model]),
    );
    return emitAci(rt, "review-status", `${head}\n${table}`, args.format);
  }
  if (action === "cancel") {
    const args = ReviewCancelSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const res = await rt.services.review.cancel({
      sessionId: session.sessionId,
      roundId: args.roundId,
      ...(args.reason !== undefined ? { reason: args.reason } : {}),
    });
    rt.lifecycle.clearRoundWatchdog(res.round.roundId);
    return emitAci(
      rt,
      "review-cancel",
      formatKv([
        ["round_id", res.round.roundId],
        ["status", res.round.status],
        ["warnings", res.warnings.length > 0 ? res.warnings.join(" | ") : "none"],
      ]),
      args.format,
    );
  }
  if (action === "findings") {
    const args = ReviewFindingsSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const rows = rt.services.review.findings({
      sessionId: session.sessionId,
      ...(args.status !== undefined ? { status: args.status } : {}),
      ...(args.severity !== undefined ? { severity: args.severity } : {}),
      ...(args.findingKey !== undefined ? { findingKey: args.findingKey } : {}),
      ...(args.lens !== undefined ? { lens: args.lens } : {}),
      ...(args.limit !== undefined ? { limit: args.limit } : {}),
    });
    return emitAci(
      rt,
      "review-findings",
      formatToonTable(
        "findings",
        ["key", "severity", "status", "resolution", "corrob", "lenses", "class", "file", "title"],
        rows.map((f) => [
          f.findingKey,
          f.severity,
          f.status,
          f.resolutionKind ?? "-",
          f.corroboratedCount ?? 1,
          (f.raisedByLenses ?? [DEFAULT_LENS_TAG]).join("|"),
          f.defectClass,
          f.file ?? "-",
          f.title,
        ]),
      ),
      args.format,
    );
  }
  if (action === "dispute") {
    const args = ReviewDisputeSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const finding = rt.services.review.dispute({
      sessionId: session.sessionId,
      findingKey: args.findingKey,
      reason: args.reason,
    });
    return emitAci(
      rt,
      "review-dispute",
      formatKv([
        ["finding_key", finding.findingKey],
        ["status", finding.status],
        ["dispute_count", finding.disputeCount],
      ]),
      args.format,
    );
  }
  throw new BelayServiceError("INVALID_INPUT", `Unknown belay_review action "${action}".`);
}

export async function handleSubmitReviewTool(
  ctx: HandlerContext,
  rawArgs: unknown,
): Promise<string> {
  if (ctx.seatAuth.kind !== "seat") {
    throw new BelayServiceError("INVALID_SEAT_TOKEN", "No active blind-review seat token.");
  }
  const submission = SubmitReviewToolSchema.parse(rawArgs);
  if (submission.roundId !== ctx.seatAuth.roundId || submission.seatKey !== ctx.seatAuth.seatKey) {
    throw new BelayServiceError(
      "INVALID_SEAT_TOKEN",
      "Submission roundId/seatKey does not match assigned seat token.",
    );
  }
  const rt = await ctx.getRuntime();
  const res = await rt.services.review.submitSeat({
    token: ctx.seatAuth.token,
    submission,
  });
  if (res.round.status !== "running") {
    // Guarded by `terminal_handled_at`: side effects + wakeup run exactly once even if a
    // host also reconciles the same round concurrently.
    await rt.lifecycle.onReviewRoundSettled(res.round.roundId);
  }
  return emitAci(
    rt,
    "submit-review",
    formatKv([
      ["round_id", res.round.roundId],
      ["round_status", res.round.status],
      ["seat", res.seat.seatKey],
      ["seat_status", res.seat.status],
      ["verdict", res.seat.verdict ?? "none"],
    ]),
    "concise",
  );
}
