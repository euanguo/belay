import { withScopedRepoLease } from "../adapters/local/lease.ts";
import { BelayServiceError, formatKv, formatToonTable } from "../core/index.ts";
import { emitAci, getAction, type HandlerContext, resolveSession } from "./handler-ctx.ts";
import {
  WorkspaceCheckpointSchema,
  WorkspaceCommitSchema,
  WorkspaceDebtAddSchema,
  WorkspaceDebtListSchema,
  WorkspaceFingerprintSchema,
  WorkspaceRollbackSchema,
  WorkspaceVerifyTreeSchema,
  WorkspaceWorktreeCleanupSchema,
  WorkspaceWorktreeCreateSchema,
  WorkspaceWorktreeListSchema,
  WorkspaceWorktreeMergeSchema,
} from "./schemas-ops.ts";

export async function handleWorkspaceTool(ctx: HandlerContext, rawArgs: unknown): Promise<string> {
  const rt = await ctx.getRuntime();
  const action = getAction(rawArgs);
  const emit = (spillName: string, text: string, format?: "concise" | "detailed") =>
    emitAci(rt, spillName, text, format);
  const withLease = <T>(
    sessionId: string,
    allowDelegation: boolean,
    fn: () => Promise<T>,
  ): Promise<T> =>
    withScopedRepoLease(
      {
        canonicalRepoRoot: ctx.repoCtx.canonicalRepoRoot,
        dbPath: ctx.repoCtx.dbPath,
        sessionId,
        ownerPid: process.pid,
        ...(allowDelegation ? { repoPath: ctx.repoCtx.repoPath } : {}),
        allowDelegation,
      },
      fn,
    );

  if (action === "fingerprint") {
    const args = WorkspaceFingerprintSchema.parse(rawArgs);
    const res = await rt.services.workspace.fingerprint({ repoPath: ctx.repoCtx.repoPath });
    return emit(
      "workspace-fingerprint",
      formatKv([
        ["digest", res.treeFingerprintDigest],
        ["head", res.fingerprint.headSha ?? "unborn"],
        ["tree", res.fingerprint.treeSha ?? "none"],
        ["dirty", res.fingerprint.dirty],
      ]),
      args.format,
    );
  }
  if (action === "checkpoint") {
    const args = WorkspaceCheckpointSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const cp = await withLease(session.sessionId, true, () =>
      rt.services.workspace.checkpoint({
        sessionId: session.sessionId,
        repoPath: ctx.repoCtx.repoPath,
        ...(args.label !== undefined ? { label: args.label } : {}),
      }),
    );
    return emit(
      "workspace-checkpoint",
      formatKv([
        ["checkpoint_id", cp.checkpointId],
        ["sha", cp.sha],
        ["ref", cp.refName],
      ]),
      args.format,
    );
  }
  if (action === "rollback") {
    const args = WorkspaceRollbackSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const res = await withLease(session.sessionId, true, () =>
      rt.services.workspace.rollback({
        sessionId: session.sessionId,
        repoPath: ctx.repoCtx.repoPath,
        ...(args.targetSha !== undefined ? { targetSha: args.targetSha } : {}),
      }),
    );
    return emit("workspace-rollback", formatKv([["head_sha", res.headSha]]), args.format);
  }
  if (action === "worktree_create") {
    const args = WorkspaceWorktreeCreateSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const wt = await withLease(session.sessionId, false, () =>
      rt.services.workspace.worktreeCreate({
        sessionId: session.sessionId,
        repoPath: ctx.repoCtx.repoPath,
        label: args.label,
        ...(args.baseRef !== undefined ? { baseRef: args.baseRef } : {}),
      }),
    );
    return emit(
      "worktree-create",
      formatKv([
        ["worktree_id", wt.worktreeId],
        ["branch", wt.branch],
        ["path", wt.worktreePath],
        ["base_sha", wt.baseSha],
      ]),
      args.format,
    );
  }
  if (action === "worktree_list") {
    const args = WorkspaceWorktreeListSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const rows = rt.services.workspace.worktreeList({ sessionId: session.sessionId });
    return emit(
      "worktree-list",
      formatToonTable(
        "worktrees",
        ["id", "status", "label", "branch", "path"],
        rows.map((w) => [w.worktreeId, w.status, w.label, w.branch, w.worktreePath]),
      ),
      args.format,
    );
  }
  if (action === "worktree_merge") {
    const args = WorkspaceWorktreeMergeSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const res = await withLease(session.sessionId, false, () =>
      rt.services.workspace.worktreeMerge({
        sessionId: session.sessionId,
        worktreeId: args.worktreeId,
        ...(args.message !== undefined ? { message: args.message } : {}),
        ...(args.expectedHeadSha !== undefined ? { expectedHeadSha: args.expectedHeadSha } : {}),
      }),
    );
    return emit(
      "worktree-merge",
      formatKv([
        ["worktree_id", res.worktree.worktreeId],
        ["status", res.worktree.status],
        ["head_sha", res.merge.headSha ?? "none"],
      ]),
      args.format,
    );
  }
  if (action === "worktree_cleanup") {
    const args = WorkspaceWorktreeCleanupSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const res = await withLease(session.sessionId, false, () =>
      rt.services.workspace.worktreeCleanup({
        sessionId: session.sessionId,
        worktreeId: args.worktreeId,
        ...(args.deleteBranch !== undefined ? { deleteBranch: args.deleteBranch } : {}),
        ...(args.force !== undefined ? { force: args.force } : {}),
      }),
    );
    return emit(
      "worktree-cleanup",
      formatKv([
        ["worktree_id", res.worktree.worktreeId],
        ["cleaned", res.cleaned],
        ["branch_deleted", res.branchDeleted],
      ]),
      args.format,
    );
  }
  if (action === "commit") {
    const args = WorkspaceCommitSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const res = await withLease(session.sessionId, true, () =>
      rt.services.workspace.commit({
        sessionId: session.sessionId,
        repoPath: ctx.repoCtx.repoPath,
        message: args.message,
        ...(args.paths !== undefined ? { paths: args.paths } : {}),
        ...(args.expectedHeadSha !== undefined ? { expectedHeadSha: args.expectedHeadSha } : {}),
        ...(args.justifications !== undefined ? { justifications: args.justifications } : {}),
        ...(args.reversibility !== undefined ? { reversibility: args.reversibility } : {}),
      }),
    );
    return emit(
      "workspace-commit",
      formatKv([
        ["commit_id", res.commit.commitId],
        ["sha", res.commit.sha],
        ["branch", res.commit.branch],
        ["files", res.commit.paths.length],
        ["excused", res.excusedFindings.length],
      ]),
      args.format,
    );
  }
  if (action === "verify_tree") {
    const args = WorkspaceVerifyTreeSchema.parse(rawArgs);
    const res = await rt.services.workspace.verifyTreeInvariant({
      repoPath: ctx.repoCtx.repoPath,
      expectedTreeSha: args.expectedTreeSha,
      ...(args.expectedTreeContentDigest !== undefined
        ? { expectedTreeContentDigest: args.expectedTreeContentDigest }
        : {}),
    });
    return emit(
      "workspace-verify-tree",
      formatKv([
        ["ok", res.ok],
        ["expectedTreeSha", res.expectedTreeSha],
        ["actualTreeSha", res.actualTreeSha ?? "none"],
        ["dirty", res.dirty],
        ["untrackedCount", res.untrackedCount],
        ["actualTreeContentDigest", res.actualTreeContentDigest],
        ["reasons", res.reasons.join("; ") || "none"],
      ]),
      args.format,
    );
  }
  if (action === "debt_add") {
    const args = WorkspaceDebtAddSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const debt = await withLease(session.sessionId, false, () =>
      rt.services.workspace.debtAdd({
        sessionId: session.sessionId,
        repoPath: ctx.repoCtx.repoPath,
        kind: args.kind,
        scopeRef: args.scopeRef,
        reason: args.reason,
      }),
    );
    return emit(
      "debt-add",
      formatKv([
        ["debt_id", debt.debtId],
        ["kind", debt.kind],
        ["branch", debt.targetBranch],
        ["scope", debt.scopeRef],
      ]),
      args.format,
    );
  }
  if (action === "debt_list") {
    const args = WorkspaceDebtListSchema.parse(rawArgs);
    const session = resolveSession(rt.stores, ctx.repoCtx.canonicalRepoRoot, args.sessionId);
    const debts = rt.services.workspace.debtList({
      repoPath: session.repoPath,
      targetBranch: session.targetBranch,
      onlyOpen: args.onlyOpen ?? true,
    });
    return emit(
      "debt-list",
      formatToonTable(
        "debts",
        ["id", "state", "kind", "scope"],
        debts.map((d) => [
          d.debtId,
          d.resolvedAt === null ? "open" : "resolved",
          d.kind,
          d.scopeRef,
        ]),
      ),
      args.format,
    );
  }
  throw new BelayServiceError("INVALID_INPUT", `Unknown belay_workspace action "${action}".`);
}
