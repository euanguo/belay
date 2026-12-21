import { z } from "zod";
import {
  DebtKindSchema,
  FindingKeySchema,
  FindingSeveritySchema,
  GitCommitShaSchema,
  GitRefSchema,
  LensTagSchema,
  ReversibilitySchema,
  ReviewDiffScopeInputSchema,
  ReviewFindingStatusSchema,
  ReviewIsolationModeSchema,
  ReviewRoundIdSchema,
  ReviewRoundModeSchema,
  SessionIdSchema,
  Sha256HexSchema,
  WorktreeIdSchema,
} from "../domain/index.ts";
import { CommitJustificationSchema, ReviewSeatSpecSchema } from "./schemas.ts";

const FormatSchema = z.enum(["concise", "detailed"]);

// ---------------------------------------------------------------------------
// Per-action strict schemas for `belay_review` and `belay_workspace`
// ---------------------------------------------------------------------------

export const ReviewStartSchema = z.strictObject({
  action: z.literal("start"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  seats: z.array(ReviewSeatSpecSchema).min(1).optional(),
  rubric: z.string().trim().min(1).max(120).optional(),
  isolationMode: ReviewIsolationModeSchema.optional(),
  mode: ReviewRoundModeSchema.optional(),
  targetFindingKeys: z.array(FindingKeySchema).min(1).max(10).optional(),
  softTimeoutMin: z.number().positive().max(240).optional(),
  hardTimeoutMin: z.number().positive().max(480).optional(),
  intent: z.string().trim().min(1).max(500).optional(),
  diffBaseRef: z.string().trim().min(1).max(256).optional(),
  diffScope: ReviewDiffScopeInputSchema.optional(),
});
export const ReviewStatusSchema = z.strictObject({
  action: z.literal("status"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  roundId: ReviewRoundIdSchema.optional(),
});
export const ReviewCancelSchema = z.strictObject({
  action: z.literal("cancel"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  roundId: ReviewRoundIdSchema,
  reason: z.string().trim().min(1).max(2000).optional(),
});
export const ReviewFindingsSchema = z.strictObject({
  action: z.literal("findings"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  status: ReviewFindingStatusSchema.optional(),
  severity: FindingSeveritySchema.optional(),
  findingKey: FindingKeySchema.optional(),
  lens: LensTagSchema.optional(),
  limit: z.number().int().min(1).max(500).optional(),
});
export const ReviewDisputeSchema = z.strictObject({
  action: z.literal("dispute"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  findingKey: FindingKeySchema,
  reason: z.string().trim().min(8).max(2000),
});

export const WorkspaceFingerprintSchema = z.strictObject({
  action: z.literal("fingerprint"),
  format: FormatSchema.optional(),
});
export const WorkspaceCheckpointSchema = z.strictObject({
  action: z.literal("checkpoint"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  label: z.string().trim().min(1).max(200).optional(),
});
export const WorkspaceRollbackSchema = z.strictObject({
  action: z.literal("rollback"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  targetSha: GitCommitShaSchema.optional(),
});
export const WorkspaceWorktreeCreateSchema = z.strictObject({
  action: z.literal("worktree_create"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  label: z.string().trim().min(1).max(200),
  baseRef: GitRefSchema.optional(),
});
export const WorkspaceWorktreeListSchema = z.strictObject({
  action: z.literal("worktree_list"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
});
export const WorkspaceWorktreeMergeSchema = z.strictObject({
  action: z.literal("worktree_merge"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  worktreeId: WorktreeIdSchema,
  message: z.string().trim().min(1).max(4000).optional(),
  expectedHeadSha: GitCommitShaSchema.optional(),
});
export const WorkspaceWorktreeCleanupSchema = z.strictObject({
  action: z.literal("worktree_cleanup"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  worktreeId: WorktreeIdSchema,
  deleteBranch: z.boolean().optional(),
  force: z.boolean().optional(),
});
export const WorkspaceCommitSchema = z.strictObject({
  action: z.literal("commit"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  message: z.string().trim().min(1).max(4000),
  paths: z.array(z.string().trim().min(1).max(4096)).min(1).optional(),
  expectedHeadSha: GitCommitShaSchema.optional(),
  justifications: z.array(CommitJustificationSchema).optional(),
  reversibility: ReversibilitySchema.optional(),
});
export const WorkspaceVerifyTreeSchema = z.strictObject({
  action: z.literal("verify_tree"),
  format: FormatSchema.optional(),
  expectedTreeSha: GitCommitShaSchema,
  expectedTreeContentDigest: Sha256HexSchema.optional(),
});
export const WorkspaceDebtAddSchema = z.strictObject({
  action: z.literal("debt_add"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  kind: DebtKindSchema,
  scopeRef: z.string().trim().min(1).max(256),
  reason: z.string().trim().min(8).max(2000),
});
export const WorkspaceDebtListSchema = z.strictObject({
  action: z.literal("debt_list"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  onlyOpen: z.boolean().optional(),
});
