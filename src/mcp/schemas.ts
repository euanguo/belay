import { z } from "zod";
import {
  AntiGoodhartRuleIdSchema,
  BenchmarkRequirementSchema,
  DebtKindSchema,
  DecisionInputSchema,
  DecisionKindSchema,
  DecisionOutcomeSchema,
  FindingKeySchema,
  FindingSeveritySchema,
  GateLedgerIdSchema,
  GateTierSchema,
  GitCommitShaSchema,
  GitRefSchema,
  LensTagSchema,
  MinBlockingSeveritySchema,
  ReversibilitySchema,
  ReviewDiffScopeInputSchema,
  ReviewFindingStatusSchema,
  ReviewIsolationModeSchema,
  ReviewRoundIdSchema,
  ReviewRoundModeSchema,
  ReviewSubmissionSchema,
  ScenarioIdSchema,
  SeatKeySchema,
  SessionIdSchema,
  Sha256HexSchema,
  WorktreeIdSchema,
} from "../domain/index.ts";

export type McpRole = "parent" | "worker";

const FormatSchema = z.enum(["concise", "detailed"]);

export const CommitJustificationSchema = z.strictObject({
  ruleId: AntiGoodhartRuleIdSchema,
  path: z.string().trim().min(1).max(4096),
  reason: z.string().trim().min(8).max(1000),
});

export const ReviewSeatSpecSchema = z.strictObject({
  seatKey: SeatKeySchema,
  providerId: z.string().trim().min(1).max(120).optional(),
  model: z.string().trim().min(1).max(200).optional(),
  reasoningLevel: z.string().trim().min(1).max(64).optional(),
  templateId: z.string().trim().min(1).max(120).optional(),
  lens: LensTagSchema.optional(),
  reviewGuidanceId: z.string().trim().min(1).max(64).optional(),
  instructions: z.string().trim().min(1).max(4000).optional(),
  instructionsFile: z.string().trim().min(1).max(4096).optional(),
  skillNames: z.array(z.string().trim().min(1).max(120)).max(5).optional(),
});

// ---------------------------------------------------------------------------
// Top-level MCP tool schemas (`z.strictObject` -> `additionalProperties: false`)
// ---------------------------------------------------------------------------

export const SessionToolSchema = z.strictObject({
  action: z.enum([
    "init",
    "status",
    "list",
    "finish",
    "skills",
    "resume",
    "decision_add",
    "decision_list",
  ]),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  title: z.string().trim().min(1).max(240).optional(),
  targetBranch: z.string().trim().min(1).max(200).optional(),
  limit: z.number().int().min(1).max(500).optional(),
  status: z.enum(["completed", "paused", "abandoned"]).optional(),
  summary: z.string().trim().max(4000).optional(),
  op: z.enum(["list", "audit"]).optional(),
  dirPath: z.string().trim().min(1).max(4096).optional(),
  includeGlobal: z.boolean().optional(),
  minBlockingSeverity: MinBlockingSeveritySchema.optional(),
  decision: DecisionInputSchema.optional(),
  kind: DecisionKindSchema.optional(),
  outcome: DecisionOutcomeSchema.optional(),
  reversibility: ReversibilitySchema.optional(),
  onlyActive: z.boolean().optional(),
});

const PARENT_VERIFY_ACTIONS = [
  "audit",
  "gate_run",
  "gate_status",
  "gate_cancel",
  "scenario_add",
  "scenario_list",
  "accept_run",
  "accept_verify",
] as const;

const WORKER_VERIFY_ACTIONS = [
  "audit",
  "gate_run",
  "gate_status",
  "gate_cancel",
  "scenario_list",
  "accept_run",
  "accept_verify",
] as const;

function buildVerifyToolSchema<const T extends readonly [string, ...string[]]>(actions: T) {
  return z.strictObject({
    action: z.enum(actions),
    format: FormatSchema.optional(),
    sessionId: SessionIdSchema.optional(),
    baseRef: GitRefSchema.optional(),
    scopeGlobs: z.array(z.string().trim().min(1)).optional(),
    strictLangs: z.boolean().optional(),
    tier: GateTierSchema.optional(),
    waitSec: z.number().nonnegative().max(3600).optional(),
    force: z.boolean().optional(),
    ledgerId: GateLedgerIdSchema.optional(),
    scenarioId: ScenarioIdSchema.optional(),
    title: z.string().trim().min(1).max(240).optional(),
    expectedProducer: z.string().trim().min(1).max(120).optional(),
    requiredChecks: z.array(z.string().trim().min(1).max(120)).min(1).max(64).optional(),
    seam: z.string().trim().min(1).max(120).optional(),
    catches: z.array(z.string().trim().min(1).max(200)).max(8).optional(),
    misses: z.array(z.string().trim().min(1).max(200)).max(8).optional(),
    benchmarkRequirement: BenchmarkRequirementSchema.optional(),
    producerId: z.string().trim().min(1).max(120).optional(),
    receiptPath: z.string().trim().min(1).max(4096).optional(),
    artifactPath: z.string().trim().min(1).max(4096).optional(),
  });
}

export const VerifyToolParentSchema = buildVerifyToolSchema(PARENT_VERIFY_ACTIONS);
export const VerifyToolWorkerSchema = buildVerifyToolSchema(WORKER_VERIFY_ACTIONS);

export const ReviewToolSchema = z.strictObject({
  action: z.enum(["start", "status", "cancel", "findings", "dispute"]),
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
  lens: LensTagSchema.optional(),
  roundId: ReviewRoundIdSchema.optional(),
  reason: z.string().trim().min(1).max(2000).optional(),
  status: ReviewFindingStatusSchema.optional(),
  severity: FindingSeveritySchema.optional(),
  findingKey: FindingKeySchema.optional(),
  limit: z.number().int().min(1).max(500).optional(),
});

export const WorkspaceToolSchema = z.strictObject({
  action: z.enum([
    "fingerprint",
    "checkpoint",
    "rollback",
    "worktree_create",
    "worktree_list",
    "worktree_merge",
    "worktree_cleanup",
    "commit",
    "verify_tree",
    "debt_add",
    "debt_list",
  ]),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  label: z.string().trim().min(1).max(200).optional(),
  targetSha: GitCommitShaSchema.optional(),
  baseRef: GitRefSchema.optional(),
  worktreeId: WorktreeIdSchema.optional(),
  message: z.string().trim().min(1).max(4000).optional(),
  expectedHeadSha: GitCommitShaSchema.optional(),
  deleteBranch: z.boolean().optional(),
  force: z.boolean().optional(),
  paths: z.array(z.string().trim().min(1).max(4096)).min(1).optional(),
  justifications: z.array(CommitJustificationSchema).optional(),
  reversibility: ReversibilitySchema.optional(),
  expectedTreeSha: GitCommitShaSchema.optional(),
  expectedTreeContentDigest: Sha256HexSchema.optional(),
  kind: DebtKindSchema.optional(),
  scopeRef: z.string().trim().min(1).max(256).optional(),
  reason: z.string().trim().min(8).max(2000).optional(),
  onlyOpen: z.boolean().optional(),
});

export const SubmitReviewToolSchema = ReviewSubmissionSchema;

// ---------------------------------------------------------------------------
// Per-action strict schemas (reject unrelated/extra fields per action)
// ---------------------------------------------------------------------------

export const SessionInitSchema = z.strictObject({
  action: z.literal("init"),
  format: FormatSchema.optional(),
  title: z.string().trim().min(1).max(240),
  targetBranch: z.string().trim().min(1).max(200).optional(),
});
export const SessionStatusSchema = z.strictObject({
  action: z.literal("status"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
});
export const SessionListSchema = z.strictObject({
  action: z.literal("list"),
  format: FormatSchema.optional(),
  limit: z.number().int().min(1).max(500).optional(),
});
export const SessionFinishSchema = z.strictObject({
  action: z.literal("finish"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  status: z.enum(["completed", "paused", "abandoned"]),
  summary: z.string().trim().max(4000).optional(),
});
export const SessionSkillsSchema = z.strictObject({
  action: z.literal("skills"),
  format: FormatSchema.optional(),
  op: z.enum(["list", "audit"]),
  dirPath: z.string().trim().min(1).max(4096).optional(),
  includeGlobal: z.boolean().optional(),
});

export const SessionResumeSchema = z.strictObject({
  action: z.literal("resume"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  minBlockingSeverity: MinBlockingSeveritySchema.optional(),
});
export const SessionDecisionAddSchema = z.strictObject({
  action: z.literal("decision_add"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  decision: DecisionInputSchema,
});
export const SessionDecisionListSchema = z.strictObject({
  action: z.literal("decision_list"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  kind: DecisionKindSchema.optional(),
  outcome: DecisionOutcomeSchema.optional(),
  reversibility: ReversibilitySchema.optional(),
  onlyActive: z.boolean().optional(),
  limit: z.number().int().min(1).max(500).optional(),
});

export const VerifyAuditSchema = z.strictObject({
  action: z.literal("audit"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  baseRef: GitRefSchema.optional(),
  scopeGlobs: z.array(z.string().trim().min(1)).optional(),
  strictLangs: z.boolean().optional(),
});
export const VerifyGateRunSchema = z.strictObject({
  action: z.literal("gate_run"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  tier: GateTierSchema,
  waitSec: z.number().nonnegative().max(3600).optional(),
  force: z.boolean().optional(),
});
export const VerifyGateStatusSchema = z.strictObject({
  action: z.literal("gate_status"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  ledgerId: GateLedgerIdSchema.optional(),
});
export const VerifyGateCancelSchema = z.strictObject({
  action: z.literal("gate_cancel"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  ledgerId: GateLedgerIdSchema,
});
export const VerifyScenarioAddSchema = z.strictObject({
  action: z.literal("scenario_add"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  scenarioId: ScenarioIdSchema,
  title: z.string().trim().min(1).max(240),
  expectedProducer: z.string().trim().min(1).max(120),
  requiredChecks: z.array(z.string().trim().min(1).max(120)).min(1).max(64),
  seam: z.string().trim().min(1).max(120).optional(),
  catches: z.array(z.string().trim().min(1).max(200)).max(8).optional(),
  misses: z.array(z.string().trim().min(1).max(200)).max(8).optional(),
  benchmarkRequirement: BenchmarkRequirementSchema.optional(),
});
export const VerifyScenarioListSchema = z.strictObject({
  action: z.literal("scenario_list"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
});
export const VerifyAcceptRunSchema = z.strictObject({
  action: z.literal("accept_run"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  scenarioId: ScenarioIdSchema,
  producerId: z.string().trim().min(1).max(120),
});
export const VerifyAcceptVerifySchema = z.strictObject({
  action: z.literal("accept_verify"),
  format: FormatSchema.optional(),
  sessionId: SessionIdSchema.optional(),
  scenarioId: ScenarioIdSchema,
  receiptPath: z.string().trim().min(1).max(4096),
  artifactPath: z.string().trim().min(1).max(4096).optional(),
});

export function toMcpJsonSchema(schema: z.ZodType): Record<string, unknown> {
  const json = z.toJSONSchema(schema) as Record<string, unknown>;
  const { $schema: _omitted, ...rest } = json;
  return rest;
}
