import type { AuditStatus, DebtRecord, FindingSeverity } from "../domain/index.ts";

/** Rules that can NEVER be converted into deferred_debt. */
export const NON_DEFERRABLE_VIOLATIONS = [
  "protected_path",
  "test_skipped",
  "test_only",
  "frozen_sibling_modified",
  "frozen_sibling_deleted",
] as const;

export const DEFAULT_MAX_DEFERRED_DEBT_PER_BRANCH = 3;

export function assertDeferrable(input: {
  readonly severity?: FindingSeverity;
  readonly violationRule?: string;
  readonly activeDebtCountOnBranch: number;
  readonly maxDeferredDebtPerBranch?: number;
  readonly authorityGranted?: boolean;
}): { readonly allowed: boolean; readonly code?: string; readonly reason?: string } {
  if (input.severity === "P0") {
    return {
      allowed: false,
      code: "P0_NOT_DEFERRABLE",
      reason: "P0 findings cannot be deferred as debt",
    };
  }
  if (
    input.violationRule &&
    (NON_DEFERRABLE_VIOLATIONS as readonly string[]).includes(input.violationRule)
  ) {
    return {
      allowed: false,
      code: "RULE_NOT_DEFERRABLE",
      reason: `violation "${input.violationRule}" cannot be deferred as debt`,
    };
  }
  const cap = input.maxDeferredDebtPerBranch ?? DEFAULT_MAX_DEFERRED_DEBT_PER_BRANCH;
  if (input.activeDebtCountOnBranch >= cap && input.authorityGranted !== true) {
    return {
      allowed: false,
      code: "DEBT_CAP_REACHED",
      reason: `active deferred debt on branch reached cap (${cap}); resolve existing debt or authorize via AuthorityPort`,
    };
  }
  return { allowed: true };
}

export function openDebtsForBranch(
  debts: readonly DebtRecord[],
  repoPath: string,
  targetBranch: string,
): readonly DebtRecord[] {
  return debts.filter(
    (debt) =>
      debt.resolvedAt === null && debt.repoPath === repoPath && debt.targetBranch === targetBranch,
  );
}

export function evaluateBranchPromotion(input: {
  readonly debts: readonly DebtRecord[];
  readonly repoPath: string;
  readonly targetBranch: string;
}): {
  readonly allowed: boolean;
  readonly auditStatus: AuditStatus;
  readonly blockingDebtIds: readonly string[];
} {
  const open = openDebtsForBranch(input.debts, input.repoPath, input.targetBranch);
  if (open.length === 0) {
    return { allowed: true, auditStatus: "verified", blockingDebtIds: [] };
  }
  return {
    allowed: false,
    auditStatus: "verified_with_debt",
    blockingDebtIds: open.map((debt) => debt.debtId),
  };
}
