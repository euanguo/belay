import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { DebtRecord, ExternalEvidenceReceipt } from "../src/domain/index.ts";
import {
  assertDeferrable,
  assessExternalReceipt,
  evaluateBranchPromotion,
} from "../src/kernel/index.ts";

const SHA = "a".repeat(40);
const FP = "b".repeat(64);
const ART = "c".repeat(64);

function makeReceipt(overrides: Partial<ExternalEvidenceReceipt> = {}): ExternalEvidenceReceipt {
  return {
    scenarioId: "SCN-01",
    producer: "e2e-runner",
    candidateSha: SHA,
    treeFingerprintDigest: FP,
    artifactDigest: ART,
    controlPassed: true,
    checks: { login: true, persist: true },
    durationMs: 1200,
    ...overrides,
  };
}

const EXPECT = {
  scenarioId: "SCN-01",
  expectedProducer: "e2e-runner",
  candidateSha: SHA,
  treeFingerprintDigest: FP,
  artifactDigest: ART,
  requiredChecks: ["login", "persist"],
  trustVerified: true,
};

describe("assessExternalReceipt", () => {
  it("passes only when trust, 4-tuple bindings, control, and all checks pass", () => {
    const res = assessExternalReceipt(makeReceipt(), EXPECT);
    assert.deepEqual(res, { verdict: "PASS", reasons: [] });
  });

  it("blocks untrusted receipts and mismatched bindings", () => {
    assert.equal(
      assessExternalReceipt(makeReceipt(), { ...EXPECT, trustVerified: false }).verdict,
      "BLOCKED",
    );
    assert.equal(
      assessExternalReceipt(makeReceipt({ scenarioId: "SCN-02" }), EXPECT).verdict,
      "BLOCKED",
    );
    assert.equal(
      assessExternalReceipt(makeReceipt({ producer: "other" }), EXPECT).verdict,
      "BLOCKED",
    );
    assert.equal(
      assessExternalReceipt(makeReceipt({ candidateSha: "d".repeat(40) }), EXPECT).verdict,
      "BLOCKED",
    );
    assert.equal(
      assessExternalReceipt(makeReceipt({ treeFingerprintDigest: "e".repeat(64) }), EXPECT).verdict,
      "BLOCKED",
    );
    assert.equal(
      assessExternalReceipt(makeReceipt({ artifactDigest: "f".repeat(64) }), EXPECT).verdict,
      "BLOCKED",
    );
    assert.equal(
      assessExternalReceipt(makeReceipt({ controlPassed: false }), EXPECT).verdict,
      "BLOCKED",
    );
    assert.equal(
      assessExternalReceipt(makeReceipt({ checks: { login: true } }), EXPECT).verdict,
      "BLOCKED",
    );
  });

  it("returns FAIL whenever any check is false", () => {
    const res = assessExternalReceipt(
      makeReceipt({ checks: { login: true, persist: false } }),
      EXPECT,
    );
    assert.equal(res.verdict, "FAIL");
    assert.deepEqual(res.reasons, ["CHECK_FAILED:persist"]);
  });
});

describe("debt guards & cross-session promotion block", () => {
  it("refuses deferring P0 and non-deferrable rules", () => {
    assert.equal(
      assertDeferrable({ severity: "P0", activeDebtCountOnBranch: 0 }).code,
      "P0_NOT_DEFERRABLE",
    );
    assert.equal(
      assertDeferrable({ violationRule: "protected_path", activeDebtCountOnBranch: 0 }).code,
      "RULE_NOT_DEFERRABLE",
    );
    assert.equal(
      assertDeferrable({ violationRule: "test_skipped", activeDebtCountOnBranch: 0 }).code,
      "RULE_NOT_DEFERRABLE",
    );
    assert.equal(
      assertDeferrable({ violationRule: "frozen_sibling_modified", activeDebtCountOnBranch: 0 })
        .code,
      "RULE_NOT_DEFERRABLE",
    );
  });

  it("enforces per-branch cap unless authorityGranted is true", () => {
    assert.equal(
      assertDeferrable({ severity: "P1", activeDebtCountOnBranch: 3 }).code,
      "DEBT_CAP_REACHED",
    );
    assert.equal(
      assertDeferrable({ severity: "P1", activeDebtCountOnBranch: 3, authorityGranted: true })
        .allowed,
      true,
    );
  });

  it("blocks promotion across sessions on same (repoPath, targetBranch)", () => {
    const debt: DebtRecord = {
      debtId: "dbt_abc123",
      repoPath: "/repos/sample-app",
      targetBranch: "main",
      originSessionId: "ses_old111",
      kind: "deferred_review",
      scopeRef: "rev_1",
      reason: "quota exhausted temporarily",
      createdAt: 1,
      resolvedBy: null,
      resolvedAt: null,
    };
    const sameBranch = evaluateBranchPromotion({
      debts: [debt],
      repoPath: "/repos/sample-app",
      targetBranch: "main",
    });
    assert.equal(sameBranch.allowed, false);
    assert.equal(sameBranch.auditStatus, "verified_with_debt");
    assert.deepEqual(sameBranch.blockingDebtIds, ["dbt_abc123"]);

    const otherBranch = evaluateBranchPromotion({
      debts: [debt],
      repoPath: "/repos/sample-app",
      targetBranch: "feat/x",
    });
    assert.equal(otherBranch.allowed, true);
    assert.equal(otherBranch.auditStatus, "verified");
  });
});
