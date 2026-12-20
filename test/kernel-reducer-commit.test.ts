import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { AntiGoodhartReport, DebtRecord, ReviewFindingRecord } from "../src/domain/index.ts";
import {
  deriveCanonicalFindingKey,
  evaluateCommitReadiness,
  isBlockingFinding,
  reduceReviewRound,
} from "../src/kernel/index.ts";

describe("kernel finding-reducer", () => {
  it("deduplicates cross-seat findings, never downgrades P0, and merges evidence", () => {
    const result = reduceReviewRound({
      sessionId: "ses_abcdef123456",
      roundId: "rvr_round00001",
      existing: [],
      requiredSeats: ["seat-a", "seat-b"],
      seatStatuses: { "seat-a": "submitted", "seat-b": "submitted" },
      now: 1000,
      submissions: [
        {
          seatKey: "seat-a",
          findings: [
            {
              defectClass: "auth_scope_escalation",
              severity: "P0",
              title: "Missing tenant scope filter",
              detail: "Query omits tenantId filter on update path.",
              file: "./src/api/items.ts",
              line: 42,
              symbol: "updateItem",
              evidence: "items.ts:42 missing WHERE tenant_id = ?",
            },
          ],
          closures: [],
        },
        {
          seatKey: "seat-b",
          findings: [
            {
              defectClass: "auth_scope_escalation",
              severity: "P2",
              title: "Tenant check looks weak",
              detail: "Update endpoint does not enforce tenant ownership consistently.",
              file: "src/api/items.ts",
              line: 44,
              symbol: "updateItem",
              evidence: "No ownership assertion before db.update()",
            },
          ],
          closures: [],
        },
      ],
    });

    assert.equal(result.findings.length, 1);
    const finding = result.findings[0];
    assert.ok(finding);
    assert.equal(finding.severity, "P0");
    assert.deepEqual(finding.raisedBy, ["seat-a", "seat-b"]);
    assert.equal(finding.evidence.length, 2);
    assert.equal(result.openP0, 1);
    assert.equal(result.openBlocking, 1);
    assert.equal(result.roundStatus, "failed");
    assert.equal(
      finding.findingKey,
      deriveCanonicalFindingKey({
        defectClass: "auth_scope_escalation",
        file: "src/api/items.ts",
        symbol: "updateItem",
      }),
    );
  });

  it("deduplicates by line bucket when symbol is absent and handles explicit closures across rounds", () => {
    const r1 = reduceReviewRound({
      sessionId: "ses_abcdef123456",
      roundId: "rvr_round00001",
      existing: [],
      requiredSeats: ["seat-a", "seat-b"],
      seatStatuses: { "seat-a": "submitted", "seat-b": "submitted" },
      now: 1000,
      submissions: [
        {
          seatKey: "seat-a",
          findings: [
            {
              defectClass: "lifecycle",
              severity: "P1",
              title: "Missing unlock",
              detail: "Lock not released on throw.",
              file: "src/lock.ts",
              line: 6,
            },
          ],
          closures: [],
        },
        {
          seatKey: "seat-b",
          findings: [
            {
              defectClass: "lifecycle",
              severity: "P2",
              title: "Unlock omitted",
              detail: "Release should run in finally.",
              file: "src/lock.ts",
              line: 9,
            },
          ],
          closures: [],
        },
      ],
    });

    assert.equal(r1.findings.length, 1);
    const key = r1.findings[0]?.findingKey ?? "";
    assert.ok(key.length > 0);

    // Silence in round 2 must NOT close the finding.
    const r2Silent = reduceReviewRound({
      sessionId: "ses_abcdef123456",
      roundId: "rvr_round00002",
      existing: r1.findings,
      requiredSeats: ["seat-a", "seat-b"],
      seatStatuses: { "seat-a": "submitted", "seat-b": "submitted" },
      now: 2000,
      submissions: [
        { seatKey: "seat-a", findings: [], closures: [] },
        { seatKey: "seat-b", findings: [], closures: [] },
      ],
    });
    assert.equal(r2Silent.openBlocking, 1);
    assert.equal(r2Silent.roundStatus, "failed");

    // Cross-seat veto rejects closure if the other seat still raises it.
    const r2Veto = reduceReviewRound({
      sessionId: "ses_abcdef123456",
      roundId: "rvr_round00002",
      existing: r1.findings,
      requiredSeats: ["seat-a", "seat-b"],
      seatStatuses: { "seat-a": "submitted", "seat-b": "submitted" },
      now: 2000,
      submissions: [
        {
          seatKey: "seat-a",
          findings: [],
          closures: [
            { findingKey: key, proof: "Moved unlock into finally block at src/lock.ts:12" },
          ],
        },
        {
          seatKey: "seat-b",
          findings: [
            {
              defectClass: "lifecycle",
              severity: "P1",
              title: "Still missing unlock",
              detail: "Second branch returns early without unlock.",
              file: "src/lock.ts",
              line: 8,
            },
          ],
          closures: [],
        },
      ],
    });
    assert.equal(r2Veto.rejectedClosures[0]?.reason, "cross_seat_veto");
    assert.equal(r2Veto.roundStatus, "failed");

    // Explicit valid closure with no veto closes the finding and passes the round.
    const r3Pass = reduceReviewRound({
      sessionId: "ses_abcdef123456",
      roundId: "rvr_round00003",
      existing: r2Veto.findings,
      requiredSeats: ["seat-a", "seat-b"],
      seatStatuses: { "seat-a": "submitted", "seat-b": "submitted" },
      now: 3000,
      submissions: [
        {
          seatKey: "seat-a",
          findings: [],
          closures: [
            { findingKey: key, proof: "Verified unlock executes in finally on all paths" },
          ],
        },
        { seatKey: "seat-b", findings: [], closures: [] },
      ],
    });
    assert.equal(r3Pass.openBlocking, 0);
    assert.equal(r3Pass.roundStatus, "passed");
    assert.equal(r3Pass.findings[0]?.status, "closed");

    // Still running when a required seat has not submitted.
    const rPending = reduceReviewRound({
      sessionId: "ses_abcdef123456",
      roundId: "rvr_round00004",
      existing: r3Pass.findings,
      requiredSeats: ["seat-a", "seat-b"],
      seatStatuses: { "seat-a": "submitted", "seat-b": "running" },
      now: 4000,
      submissions: [],
    });
    assert.equal(rPending.roundStatus, "running");
  });

  it("treats disputed P0 as blocking while P3 never blocks", () => {
    assert.equal(isBlockingFinding({ severity: "P0", status: "disputed" }), true);
    assert.equal(isBlockingFinding({ severity: "P3", status: "open" }), false);
  });
});

describe("kernel commit-guard", () => {
  const cleanReport: AntiGoodhartReport = {
    baseRef: "HEAD",
    findings: [],
    hasBlocking: false,
    degradedLanguages: [],
  };

  it("blocks empty message, STALE_HEAD, protected path, and unexcusable P0 rules", () => {
    const empty = evaluateCommitReadiness({
      message: "   ",
      repoPath: "/repo",
      targetBranch: "main",
      actualHeadSha: "a".repeat(40),
    });
    assert.equal(empty.ok, false);
    assert.equal(empty.code, "EMPTY_COMMIT_MESSAGE");

    const stale = evaluateCommitReadiness({
      message: "feat: ok",
      repoPath: "/repo",
      targetBranch: "main",
      expectedHeadSha: "a".repeat(40),
      actualHeadSha: "b".repeat(40),
      antiGoodhart: cleanReport,
    });
    assert.equal(stale.ok, false);
    assert.equal(stale.code, "STALE_HEAD");

    const protectedHit = evaluateCommitReadiness({
      message: "feat: touch config",
      repoPath: "/repo",
      targetBranch: "main",
      actualHeadSha: "a".repeat(40),
      antiGoodhart: {
        baseRef: "HEAD",
        hasBlocking: true,
        degradedLanguages: [],
        findings: [
          {
            ruleId: "protected_path",
            severity: "P0",
            path: ".belay/config.json",
            evidence: "modified protected file",
            suggestion: "revert it",
          },
        ],
      },
      justifications: [
        { ruleId: "protected_path", path: ".belay/config.json", reason: "trying to excuse p0" },
      ],
    });
    assert.equal(protectedHit.ok, false);
    assert.equal(protectedHit.code, "PROTECTED_VIOLATION");

    const testSkipped = evaluateCommitReadiness({
      message: "feat: skip test",
      repoPath: "/repo",
      targetBranch: "main",
      actualHeadSha: "a".repeat(40),
      antiGoodhart: {
        baseRef: "HEAD",
        hasBlocking: true,
        degradedLanguages: [],
        findings: [
          {
            ruleId: "test_skipped",
            severity: "P0",
            path: "test/app.test.ts",
            evidence: "it.skip found",
            suggestion: "remove skip",
          },
        ],
      },
      justifications: [
        { ruleId: "test_skipped", path: "test/app.test.ts", reason: "trying to excuse skip" },
      ],
    });
    assert.equal(testSkipped.ok, false);
    assert.equal(testSkipped.code, "ANTI_GOODHART_FAILED");
  });

  it("blocks open branch debt on protected branch, allows excused P1, and allows clean commit", () => {
    const debt: DebtRecord = {
      debtId: "dbt_abcdef123456",
      repoPath: "/repo",
      targetBranch: "main",
      originSessionId: "ses_abcdef123456",
      kind: "deferred_review",
      scopeRef: "f1",
      reason: "defer non-p0 review follow-up",
      createdAt: 1000,
      resolvedBy: null,
      resolvedAt: null,
    };

    const blockedByDebt = evaluateCommitReadiness({
      message: "feat: release",
      repoPath: "/repo",
      targetBranch: "main",
      protectedBranches: ["main", "dev"],
      expectedHeadSha: "a".repeat(40),
      actualHeadSha: "a".repeat(40),
      antiGoodhart: cleanReport,
      debts: [debt],
    });
    assert.equal(blockedByDebt.ok, false);
    assert.equal(blockedByDebt.code, "OPEN_BRANCH_DEBT");

    // Unprotected feature branch is not blocked by main branch debt.
    const featureOk = evaluateCommitReadiness({
      message: "feat: wip",
      repoPath: "/repo",
      targetBranch: "feat/slice-1",
      protectedBranches: ["main"],
      actualHeadSha: "a".repeat(40),
      antiGoodhart: {
        baseRef: "HEAD",
        hasBlocking: true,
        degradedLanguages: [],
        findings: [
          {
            ruleId: "assertions_reduced",
            severity: "P1",
            path: "test/refactor.test.ts",
            evidence: "collapsed repeated assertions",
            suggestion: "preserve assertions",
          },
        ],
      },
      justifications: [
        {
          ruleId: "assertions_reduced",
          path: "test/refactor.test.ts",
          reason: "Refactored 6 duplicate checks into table-driven helper",
        },
      ],
      debts: [debt],
    });
    assert.equal(featureOk.ok, true);
    assert.equal(featureOk.excusedFindings.length, 1);

    const openP1: ReviewFindingRecord = {
      findingKey: "auth:src_a_ts:b1",
      sessionId: "ses_abcdef123456",
      roundId: "rvr_round00001",
      defectClass: "auth",
      severity: "P1",
      status: "open",
      title: "Unchecked role",
      detail: "Missing role check.",
      file: "src/a.ts",
      line: 10,
      symbol: null,
      evidence: [],
      raisedBy: ["seat-a"],
      disputeCount: 0,
      disputeReason: null,
      closureProof: null,
      closedBy: null,
      updatedAt: 1000,
    };
    const blockedByReview = evaluateCommitReadiness({
      message: "feat: ship",
      repoPath: "/repo",
      targetBranch: "main",
      actualHeadSha: "a".repeat(40),
      antiGoodhart: cleanReport,
      reviewFindings: [openP1],
    });
    assert.equal(blockedByReview.ok, false);
    assert.equal(blockedByReview.code, "OPEN_BLOCKING_FINDINGS");
  });
});
