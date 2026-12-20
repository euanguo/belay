import assert from "node:assert/strict";
import { describe, it } from "node:test";
import * as fc from "fast-check";
import { canonicalJson } from "../src/domain/index.ts";
import { assessExternalReceipt, evaluateBranchPromotion } from "../src/kernel/index.ts";

const HEX_CHARS = "0123456789abcdef";
const hexArb = (len: number) =>
  fc
    .array(fc.integer({ min: 0, max: 15 }), { minLength: len, maxLength: len })
    .map((nums) => nums.map((n) => HEX_CHARS[n] ?? "0").join(""));

describe("property-based kernel invariants (fast-check)", () => {
  it("never returns PASS without trustVerified and controlPassed", () => {
    fc.assert(
      fc.property(
        fc.boolean(),
        fc.boolean(),
        hexArb(40),
        hexArb(64),
        hexArb(64),
        fc.dictionary(fc.string({ minLength: 1, maxLength: 12 }), fc.boolean(), { maxKeys: 6 }),
        (trustVerified, controlPassed, sha, fp, art, checks) => {
          const required = Object.keys(checks);
          const result = assessExternalReceipt(
            {
              scenarioId: "SCN-PBT",
              producer: "pbt",
              candidateSha: sha,
              treeFingerprintDigest: fp,
              artifactDigest: art,
              controlPassed,
              checks,
              durationMs: 1,
            },
            {
              scenarioId: "SCN-PBT",
              expectedProducer: "pbt",
              candidateSha: sha,
              treeFingerprintDigest: fp,
              artifactDigest: art,
              requiredChecks: required.length > 0 ? required : ["req"],
              trustVerified,
            },
          );
          if (!trustVerified || !controlPassed) {
            assert.notEqual(result.verdict, "PASS");
          }
          if (result.verdict === "PASS") {
            assert.equal(trustVerified, true);
            assert.equal(controlPassed, true);
            assert.equal(
              Object.values(checks).every((v) => v === true),
              true,
            );
          }
        },
      ),
    );
  });

  it("blocks promotion iff at least one open debt matches exact (repoPath, targetBranch)", () => {
    fc.assert(
      fc.property(
        fc.array(
          fc.record({
            debtId: fc.stringMatching(/^dbt_[a-z0-9]{6}$/u),
            repoPath: fc.constantFrom("/repos/a", "/repos/b"),
            targetBranch: fc.constantFrom("main", "dev"),
            resolved: fc.boolean(),
          }),
          { maxLength: 12 },
        ),
        fc.constantFrom("/repos/a", "/repos/b"),
        fc.constantFrom("main", "dev"),
        (rows, targetRepo, targetBranch) => {
          const debts = rows.map((r) => ({
            debtId: r.debtId,
            repoPath: r.repoPath,
            targetBranch: r.targetBranch,
            originSessionId: "ses_abc123",
            kind: "deferred_review" as const,
            scopeRef: "ref",
            reason: "valid deferred reason text",
            createdAt: 1,
            resolvedBy: r.resolved ? "rev_done" : null,
            resolvedAt: r.resolved ? 2 : null,
          }));
          const expectedBlocking = debts.filter(
            (d) =>
              d.resolvedAt === null && d.repoPath === targetRepo && d.targetBranch === targetBranch,
          );
          const result = evaluateBranchPromotion({ debts, repoPath: targetRepo, targetBranch });
          assert.equal(result.allowed, expectedBlocking.length === 0);
          assert.equal(
            result.auditStatus,
            expectedBlocking.length === 0 ? "verified" : "verified_with_debt",
          );
          assert.equal(result.blockingDebtIds.length, expectedBlocking.length);
        },
      ),
    );
  });

  it("canonicalJson is invariant to nested object key order", () => {
    fc.assert(
      fc.property(fc.boolean(), fc.integer(), fc.string(), (b, n, s) => {
        const left = { z: b, a: { y: s, x: n }, arr: [{ d: 1, c: 2 }] };
        const right = { arr: [{ c: 2, d: 1 }], a: { x: n, y: s }, z: b };
        assert.equal(canonicalJson(left), canonicalJson(right));
      }),
    );
  });
});
