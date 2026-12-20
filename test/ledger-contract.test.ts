import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { openLocalSqlite } from "../src/adapters/local/sqlite.ts";
import { createBelayLedger } from "../src/core/index.ts";
import type { SqlDatabaseLike } from "../src/ports/index.ts";

function runLedgerContract(db: SqlDatabaseLike): void {
  const ledger = createBelayLedger(db);
  ledger.init();
  ledger.putSession({
    sessionId: "ses_abc123",
    repoPath: "/repos/sample-app",
    targetBranch: "main",
    title: "Contract test",
    status: "active",
    baseSha: null,
    checkpointSha: null,
    createdAt: 10,
    updatedAt: 10,
  });
  assert.equal(ledger.getLatestSession("/repos/sample-app")?.sessionId, "ses_abc123");

  ledger.putScenario({
    scenarioId: "SCN-1",
    sessionId: "ses_abc123",
    repoPath: "/repos/sample-app",
    title: "Persist receipt",
    expectedProducer: "smoke",
    requiredChecks: ["ok"],
    verdict: "BLOCKED",
    lastReceiptDigest: null,
    updatedAt: 11,
  });

  ledger.recordReceiptAndVerdict({
    sessionId: "ses_abc123",
    receiptDigest: "a".repeat(64),
    receipt: {
      scenarioId: "SCN-1",
      producer: "smoke",
      candidateSha: "b".repeat(40),
      treeFingerprintDigest: "c".repeat(64),
      artifactDigest: "d".repeat(64),
      controlPassed: true,
      checks: { ok: true },
      durationMs: 42,
    },
    verdict: "PASS",
    nowMs: 12,
  });

  assert.equal(ledger.listScenarios("ses_abc123")[0]?.verdict, "PASS");

  // Second session with identical scenarioId MUST NOT overwrite ses_abc123.
  ledger.putSession({
    sessionId: "ses_def456",
    repoPath: "/repos/sample-app",
    targetBranch: "main",
    title: "Second session",
    status: "active",
    baseSha: null,
    checkpointSha: null,
    createdAt: 12,
    updatedAt: 12,
  });
  ledger.putScenario({
    scenarioId: "SCN-1",
    sessionId: "ses_def456",
    repoPath: "/repos/sample-app",
    title: "Isolated second session",
    expectedProducer: "smoke",
    requiredChecks: ["ok", "extra"],
    verdict: "BLOCKED",
    lastReceiptDigest: null,
    updatedAt: 12,
  });
  assert.equal(ledger.listScenarios("ses_abc123")[0]?.verdict, "PASS");
  assert.equal(ledger.listScenarios("ses_def456")[0]?.verdict, "BLOCKED");
  assert.throws(
    () =>
      ledger.putScenario({
        scenarioId: "SCN-1",
        sessionId: "ses_def456",
        repoPath: "/repos/sample-app",
        title: "Attempt shrink",
        expectedProducer: "smoke",
        requiredChecks: ["ok"],
        verdict: "BLOCKED",
        lastReceiptDigest: null,
        updatedAt: 13,
      }),
    /SCENARIO_CONTRACT_LOCKED/u,
  );

  // Explicit scenarioId overrides receipt.scenarioId on UPDATE, and updateScenarioVerdict clears stale PASS.
  ledger.putScenario({
    scenarioId: "SCN-2",
    sessionId: "ses_abc123",
    repoPath: "/repos/sample-app",
    title: "Target scenario",
    expectedProducer: "smoke",
    requiredChecks: ["ok"],
    verdict: "PASS",
    lastReceiptDigest: "e".repeat(64),
    updatedAt: 12,
  });
  ledger.recordReceiptAndVerdict({
    sessionId: "ses_abc123",
    scenarioId: "SCN-1",
    receiptDigest: "f".repeat(64),
    receipt: {
      scenarioId: "SCN-2",
      producer: "smoke",
      candidateSha: "b".repeat(40),
      treeFingerprintDigest: "c".repeat(64),
      artifactDigest: "d".repeat(64),
      controlPassed: false,
      checks: { ok: false },
      durationMs: 10,
    },
    verdict: "FAIL",
    nowMs: 13,
  });
  assert.equal(
    ledger.listScenarios("ses_abc123").find((s) => s.scenarioId === "SCN-2")?.verdict,
    "PASS",
  );
  assert.equal(
    ledger.listScenarios("ses_abc123").find((s) => s.scenarioId === "SCN-1")?.verdict,
    "FAIL",
  );
  ledger.updateScenarioVerdict({
    sessionId: "ses_abc123",
    scenarioId: "SCN-2",
    verdict: "BLOCKED",
    nowMs: 14,
  });
  const scn2 = ledger.listScenarios("ses_abc123").find((s) => s.scenarioId === "SCN-2");
  assert.equal(scn2?.verdict, "BLOCKED");
  assert.equal(scn2?.lastReceiptDigest, null);

  ledger.putDebt({
    debtId: "dbt_abc123",
    repoPath: "/repos/sample-app",
    targetBranch: "main",
    originSessionId: "ses_abc123",
    kind: "deferred_gate",
    scopeRef: "milestone",
    reason: "temporarily deferred while offline",
    createdAt: 13,
    resolvedBy: null,
    resolvedAt: null,
  });
  assert.equal(
    ledger.listDebts({ repoPath: "/repos/sample-app", targetBranch: "main", onlyOpen: true })
      .length,
    1,
  );
  assert.equal(ledger.resolveDebt("dbt_abc123", "gate_999", 14), true);
  assert.equal(ledger.resolveDebt("dbt_abc123", "gate_999", 15), false);
  assert.equal(
    ledger.listDebts({ repoPath: "/repos/sample-app", targetBranch: "main", onlyOpen: true })
      .length,
    0,
  );
}

describe("BelayLedger dual-driver contract", () => {
  it("passes on native node:sqlite", () => {
    const handle = openLocalSqlite(":memory:");
    try {
      runLedgerContract(handle.db);
    } finally {
      handle.close();
    }
  });

  it("passes when run() returns bigint changes (no driver-specific assumptions)", () => {
    const handle = openLocalSqlite(":memory:");
    try {
      const wrapped: SqlDatabaseLike = {
        exec: (sql) => handle.db.exec(sql),
        prepare: (sql) => {
          const stmt = handle.db.prepare(sql);
          return {
            get: (...args) => stmt.get(...args),
            all: (...args) => stmt.all(...args),
            run: (...args) => {
              const r = stmt.run(...args);
              return {
                changes: BigInt(r.changes),
                lastInsertRowid: BigInt(r.lastInsertRowid ?? 0),
              };
            },
          };
        },
      };
      runLedgerContract(wrapped);
    } finally {
      handle.close();
    }
  });
});
