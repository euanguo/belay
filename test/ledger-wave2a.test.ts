import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { openLocalSqlite } from "../src/adapters/local/sqlite.ts";
import { BELAY_LOCAL_SCHEMA_VERSION, createBelayStores } from "../src/core/index.ts";
import type { SqlDatabaseLike } from "../src/ports/index.ts";

function shaHex(fill: string): string {
  return fill.repeat(64).slice(0, 64);
}

function runWave2aContract(db: SqlDatabaseLike): void {
  const stores = createBelayStores(db);
  stores.init();

  stores.ledger.putSession({
    sessionId: "ses_w2a001",
    repoPath: "/repos/belay-demo",
    targetBranch: "main",
    title: "Wave 2A contract",
    status: "active",
    baseSha: "1".repeat(40),
    checkpointSha: null,
    createdAt: 100,
    updatedAt: 100,
  });
  stores.ledger.putSession({
    sessionId: "ses_w2a002",
    repoPath: "/repos/belay-demo",
    targetBranch: "dev",
    title: "Second session",
    status: "active",
    baseSha: "1".repeat(40),
    checkpointSha: null,
    createdAt: 105,
    updatedAt: 105,
  });
  assert.equal(stores.ledger.listSessions("/repos/belay-demo").length, 2);
  assert.equal(stores.ledger.listSessions("/repos/belay-demo", 1)[0]?.sessionId, "ses_w2a002");
  assert.equal(stores.ledger.updateSessionCheckpoint("ses_w2a001", "2".repeat(40), 110), true);
  assert.equal(stores.ledger.getSessionById("ses_w2a001")?.checkpointSha, "2".repeat(40));
  assert.equal(stores.ledger.updateSessionStatus("ses_w2a002", "paused", 111), true);
  assert.equal(stores.ledger.getSessionById("ses_w2a002")?.status, "paused");

  stores.ledger.putScenario({
    scenarioId: "SCN-A",
    sessionId: "ses_w2a001",
    repoPath: "/repos/belay-demo",
    title: "Check getScenario",
    expectedProducer: "ci",
    requiredChecks: ["ok"],
    verdict: "BLOCKED",
    lastReceiptDigest: null,
    updatedAt: 112,
  });
  assert.equal(stores.ledger.getScenario("ses_w2a001", "SCN-A")?.title, "Check getScenario");
  assert.equal(stores.ledger.getScenario("ses_w2a002", "SCN-A"), null);

  stores.ledger.appendEvent({
    eventId: "evt_000001",
    sessionId: "ses_w2a001",
    eventType: "session_init",
    payload: { note: "started" },
    nowMs: 115,
  });
  const events = stores.ledger.listEvents("ses_w2a001");
  assert.equal(events.length, 1);
  assert.equal(events[0]?.payload.note, "started");

  // Gate ledgers (including headSha === null fresh lookup)
  stores.workspace.putGateLedger({
    ledgerId: "gtl_000001",
    sessionId: "ses_w2a001",
    repoPath: "/repos/belay-demo",
    tier: "fast",
    status: "running",
    jobId: "job_1",
    headSha: null,
    treeFingerprintDigest: shaHex("a"),
    treeContentDigest: shaHex("d"),
    commands: ["npm test", ["node", "-v"]],
    commandsDigest: shaHex("c"),
    commandResults: [],
    logPath: null,
    createdAt: 120,
    startedAt: 120,
    finishedAt: null,
    updatedAt: 120,
  });
  assert.equal(
    stores.workspace.findFreshPassedGate({
      repoPath: "/repos/belay-demo",
      tier: "fast",
      headSha: null,
      treeFingerprintDigest: shaHex("a"),
      commandsDigest: shaHex("c"),
    }),
    null,
  );
  assert.equal(
    stores.workspace.updateGateLedger({
      ledgerId: "gtl_000001",
      status: "passed",
      commandResults: [{ command: "npm test", exitCode: 0, durationMs: 25, timedOut: false }],
      logPath: "/tmp/gate.log",
      finishedAt: 130,
      updatedAt: 130,
    }),
    true,
  );
  assert.equal(
    stores.workspace.findFreshPassedGate({
      repoPath: "/repos/belay-demo",
      tier: "fast",
      headSha: null,
      treeFingerprintDigest: shaHex("a"),
      commandsDigest: shaHex("c"),
    })?.ledgerId,
    "gtl_000001",
  );
  assert.equal(stores.workspace.listGateLedgers("ses_w2a001").length, 1);
  assert.equal(stores.workspace.getLatestGateLedger("ses_w2a001")?.status, "passed");

  // Review rounds & seats (hashed nonce only)
  const hash1 = shaHex("1");
  const hash2 = shaHex("2");
  stores.review.createRoundWithSeats(
    {
      roundId: "rvr_000001",
      sessionId: "ses_w2a001",
      repoPath: "/repos/belay-demo",
      status: "running",
      isolationMode: "snapshot",
      snapshotPath: "/tmp/snap-1",
      snapshotTreeSha: "3".repeat(40),
      headSha: "2".repeat(40),
      treeFingerprintDigest: shaHex("b"),
      treeContentDigest: shaHex("e"),
      minBlockingSeverity: "P1",
      requiredSeats: ["seat-a", "seat-b"],
      rubricVersion: "v1-5class",
      softTimeoutMin: 10,
      hardTimeoutMin: 30,
      summary: null,
      createdAt: 140,
      finishedAt: null,
      updatedAt: 140,
    },
    [
      {
        roundId: "rvr_000001",
        seatKey: "seat-a",
        providerId: "prov-a",
        model: "model-a",
        vendorFamily: null,
        status: "running",
        actorId: null,
        nonceHash: hash1,
        verdict: null,
        summary: null,
        findings: [],
        closures: [],
        submittedAt: null,
        updatedAt: 140,
      },
      {
        roundId: "rvr_000001",
        seatKey: "seat-b",
        providerId: "prov-b",
        model: "model-b",
        vendorFamily: null,
        status: "running",
        actorId: null,
        nonceHash: hash2,
        verdict: null,
        summary: null,
        findings: [],
        closures: [],
        submittedAt: null,
        updatedAt: 140,
      },
    ],
  );
  assert.equal(stores.review.getLatestRound("ses_w2a001")?.roundId, "rvr_000001");
  assert.equal(stores.review.updateSeatActor("rvr_000001", "seat-a", "act_a", 141), true);
  assert.equal(stores.review.findRunningSeatByNonceHash(hash1)?.seatKey, "seat-a");

  // Atomic rollback if afterConsume throws: nonce_hash stays intact and seat stays running.
  assert.throws(
    () =>
      stores.review.consumeSeatNonceAndSubmit({
        roundId: "rvr_000001",
        seatKey: "seat-a",
        nonceHash: hash1,
        verdict: "fail",
        summary: "rolled back",
        findings: [],
        closures: [],
        submittedAt: 142,
        afterConsume: () => {
          throw new Error("boom");
        },
      }),
    /boom/u,
  );
  assert.equal(stores.review.findRunningSeatByNonceHash(hash1)?.status, "running");

  const consumed = stores.review.consumeSeatNonceAndSubmit({
    roundId: "rvr_000001",
    seatKey: "seat-a",
    nonceHash: hash1,
    verdict: "fail",
    summary: "found P1",
    findings: [
      {
        defectClass: "auth_scope_escalation",
        severity: "P1",
        title: "Missing tenant filter",
        detail: "Query omits tenant_id predicate.",
        file: "src/repo.ts",
        line: 12,
      },
    ],
    closures: [],
    submittedAt: 145,
    afterConsume: () => {
      stores.review.upsertFindings(
        [
          {
            findingKey: "auth:repo:b2",
            sessionId: "ses_w2a001",
            roundId: "rvr_000001",
            defectClass: "auth_scope_escalation",
            severity: "P1",
            status: "open",
            title: "Missing tenant filter",
            detail: "Query omits tenant_id predicate.",
            file: "src/repo.ts",
            line: 12,
            symbol: null,
            evidence: ["line 12"],
            raisedBy: ["seat-a"],
            disputeCount: 0,
            disputeReason: null,
            closureProof: null,
            closedBy: null,
            updatedAt: 145,
          },
        ],
        145,
      );
    },
  });
  assert.equal(consumed, true);
  assert.equal(stores.review.findRunningSeatByNonceHash(hash1), null);
  assert.equal(stores.review.getSeat("rvr_000001", "seat-a")?.nonceHash, null);
  assert.equal(
    stores.review.consumeSeatNonceAndSubmit({
      roundId: "rvr_000001",
      seatKey: "seat-a",
      nonceHash: hash1,
      verdict: "pass",
      summary: "replay",
      findings: [],
      closures: [],
      submittedAt: 146,
    }),
    false,
  );

  // Cancel clears remaining seat nonce_hash and returns actorIds.
  stores.review.updateSeatActor("rvr_000001", "seat-b", "act_b", 146);
  const cancelled = stores.review.cancelRoundAndSeats("rvr_000001", "stop", 147);
  assert.equal(cancelled.roundCancelled, true);
  assert.deepEqual(cancelled.actorIds, ["act_b"]);
  assert.equal(stores.review.getSeat("rvr_000001", "seat-b")?.nonceHash, null);
  assert.equal(stores.review.listRounds("ses_w2a001", "cancelled").length, 1);

  // Findings dispute & closed_in_round_id behavior
  assert.equal(stores.review.countDisputesInSession("ses_w2a001"), 0);
  const disputed = stores.review.disputeFinding({
    sessionId: "ses_w2a001",
    findingKey: "auth:repo:b2",
    reason: "Fixed in upstream middleware guard.",
    maxDisputes: 2,
    nowMs: 150,
  });
  assert.equal(disputed.ok, true);
  if (disputed.ok) {
    assert.equal(disputed.finding.status, "disputed");
    assert.equal(disputed.finding.disputedAt, 150);
  }
  assert.equal(stores.review.countDisputesInSession("ses_w2a001"), 1);
  assert.equal(stores.review.listFindings({ sessionId: "ses_w2a001", severity: "P1" }).length, 1);

  // Commits & worktrees
  stores.workspace.putCommit({
    commitId: "cmt_000001",
    sessionId: "ses_w2a001",
    repoPath: "/repos/belay-demo",
    branch: "main",
    sha: "4".repeat(40),
    parentSha: "2".repeat(40),
    message: "feat: wave2a",
    paths: ["src/core/index.ts"],
    gateLedgerId: "gtl_000001",
    createdAt: 160,
  });
  assert.equal(stores.workspace.listCommits("ses_w2a001")[0]?.branch, "main");

  stores.workspace.putWorktree({
    worktreeId: "wtr_000001",
    sessionId: "ses_w2a001",
    repoPath: "/repos/belay-demo",
    label: "slice-1",
    branch: "belay/ses_w2a001/slice-1",
    worktreePath: "/tmp/wt-1",
    baseSha: "4".repeat(40),
    headSha: "4".repeat(40),
    status: "active",
    createdAt: 165,
    updatedAt: 165,
  });
  assert.equal(stores.workspace.listWorktrees("ses_w2a001", "active").length, 1);
  assert.equal(
    stores.workspace.updateWorktreeStatus({
      worktreeId: "wtr_000001",
      status: "merged",
      headSha: "5".repeat(40),
      updatedAt: 170,
    }),
    true,
  );
  assert.equal(stores.workspace.getWorktree("wtr_000001")?.status, "merged");
}

describe("Wave 2A durable ledger dual-driver contract", () => {
  it("passes on native node:sqlite", () => {
    const handle = openLocalSqlite(":memory:");
    try {
      runWave2aContract(handle.db);
    } finally {
      handle.close();
    }
  });

  it("passes on mock bigint driver without withTx helper", () => {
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
      runWave2aContract(wrapped);
    } finally {
      handle.close();
    }
  });

  it("enforces nonce_hash length=64 and uniqueness at SQLite schema level", () => {
    const handle = openLocalSqlite(":memory:");
    try {
      const stores = createBelayStores(handle.db);
      stores.init();
      stores.ledger.putSession({
        sessionId: "ses_chk001",
        repoPath: "/repos/x",
        targetBranch: "main",
        title: "SQL constraints",
        status: "active",
        baseSha: null,
        checkpointSha: null,
        createdAt: 1,
        updatedAt: 1,
      });
      handle.db
        .prepare(
          `INSERT INTO belay_review_rounds
             (round_id, session_id, repo_path, status, isolation_mode, required_seats_json, rubric_version, soft_timeout_min, hard_timeout_min, created_at, updated_at)
           VALUES ('rvr_chk001', 'ses_chk001', '/repos/x', 'running', 'snapshot', '["a","b"]', 'v1', 10, 30, 1, 1)`,
        )
        .run();
      assert.throws(() => {
        handle.db
          .prepare(
            `INSERT INTO belay_review_seats (round_id, seat_key, status, provider_id, model, nonce_hash, updated_at)
             VALUES ('rvr_chk001', 'a', 'running', 'p', 'm', 'plaintext-token', 1)`,
          )
          .run();
      }, /CHECK constraint failed/u);
      const validHash = shaHex("f");
      handle.db
        .prepare(
          `INSERT INTO belay_review_seats (round_id, seat_key, status, provider_id, model, nonce_hash, updated_at)
           VALUES ('rvr_chk001', 'a', 'running', 'p', 'm', ?, 1)`,
        )
        .run(validHash);
      assert.throws(() => {
        handle.db
          .prepare(
            `INSERT INTO belay_review_seats (round_id, seat_key, status, provider_id, model, nonce_hash, updated_at)
             VALUES ('rvr_chk001', 'b', 'running', 'p', 'm', ?, 1)`,
          )
          .run(validHash);
      }, /UNIQUE constraint failed/u);
    } finally {
      handle.close();
    }
  });

  it("sets user_version on fresh DB, enables recursive_triggers, and fails closed on old v1 DB", () => {
    const fresh = openLocalSqlite(":memory:");
    try {
      const versionRow = fresh.db.prepare("PRAGMA user_version").get() as {
        readonly user_version?: unknown;
      };
      assert.equal(Number(versionRow.user_version), BELAY_LOCAL_SCHEMA_VERSION);
      const triggersRow = fresh.db.prepare("PRAGMA recursive_triggers").get() as {
        readonly recursive_triggers?: unknown;
      };
      assert.equal(Number(triggersRow.recursive_triggers), 1);
    } finally {
      fresh.close();
    }

    const dir = mkdtempSync(path.join(tmpdir(), "belay-schema-wall-"));
    const dbPath = path.join(dir, "belay.db");
    try {
      const initial = openLocalSqlite(dbPath);
      const stores = createBelayStores(initial.db);
      stores.init();
      initial.db.exec("PRAGMA user_version = 0;");
      initial.close();

      assert.throws(
        () => openLocalSqlite(dbPath),
        /BELAY_DB_SCHEMA_OUTDATED: local ledger ".*belay\.db" uses schema v0 \(expected v8\)\. Remove .* \(and -wal\/-shm\) to initialize a clean ledger\./u,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("fails closed on newer future schema versions with BELAY_DB_SCHEMA_INCOMPATIBLE", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "belay-schema-future-"));
    const dbPath = path.join(dir, "belay.db");
    try {
      const newer = openLocalSqlite(dbPath);
      const stores = createBelayStores(newer.db);
      stores.init();
      newer.db.exec("PRAGMA user_version = 99;");
      newer.close();
      assert.throws(
        () => openLocalSqlite(dbPath),
        /BELAY_DB_SCHEMA_INCOMPATIBLE: local ledger ".*belay\.db" uses newer schema v99 \(this build supports v8\)/u,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("isolates belay_loop_state rows by (session_id, scope)", () => {
    const handle = openLocalSqlite(":memory:");
    try {
      const stores = createBelayStores(handle.db);
      stores.init();
      const sessionId = "ses_loopscope01";
      stores.ledger.putSession({
        sessionId,
        repoPath: "/repos/x",
        targetBranch: "main",
        title: "Loop scope",
        status: "active",
        baseSha: null,
        checkpointSha: null,
        createdAt: 1,
        updatedAt: 1,
      });
      stores.loop.putLoopState({
        sessionId,
        stateJson: '{"mode":"loop"}',
        updatedAt: 10,
      });
      stores.loop.putLoopState({
        sessionId,
        scope: "interactive",
        stateJson: '{"mode":"interactive"}',
        updatedAt: 11,
      });
      assert.equal(stores.loop.getLoopState(sessionId)?.stateJson, '{"mode":"loop"}');
      assert.equal(stores.loop.getLoopState(sessionId, "loop")?.stateJson, '{"mode":"loop"}');
      assert.equal(
        stores.loop.getLoopState(sessionId, "interactive")?.stateJson,
        '{"mode":"interactive"}',
      );
      stores.loop.putLoopState({
        sessionId,
        scope: "loop",
        stateJson: '{"mode":"loop-updated"}',
        updatedAt: 12,
      });
      assert.equal(stores.loop.getLoopState(sessionId)?.stateJson, '{"mode":"loop-updated"}');
      assert.equal(
        stores.loop.getLoopState(sessionId, "interactive")?.stateJson,
        '{"mode":"interactive"}',
      );
    } finally {
      handle.close();
    }
  });
});
