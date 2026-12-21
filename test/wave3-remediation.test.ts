import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { signAuthorityProof } from "../src/adapters/local/authority.ts";
import { createLocalHostPort, createLocalHostRouter } from "../src/adapters/local/host.ts";
import { initLocalKeyPair } from "../src/adapters/local/keys.ts";
import {
  acquireRepoLease,
  assertNoConflictingRepoLease,
  heartbeatRepoLease,
  releaseRepoLease,
} from "../src/adapters/local/lease.ts";
import { createLocalClock, createLocalHash } from "../src/adapters/local/runtime.ts";
import { openLocalSqlite } from "../src/adapters/local/sqlite.ts";
import {
  resolveTemplateArgv,
  spawnDetachedTemplateProcess,
} from "../src/adapters/local/subprocess-verifier.ts";
import {
  createBelayStores,
  createSessionService,
  createWorkspaceService,
} from "../src/core/index.ts";
import { captureProcessStartTime } from "../src/host/gates/detached-job-store.ts";
import {
  computeProgressDigest,
  createInitialCircuitBreakerState,
  evaluateCircuitBreaker,
  MAX_SEEN_PROGRESS_DIGESTS,
  normalizeErrorSignature,
} from "../src/kernel/index.ts";
import {
  computeBreakerResetScopeDigest,
  computeNormalizedWorktreeDiffHash,
  getLoopStatus,
  resetLoopBreaker,
} from "../src/loop/control.ts";
import { commitAndVerifyWorktree } from "../src/loop/iteration.ts";
import { runBelayLoop } from "../src/loop/runner.ts";

const CLI_BIN = path.resolve("dist/cli/index.js");
const LOOP_BIN = path.resolve("dist/loop/index.js");

function sha256Hex(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function makeTempDir(prefix: string): string {
  return mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runGitSync(cwd: string, args: readonly string[]): string {
  return execFileSync("git", [...args], {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

function runNodeSync(
  script: string,
  args: readonly string[],
  options: {
    readonly cwd?: string;
    readonly input?: string;
    readonly env?: NodeJS.ProcessEnv;
  } = {},
): { readonly status: number; readonly stdout: string; readonly stderr: string } {
  try {
    const stdout = execFileSync(process.execPath, [script, ...args], {
      cwd: options.cwd,
      input: options.input,
      env: options.env ?? process.env,
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
      timeout: 30_000,
    });
    return { status: 0, stdout, stderr: "" };
  } catch (err) {
    const e = err as { status?: number; stdout?: string; stderr?: string };
    return {
      status: e.status ?? 1,
      stdout: e.stdout ?? "",
      stderr: e.stderr ?? "",
    };
  }
}

function initGitRepo(dir: string, configObj?: Record<string, unknown>): string {
  runGitSync(dir, ["init", "-b", "main"]);
  runGitSync(dir, ["config", "user.name", "Belay Test"]);
  runGitSync(dir, ["config", "user.email", "test@example.invalid"]);
  writeFileSync(path.join(dir, "app.txt"), "initial\n");
  if (configObj !== undefined) {
    mkdirSync(path.join(dir, ".belay"), { recursive: true });
    writeFileSync(path.join(dir, ".belay/config.json"), `${JSON.stringify(configObj, null, 2)}\n`);
  }
  runGitSync(dir, ["add", "."]);
  runGitSync(dir, ["commit", "-m", "chore: initial commit"]);
  return runGitSync(dir, ["rev-parse", "HEAD"]);
}

function isPidRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as { code?: string }).code !== "ESRCH";
  }
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  throw new Error(`Timed out waiting for condition after ${timeoutMs}ms`);
}

describe("Wave 3 remediation: F2 & F16 CircuitBreaker hardening", () => {
  it("trips immediately on A(pass=[s1]) -> B(pass=[]) -> A(pass=[s1]) regression oscillation", () => {
    const dA = computeProgressDigest(
      { passedScenarioIds: ["s1"], openBlockingKeys: [], normalizedDiffAndUntrackedHash: "aaa" },
      sha256Hex,
    );
    const dB = computeProgressDigest(
      { passedScenarioIds: [], openBlockingKeys: ["s1"], normalizedDiffAndUntrackedHash: "bbb" },
      sha256Hex,
    );
    let state = createInitialCircuitBreakerState(1);
    state = evaluateCircuitBreaker(state, {
      progressDigest: dA,
      passedScenarioIds: ["s1"],
      nowMs: 2,
    });
    assert.equal(state.status, "CLOSED");
    assert.deepEqual(state.everPassedScenarioIds, ["s1"]);

    state = evaluateCircuitBreaker(state, {
      progressDigest: dB,
      passedScenarioIds: [],
      nowMs: 3,
    });
    assert.equal(state.status, "CLOSED");
    assert.deepEqual(state.everPassedScenarioIds, ["s1"]);

    state = evaluateCircuitBreaker(state, {
      progressDigest: dA,
      passedScenarioIds: ["s1"],
      nowMs: 4,
    });
    assert.equal(state.status, "TRIPPED");
    assert.equal(state.tripReason, "OSCILLATION_DETECTED");
  });

  it("preserves prefix+tail error signatures, handles maxNoProgress=1, and caps seenProgressDigests", () => {
    const preamble = "PREAMBLE_".repeat(40);
    const sig1 = normalizeErrorSignature(`${preamble}ERR_ALPHA_ONE`);
    const sig2 = normalizeErrorSignature(`${preamble}ERR_BETA_TWO`);
    assert.notEqual(sig1, sig2);
    assert.match(sig1, /ERR_ALPHA_ONE$/);
    assert.match(sig2, /ERR_BETA_TWO$/);

    let s = createInitialCircuitBreakerState(0);
    s = evaluateCircuitBreaker(
      s,
      { progressDigest: "d1", passedScenarioIds: [], nowMs: 1 },
      { maxConsecutiveNoProgress: 1, maxConsecutiveSameError: 1 },
    );
    assert.equal(s.status, "CLOSED");
    assert.equal(s.consecutiveNoProgressCount, 0);
    s = evaluateCircuitBreaker(
      s,
      { progressDigest: "d1", passedScenarioIds: [], nowMs: 2 },
      { maxConsecutiveNoProgress: 1, maxConsecutiveSameError: 1 },
    );
    assert.equal(s.status, "TRIPPED");
    assert.equal(s.tripReason, "NO_PROGRESS_LIMIT");

    let capped = createInitialCircuitBreakerState(0);
    for (let i = 0; i < MAX_SEEN_PROGRESS_DIGESTS + 20; i += 1) {
      capped = evaluateCircuitBreaker(
        capped,
        { progressDigest: `dig_${i}`, passedScenarioIds: [], nowMs: i },
        { maxConsecutiveNoProgress: 5, maxConsecutiveSameError: 5 },
      );
    }
    assert.equal(capped.seenProgressDigests.length, MAX_SEEN_PROGRESS_DIGESTS);
    assert.equal(capped.seenProgressDigests.at(-1), `dig_${MAX_SEEN_PROGRESS_DIGESTS + 19}`);
  });
});

describe("Wave 3 remediation: F4 POSIX lease identity fail-closed + F12/F13 CLI lease parity", () => {
  it("rejects null processStartTime on POSIX, recovers expired null rows, and blocks debt/reset-breaker during active lease", async () => {
    const repo = makeTempDir("belay-f4-");
    const keysDir = makeTempDir("belay-f4-keys-");
    const dbPath = path.join(repo, ".git", "belay", "belay.db");
    try {
      initGitRepo(repo, {
        producers: {
          ok: {
            command: [
              process.execPath,
              "-e",
              "console.log(JSON.stringify({ controlPassed: true, checks: { ok: true } }))",
            ],
          },
        },
      });
      assert.equal(runNodeSync(CLI_BIN, ["init", "--repo", repo]).status, 0);
      const canonical = realpathSync(repo);

      if (process.platform !== "win32") {
        await assert.rejects(
          () =>
            acquireRepoLease({
              canonicalRepoRoot: canonical,
              dbPath,
              sessionId: "ses_null",
              ownerPid: process.pid,
              processStartTime: null,
            }),
          /PROCESS_IDENTITY_UNAVAILABLE/,
        );
      }

      const opened = openLocalSqlite(dbPath);
      const stores = createBelayStores(opened.db);
      stores.init();
      const session = stores.ledger.getLatestSession(canonical);
      assert.ok(session);

      if (process.platform !== "win32") {
        // Unexpired null-start row must NOT match owner (fail closed on assertNoConflictingRepoLease).
        stores.loop.putRepoLease({
          canonicalRepoPath: path.resolve(canonical),
          sessionId: session.sessionId,
          ownerPid: process.pid,
          processStartTime: null,
          delegationTokenHash: null,
          delegatedWorktreePath: null,
          heartbeatAt: Date.now(),
          expiresAt: Date.now() + 30_000,
        });
        await assert.rejects(
          () =>
            assertNoConflictingRepoLease({
              canonicalRepoRoot: canonical,
              dbPath,
              sessionId: session.sessionId,
              ownerPid: process.pid,
            }),
          /SESSION_LEASE_HELD/,
        );
        // SQL must NOT match null wildcard on heartbeat/delete when caller has non-null lstart.
        const liveStart = captureProcessStartTime(process.pid);
        assert.equal(
          await heartbeatRepoLease({
            canonicalRepoRoot: canonical,
            dbPath,
            sessionId: session.sessionId,
            ownerPid: process.pid,
            processStartTime: liveStart,
          }),
          false,
        );
        assert.equal(
          await releaseRepoLease({
            canonicalRepoRoot: canonical,
            dbPath,
            sessionId: session.sessionId,
            ownerPid: process.pid,
            processStartTime: liveStart,
          }),
          false,
        );

        // Once expired, null-start row with a LIVE PID must recover cleanly (no permanent deadlock).
        stores.loop.putRepoLease({
          canonicalRepoPath: path.resolve(canonical),
          sessionId: session.sessionId,
          ownerPid: process.pid,
          processStartTime: null,
          delegationTokenHash: null,
          delegatedWorktreePath: null,
          heartbeatAt: Date.now() - 120_000,
          expiresAt: Date.now() - 1_000,
        });
        const recovered = await acquireRepoLease({
          canonicalRepoRoot: canonical,
          dbPath,
          sessionId: "ses_recovered_null",
          ownerPid: process.pid,
        });
        await recovered.release();
      }

      // F12 & F13: active lease blocks `belay debt add`, `belay debt resolve`, and `reset-breaker`.
      const debtId = "dbt_existing01";
      stores.ledger.putDebt({
        debtId,
        repoPath: canonical,
        targetBranch: session.targetBranch,
        originSessionId: session.sessionId,
        kind: "deferred_scenario",
        scopeRef: "s1",
        reason: "pre-existing open debt for lease parity test",
        createdAt: Date.now(),
        resolvedBy: null,
        resolvedAt: null,
      });
      const lease = await acquireRepoLease({
        canonicalRepoRoot: canonical,
        dbPath,
        sessionId: "ses_other_holder",
        ownerPid: process.pid,
        ttlMs: 30_000,
      });
      try {
        const debtAdd = runNodeSync(CLI_BIN, [
          "debt",
          "add",
          "--repo",
          repo,
          "--kind",
          "deferred_scenario",
          "--scope",
          "s2",
          "--reason",
          "should be blocked by active lease",
        ]);
        assert.notEqual(debtAdd.status, 0);
        assert.match(debtAdd.stderr, /SESSION_LEASE_HELD/);

        const debtResolve = runNodeSync(CLI_BIN, [
          "debt",
          "resolve",
          "--repo",
          repo,
          "--id",
          debtId,
          "--evidence",
          "0".repeat(64),
        ]);
        assert.notEqual(debtResolve.status, 0);
        assert.match(debtResolve.stderr, /SESSION_LEASE_HELD/);

        const keyPair = initLocalKeyPair({ keyId: "op-f12", keysDir });
        const proof = signAuthorityProof(
          {
            keyId: "op-f12",
            action: "breaker_reset",
            scopeDigest: computeBreakerResetScopeDigest(session.sessionId, canonical, sha256Hex),
            nonce: "f12-nonce",
            sessionId: session.sessionId,
            repoPath: canonical,
            expiresAt: Date.now() + 60_000,
          },
          readFileSync(keyPair.privateKeyPath, "utf8"),
        );
        const proofFile = path.join(keysDir, "proof.json");
        writeFileSync(proofFile, JSON.stringify(proof));
        chmodSync(proofFile, 0o600);
        const resetRes = runNodeSync(LOOP_BIN, [
          "reset-breaker",
          "--repo",
          repo,
          "--proof",
          proofFile,
          "--keys-dir",
          keysDir,
        ]);
        assert.notEqual(resetRes.status, 0);
        assert.match(resetRes.stderr, /SESSION_LEASE_HELD/);
      } finally {
        await lease.release();
        opened.close();
      }
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(keysDir, { recursive: true, force: true });
    }
  });
});

describe("Wave 3 remediation: F1 delegated worker E2E + F3 merge-gated PASS", () => {
  it("lets belay-loop child worker invoke pre-edit, workspace commit, and accept run while blocking main repo and unauthenticated callers", () => {
    const repo = makeTempDir("belay-f1-");
    const scriptsDir = makeTempDir("belay-f1-s-");
    const recordFile = path.join(scriptsDir, "record.json");
    const workerScript = path.join(scriptsDir, "delegated-worker.mjs");
    const producerScript = path.join(scriptsDir, "producer.mjs");
    try {
      writeFileSync(
        producerScript,
        `import { readFileSync } from "node:fs";
const ok = readFileSync("app.txt", "utf8").trim() === "delegated-fix";
const leakedLeaseEnv = process.env.BELAY_LEASE_TOKEN_FILE !== undefined;
console.log(JSON.stringify({ controlPassed: true, checks: { ok: ok && !leakedLeaseEnv } }));
if (!ok || leakedLeaseEnv) process.exit(1);
`,
      );
      writeFileSync(
        workerScript,
        `import { execFileSync } from "node:child_process";
import { symlinkSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";

const [,, wt, mainRepo, cliBin, recordFile] = process.argv;
const tokenFile = process.env.BELAY_LEASE_TOKEN_FILE;
const tokenMode = tokenFile ? (statSync(tokenFile).mode & 0o777) : -1;

function callCli(args, opts = {}) {
  try {
    const stdout = execFileSync(process.execPath, [cliBin, ...args], {
      cwd: opts.cwd ?? wt,
      input: opts.input,
      env: opts.env ?? process.env,
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
    });
    return { status: 0, stdout, stderr: "" };
  } catch (err) {
    return { status: err.status ?? 1, stdout: err.stdout ?? "", stderr: err.stderr ?? "" };
  }
}

const preEditOk = callCli(["hook", "pre-edit", "--repo", wt], { input: JSON.stringify({ path: "app.txt" }) });
const preEditMain = callCli(["hook", "pre-edit", "--repo", mainRepo], { input: JSON.stringify({ path: "app.txt" }) });
const envNoToken = { ...process.env };
delete envNoToken.BELAY_LEASE_TOKEN_FILE;
const preEditNoToken = callCli(["hook", "pre-edit", "--repo", wt], {
  env: envNoToken,
  input: JSON.stringify({ path: "app.txt" }),
});
const symPath = path.join(path.dirname(recordFile), "token.link");
symlinkSync(tokenFile, symPath);
const preEditSymlink = callCli(["hook", "pre-edit", "--repo", wt], {
  env: { ...process.env, BELAY_LEASE_TOKEN_FILE: symPath },
  input: JSON.stringify({ path: "app.txt" }),
});
const wsMainDenied = callCli(["workspace", "checkpoint", "--repo", mainRepo], { env: envNoToken });

writeFileSync(path.join(wt, "app.txt"), "delegated-fix\\n");
const wsCommit = callCli(["workspace", "commit", "-m", "feat: delegated worker commit", "--repo", wt]);
const acceptRun = callCli(["accept", "run", "--repo", wt, "--scenario", "s1", "--producer", "smoke"]);

writeFileSync(recordFile, JSON.stringify({
  tokenFile,
  tokenMode,
  preEditOk: JSON.parse(preEditOk.stdout.trim()),
  preEditMain: JSON.parse(preEditMain.stdout.trim()),
  preEditNoToken: JSON.parse(preEditNoToken.stdout.trim()),
  preEditSymlink: JSON.parse(preEditSymlink.stdout.trim()),
  wsMainDenied: { status: wsMainDenied.status, stderr: wsMainDenied.stderr },
  wsCommit: { status: wsCommit.status, stdout: wsCommit.stdout, stderr: wsCommit.stderr },
  acceptRun: { status: acceptRun.status, stdout: acceptRun.stdout, stderr: acceptRun.stderr },
}));
if (wsCommit.status !== 0 || acceptRun.status !== 0) process.exit(1);
`,
      );
      initGitRepo(repo, {
        producers: { smoke: { command: [process.execPath, producerScript] } },
        verifierTemplates: {
          delegated_worker: {
            argv: [process.execPath, workerScript, "{{sandboxPath}}", repo, CLI_BIN, recordFile],
            timeoutSec: 30,
          },
        },
      });
      assert.equal(runNodeSync(CLI_BIN, ["init", "--repo", repo]).status, 0);
      assert.equal(
        runNodeSync(CLI_BIN, [
          "scenario",
          "add",
          "--repo",
          repo,
          "--id",
          "s1",
          "--title",
          "delegated",
          "--producer",
          "smoke",
          "--checks",
          "ok",
        ]).status,
        0,
      );

      const loopRes = runNodeSync(LOOP_BIN, [
        "run",
        "--repo",
        repo,
        "--worker-template",
        "delegated_worker",
        "--max-iterations",
        "3",
        "--json",
      ]);
      assert.equal(loopRes.status, 0, `${loopRes.stdout}\n${loopRes.stderr}`);
      const rec = JSON.parse(readFileSync(recordFile, "utf8")) as {
        tokenFile: string;
        tokenMode: number;
        preEditOk: { decision: string };
        preEditMain: { decision: string; reason?: string };
        preEditNoToken: { decision: string; reason?: string };
        preEditSymlink: { decision: string; reason?: string };
        wsMainDenied: { status: number; stderr: string };
        wsCommit: { status: number };
        acceptRun: { status: number };
      };
      assert.equal(rec.tokenMode, 0o600);
      assert.equal(rec.preEditOk.decision, "allow");
      assert.equal(rec.preEditMain.decision, "deny");
      assert.match(rec.preEditMain.reason ?? "", /SESSION_LEASE_HELD/);
      assert.equal(rec.preEditNoToken.decision, "deny");
      assert.match(rec.preEditNoToken.reason ?? "", /SESSION_LEASE_HELD/);
      assert.equal(rec.preEditSymlink.decision, "deny");
      assert.match(rec.preEditSymlink.reason ?? "", /SESSION_LEASE_HELD/);
      assert.notEqual(rec.wsMainDenied.status, 0);
      assert.match(rec.wsMainDenied.stderr, /SESSION_LEASE_HELD/);
      assert.equal(rec.wsCommit.status, 0);
      assert.equal(rec.acceptRun.status, 0);
      assert.equal(existsSync(rec.tokenFile), false);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(scriptsDir, { recursive: true, force: true });
    }
  });

  it("keeps scenario BLOCKED when worktreeMerge fails after receipt PASS and rejects unmerged PASS on loop startup", async () => {
    const repo = makeTempDir("belay-f3-");
    const scriptsDir = makeTempDir("belay-f3-s-");
    const workerScript = path.join(scriptsDir, "worker.mjs");
    try {
      writeFileSync(
        workerScript,
        `import { writeFileSync } from "node:fs";
import path from "node:path";
writeFileSync(path.join(process.argv[2], "app.txt"), "merged-fix\\n");
`,
      );
      const config = {
        producers: {
          ok: {
            command: [
              process.execPath,
              "-e",
              "console.log(JSON.stringify({ controlPassed: true, checks: { ok: true } }))",
            ],
          },
        },
        verifierTemplates: {
          fix_worker: {
            argv: [process.execPath, workerScript, "{{sandboxPath}}"],
            timeoutSec: 20,
          },
        },
      };
      const baseSha = initGitRepo(repo, config);
      assert.equal(runNodeSync(CLI_BIN, ["init", "--repo", repo]).status, 0);
      assert.equal(
        runNodeSync(CLI_BIN, [
          "scenario",
          "add",
          "--repo",
          repo,
          "--id",
          "s1",
          "--title",
          "merge-gate",
          "--producer",
          "ok",
          "--checks",
          "ok",
        ]).status,
        0,
      );

      const canonical = realpathSync(repo);
      const dbPath = path.join(repo, ".git", "belay", "belay.db");
      const opened = openLocalSqlite(dbPath);
      const stores = createBelayStores(opened.db);
      stores.init();
      const clock = createLocalClock();
      const hash = createLocalHash();
      const host = createLocalHostPort({ hostDataDir: path.dirname(dbPath) });
      const ws = createWorkspaceService({
        stores,
        hostRouter: createLocalHostRouter(host),
        clock,
        hash,
      });
      const session = stores.ledger.getLatestSession(canonical);
      assert.ok(session);
      const wt = await ws.worktreeCreate({
        sessionId: session.sessionId,
        repoPath: canonical,
        label: "f3-conflict",
        baseRef: baseSha,
      });
      writeFileSync(path.join(wt.worktreePath, "app.txt"), "wt-change\n");

      // Advance main with a conflicting commit so worktreeMerge fails (expectedHeadSha stale).
      writeFileSync(path.join(canonical, "app.txt"), "main-change\n");
      runGitSync(canonical, ["add", "app.txt"]);
      runGitSync(canonical, ["commit", "-m", "conflict on main"]);

      const scenario = stores.ledger.getScenario(session.sessionId, "s1");
      assert.ok(scenario);
      const outcome = await commitAndVerifyWorktree({
        stores,
        host,
        workspace: ws,
        clock,
        config: {
          ...config,
          protectedBranches: ["main", "master"],
          protectedGlobs: [".belay/**"],
          maxDeferredDebtPerBranch: 3,
          minBlockingSeverity: "P1",
          gates: { fast: [] },
          maxDisproveRoundsPerFinding: 1,
          allowAutoCloseDisprovedP1: false,
          commitGateTier: "fast",
          finishGateTier: "milestone",
          requireAcceptanceScenarios: false,
          autoArchiveReviewSeats: "all",
          notifyParentOnAsyncSettle: true,
        },
        session,
        wt,
        scenario,
        iteration: 1,
        targetHeadSha: baseSha,
        canonicalRepoRoot: canonical,
        dbPath,
      });
      assert.equal(outcome.acceptVerdict, "PASS");
      assert.equal(outcome.merged, false);
      const afterFail = stores.ledger.getScenario(session.sessionId, "s1");
      assert.equal(afterFail?.verdict, "BLOCKED");
      assert.equal(afterFail?.lastReceiptDigest, null);

      // Plant an unmerged PASS receipt pointing at wt's slice commit; loop must NOT skip it.
      const unmergedSha = runGitSync(wt.worktreePath, ["rev-parse", "HEAD"]);
      const unmergedDigest = sha256Hex("unmerged-receipt");
      stores.ledger.recordReceiptAndVerdict({
        sessionId: session.sessionId,
        scenarioId: "s1",
        receiptDigest: unmergedDigest,
        receipt: {
          scenarioId: "s1",
          producer: "ok",
          candidateSha: unmergedSha,
          treeFingerprintDigest: sha256Hex("tree"),
          artifactDigest: sha256Hex("art"),
          controlPassed: true,
          checks: { ok: true },
          durationMs: 1,
        },
        verdict: "PASS",
        nowMs: clock.nowMs(),
      });
      await ws.worktreeCleanup({
        sessionId: session.sessionId,
        worktreeId: wt.worktreeId,
        deleteBranch: true,
        force: true,
      });
      opened.close();

      const res = await runBelayLoop({
        repoPath: repo,
        workerTemplate: "fix_worker",
        maxIterations: 2,
      });
      assert.equal(res.status, "ALL_SCENARIOS_PASSED");
      assert.equal(res.iterationsRun, 1);
      assert.equal(readFileSync(path.join(repo, "app.txt"), "utf8").trim(), "merged-fix");
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(scriptsDir, { recursive: true, force: true });
    }
  });
});

describe("Wave 3 remediation: F8/F9/F11/F15 subprocess & signal + F17/F18/F19 control hardening", () => {
  it("prevents placeholder double-expansion, skips empty token.txt, cleans tempDir on spawn error, and SIGKILLs orphaned grandchild", async () => {
    const scriptsDir = makeTempDir("belay-f9-");
    const pidFile = path.join(scriptsDir, "grand.pid");
    const leaderScript = path.join(scriptsDir, "leader.mjs");
    try {
      const resolved = resolveTemplateArgv(["node", "{{promptFile}}", "{{tokenFile}}"], {
        promptFile: "/tmp/{{tokenFile}}/prompt",
        sandboxPath: "/s",
        tokenFile: "/secret/tok",
      });
      assert.deepEqual(resolved, ["node", "/tmp/{{tokenFile}}/prompt", "/secret/tok"]);

      // F15: includeSeatTokenEnv: false creates no token.txt.
      const noTok = spawnDetachedTemplateProcess({
        template: { argv: [process.execPath, "-e", "process.exit(0)"], timeoutSec: 10 },
        sandboxPath: scriptsDir,
        prompt: "hi",
        includeSeatTokenEnv: false,
      });
      assert.equal(noTok.tokenFile, null);
      assert.equal(existsSync(path.join(noTok.tempDir, "token.txt")), false);
      await noTok.wait();
      assert.equal(existsSync(noTok.tempDir), false);

      // F8: synchronous spawn error (NUL byte) AND async ENOENT error both clean tempDir immediately.
      // Only the failed spawn's OWN temp dir matters: parallel test files legitimately create and
      // remove their own `belay-subproc-*` dirs in the shared OS temp dir, so a global set diff races.
      assert.throws(() =>
        spawnDetachedTemplateProcess({
          template: { argv: ["/bin/ok\0bad"], timeoutSec: 10 },
          sandboxPath: scriptsDir,
          prompt: "boom",
          token: "secret",
          includeSeatTokenEnv: true,
        }),
      );
      const leakedFailedSpawnDirs = readdirSyncSafe(os.tmpdir(), "belay-subproc-").filter((dir) => {
        try {
          return readFileSync(path.join(os.tmpdir(), dir, "prompt.txt"), "utf8") === "boom";
        } catch {
          return false;
        }
      });
      assert.deepEqual(leakedFailedSpawnDirs, []);

      const missingProc = spawnDetachedTemplateProcess({
        template: { argv: ["/definitely/missing/binary-belay-xyz"], timeoutSec: 10 },
        sandboxPath: scriptsDir,
        prompt: "missing",
        token: "secret",
        includeSeatTokenEnv: true,
      });
      await missingProc.wait();
      assert.equal(existsSync(missingProc.tempDir), false);

      // F9: leader exits immediately on SIGTERM while grandchild ignores SIGTERM and holds stdout open.
      writeFileSync(
        leaderScript,
        `import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
const grand = spawn(
  process.execPath,
  ["-e", "process.on('SIGTERM', () => {}); setTimeout(() => {}, 60000);"],
  { stdio: "inherit" },
);
writeFileSync(process.argv[2], String(grand.pid));
process.on("SIGTERM", () => process.exit(0));
setTimeout(() => {}, 60000);
`,
      );
      const proc = spawnDetachedTemplateProcess({
        template: { argv: [process.execPath, leaderScript, pidFile], timeoutSec: 30 },
        sandboxPath: scriptsDir,
        prompt: "grand",
        includeSeatTokenEnv: false,
      });
      await waitForCondition(() => existsSync(pidFile), 10_000);
      const grandPid = Number(readFileSync(pidFile, "utf8").trim());
      assert.equal(isPidRunning(grandPid), true);
      await proc.stop();
      await waitForCondition(() => !isPidRunning(grandPid), 5_000);
      assert.equal(existsSync(proc.tempDir), false);
    } finally {
      rmSync(scriptsDir, { recursive: true, force: true });
    }
  });

  it("aborts in-flight producer immediately on SIGTERM (F11)", async () => {
    const repo = makeTempDir("belay-f11-");
    const scriptsDir = makeTempDir("belay-f11-s-");
    const startedFile = path.join(scriptsDir, "producer.started");
    const producerScript = path.join(scriptsDir, "slow-producer.mjs");
    try {
      writeFileSync(
        producerScript,
        `import { writeFileSync } from "node:fs";
writeFileSync(process.argv[2], String(process.pid));
setTimeout(() => {
  console.log(JSON.stringify({ controlPassed: true, checks: { ok: true } }));
}, 30000);
`,
      );
      initGitRepo(repo, {
        producers: {
          slow: { command: [process.execPath, producerScript, startedFile], timeoutSec: 60 },
        },
        verifierTemplates: {
          noop: { argv: [process.execPath, "-e", "process.exit(0)"], timeoutSec: 10 },
        },
      });
      assert.equal(runNodeSync(CLI_BIN, ["init", "--repo", repo]).status, 0);
      assert.equal(
        runNodeSync(CLI_BIN, [
          "scenario",
          "add",
          "--repo",
          repo,
          "--id",
          "s1",
          "--title",
          "slow-prod",
          "--producer",
          "slow",
          "--checks",
          "ok",
        ]).status,
        0,
      );

      const t0 = Date.now();
      const child = spawn(
        process.execPath,
        [LOOP_BIN, "run", "--repo", repo, "--worker-template", "noop", "--max-iterations", "2"],
        { stdio: ["ignore", "pipe", "pipe"] },
      );
      const exitPromise = new Promise<number | null>((resolve) => {
        child.once("close", (code) => resolve(code));
      });
      await waitForCondition(() => existsSync(startedFile), 10_000);
      const prodPid = Number(readFileSync(startedFile, "utf8").trim());
      child.kill("SIGTERM");
      const code = await exitPromise;
      const elapsedMs = Date.now() - t0;
      assert.equal(code, 143);
      assert.ok(elapsedMs < 8_000, `expected prompt SIGTERM abort, took ${elapsedMs}ms`);
      await waitForCondition(() => !isPidRunning(prodPid), 5_000);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(scriptsDir, { recursive: true, force: true });
    }
  });

  it("handles read-only loop status without creating DB (F18), hashes binary diffs (F17), and rejects keys-dir inside linked worktree (F19)", async () => {
    const repo = makeTempDir("belay-f18-");
    const wt = makeTempDir("belay-f18-wt-");
    try {
      initGitRepo(repo);
      const dbPath = path.join(repo, ".git", "belay", "belay.db");
      assert.equal(existsSync(dbPath), false);
      const emptyStatus = await getLoopStatus(repo);
      assert.equal(emptyStatus.sessionId, null);
      assert.equal(emptyStatus.lease, null);
      assert.equal(existsSync(dbPath), false);

      // F17: distinct tracked binary edits produce distinct diff hashes.
      const binFile = path.join(repo, "blob.bin");
      writeFileSync(binFile, Buffer.from([0x00, 0x01, 0x00, 0xff]));
      runGitSync(repo, ["add", "blob.bin"]);
      runGitSync(repo, ["commit", "-m", "add binary"]);
      const binBaseSha = runGitSync(repo, ["rev-parse", "HEAD"]);
      writeFileSync(binFile, Buffer.from([0x00, 0x01, 0x02, 0xff]));
      const h1 = await computeNormalizedWorktreeDiffHash(repo, binBaseSha, sha256Hex);
      writeFileSync(binFile, Buffer.from([0x00, 0x01, 0x03, 0xff]));
      const h2 = await computeNormalizedWorktreeDiffHash(repo, binBaseSha, sha256Hex);
      assert.notEqual(h1, h2);
      runGitSync(repo, ["checkout", "--", "blob.bin"]);

      // F19: resetLoopBreaker rejects --keys-dir inside linked worktree (not canonical root).
      assert.equal(runNodeSync(CLI_BIN, ["init", "--repo", repo]).status, 0);
      runGitSync(repo, ["worktree", "add", "-b", "wt-keys-check", wt, binBaseSha]);
      const keysInsideWt = path.join(wt, "sneaky-keys");
      mkdirSync(keysInsideWt, { recursive: true });
      const proofFile = path.join(repo, "proof.json");
      writeFileSync(proofFile, JSON.stringify({ nonce: "n1" }));
      await assert.rejects(
        () => resetLoopBreaker({ repoPath: wt, proofPath: proofFile, keysDir: keysInsideWt }),
        /UNTRUSTED_KEYS_DIR/,
      );
      runGitSync(repo, ["worktree", "remove", "--force", wt]);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(wt, { recursive: true, force: true });
    }
  });

  it("aborts runBelayLoop cleanly without merging if lease is lost before heartbeat (F10)", async () => {
    const repo = makeTempDir("belay-f10-");
    const scriptsDir = makeTempDir("belay-f10-s-");
    const workerScript = path.join(scriptsDir, "steal-lease-worker.mjs");
    try {
      const dbPath = path.join(repo, ".git", "belay", "belay.db");
      writeFileSync(
        workerScript,
        `import { writeFileSync } from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const [,, wt, dbPath] = process.argv;
writeFileSync(path.join(wt, "app.txt"), "unmerged-after-loss\\n");
// Delete the active lease row so the loop's next heartbeat fails with SESSION_LEASE_LOST.
const db = new DatabaseSync(dbPath);
db.exec("DELETE FROM belay_repo_leases");
db.close();
setTimeout(() => process.exit(0), 1800);
`,
      );
      initGitRepo(repo, {
        producers: {
          ok: {
            command: [
              process.execPath,
              "-e",
              "console.log(JSON.stringify({ controlPassed: true, checks: { ok: true } }))",
            ],
          },
        },
        verifierTemplates: {
          loss_worker: {
            argv: [process.execPath, workerScript, "{{sandboxPath}}", dbPath],
            timeoutSec: 20,
          },
        },
      });
      assert.equal(runNodeSync(CLI_BIN, ["init", "--repo", repo]).status, 0);
      assert.equal(
        runNodeSync(CLI_BIN, [
          "scenario",
          "add",
          "--repo",
          repo,
          "--id",
          "s1",
          "--title",
          "lease-loss",
          "--producer",
          "ok",
          "--checks",
          "ok",
        ]).status,
        0,
      );
      await assert.rejects(
        () =>
          runBelayLoop({
            repoPath: repo,
            workerTemplate: "loss_worker",
            maxIterations: 2,
            leaseTtlMs: 3_000,
          }),
        /SESSION_LEASE_LOST/,
      );
      assert.equal(readFileSync(path.join(repo, "app.txt"), "utf8").trim(), "initial");
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(scriptsDir, { recursive: true, force: true });
    }
  });
  it("revalidates earlier PASS scenarios on final merged tree before ALL_SCENARIOS_PASSED and finish(completed)", async () => {
    const repo = makeTempDir("belay-e1a-multi-");
    const scriptsDir = makeTempDir("belay-e1a-multi-s-");
    const workerScript = path.join(scriptsDir, "worker.mjs");
    try {
      writeFileSync(
        workerScript,
        `import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
const wt = process.argv[2];
const file = path.join(wt, "app.txt");
let content = "";
try { content = readFileSync(file, "utf8"); } catch {}
if (!content.includes("fix1")) writeFileSync(file, "fix1\\n");
else writeFileSync(file, "fix1\\nfix2\\n");
`,
      );
      const producerFor = (needle: string): string[] => [
        process.execPath,
        "-e",
        `const fs=require("fs");const ok=fs.readFileSync("app.txt","utf8").includes(${JSON.stringify(needle)});console.log(JSON.stringify({controlPassed:ok,checks:{ok}}));`,
      ];
      const config = {
        producers: {
          p1: { command: producerFor("fix1") },
          p2: { command: producerFor("fix2") },
        },
        verifierTemplates: {
          fix_worker: {
            argv: [process.execPath, workerScript, "{{sandboxPath}}"],
            timeoutSec: 20,
          },
        },
      };
      initGitRepo(repo, config);
      assert.equal(runNodeSync(CLI_BIN, ["init", "--repo", repo]).status, 0);
      for (const [id, producer] of [
        ["s1", "p1"],
        ["s2", "p2"],
      ] as const) {
        assert.equal(
          runNodeSync(CLI_BIN, [
            "scenario",
            "add",
            "--repo",
            repo,
            "--id",
            id,
            "--title",
            id,
            "--producer",
            producer,
            "--checks",
            "ok",
          ]).status,
          0,
        );
      }

      const res = await runBelayLoop({
        repoPath: repo,
        workerTemplate: "fix_worker",
        maxIterations: 6,
      });
      assert.equal(res.status, "ALL_SCENARIOS_PASSED");
      assert.equal(res.iterationsRun, 2);

      const dbPath = path.join(repo, ".git", "belay", "belay.db");
      const opened = openLocalSqlite(dbPath);
      try {
        const stores = createBelayStores(opened.db);
        stores.init();
        const session = stores.ledger.getLatestSession(realpathSync(repo));
        assert.ok(session);
        const finalHead = runGitSync(repo, ["rev-parse", "HEAD"]);
        for (const id of ["s1", "s2"]) {
          const scenario = stores.ledger.getScenario(session.sessionId, id);
          assert.equal(scenario?.verdict, "PASS");
          assert.ok(scenario?.lastReceiptDigest);
        }
        const s1 = stores.ledger.getScenario(session.sessionId, "s1");
        const s1Receipt =
          s1?.lastReceiptDigest !== null && s1?.lastReceiptDigest !== undefined
            ? stores.ledger.getReceiptByDigest(s1.lastReceiptDigest)
            : null;
        assert.equal(s1Receipt?.candidateSha, finalHead);
        const host = createLocalHostPort({ hostDataDir: path.dirname(dbPath) });
        const sessions = createSessionService({
          stores,
          hostRouter: createLocalHostRouter(host),
          clock: createLocalClock(),
          hash: createLocalHash(),
        });
        const finished = await sessions.finish({
          sessionId: session.sessionId,
          status: "completed",
        });
        assert.equal(finished.session.status, "completed");
      } finally {
        opened.close();
      }
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(scriptsDir, { recursive: true, force: true });
    }
  });
});

function readdirSyncSafe(dir: string, prefix: string): string[] {
  try {
    return readdirSync(dir)
      .filter((name) => name.startsWith(prefix))
      .sort();
  } catch {
    return [];
  }
}
