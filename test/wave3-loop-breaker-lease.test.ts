import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import * as fc from "fast-check";
import { runRegisteredProducerAccept } from "../src/adapters/local/accept.ts";
import { signAuthorityProof } from "../src/adapters/local/authority.ts";
import { createLocalHostPort, createLocalHostRouter } from "../src/adapters/local/host.ts";
import { initLocalKeyPair } from "../src/adapters/local/keys.ts";
import {
  acquireRepoLease,
  heartbeatRepoLease,
  releaseRepoLease,
} from "../src/adapters/local/lease.ts";
import { createLocalClock, createLocalHash } from "../src/adapters/local/runtime.ts";
import { openLocalSqlite } from "../src/adapters/local/sqlite.ts";
import {
  createSubprocessVerifier,
  resolveTemplateArgv,
} from "../src/adapters/local/subprocess-verifier.ts";
import {
  createBelayStores,
  createReviewService,
  createSessionService,
  createWorkspaceService,
} from "../src/core/index.ts";
import { captureProcessStartTime } from "../src/host/gates/detached-job-store.ts";
import {
  computeProgressDigest,
  createInitialCircuitBreakerState,
  evaluateCircuitBreaker,
  normalizeErrorSignature,
  resetCircuitBreaker,
} from "../src/kernel/index.ts";
import { computeBreakerResetScopeDigest } from "../src/loop/control.ts";

const CLI_BIN = path.resolve("dist/cli/index.js");
const MCP_BIN = path.resolve("dist/mcp/index.js");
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

async function waitForCondition(
  predicate: () => boolean,
  timeoutMs = 10_000,
  intervalMs = 50,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  throw new Error(`Timed out waiting for condition after ${timeoutMs}ms`);
}

describe("Wave 3: CircuitBreaker (unit + property tests)", () => {
  it("trips immediately on A -> B -> A oscillation without net new passed scenarios", () => {
    const dA = computeProgressDigest(
      { passedScenarioIds: [], openBlockingKeys: ["s1"], normalizedDiffAndUntrackedHash: "aaa" },
      sha256Hex,
    );
    const dB = computeProgressDigest(
      { passedScenarioIds: [], openBlockingKeys: ["s1"], normalizedDiffAndUntrackedHash: "bbb" },
      sha256Hex,
    );
    let state = createInitialCircuitBreakerState(1);
    state = evaluateCircuitBreaker(state, { progressDigest: dA, passedScenarioIds: [], nowMs: 2 });
    assert.equal(state.status, "CLOSED");
    state = evaluateCircuitBreaker(state, { progressDigest: dB, passedScenarioIds: [], nowMs: 3 });
    assert.equal(state.status, "CLOSED");
    state = evaluateCircuitBreaker(state, { progressDigest: dA, passedScenarioIds: [], nowMs: 4 });
    assert.equal(state.status, "TRIPPED");
    assert.equal(state.tripReason, "OSCILLATION_DETECTED");
    assert.throws(
      () => resetCircuitBreaker(state, { authorityGranted: false, nowMs: 5 }),
      /AUTHORITY_REQUIRED/,
    );
    const reset = resetCircuitBreaker(state, { authorityGranted: true, nowMs: 6 });
    assert.equal(reset.status, "CLOSED");
    assert.equal(reset.seenProgressDigests.length, 0);
  });

  it("increments consecutiveSameErrorCount ONLY when progressDigest is unchanged", () => {
    const errA =
      "2026-12-21T02:00:00Z [pid=111] FAIL_BOOM at /tmp/belay-111/src/auth.ts:42:5 fn=login nonce=deadbeef01234567";
    const errB =
      "2026-12-21T02:05:00Z [pid=999] FAIL_BOOM at /tmp/belay-999/src/auth.ts:47:9 fn=login nonce=cafebabe98765432";
    const sigA = normalizeErrorSignature(errA);
    const sigB = normalizeErrorSignature(errB);
    assert.equal(sigA, sigB);
    assert.match(sigA, /FAIL_BOOM/);
    assert.match(sigA, /src\/auth\.ts:b40/);
    assert.match(sigA, /fn=login/);
    assert.doesNotMatch(sigA, /2026-12-21/);
    assert.doesNotMatch(sigA, /deadbeef/);
    assert.doesNotMatch(sigA, /111/);

    let state = createInitialCircuitBreakerState(0);
    // Changing progressDigest with the same error resets count to 0.
    for (let i = 0; i < 4; i += 1) {
      state = evaluateCircuitBreaker(
        state,
        { progressDigest: `dig_${i}`, passedScenarioIds: [], errorSignature: errA, nowMs: i },
        { maxConsecutiveNoProgress: 5, maxConsecutiveSameError: 3 },
      );
      assert.equal(state.consecutiveSameErrorCount, 0);
      assert.equal(state.status, "CLOSED");
    }
    // Unchanged progressDigest with same error advances 1 -> 2 (HALF_OPEN) -> 3 (TRIPPED).
    state = evaluateCircuitBreaker(
      state,
      { progressDigest: "dig_3", passedScenarioIds: [], errorSignature: errB, nowMs: 10 },
      { maxConsecutiveNoProgress: 5, maxConsecutiveSameError: 3 },
    );
    assert.equal(state.consecutiveSameErrorCount, 1);
    assert.equal(state.status, "CLOSED");
    state = evaluateCircuitBreaker(
      state,
      { progressDigest: "dig_3", passedScenarioIds: [], errorSignature: errB, nowMs: 11 },
      { maxConsecutiveNoProgress: 5, maxConsecutiveSameError: 3 },
    );
    assert.equal(state.consecutiveSameErrorCount, 2);
    assert.equal(state.status, "HALF_OPEN");
    state = evaluateCircuitBreaker(
      state,
      { progressDigest: "dig_3", passedScenarioIds: [], errorSignature: errB, nowMs: 12 },
      { maxConsecutiveNoProgress: 5, maxConsecutiveSameError: 3 },
    );
    assert.equal(state.consecutiveSameErrorCount, 3);
    assert.equal(state.status, "TRIPPED");
    assert.equal(state.tripReason, "REPEATED_ERROR_LIMIT");
  });

  it("satisfies fast-check properties for determinism, uniqueness, oscillation, and reset guard", () => {
    fc.assert(
      fc.property(
        fc.array(fc.string({ minLength: 1, maxLength: 12 }), { maxLength: 8 }),
        fc.array(fc.string({ minLength: 1, maxLength: 12 }), { maxLength: 8 }),
        fc.string({ maxLength: 24 }),
        (passed, blocking, diffHash) => {
          const d1 = computeProgressDigest(
            {
              passedScenarioIds: passed,
              openBlockingKeys: blocking,
              normalizedDiffAndUntrackedHash: diffHash,
            },
            sha256Hex,
          );
          const d2 = computeProgressDigest(
            {
              passedScenarioIds: [...passed].reverse(),
              openBlockingKeys: [...blocking].reverse(),
              normalizedDiffAndUntrackedHash: diffHash,
            },
            sha256Hex,
          );
          assert.equal(d1, d2);
        },
      ),
      { numRuns: 50 },
    );

    const HEX = "0123456789abcdef";
    const hexArb = fc
      .array(fc.integer({ min: 0, max: 15 }), { minLength: 8, maxLength: 16 })
      .map((nums) => nums.map((n) => HEX[n] ?? "0").join(""));
    fc.assert(
      fc.property(fc.uniqueArray(hexArb, { minLength: 2, maxLength: 6 }), (digests) => {
        // Strictly distinct digests never trip.
        let s = createInitialCircuitBreakerState(0);
        for (let i = 0; i < digests.length; i += 1) {
          s = evaluateCircuitBreaker(s, {
            progressDigest: digests[i] as string,
            passedScenarioIds: [],
            nowMs: i,
          });
          assert.equal(s.status, "CLOSED");
        }
        // Returning to digests[0] always trips with OSCILLATION_DETECTED and blocks unapproved reset.
        const tripped = evaluateCircuitBreaker(s, {
          progressDigest: digests[0] as string,
          passedScenarioIds: [],
          nowMs: 999,
        });
        assert.equal(tripped.status, "TRIPPED");
        assert.equal(tripped.tripReason, "OSCILLATION_DETECTED");
        assert.throws(() => resetCircuitBreaker(tripped, { authorityGranted: false, nowMs: 1000 }));
      }),
      { numRuns: 50 },
    );
  });
});

describe("Wave 3: repo/session write lease & workspace commit branch guard", () => {
  it("blocks conflicting sessions in acquire, pre-edit, accept run, workspace commit, and enforces stale PID/lstart recovery", async () => {
    const repo = makeTempDir("belay-lease-");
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
      const initRes = runNodeSync(CLI_BIN, ["init", "--repo", repo, "--title", "lease-test"]);
      assert.equal(initRes.status, 0, initRes.stderr);
      const addRes = runNodeSync(CLI_BIN, [
        "scenario",
        "add",
        "--repo",
        repo,
        "--id",
        "s1",
        "--title",
        "smoke",
        "--producer",
        "ok",
        "--checks",
        "ok",
      ]);
      assert.equal(addRes.status, 0, addRes.stderr);

      const opened = openLocalSqlite(dbPath);
      const stores = createBelayStores(opened.db);
      stores.init();
      const session = stores.ledger.getLatestSession(realpathSync(repo));
      assert.ok(session);

      const lease = await acquireRepoLease({
        canonicalRepoRoot: session.repoPath,
        dbPath,
        sessionId: "ses_holder_01",
        ownerPid: process.pid,
        ttlMs: 30_000,
      });

      // Another session cannot acquire the lease.
      await assert.rejects(
        () =>
          acquireRepoLease({
            canonicalRepoRoot: session.repoPath,
            dbPath,
            sessionId: "ses_other_02",
            ownerPid: process.pid,
          }),
        /SESSION_LEASE_HELD/,
      );

      // pre-edit hook denies with SESSION_LEASE_HELD.
      const hookRes = runNodeSync(CLI_BIN, ["hook", "pre-edit", "--repo", repo], {
        input: JSON.stringify({ path: "app.txt" }),
      });
      assert.equal(hookRes.status, 0, hookRes.stderr);
      const hookOut = JSON.parse(hookRes.stdout.trim()) as { decision: string; reason?: string };
      assert.equal(hookOut.decision, "deny");
      assert.match(hookOut.reason ?? "", /SESSION_LEASE_HELD/);

      // accept run rejects with SESSION_LEASE_HELD.
      await assert.rejects(
        () =>
          runRegisteredProducerAccept({
            ledger: stores.ledger,
            sessionId: session.sessionId,
            sessionBaseSha: session.baseSha,
            repoPath: repo,
            isGitRepo: true,
            scenarioId: "s1",
            producerId: "ok",
            canonicalRepoRoot: session.repoPath,
            dbPath,
            ownerPid: process.pid,
          }),
        (err: unknown) =>
          err instanceof Error &&
          "code" in err &&
          (err as { code: string }).code === "SESSION_LEASE_HELD",
      );

      // Mutating workspace CLI rejects with SESSION_LEASE_HELD.
      const wsRes = runNodeSync(CLI_BIN, ["workspace", "checkpoint", "--repo", repo]);
      assert.notEqual(wsRes.status, 0);
      assert.match(wsRes.stderr, /SESSION_LEASE_HELD/);

      // Heartbeat works for holder; wrong owner cannot release.
      const nextExp = await heartbeatRepoLease({
        canonicalRepoRoot: session.repoPath,
        dbPath,
        sessionId: "ses_holder_01",
        ownerPid: process.pid,
        ttlMs: 60_000,
      });
      assert.equal(nextExp, true);
      const wrongRelease = await releaseRepoLease({
        canonicalRepoRoot: session.repoPath,
        dbPath,
        sessionId: "ses_wrong_99",
        ownerPid: process.pid,
      });
      assert.equal(wrongRelease, false);

      // Expired lease whose PID + lstart match a LIVE process must NEVER be stolen!
      const liveStart = captureProcessStartTime(process.pid);
      stores.loop.putRepoLease({
        canonicalRepoPath: path.resolve(session.repoPath),
        sessionId: "ses_live_expired",
        ownerPid: process.pid,
        processStartTime: liveStart,
        delegationTokenHash: null,
        delegatedWorktreePath: null,
        heartbeatAt: Date.now() - 120_000,
        expiresAt: Date.now() - 1_000,
      });
      await assert.rejects(
        () =>
          acquireRepoLease({
            canonicalRepoRoot: session.repoPath,
            dbPath,
            sessionId: "ses_stealer",
            ownerPid: process.pid,
          }),
        /SESSION_LEASE_HELD/,
      );

      // Expired lease with mismatched lstart recovers cleanly.
      stores.loop.putRepoLease({
        canonicalRepoPath: path.resolve(session.repoPath),
        sessionId: "ses_recycled_pid",
        ownerPid: process.pid,
        processStartTime: "Mon Jan  1 00:00:00 1999",
        delegationTokenHash: null,
        delegatedWorktreePath: null,
        heartbeatAt: Date.now() - 120_000,
        expiresAt: Date.now() - 1_000,
      });
      const recovered1 = await acquireRepoLease({
        canonicalRepoRoot: session.repoPath,
        dbPath,
        sessionId: "ses_recovered_1",
        ownerPid: process.pid,
      });
      await recovered1.release();

      // Expired lease with dead PID recovers cleanly.
      stores.loop.putRepoLease({
        canonicalRepoPath: path.resolve(session.repoPath),
        sessionId: "ses_dead_pid",
        ownerPid: 999_999,
        processStartTime: null,
        delegationTokenHash: null,
        delegatedWorktreePath: null,
        heartbeatAt: Date.now() - 120_000,
        expiresAt: Date.now() - 1_000,
      });
      const recovered2 = await acquireRepoLease({
        canonicalRepoRoot: session.repoPath,
        dbPath,
        sessionId: "ses_recovered_2",
        ownerPid: process.pid,
      });
      await recovered2.release();
      await lease.release();

      // Wave 2A hygiene: workspace.commit refuses BRANCH_MISMATCH on detached HEAD / wrong branch.
      runGitSync(repo, ["checkout", "-b", "other-branch"]);
      writeFileSync(path.join(repo, "app.txt"), "changed\n");
      const host = createLocalHostPort({ hostDataDir: path.dirname(dbPath) });
      const wsService = createWorkspaceService({
        stores,
        hostRouter: createLocalHostRouter(host),
        clock: createLocalClock(),
        hash: createLocalHash(),
      });
      await assert.rejects(
        () =>
          wsService.commit({
            sessionId: session.sessionId,
            repoPath: session.repoPath,
            message: "feat: wrong branch",
          }),
        (err: unknown) =>
          err instanceof Error &&
          "code" in err &&
          (err as { code: string }).code === "BRANCH_MISMATCH",
      );
      opened.close();
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });
});

describe("Wave 3: subprocess-verifier (0o600 tokenFile + MCP submission + cleanup)", () => {
  it("delivers token strictly via 0o600 file, submits review over dist/mcp/index.js, and cleans up temp files", async () => {
    const repo = makeTempDir("belay-subproc-");
    const scriptsDir = makeTempDir("belay-subproc-scripts-");
    const recordPath = path.join(scriptsDir, "record.json");
    const mockScript = path.join(scriptsDir, "mock-seat.mjs");
    try {
      const resolvedArgv = resolveTemplateArgv(
        ["node", "script.mjs", "{{promptFile}}", "{{sandboxPath}}", "{{tokenFile}}"],
        { promptFile: "/p", sandboxPath: "/s", tokenFile: "/t" },
      );
      assert.deepEqual(resolvedArgv, ["node", "script.mjs", "/p", "/s", "/t"]);

      writeFileSync(
        mockScript,
        `import { readFileSync, statSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";

const [, , promptFile, sandboxPath, tokenFile, repoPath, recordPath, mcpBin] = process.argv;
const token = readFileSync(tokenFile, "utf8").trim();
const mode = statSync(tokenFile).mode & 0o777;
const prompt = readFileSync(promptFile, "utf8");
const roundMatch = /- round_id: (rvr_[a-z0-9]+)/.exec(prompt);
const seatMatch = /- seat_key: ([^\\n]+)/.exec(prompt);
const roundId = roundMatch[1];
const seatKey = seatMatch[1].trim();
writeFileSync(recordPath, JSON.stringify({
  argv: process.argv,
  tokenInArgv: process.argv.some((a) => a.includes(token)),
  mode,
  hasTokenEnv: process.env.BELAY_SEAT_TOKEN !== undefined,
  tokenFileEnv: process.env.BELAY_SEAT_TOKEN_FILE,
  tokenFile,
  sandboxPath,
  roundId,
  seatKey,
}));

const mcp = spawn(process.execPath, [mcpBin, "--repo", repoPath], {
  env: { ...process.env },
  stdio: ["pipe", "pipe", "pipe"],
});
let buf = "";
const pending = new Map();
mcp.stdout.setEncoding("utf8");
mcp.stdout.on("data", (chunk) => {
  buf += chunk;
  while (true) {
    const idx = buf.indexOf("\\n");
    if (idx < 0) break;
    const line = buf.slice(0, idx).trim();
    buf = buf.slice(idx + 1);
    if (!line) continue;
    const msg = JSON.parse(line);
    const fn = pending.get(msg.id);
    if (fn) {
      pending.delete(msg.id);
      fn(msg);
    }
  }
});
function send(id, method, params) {
  return new Promise((resolve) => {
    pending.set(id, resolve);
    mcp.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\\n");
  });
}
await send(1, "initialize", {
  protocolVersion: "2024-11-05",
  capabilities: {},
  clientInfo: { name: "mock-seat", version: "1.0.0" },
});
const submitRes = await send(2, "tools/call", {
  name: "belay_submit_review",
  arguments: {
    roundId,
    seatKey,
    verdict: "pass",
    summary: "clean snapshot review",
    findings: [],
    closures: [],
  },
});
mcp.stdin.end();
await new Promise((r) => mcp.once("close", r));
if (submitRes.result?.isError) {
  process.stderr.write(JSON.stringify(submitRes.result));
  process.exit(1);
}
`,
      );
      const template = {
        argv: [
          process.execPath,
          mockScript,
          "{{promptFile}}",
          "{{sandboxPath}}",
          "{{tokenFile}}",
          repo,
          recordPath,
          MCP_BIN,
        ],
        timeoutSec: 20,
      };
      initGitRepo(repo, { verifierTemplates: { mock_seat: template } });
      const initRes = runNodeSync(CLI_BIN, ["init", "--repo", repo, "--title", "review-test"]);
      assert.equal(initRes.status, 0, initRes.stderr);

      const dbPath = path.join(repo, ".git", "belay", "belay.db");
      const opened = openLocalSqlite(dbPath);
      const stores = createBelayStores(opened.db);
      stores.init();
      const session = stores.ledger.getLatestSession(realpathSync(repo));
      assert.ok(session);
      const host = createLocalHostPort({ hostDataDir: path.dirname(dbPath) });
      const verifier = createSubprocessVerifier({ templateName: "mock_seat", template });
      const reviewSvc = createReviewService({
        stores,
        hostRouter: createLocalHostRouter(host),
        clock: createLocalClock(),
        hash: createLocalHash(),
        verifier,
      });

      const started = await reviewSvc.start({
        sessionId: session.sessionId,
        repoPath: realpathSync(repo),
        seats: [{ seatKey: "seat-1", providerId: "subprocess", model: "mock_seat" }],
        isolationMode: "snapshot",
      });
      const actorId = started.seats[0]?.actorId;
      assert.ok(actorId);

      await waitForCondition(() => {
        const status = reviewSvc.status({
          sessionId: session.sessionId,
          roundId: started.round.roundId,
        });
        return status.round.status !== "running";
      }, 15_000);

      const finalStatus = reviewSvc.status({
        sessionId: session.sessionId,
        roundId: started.round.roundId,
      });
      assert.equal(finalStatus.round.status, "passed");

      const rec = JSON.parse(readFileSync(recordPath, "utf8")) as {
        tokenInArgv: boolean;
        mode: number;
        hasTokenEnv: boolean;
        tokenFileEnv: string;
        tokenFile: string;
      };
      assert.equal(rec.tokenInArgv, false);
      assert.equal(rec.mode, 0o600);
      assert.equal(rec.hasTokenEnv, false);
      assert.equal(rec.tokenFileEnv, rec.tokenFile);
      await waitForCondition(() => !existsSync(rec.tokenFile), 5_000);

      // Slow seat stop() terminates process group and deletes token file.
      const slowVerifier = createSubprocessVerifier({
        templateName: "slow",
        template: {
          argv: [process.execPath, "-e", "setTimeout(() => {}, 60000)"],
          timeoutSec: 60,
        },
      });
      const spawned = await slowVerifier.spawnSeat({
        sessionId: session.sessionId,
        roundId: "rvr_slow01",
        seatKey: "seat-1",
        fence: 1,
        hostId: "local",
        repoPath: repo,
        title: "slow",
        parentActorId: null,
        providerId: "subprocess",
        model: "slow",
        prompt: "wait",
        nonce: "secret_token_never_in_argv",
      });
      await slowVerifier.stop(spawned.actorId);
      const stoppedState = await slowVerifier.get(spawned.actorId);
      assert.equal(stoppedState.status, "error");
      const missingTemplateRes = runNodeSync(CLI_BIN, [
        "review",
        "start",
        "--repo",
        repo,
        "--template",
        "does_not_exist",
      ]);
      assert.notEqual(missingTemplateRes.status, 0);
      assert.match(missingTemplateRes.stderr, /TEMPLATE_NOT_FOUND/);
      opened.close();
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(scriptsDir, { recursive: true, force: true });
    }
  });
});

describe("Wave 3: real non-BB E2E dogfood via compiled dist/loop/index.js", () => {
  it("runs happy path (worktree -> edit -> commit FIRST -> clean receipt -> merge -> cleanup -> PASS)", async () => {
    const repo = makeTempDir("belay-dogfood-ok-");
    const scriptsDir = makeTempDir("belay-dogfood-ok-s-");
    const workerScript = path.join(scriptsDir, "worker.mjs");
    const producerScript = path.join(scriptsDir, "producer.mjs");
    try {
      writeFileSync(
        workerScript,
        `import { writeFileSync } from "node:fs";
import path from "node:path";
const wt = process.argv[2];
writeFileSync(path.join(wt, "app.txt"), "fixed\\n");
`,
      );
      writeFileSync(
        producerScript,
        `import { readFileSync } from "node:fs";
const ok = readFileSync("app.txt", "utf8").trim() === "fixed";
console.log(JSON.stringify({ controlPassed: true, checks: { ok } }));
if (!ok) process.exit(1);
`,
      );
      const baseSha = initGitRepo(repo, {
        producers: { smoke: { command: [process.execPath, producerScript] } },
        verifierTemplates: {
          mock_worker: {
            argv: [process.execPath, workerScript, "{{sandboxPath}}", "{{promptFile}}"],
            timeoutSec: 20,
          },
        },
      });
      assert.equal(runNodeSync(CLI_BIN, ["init", "--repo", repo, "--title", "dogfood"]).status, 0);
      assert.equal(
        runNodeSync(CLI_BIN, [
          "scenario",
          "add",
          "--repo",
          repo,
          "--id",
          "s1",
          "--title",
          "fix app.txt",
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
        "mock_worker",
        "--max-iterations",
        "5",
        "--json",
      ]);
      assert.equal(loopRes.status, 0, `${loopRes.stdout}\n${loopRes.stderr}`);
      const parsed = JSON.parse(loopRes.stdout) as {
        status: string;
        sessionId: string;
        iterationsRun: number;
      };
      assert.equal(parsed.status, "ALL_SCENARIOS_PASSED");
      assert.equal(parsed.iterationsRun, 1);

      // Worktree cleaned; main updated with merged commit.
      const wtList = runGitSync(repo, ["worktree", "list", "--porcelain"]);
      assert.equal(wtList.split("\n").filter((l) => l.startsWith("worktree ")).length, 1);
      assert.equal(readFileSync(path.join(repo, "app.txt"), "utf8").trim(), "fixed");
      const newMainSha = runGitSync(repo, ["rev-parse", "HEAD"]);
      assert.notEqual(newMainSha, baseSha);

      // Receipt bound to clean slice commit (NOT baseSha!).
      const dbPath = path.join(repo, ".git", "belay", "belay.db");
      const opened = openLocalSqlite(dbPath);
      const stores = createBelayStores(opened.db);
      const scenario = stores.ledger.getScenario(parsed.sessionId, "s1");
      assert.ok(scenario?.lastReceiptDigest);
      const receipt = stores.ledger.getReceiptByDigest(scenario.lastReceiptDigest);
      assert.ok(receipt);
      assert.notEqual(receipt.candidateSha, baseSha);
      assert.equal(receipt.verdict, "PASS");

      // Mode B merged-tree receipt anchor matches live target tree -> finish(completed) succeeds.
      const host = createLocalHostPort({ hostDataDir: path.dirname(dbPath) });
      const sessions = createSessionService({
        stores,
        hostRouter: createLocalHostRouter(host),
        clock: createLocalClock(),
        hash: createLocalHash(),
      });
      const live = await sessions.inspectLiveStatus({ sessionId: parsed.sessionId });
      assert.equal(live.auditStatus, "verified");
      assert.equal(live.scenarioCounts.pass, 1);
      assert.equal(live.scenarioCounts.stale, 0);
      const finished = await sessions.finish({
        sessionId: parsed.sessionId,
        status: "completed",
      });
      assert.equal(finished.session.status, "completed");
      opened.close();

      // `belay status` shows PASS=1 and `belay-loop status` shows lease=null.
      const statusOut = runNodeSync(CLI_BIN, ["status", "--repo", repo]);
      assert.equal(statusOut.status, 0, statusOut.stderr);
      assert.match(statusOut.stdout, /PASS=1/);
      const loopStatus = runNodeSync(LOOP_BIN, ["status", "--repo", repo, "--json"]);
      assert.equal(loopStatus.status, 0, loopStatus.stderr);
      const parsedStatus = JSON.parse(loopStatus.stdout) as {
        breaker: { status: string };
        lease: unknown;
      };
      assert.equal(parsedStatus.breaker.status, "CLOSED");
      assert.equal(parsedStatus.lease, null);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(scriptsDir, { recursive: true, force: true });
    }
  });

  it("trips on A -> B -> A oscillating worker and requires real Ed25519 AuthorityPort proof to reset", () => {
    const repo = makeTempDir("belay-dogfood-osc-");
    const scriptsDir = makeTempDir("belay-dogfood-osc-s-");
    const keysDir = makeTempDir("belay-dogfood-keys-");
    const counterFile = path.join(scriptsDir, "counter.txt");
    const workerScript = path.join(scriptsDir, "osc-worker.mjs");
    const producerScript = path.join(scriptsDir, "fail-producer.mjs");
    try {
      writeFileSync(counterFile, "0");
      writeFileSync(
        workerScript,
        `import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
const [,, wt, counterPath] = process.argv;
const n = Number(readFileSync(counterPath, "utf8").trim());
writeFileSync(counterPath, String(n + 1));
const value = n % 2 === 0 ? "state-A\\n" : "state-B\\n";
writeFileSync(path.join(wt, "app.txt"), value);
`,
      );
      writeFileSync(
        producerScript,
        `console.log(JSON.stringify({ controlPassed: true, checks: { ok: false } }));
process.exit(1);
`,
      );
      initGitRepo(repo, {
        producers: { smoke: { command: [process.execPath, producerScript] } },
        verifierTemplates: {
          mock_osc: {
            argv: [process.execPath, workerScript, "{{sandboxPath}}", counterFile],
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
          "oscillate",
          "--producer",
          "smoke",
          "--checks",
          "ok",
        ]).status,
        0,
      );

      const first = runNodeSync(LOOP_BIN, [
        "run",
        "--repo",
        repo,
        "--worker-template",
        "mock_osc",
        "--max-iterations",
        "6",
        "--json",
      ]);
      assert.notEqual(first.status, 0);
      const parsed = JSON.parse(first.stdout) as {
        status: string;
        sessionId: string;
        breaker: { status: string; tripReason: string };
      };
      assert.equal(parsed.status, "CIRCUIT_BREAKER_TRIPPED");
      assert.equal(parsed.breaker.status, "TRIPPED");
      assert.equal(parsed.breaker.tripReason, "OSCILLATION_DETECTED");

      // Re-run is refused immediately while TRIPPED.
      const rerun = runNodeSync(LOOP_BIN, [
        "run",
        "--repo",
        repo,
        "--worker-template",
        "mock_osc",
        "--max-iterations",
        "3",
        "--json",
      ]);
      assert.notEqual(rerun.status, 0);
      const rerunParsed = JSON.parse(rerun.stdout) as { status: string; iterationsRun: number };
      assert.equal(rerunParsed.status, "CIRCUIT_BREAKER_TRIPPED");
      assert.equal(rerunParsed.iterationsRun, 0);

      // Unsigned proof is refused.
      const unsignedPath = path.join(scriptsDir, "unsigned.json");
      writeFileSync(unsignedPath, JSON.stringify({ nonce: "bad-nonce", action: "breaker_reset" }));
      const badReset = runNodeSync(CLI_BIN, [
        "loop",
        "reset-breaker",
        "--repo",
        repo,
        "--proof",
        unsignedPath,
        "--keys-dir",
        keysDir,
      ]);
      assert.notEqual(badReset.status, 0);
      assert.match(badReset.stderr, /AUTHORITY_REQUIRED/);

      // Signed Ed25519 proof resets breaker to CLOSED.
      const keyPair = initLocalKeyPair({ keyId: "operator-test", keysDir });
      const privateKeyPem = readFileSync(keyPair.privateKeyPath, "utf8");
      const canonicalRepo = realpathSync(repo);
      const scopeDigest = computeBreakerResetScopeDigest(
        parsed.sessionId,
        canonicalRepo,
        sha256Hex,
      );
      const signedProof = signAuthorityProof(
        {
          keyId: "operator-test",
          action: "breaker_reset",
          scopeDigest,
          nonce: "reset-nonce-001",
          sessionId: parsed.sessionId,
          repoPath: canonicalRepo,
          expiresAt: Date.now() + 60_000,
        },
        privateKeyPem,
      );
      const signedPath = path.join(scriptsDir, "signed.json");
      writeFileSync(signedPath, JSON.stringify(signedProof));
      chmodSync(signedPath, 0o600);
      assert.equal(statSync(signedPath).mode & 0o777, 0o600);

      const okReset = runNodeSync(CLI_BIN, [
        "loop",
        "reset-breaker",
        "--repo",
        repo,
        "--proof",
        signedPath,
        "--keys-dir",
        keysDir,
        "--json",
      ]);
      assert.equal(okReset.status, 0, okReset.stderr);
      const okResetParsed = JSON.parse(okReset.stdout) as { breaker: { status: string } };
      assert.equal(okResetParsed.breaker.status, "CLOSED");

      // Replaying the same single-use signed proof is refused.
      const replay = runNodeSync(CLI_BIN, [
        "loop",
        "reset-breaker",
        "--repo",
        repo,
        "--proof",
        signedPath,
        "--keys-dir",
        keysDir,
      ]);
      assert.notEqual(replay.status, 0);
      assert.match(replay.stderr, /AUTHORITY_REQUIRED/);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(scriptsDir, { recursive: true, force: true });
      rmSync(keysDir, { recursive: true, force: true });
    }
  });

  it("handles SIGTERM by killing worker process group, cleaning temp worktree, and releasing lease", async () => {
    const repo = makeTempDir("belay-dogfood-sig-");
    const scriptsDir = makeTempDir("belay-dogfood-sig-s-");
    const pidFile = path.join(scriptsDir, "pids.json");
    const workerScript = path.join(scriptsDir, "slow-worker.mjs");
    try {
      writeFileSync(
        workerScript,
        `import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
const [,, wt, pidFile] = process.argv;
const grand = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], { stdio: "ignore" });
writeFileSync(pidFile, JSON.stringify({ workerPid: process.pid, grandPid: grand.pid, wt }));
setTimeout(() => {}, 60000);
`,
      );
      initGitRepo(repo, {
        producers: {
          smoke: {
            command: [
              process.execPath,
              "-e",
              "console.log(JSON.stringify({ controlPassed: true, checks: { ok: true } }))",
            ],
          },
        },
        verifierTemplates: {
          slow_worker: {
            argv: [process.execPath, workerScript, "{{sandboxPath}}", pidFile],
            timeoutSec: 60,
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
          "slow",
          "--producer",
          "smoke",
          "--checks",
          "ok",
        ]).status,
        0,
      );

      const child = spawn(
        process.execPath,
        [
          LOOP_BIN,
          "run",
          "--repo",
          repo,
          "--worker-template",
          "slow_worker",
          "--max-iterations",
          "3",
        ],
        { stdio: ["ignore", "pipe", "pipe"] },
      );
      const exitPromise = new Promise<number | null>((resolve) => {
        child.once("close", (code) => resolve(code));
      });

      await waitForCondition(() => existsSync(pidFile), 10_000);
      const pids = JSON.parse(readFileSync(pidFile, "utf8")) as {
        workerPid: number;
        grandPid: number;
        wt: string;
      };
      assert.equal(existsSync(pids.wt), true);

      child.kill("SIGTERM");
      const exitCode = await exitPromise;
      assert.equal(exitCode, 143);

      // Worker & grandchild terminated; worktree cleaned; lease released.
      await waitForCondition(
        () => !isPidRunning(pids.workerPid) && !isPidRunning(pids.grandPid),
        5_000,
      );
      assert.equal(existsSync(pids.wt), false);
      const wtList = runGitSync(repo, ["worktree", "list", "--porcelain"]);
      assert.equal(wtList.split("\n").filter((l) => l.startsWith("worktree ")).length, 1);

      const loopStatus = runNodeSync(LOOP_BIN, ["status", "--repo", repo, "--json"]);
      assert.equal(loopStatus.status, 0, loopStatus.stderr);
      const parsedStatus = JSON.parse(loopStatus.stdout) as { lease: unknown };
      assert.equal(parsedStatus.lease, null);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(scriptsDir, { recursive: true, force: true });
    }
  });
});
