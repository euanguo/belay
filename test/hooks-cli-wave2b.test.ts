import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { openLocalSqlite } from "../src/adapters/local/sqlite.ts";
import { createBelayStores, getActiveProtectedViolations } from "../src/core/index.ts";
import { extractCanonicalTreeAnchor } from "../src/domain/index.ts";
import { captureArtifactFingerprint, hashCanonicalJson } from "../src/host/index.ts";

const CLI_BIN = path.resolve("dist/cli/index.js");

function makeTempDir(prefix: string): string {
  return mkdtempSync(path.join(tmpdir(), prefix));
}

function initRepo(dir: string): void {
  execFileSync("git", ["init", "-b", "main"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.name", "Test User"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.email", "test@example.invalid"], {
    cwd: dir,
    stdio: "ignore",
  });
}

function commitFile(dir: string, relPath: string, content: string, msg: string): string {
  const full = path.join(dir, relPath);
  mkdirSync(path.dirname(full), { recursive: true });
  writeFileSync(full, content, "utf8");
  execFileSync("git", ["add", "--", relPath], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["commit", "--no-verify", "-m", msg], { cwd: dir, stdio: "ignore" });
  return execFileSync("git", ["rev-parse", "HEAD"], { cwd: dir, encoding: "utf8" }).trim();
}

function runCli(
  args: readonly string[],
  options: {
    readonly cwd: string;
    readonly stdin?: string;
    readonly env?: Readonly<Record<string, string>>;
  },
): { status: number | null; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI_BIN, ...args], {
    cwd: options.cwd,
    encoding: "utf8",
    ...(options.stdin !== undefined ? { input: options.stdin } : {}),
    ...(options.env !== undefined ? { env: { ...process.env, ...options.env } } : {}),
  });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

function parseHookStop(
  repo: string,
  extraArgs: readonly string[] = [],
): {
  readonly decision: string;
  readonly reason?: string;
  readonly blockers?: readonly string[];
  readonly next?: string;
  readonly stdout: string;
} {
  const res = runCli(["hook", "stop", "--repo", repo, ...extraArgs], { cwd: repo });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(res.stderr.includes("ExperimentalWarning"), false, res.stderr);
  const parsed = JSON.parse(res.stdout) as {
    readonly decision: string;
    readonly reason?: string;
    readonly blockers?: readonly string[];
    readonly next?: string;
  };
  return { ...parsed, stdout: res.stdout };
}

async function seedFreshScenario(repo: string): Promise<{
  readonly sessionId: string;
  readonly scenarioId: string;
}> {
  const dbPath = path.join(repo, ".git", "belay", "belay.db");
  const handle = openLocalSqlite(dbPath);
  try {
    const stores = createBelayStores(handle.db);
    stores.init();
    const session = stores.ledger.getLatestSession();
    assert.ok(session);
    const fp = await captureArtifactFingerprint(repo);
    const receipt = {
      scenarioId: "SCN-1",
      producer: "ci",
      candidateSha: fp.headSha ?? "a".repeat(40),
      treeFingerprintDigest: hashCanonicalJson(fp),
      artifactDigest: hashCanonicalJson("artifact:SCN-1"),
      controlPassed: true,
      checks: { ok: true },
      durationMs: 1,
    };
    stores.ledger.putScenario({
      scenarioId: "SCN-1",
      sessionId: session.sessionId,
      repoPath: session.repoPath,
      title: "Fresh scenario",
      expectedProducer: "ci",
      requiredChecks: ["ok"],
      verdict: "BLOCKED",
      lastReceiptDigest: null,
      updatedAt: Date.now(),
    });
    stores.ledger.recordReceiptAndVerdict({
      sessionId: session.sessionId,
      scenarioId: "SCN-1",
      receiptDigest: hashCanonicalJson(receipt),
      receipt,
      verdict: "PASS",
      treeContentDigest: hashCanonicalJson(extractCanonicalTreeAnchor(fp)),
      nowMs: Date.now(),
    });
    return { sessionId: session.sessionId, scenarioId: "SCN-1" };
  } finally {
    handle.close();
  }
}

describe("Wave 2B: Agent Hooks and gate/review/workspace CLI", () => {
  it("runs pre-edit and post-edit hooks with zero stderr warnings", () => {
    const repo = makeTempDir("belay-hooks-edit-");
    try {
      initRepo(repo);
      commitFile(repo, "src/ok.ts", "export const ok = 1;\n", "init");

      const denyConfig = runCli(["hook", "pre-edit", "--repo", repo], {
        cwd: repo,
        stdin: JSON.stringify({ path: ".belay/config.json" }),
      });
      assert.equal(denyConfig.status, 0);
      assert.equal(denyConfig.stderr, "");
      assert.equal(JSON.parse(denyConfig.stdout).decision, "deny");

      const denyGit = runCli(["hook", "pre-edit", "--repo", repo], {
        cwd: repo,
        stdin: JSON.stringify({ path: ".git/config" }),
      });
      assert.equal(denyGit.status, 0);
      assert.equal(denyGit.stderr, "");
      assert.equal(JSON.parse(denyGit.stdout).decision, "deny");

      const denyEscape = runCli(["hook", "pre-edit", "--repo", repo], {
        cwd: repo,
        stdin: JSON.stringify({ path: "../outside.ts" }),
      });
      assert.equal(denyEscape.status, 0);
      assert.equal(denyEscape.stderr, "");
      assert.equal(JSON.parse(denyEscape.stdout).decision, "deny");

      const denyScope = runCli(["hook", "pre-edit", "--repo", repo], {
        cwd: repo,
        stdin: JSON.stringify({ path: "src/ok.ts", scopeGlobs: ["src/allowed/**"] }),
      });
      assert.equal(denyScope.status, 0);
      assert.equal(denyScope.stderr, "");
      assert.equal(JSON.parse(denyScope.stdout).decision, "deny");

      const allowOk = runCli(["hook", "pre-edit", "--repo", repo], {
        cwd: repo,
        stdin: JSON.stringify({ path: "src/ok.ts", scopeGlobs: ["src/**"] }),
      });
      assert.equal(allowOk.status, 0);
      assert.equal(allowOk.stderr, "");
      assert.deepEqual(JSON.parse(allowOk.stdout), { decision: "allow" });

      const postEdit = runCli(["hook", "post-edit", "--repo", repo], {
        cwd: repo,
        stdin: JSON.stringify({
          path: "src/bad.test.ts",
          content: "it.skip('skipped', () => { try { work(); } catch {} });\n",
        }),
      });
      assert.equal(postEdit.status, 0);
      assert.equal(postEdit.stderr, "");
      const postJson = JSON.parse(postEdit.stdout) as {
        decision: string;
        warnings: { ruleId: string }[];
      };
      assert.equal(postJson.decision, "allow");
      const ruleIds = postJson.warnings.map((w) => w.ruleId);
      assert.ok(ruleIds.includes("test_skipped"));
      assert.ok(ruleIds.includes("silent_catch"));
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("enforces pre-commit under polluted GIT_* env vars for Anti-Goodhart and open branch debt", () => {
    const repo = makeTempDir("belay-hooks-commit-");
    const bogusGitDir = makeTempDir("belay-bogus-git-");
    try {
      initRepo(repo);
      commitFile(repo, "src/app.ts", "export const a = 1;\n", "init");

      const pollutedEnv = {
        GIT_DIR: bogusGitDir,
        GIT_INDEX_FILE: path.join(bogusGitDir, "index"),
        GIT_WORK_TREE: bogusGitDir,
      };

      // Clean repo passes even under polluted GIT_* env
      const cleanRes = runCli(["hook", "pre-commit", "--repo", repo], {
        cwd: repo,
        env: pollutedEnv,
      });
      assert.equal(cleanRes.status, 0);
      assert.match(cleanRes.stdout, /pre-commit: allow/);

      // it.skip blocks pre-commit
      writeFileSync(
        path.join(repo, "src/app.test.ts"),
        "it.skip('x', () => { expect(1).toBe(1); });\n",
        "utf8",
      );
      const skipRes = runCli(["hook", "pre-commit", "--repo", repo], {
        cwd: repo,
        env: pollutedEnv,
      });
      assert.equal(skipRes.status, 1);
      assert.match(skipRes.stdout, /test_skipped/);
      rmSync(path.join(repo, "src/app.test.ts"));

      // Open branch debt blocks pre-commit
      assert.equal(
        runCli(["init", "--repo", repo, "--title", "debt test"], { cwd: repo }).status,
        0,
      );
      assert.equal(
        runCli(
          [
            "debt",
            "add",
            "--repo",
            repo,
            "--kind",
            "deferred_review",
            "--scope",
            "src/app.ts",
            "--reason",
            "follow up polish after baseline",
          ],
          { cwd: repo },
        ).status,
        0,
      );
      const debtRes = runCli(["hook", "pre-commit", "--repo", repo], {
        cwd: repo,
        env: pollutedEnv,
      });
      assert.equal(debtRes.status, 1);
      assert.match(debtRes.stdout, /open_branch_debt/);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(bogusGitDir, { recursive: true, force: true });
    }
  });

  it("runs gate run/status/cancel and workspace checkpoint/commit/worktree CLI commands end-to-end", () => {
    const repo = makeTempDir("belay-cli-w2b-");
    try {
      initRepo(repo);
      commitFile(
        repo,
        ".belay/config.json",
        JSON.stringify(
          {
            protectedGlobs: [".belay/**"],
            protectedBranches: [],
            maxDeferredDebtPerBranch: 3,
            gates: {
              fast: ["node -e \"console.log('fast-ok')\""],
              milestone: ["node -e \"setTimeout(() => console.log('done'), 15000)\""],
            },
            producers: {},
          },
          null,
          2,
        ),
        "add belay config",
      );
      assert.equal(
        runCli(["init", "--repo", repo, "--title", "Wave 2B CLI"], { cwd: repo }).status,
        0,
      );

      // Gate run --wait + status
      const fastRun = runCli(
        ["gate", "run", "--tier", "fast", "--wait", "15", "--json", "--repo", repo],
        {
          cwd: repo,
        },
      );
      assert.equal(fastRun.status, 0, fastRun.stderr);
      const fastJson = JSON.parse(fastRun.stdout) as {
        ledger: { ledgerId: string; status: string };
      };
      assert.equal(fastJson.ledger.status, "passed");

      const statusRes = runCli(
        ["gate", "status", "--id", fastJson.ledger.ledgerId, "--json", "--repo", repo],
        { cwd: repo },
      );
      assert.equal(statusRes.status, 0, statusRes.stderr);
      assert.equal(JSON.parse(statusRes.stdout).status, "passed");

      // Gate run detached + cancel
      const slowRun = runCli(["gate", "run", "--tier", "milestone", "--json", "--repo", repo], {
        cwd: repo,
      });
      assert.equal(slowRun.status, 0, slowRun.stderr);
      const slowJson = JSON.parse(slowRun.stdout) as { ledger: { ledgerId: string } };
      const cancelRes = runCli(
        ["gate", "cancel", "--id", slowJson.ledger.ledgerId, "--json", "--repo", repo],
        { cwd: repo },
      );
      assert.equal(cancelRes.status, 0, cancelRes.stderr);
      assert.equal(JSON.parse(cancelRes.stdout).status, "cancelled");

      // Workspace checkpoint + commit + worktree create/list/cleanup
      const cpRes = runCli(
        ["workspace", "checkpoint", "--label", "base", "--json", "--repo", repo],
        {
          cwd: repo,
        },
      );
      assert.equal(cpRes.status, 0, cpRes.stderr);
      assert.match(JSON.parse(cpRes.stdout).sha, /^[a-f0-9]{40}$/u);

      writeFileSync(path.join(repo, "feature.txt"), "hello\n", "utf8");
      // Two-tier contract: a guarded main-branch commit needs a fresh passed fast gate on
      // the exact working-tree bytes being committed.
      const preCommitGate = runCli(
        ["gate", "run", "--tier", "fast", "--wait", "15", "--json", "--repo", repo],
        { cwd: repo },
      );
      assert.equal(preCommitGate.status, 0, preCommitGate.stderr);
      const commitRes = runCli(
        [
          "workspace",
          "commit",
          "-m",
          "feat: add feature",
          "--paths",
          "feature.txt",
          "--json",
          "--repo",
          repo,
        ],
        { cwd: repo },
      );
      assert.equal(commitRes.status, 0, commitRes.stderr);
      assert.match(JSON.parse(commitRes.stdout).commit.sha, /^[a-f0-9]{40}$/u);

      const wtCreate = runCli(
        ["workspace", "worktree", "create", "--label", "slice-a", "--json", "--repo", repo],
        { cwd: repo },
      );
      assert.equal(wtCreate.status, 0, wtCreate.stderr);
      const wtId = JSON.parse(wtCreate.stdout).worktreeId as string;

      const wtList = runCli(["workspace", "worktree", "list", "--json", "--repo", repo], {
        cwd: repo,
      });
      assert.equal(wtList.status, 0, wtList.stderr);
      assert.equal((JSON.parse(wtList.stdout) as { worktreeId: string }[]).length, 1);

      const wtCleanup = runCli(
        [
          "workspace",
          "worktree",
          "cleanup",
          "--id",
          wtId,
          "--delete-branch",
          "--json",
          "--repo",
          repo,
        ],
        { cwd: repo },
      );
      assert.equal(wtCleanup.status, 0, wtCleanup.stderr);
      assert.equal(JSON.parse(wtCleanup.stdout).cleaned, true);

      // Review start fails cleanly with NO_SEAT_PROVIDER in Wave 2B
      const reviewStart = runCli(["review", "start", "--repo", repo], { cwd: repo });
      assert.equal(reviewStart.status, 1);
      assert.match(reviewStart.stderr, /NO_SEAT_PROVIDER/);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("blocks case-variant protected paths, malformed post-edit JSON, branch-mismatch debt, symlinked non-git .belay, and corrupt DB", () => {
    const repo = makeTempDir("belay-hooks-harden-");
    const nonGit = makeTempDir("belay-hooks-nongit-");
    const outsideDir = makeTempDir("belay-hooks-outside-");
    try {
      initRepo(repo);
      commitFile(repo, "src/ok.ts", "export const ok = 1;\n", "init");

      // P0-1: case-insensitive protectedGlobs bypass closed
      if (process.platform === "darwin" || process.platform === "win32") {
        for (const variant of [".BELAY/config.json", ".Belay/config.json", ".GIT/config"]) {
          const res = runCli(["hook", "pre-edit", "--repo", repo], {
            cwd: repo,
            stdin: JSON.stringify({ path: variant, scopeGlobs: ["**"] }),
          });
          assert.equal(res.status, 0);
          assert.equal(JSON.parse(res.stdout).decision, "deny", `expected deny for ${variant}`);
        }
        const scopeCase = runCli(["hook", "pre-edit", "--repo", repo], {
          cwd: repo,
          stdin: JSON.stringify({ path: "src/OK.TS", scopeGlobs: ["src/ok.ts"] }),
        });
        assert.equal(scopeCase.status, 0);
        assert.equal(JSON.parse(scopeCase.stdout).decision, "allow");
      }

      // P3-2: non-git pre-edit denies symlinked .belay directory
      symlinkSync(outsideDir, path.join(nonGit, ".belay"));
      const nonGitRes = runCli(["hook", "pre-edit", "--repo", nonGit], {
        cwd: nonGit,
        stdin: JSON.stringify({ path: "src/app.ts" }),
      });
      assert.equal(nonGitRes.status, 0);
      assert.equal(JSON.parse(nonGitRes.stdout).decision, "deny");

      // P1-4: post-edit malformed JSON emits valid JSON on stdout
      const badJsonPost = runCli(["hook", "post-edit", "--repo", repo], {
        cwd: repo,
        stdin: "{bad",
      });
      assert.equal(badJsonPost.status, 0);
      const badJsonParsed = JSON.parse(badJsonPost.stdout) as { decision: string; reason?: string };
      assert.equal(badJsonParsed.decision, "deny");
      assert.match(badJsonParsed.reason ?? "", /INVALID_HOOK_INPUT/);

      const badSchemaPost = runCli(["hook", "post-edit", "--repo", repo], {
        cwd: repo,
        stdin: JSON.stringify({ wrong: 123 }),
      });
      assert.equal(badSchemaPost.status, 0);
      assert.equal(JSON.parse(badSchemaPost.stdout).decision, "deny");

      // P1-1: pre-commit checks checked-out branch (main) even after newer feat session
      assert.equal(
        runCli(["init", "--repo", repo, "--title", "main session", "--branch", "main"], {
          cwd: repo,
        }).status,
        0,
      );
      assert.equal(
        runCli(
          [
            "debt",
            "add",
            "--repo",
            repo,
            "--kind",
            "deferred_review",
            "--scope",
            "src/ok.ts",
            "--reason",
            "pending review debt on main branch",
          ],
          { cwd: repo },
        ).status,
        0,
      );
      assert.equal(
        runCli(["init", "--repo", repo, "--title", "feat session", "--branch", "feat"], {
          cwd: repo,
        }).status,
        0,
      );
      const mainDebtCheck = runCli(["hook", "pre-commit", "--repo", repo], { cwd: repo });
      assert.equal(mainDebtCheck.status, 1);
      assert.match(mainDebtCheck.stdout, /open_branch_debt/);
      assert.match(mainDebtCheck.stdout, /main/);

      // P2-6: corrupt DB emits pre-commit: deny (LEDGER_CORRUPT: ...) on stdout
      const dbPath = path.join(repo, ".git", "belay", "belay.db");
      writeFileSync(dbPath, "not a sqlite database", "utf8");
      const corruptRes = runCli(["hook", "pre-commit", "--repo", repo], { cwd: repo });
      assert.equal(corruptRes.status, 1);
      assert.match(corruptRes.stdout, /pre-commit: deny \(LEDGER_CORRUPT:/);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(nonGit, { recursive: true, force: true });
      rmSync(outsideDir, { recursive: true, force: true });
    }
  });
  it("hook stop allows cleanly and fails closed on every active blocker including corrupt DB", async () => {
    const repo = makeTempDir("belay-hook-stop-");
    const cleanRepo = makeTempDir("belay-hook-stop-empty-");
    try {
      initRepo(repo);
      commitFile(
        repo,
        ".belay/config.json",
        JSON.stringify({ requireAcceptanceScenarios: true }, null, 2),
        "add strict config",
      );
      commitFile(repo, "src/ok.ts", "export const ok = 1;\n", "init");
      initRepo(cleanRepo);
      commitFile(cleanRepo, "src/ok.ts", "export const ok = 1;\n", "init");

      // No DB -> allow with zero SQLite warning
      const noDb = parseHookStop(cleanRepo);
      assert.equal(noDb.decision, "allow");

      // Default requireAcceptanceScenarios=false: 0 scenarios is allowed.
      assert.equal(
        runCli(["init", "--repo", cleanRepo, "--title", "default scenarios"], { cwd: cleanRepo })
          .status,
        0,
      );
      assert.equal(parseHookStop(cleanRepo).decision, "allow");

      // Strict repos opt in: 0 scenarios -> deny
      assert.equal(
        runCli(["init", "--repo", repo, "--title", "stop guard"], { cwd: repo }).status,
        0,
      );
      const zeroScenarios = parseHookStop(repo);
      assert.equal(zeroScenarios.decision, "deny");
      assert.ok(zeroScenarios.blockers?.some((b) => b.includes(":no_scenarios")));

      const seeded = await seedFreshScenario(repo);
      const clean = parseHookStop(repo);
      assert.equal(clean.decision, "allow");

      // Stale scenario receipt after live tree mutation
      writeFileSync(path.join(repo, "src/untracked-new.ts"), "export const x = 1;\n");
      const staleScenario = parseHookStop(repo);
      assert.equal(staleScenario.decision, "deny");
      assert.ok(staleScenario.blockers?.some((b) => b.includes(":stale_scenarios(")));
      rmSync(path.join(repo, "src/untracked-new.ts"));
      assert.equal(parseHookStop(repo).decision, "allow");

      const dbPath = path.join(repo, ".git", "belay", "belay.db");
      const withStores = (fn: (stores: ReturnType<typeof createBelayStores>) => void): void => {
        const handle = openLocalSqlite(dbPath);
        try {
          const stores = createBelayStores(handle.db);
          stores.init();
          fn(stores);
        } finally {
          handle.close();
        }
      };

      // Stale gate ledger
      await (async () => {
        const fp = await captureArtifactFingerprint(repo);
        const handle = openLocalSqlite(dbPath);
        try {
          const stores = createBelayStores(handle.db);
          stores.init();
          stores.workspace.putGateLedger({
            ledgerId: "gtl_stale0001",
            sessionId: seeded.sessionId,
            repoPath: realpathSync(repo),
            tier: "fast",
            status: "passed",
            jobId: "job_stale",
            headSha: fp.headSha,
            treeFingerprintDigest: hashCanonicalJson(fp),
            treeContentDigest: hashCanonicalJson("old-tree-content"),
            commands: ["npm test"],
            commandsDigest: hashCanonicalJson(["npm test"]),
            commandResults: [],
            logPath: null,
            createdAt: Date.now(),
            startedAt: Date.now(),
            finishedAt: Date.now(),
            updatedAt: Date.now(),
          });
          // Refresh latest tier with current content to clear stale state.
          stores.workspace.putGateLedger({
            ledgerId: "gtl_fresh0002",
            sessionId: seeded.sessionId,
            repoPath: realpathSync(repo),
            tier: "fast",
            status: "passed",
            jobId: "job_fresh",
            headSha: fp.headSha,
            treeFingerprintDigest: hashCanonicalJson(fp),
            treeContentDigest: hashCanonicalJson(extractCanonicalTreeAnchor(fp)),
            commands: ["npm test"],
            commandsDigest: hashCanonicalJson(["npm test"]),
            commandResults: [],
            logPath: null,
            createdAt: Date.now() + 1,
            startedAt: Date.now() + 1,
            finishedAt: Date.now() + 1,
            updatedAt: Date.now() + 1,
          });
        } finally {
          handle.close();
        }
      })();
      assert.equal(parseHookStop(repo).decision, "allow");
      // Make stale gate latest by inserting newer old-content ledger
      await (async () => {
        const fp = await captureArtifactFingerprint(repo);
        withStores((stores) => {
          stores.workspace.putGateLedger({
            ledgerId: "gtl_stale0003",
            sessionId: seeded.sessionId,
            repoPath: realpathSync(repo),
            tier: "fast",
            status: "passed",
            jobId: "job_stale3",
            headSha: fp.headSha,
            treeFingerprintDigest: hashCanonicalJson(fp),
            treeContentDigest: hashCanonicalJson("stale-tree-3"),
            commands: ["npm test"],
            commandsDigest: hashCanonicalJson(["npm test"]),
            commandResults: [],
            logPath: null,
            createdAt: Date.now() + 2,
            startedAt: Date.now() + 2,
            finishedAt: Date.now() + 2,
            updatedAt: Date.now() + 2,
          });
        });
      })();
      const staleGate = parseHookStop(repo);
      assert.equal(staleGate.decision, "deny");
      assert.ok(staleGate.blockers?.some((b) => b.includes(":stale_gates(fast)")));

      // Running gate blocks even when latest tier is not passed
      await (async () => {
        const fp = await captureArtifactFingerprint(repo);
        withStores((stores) => {
          stores.workspace.putGateLedger({
            ledgerId: "gtl_running004",
            sessionId: seeded.sessionId,
            repoPath: realpathSync(repo),
            tier: "milestone",
            status: "running",
            jobId: "job_running",
            headSha: fp.headSha,
            treeFingerprintDigest: hashCanonicalJson(fp),
            treeContentDigest: hashCanonicalJson(extractCanonicalTreeAnchor(fp)),
            commands: ["npm run check"],
            commandsDigest: hashCanonicalJson(["npm run check"]),
            commandResults: [],
            logPath: null,
            createdAt: Date.now() + 3,
            startedAt: Date.now() + 3,
            finishedAt: null,
            updatedAt: Date.now() + 3,
          });
        });
      })();
      const runningGate = parseHookStop(repo);
      assert.equal(runningGate.decision, "deny");
      assert.ok(runningGate.blockers?.some((b) => b.includes(":running_gates(")));
      withStores((stores) => {
        stores.workspace.updateGateLedger({
          ledgerId: "gtl_running004",
          status: "cancelled",
          finishedAt: Date.now() + 4,
          updatedAt: Date.now() + 4,
        });
      });
      await (async () => {
        const fp = await captureArtifactFingerprint(repo);
        withStores((stores) => {
          stores.workspace.putGateLedger({
            ledgerId: "gtl_fresh0005",
            sessionId: seeded.sessionId,
            repoPath: realpathSync(repo),
            tier: "fast",
            status: "passed",
            jobId: "job_fresh5",
            headSha: fp.headSha,
            treeFingerprintDigest: hashCanonicalJson(fp),
            treeContentDigest: hashCanonicalJson(extractCanonicalTreeAnchor(fp)),
            commands: ["npm test"],
            commandsDigest: hashCanonicalJson(["npm test"]),
            commandResults: [],
            logPath: null,
            createdAt: Date.now() + 5,
            startedAt: Date.now() + 5,
            finishedAt: Date.now() + 5,
            updatedAt: Date.now() + 5,
          });
        });
      })();
      assert.equal(parseHookStop(repo).decision, "allow");

      // Protected violation via pre-edit persists, then clean pre-commit clears it
      const preEdit = runCli(["hook", "pre-edit", "--repo", repo], {
        cwd: repo,
        stdin: JSON.stringify({ path: ".belay/config.json" }),
      });
      assert.equal(JSON.parse(preEdit.stdout).decision, "deny");
      const protectedStop = parseHookStop(repo);
      assert.equal(protectedStop.decision, "deny");
      assert.ok(protectedStop.blockers?.some((b) => b.includes(":protected_violation(")));
      const preCommit = runCli(["hook", "pre-commit", "--repo", repo], { cwd: repo });
      assert.equal(preCommit.status, 0, preCommit.stdout);
      assert.equal(parseHookStop(repo).decision, "allow");

      // Open debt blocks; resolving clears it
      withStores((stores) => {
        stores.ledger.putDebt({
          debtId: "dbt_stoptest1",
          repoPath: realpathSync(repo),
          targetBranch: "main",
          originSessionId: seeded.sessionId,
          kind: "deferred_gate",
          scopeRef: "milestone",
          reason: "pending stop guard debt",
          createdAt: Date.now(),
          resolvedBy: null,
          resolvedAt: null,
        });
      });
      const openDebt = parseHookStop(repo);
      assert.equal(openDebt.decision, "deny");
      assert.ok(openDebt.blockers?.some((b) => b.includes(":open_debts(dbt_stoptest1)")));
      withStores((stores) => {
        stores.ledger.resolveDebt("dbt_stoptest1", "manual_test", Date.now());
      });

      // Running review round blocks; cancelling clears it
      withStores((stores) => {
        stores.review.createRoundWithSeats(
          {
            roundId: "rvr_stop00001",
            sessionId: seeded.sessionId,
            repoPath: realpathSync(repo),
            status: "running",
            isolationMode: "snapshot",
            snapshotPath: null,
            snapshotTreeSha: null,
            headSha: null,
            treeFingerprintDigest: null,
            treeContentDigest: null,
            minBlockingSeverity: "P1",
            requiredSeats: ["s1"],
            rubricVersion: "v1",
            softTimeoutMin: 10,
            hardTimeoutMin: 30,
            summary: null,
            createdAt: Date.now(),
            finishedAt: null,
            updatedAt: Date.now(),
          },
          [],
        );
      });
      const runningRound = parseHookStop(repo);
      assert.equal(runningRound.decision, "deny");
      assert.ok(runningRound.blockers?.some((b) => b.includes(":running_rounds(")));
      withStores((stores) => {
        stores.review.updateRoundStatus({
          roundId: "rvr_stop00001",
          status: "cancelled",
          settledAt: Date.now(),
          updatedAt: Date.now(),
        });
      });

      // Open P1 finding blocks; closing clears it
      withStores((stores) => {
        stores.review.upsertFindings(
          [
            {
              findingKey: "p1-stop",
              sessionId: seeded.sessionId,
              roundId: "rvr_stop00001",
              defectClass: "auth_scope_escalation",
              severity: "P1",
              status: "open",
              title: "Open P1",
              detail: "Blocks stop",
              file: null,
              line: null,
              symbol: null,
              evidence: [],
              raisedBy: ["s1"],
              disputeCount: 0,
              disputeReason: null,
              closureProof: null,
              closedBy: null,
              updatedAt: Date.now(),
            },
          ],
          Date.now(),
        );
      });
      const openFinding = parseHookStop(repo);
      assert.equal(openFinding.decision, "deny");
      assert.ok(openFinding.blockers?.some((b) => b.includes(":open_blocking_findings(1)")));
      withStores((stores) => {
        stores.review.upsertFindings(
          [
            {
              findingKey: "p1-stop",
              sessionId: seeded.sessionId,
              roundId: "rvr_stop00001",
              defectClass: "auth_scope_escalation",
              severity: "P1",
              status: "closed",
              title: "Open P1",
              detail: "Blocks stop",
              file: null,
              line: null,
              symbol: null,
              evidence: [],
              raisedBy: ["s1"],
              disputeCount: 0,
              disputeReason: null,
              closureProof: "fixed and verified",
              closedBy: "s1",
              updatedAt: Date.now(),
            },
          ],
          Date.now(),
        );
      });

      // TRIPPED breaker blocks; resetting state clears it
      withStores((stores) => {
        stores.loop.putLoopState({
          sessionId: seeded.sessionId,
          scope: "loop",
          stateJson: JSON.stringify({
            status: "TRIPPED",
            tripReason: "NO_PROGRESS_LIMIT",
            tripDetail: "no progress",
          }),
          updatedAt: Date.now(),
        });
      });
      const tripped = parseHookStop(repo);
      assert.equal(tripped.decision, "deny");
      assert.ok(tripped.blockers?.some((b) => b.includes(":breaker_tripped(")));
      withStores((stores) => {
        stores.loop.putLoopState({
          sessionId: seeded.sessionId,
          scope: "loop",
          stateJson: JSON.stringify({ status: "CLOSED" }),
          updatedAt: Date.now(),
        });
      });

      // Active worktree blocks; cleaning clears it
      withStores((stores) => {
        stores.workspace.putWorktree({
          worktreeId: "wtr_stop00001",
          sessionId: seeded.sessionId,
          repoPath: realpathSync(repo),
          label: "slice",
          branch: "belay/stop/slice",
          worktreePath: path.join(repo, ".git", "belay", "wt-stop"),
          baseSha: "a".repeat(40),
          headSha: null,
          status: "active",
          createdAt: Date.now(),
          updatedAt: Date.now(),
        });
      });
      const activeWt = parseHookStop(repo);
      assert.equal(activeWt.decision, "deny");
      assert.ok(activeWt.blockers?.some((b) => b.includes(":active_worktrees(")));
      withStores((stores) => {
        stores.workspace.updateWorktreeStatus({
          worktreeId: "wtr_stop00001",
          status: "cleaned",
          updatedAt: Date.now(),
        });
      });
      assert.equal(parseHookStop(repo).decision, "allow");

      // Corrupt DB fails closed
      writeFileSync(dbPath, "not a sqlite database", "utf8");
      const corrupt = parseHookStop(repo);
      assert.equal(corrupt.decision, "deny");
      assert.ok(corrupt.blockers?.includes("ledger_unreadable"));
      assert.match(corrupt.reason ?? "", /LEDGER_CORRUPT/);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(cleanRepo, { recursive: true, force: true });
    }
  });

  it("hook stop inspects all active sessions and supports explicit --session targeting", async () => {
    const repo = makeTempDir("belay-hook-stop-multi-");
    try {
      initRepo(repo);
      commitFile(
        repo,
        ".belay/config.json",
        JSON.stringify({ requireAcceptanceScenarios: true }, null, 2),
        "add strict config",
      );
      commitFile(repo, "src/ok.ts", "export const ok = 1;\n", "init");
      assert.equal(
        runCli(["init", "--repo", repo, "--title", "old session"], { cwd: repo }).status,
        0,
      );
      assert.equal(
        runCli(["init", "--repo", repo, "--title", "new empty session"], { cwd: repo }).status,
        0,
      );
      const dbPath = path.join(repo, ".git", "belay", "belay.db");
      const handle = openLocalSqlite(dbPath);
      let sessionIds: string[];
      try {
        const stores = createBelayStores(handle.db);
        stores.init();
        sessionIds = stores.ledger.listActiveSessions(realpathSync(repo)).map((s) => s.sessionId);
      } finally {
        handle.close();
      }
      assert.equal(sessionIds.length, 2);
      const multi = parseHookStop(repo);
      assert.equal(multi.decision, "deny");
      for (const sid of sessionIds) {
        assert.ok(
          multi.blockers?.some((b) => b.startsWith(`${sid}:`)),
          `missing blocker for ${sid}`,
        );
      }
      const targeted = parseHookStop(repo, ["--session", sessionIds[0] ?? ""]);
      assert.equal(targeted.decision, "deny");
      assert.equal(targeted.blockers?.length, 1);
      assert.ok(targeted.blockers?.[0]?.startsWith(`${sessionIds[0] ?? ""}:`));
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });
  it("belay audit persists protected_violation and custom --base/--scope cannot clear active violation", () => {
    const repo = makeTempDir("belay-audit-protected-");
    try {
      initRepo(repo);
      commitFile(
        repo,
        ".belay/config.json",
        JSON.stringify(
          {
            protectedGlobs: [".belay/**"],
            protectedBranches: [],
            maxDeferredDebtPerBranch: 3,
            minBlockingSeverity: "P1",
            gates: {},
            producers: {},
          },
          null,
          2,
        ),
        "add config",
      );
      commitFile(repo, "src/app.ts", "export const a = 1;\n", "app");
      assert.equal(
        runCli(["init", "--repo", repo, "--title", "audit protected"], { cwd: repo }).status,
        0,
      );
      const dbPath = path.join(repo, ".git", "belay", "belay.db");
      const readViolations = (): string[] => {
        const handle = openLocalSqlite(dbPath);
        try {
          const stores = createBelayStores(handle.db);
          stores.init();
          const session = stores.ledger.getLatestSession(realpathSync(repo));
          assert.ok(session);
          return getActiveProtectedViolations(stores, session.sessionId);
        } finally {
          handle.close();
        }
      };

      writeFileSync(
        path.join(repo, ".belay/config.json"),
        JSON.stringify(
          {
            protectedGlobs: [".belay/**"],
            protectedBranches: [],
            maxDeferredDebtPerBranch: 99,
            minBlockingSeverity: "P1",
            gates: {},
            producers: {},
          },
          null,
          2,
        ),
        "utf8",
      );
      const auditHit = runCli(["audit", "--repo", repo, "--json"], { cwd: repo });
      assert.equal(auditHit.status, 1, auditHit.stderr);
      assert.deepEqual(readViolations(), [".belay/config.json"]);

      execFileSync("git", ["checkout", "--", ".belay/config.json"], {
        cwd: repo,
        stdio: "ignore",
      });
      const customBase = runCli(["audit", "--repo", repo, "--base", "HEAD", "--json"], {
        cwd: repo,
      });
      assert.equal(customBase.status, 0, customBase.stderr);
      assert.deepEqual(readViolations(), [".belay/config.json"]);

      const customScope = runCli(["audit", "--repo", repo, "--scope", "src/**", "--json"], {
        cwd: repo,
      });
      assert.equal(customScope.status, 0, customScope.stderr);
      assert.deepEqual(readViolations(), [".belay/config.json"]);

      const cleanAudit = runCli(["audit", "--repo", repo, "--json"], { cwd: repo });
      assert.equal(cleanAudit.status, 0, cleanAudit.stderr);
      assert.deepEqual(readViolations(), []);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("hook stop blocks gate_failed, interactive breaker, merged worktrees, and non-active --session bypass", async () => {
    const repo = makeTempDir("belay-hook-stop-e1a-");
    try {
      initRepo(repo);
      commitFile(
        repo,
        ".belay/config.json",
        JSON.stringify({ requireAcceptanceScenarios: true }, null, 2),
        "add strict config",
      );
      commitFile(repo, "src/ok.ts", "export const ok = 1;\n", "init");
      assert.equal(
        runCli(["init", "--repo", repo, "--title", "stop e1a"], { cwd: repo }).status,
        0,
      );
      const seeded = await seedFreshScenario(repo);
      assert.equal(parseHookStop(repo).decision, "allow");

      const dbPath = path.join(repo, ".git", "belay", "belay.db");
      const withStores = (fn: (stores: ReturnType<typeof createBelayStores>) => void): void => {
        const handle = openLocalSqlite(dbPath);
        try {
          const stores = createBelayStores(handle.db);
          stores.init();
          fn(stores);
        } finally {
          handle.close();
        }
      };

      const fp = await captureArtifactFingerprint(repo);
      withStores((stores) => {
        const now = Date.now();
        stores.workspace.putGateLedger({
          ledgerId: "gtl_faile1a01",
          sessionId: seeded.sessionId,
          repoPath: realpathSync(repo),
          tier: "fast",
          status: "failed",
          jobId: "job_fail",
          headSha: fp.headSha,
          treeFingerprintDigest: hashCanonicalJson(fp),
          treeContentDigest: hashCanonicalJson(extractCanonicalTreeAnchor(fp)),
          commands: ["npm test"],
          commandsDigest: hashCanonicalJson(["npm test"]),
          commandResults: [],
          logPath: null,
          createdAt: now,
          startedAt: now,
          finishedAt: now,
          updatedAt: now,
        });
        stores.workspace.putGateLedger({
          ledgerId: "gtl_cance1a02",
          sessionId: seeded.sessionId,
          repoPath: realpathSync(repo),
          tier: "fast",
          status: "cancelled",
          jobId: "job_cancel",
          headSha: fp.headSha,
          treeFingerprintDigest: hashCanonicalJson(fp),
          treeContentDigest: hashCanonicalJson(extractCanonicalTreeAnchor(fp)),
          commands: ["npm test"],
          commandsDigest: hashCanonicalJson(["npm test"]),
          commandResults: [],
          logPath: null,
          createdAt: now + 1,
          startedAt: now + 1,
          finishedAt: now + 1,
          updatedAt: now + 1,
        });
      });
      const gateFailed = parseHookStop(repo);
      assert.equal(gateFailed.decision, "deny");
      assert.ok(gateFailed.blockers?.some((b) => b.includes(":gate_failed")));

      withStores((stores) => {
        stores.workspace.updateGateLedger({
          ledgerId: "gtl_faile1a01",
          status: "passed",
          finishedAt: Date.now() + 2,
          updatedAt: Date.now() + 2,
        });
      });
      assert.equal(parseHookStop(repo).decision, "allow");

      withStores((stores) => {
        stores.loop.putLoopState({
          sessionId: seeded.sessionId,
          scope: "interactive",
          stateJson: JSON.stringify({
            status: "TRIPPED",
            tripReason: "NO_PROGRESS_LIMIT",
            tripDetail: "interactive breaker tripped",
          }),
          updatedAt: Date.now(),
        });
      });
      const interactive = parseHookStop(repo);
      assert.equal(interactive.decision, "deny");
      assert.ok(interactive.blockers?.some((b) => b.includes(":breaker_tripped(")));
      withStores((stores) => {
        stores.loop.putLoopState({
          sessionId: seeded.sessionId,
          scope: "interactive",
          stateJson: JSON.stringify({ status: "CLOSED" }),
          updatedAt: Date.now(),
        });
      });

      withStores((stores) => {
        stores.workspace.putWorktree({
          worktreeId: "wtr_mergede1a",
          sessionId: seeded.sessionId,
          repoPath: realpathSync(repo),
          label: "slice",
          branch: "belay/slice",
          worktreePath: path.join(repo, ".git", "belay", "wt-merged"),
          baseSha: "a".repeat(40),
          headSha: "b".repeat(40),
          status: "merged",
          createdAt: Date.now(),
          updatedAt: Date.now(),
        });
      });
      const mergedWt = parseHookStop(repo);
      assert.equal(mergedWt.decision, "deny");
      assert.ok(mergedWt.blockers?.some((b) => b.includes("wtr_mergede1a")));
      withStores((stores) => {
        stores.workspace.updateWorktreeStatus({
          worktreeId: "wtr_mergede1a",
          status: "cleaned",
          updatedAt: Date.now(),
        });
      });
      assert.equal(parseHookStop(repo).decision, "allow");

      assert.equal(
        runCli(["init", "--repo", repo, "--title", "second active"], { cwd: repo }).status,
        0,
      );
      withStores((stores) => {
        stores.ledger.updateSessionStatus(seeded.sessionId, "completed", Date.now());
      });
      const bypass = parseHookStop(repo, ["--session", seeded.sessionId]);
      assert.equal(bypass.decision, "deny");
      assert.ok(bypass.blockers?.some((b) => b.includes("session_not_active")));
      const envBypass = runCli(["hook", "stop", "--repo", repo], {
        cwd: repo,
        env: { BELAY_SESSION_ID: seeded.sessionId },
      });
      const parsedEnv = JSON.parse(envBypass.stdout) as {
        decision: string;
        blockers?: string[];
      };
      assert.equal(parsedEnv.decision, "deny");
      assert.ok(parsedEnv.blockers?.some((b) => b.includes("session_not_active")));
      assert.equal(parseHookStop(repo).decision, "deny");
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });
});
