import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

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
});
