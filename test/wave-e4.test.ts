import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import {
  runRegisteredProducerAccept,
  verifySignedReceiptAccept,
} from "../src/adapters/local/accept.ts";
import { createLocalHostPort, createLocalHostRouter } from "../src/adapters/local/host.ts";
import { addTrustedKey } from "../src/adapters/local/keys.ts";
import { createLocalClock, createLocalHash } from "../src/adapters/local/runtime.ts";
import { openLocalSqlite } from "../src/adapters/local/sqlite.ts";
import {
  BELAY_LOCAL_SCHEMA_VERSION,
  createBelayLedger,
  createBelayStores,
  createWorkspaceService,
} from "../src/core/index.ts";
import {
  type AcceptBenchmarkReport,
  type BenchmarkRequirement,
  extractCanonicalTreeAnchor,
} from "../src/domain/index.ts";
import { generateEd25519KeyPair, signReceipt } from "../src/host/crypto/receipt-signing.ts";
import {
  captureArtifactFingerprint,
  hashArtifactFingerprint,
  hashCanonicalJson,
  resolveMainRepositoryRoot,
  verifyTreeInvariant,
} from "../src/host/index.ts";
import { evaluateBenchmarkRequirement } from "../src/kernel/index.ts";

const CLI_BIN = path.resolve("dist/cli/index.js");
const MCP_BIN = path.resolve("dist/mcp/index.js");

function makeTempDir(prefix: string): string {
  return realpathSync(mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function runGit(cwd: string, args: readonly string[]): string {
  return execFileSync("git", [...args], {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

function runCli(
  args: readonly string[],
  options: { readonly env?: NodeJS.ProcessEnv } = {},
): { readonly status: number; readonly stdout: string; readonly stderr: string } {
  try {
    const stdout = execFileSync(process.execPath, [CLI_BIN, ...args], {
      encoding: "utf8",
      env: options.env ?? process.env,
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

function initRepo(
  repo: string,
  options: { readonly gitignore?: string } = {},
): {
  readonly headSha: string;
  readonly treeSha: string;
} {
  mkdirSync(repo, { recursive: true });
  runGit(repo, ["init", "-b", "main"]);
  runGit(repo, ["config", "user.name", "Belay Test"]);
  runGit(repo, ["config", "user.email", "test@example.invalid"]);
  writeFileSync(path.join(repo, "README.md"), "# wave e4\n", "utf8");
  if (options.gitignore !== undefined) {
    writeFileSync(path.join(repo, ".gitignore"), options.gitignore, "utf8");
  }
  runGit(repo, ["add", "-A"]);
  runGit(repo, ["commit", "--no-verify", "-m", "chore: initial"]);
  return {
    headSha: runGit(repo, ["rev-parse", "HEAD"]),
    treeSha: runGit(repo, ["rev-parse", "HEAD^{tree}"]),
  };
}

async function withMcpClient<T>(
  options: { readonly repo: string; readonly role?: "parent" | "worker" },
  fn: (client: Client) => Promise<T>,
): Promise<T> {
  const args = [MCP_BIN, "--repo", options.repo];
  if (options.role !== undefined) args.push("--role", options.role);
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined) env[k] = v;
  }
  delete env.BELAY_SEAT_TOKEN;
  delete env.BELAY_SEAT_TOKEN_FILE;
  delete env.BELAY_MCP_ROLE;
  const transport = new StdioClientTransport({
    command: process.execPath,
    args,
    env,
    stderr: "pipe",
  });
  const client = new Client({ name: "belay-e4-client", version: "0.1.0" });
  try {
    await client.connect(transport);
    return await fn(client);
  } finally {
    await client.close();
  }
}

function getText(result: Record<string, unknown>): string {
  const content = Array.isArray(result.content) ? result.content : [];
  const first = content[0] as { type?: string; text?: string } | undefined;
  return first?.text ?? "";
}

describe("Wave E4: acceptance scenario contract honesty", () => {
  it("persists seam/catches/misses/benchmarkRequirement and locks contract mutations", async () => {
    const handle = openLocalSqlite(":memory:");
    try {
      const versionRow = handle.db.prepare("PRAGMA user_version").get() as {
        readonly user_version?: unknown;
      };
      assert.equal(Number(versionRow.user_version), BELAY_LOCAL_SCHEMA_VERSION);
      assert.equal(BELAY_LOCAL_SCHEMA_VERSION, 6);
      const ledger = createBelayLedger(handle.db);
      ledger.init();
      const sessionId = "ses_e4scenario1";
      ledger.putSession({
        sessionId,
        repoPath: "/repo",
        targetBranch: "main",
        title: "Wave E4 scenario",
        status: "active",
        baseSha: null,
        checkpointSha: null,
        createdAt: 1,
        updatedAt: 1,
      });
      const benchmarkRequirement: BenchmarkRequirement = {
        metric: "p95_latency_ms",
        direction: "lower",
        minSamples: 5,
        maxSpreadPct: 12.5,
        allowUnchanged: false,
      };
      const rich = {
        scenarioId: "scn-rich",
        sessionId,
        repoPath: "/repo",
        title: "Rich scenario",
        expectedProducer: "probe",
        requiredChecks: ["login", "persist"],
        seam: "HTTP API boundary",
        catches: ["timeout regression", "401 redirect loop"],
        misses: ["cold cache startup"],
        benchmarkRequirement,
        verdict: "BLOCKED" as const,
        lastReceiptDigest: null,
        updatedAt: 10,
      };
      ledger.putScenario(rich);
      const hydrated = ledger.getScenario(sessionId, "scn-rich");
      assert.ok(hydrated !== null);
      assert.equal(hydrated.seam, "HTTP API boundary");
      assert.deepEqual(hydrated.catches, ["timeout regression", "401 redirect loop"]);
      assert.deepEqual(hydrated.misses, ["cold cache startup"]);
      assert.deepEqual(hydrated.benchmarkRequirement, benchmarkRequirement);
      assert.deepEqual(ledger.listScenarios(sessionId)[0], hydrated);

      // Minimal scenarios omit absent optional fields cleanly.
      ledger.putScenario({
        scenarioId: "scn-minimal",
        sessionId,
        repoPath: "/repo",
        title: "Minimal scenario",
        expectedProducer: "probe",
        requiredChecks: ["ok"],
        verdict: "BLOCKED",
        lastReceiptDigest: null,
        updatedAt: 10,
      });
      const minimal = ledger.getScenario(sessionId, "scn-minimal");
      assert.ok(minimal !== null);
      assert.equal("seam" in minimal, false);
      assert.equal("catches" in minimal, false);
      assert.equal("misses" in minimal, false);
      assert.equal("benchmarkRequirement" in minimal, false);

      // Identical contract re-registration is idempotent (title/verdict may update).
      ledger.putScenario({ ...rich, title: "Rich scenario v2", verdict: "PASS", updatedAt: 11 });
      const updated = ledger.getScenario(sessionId, "scn-rich");
      assert.equal(updated?.title, "Rich scenario v2");
      assert.equal(updated?.verdict, "PASS");
      assert.equal(updated?.seam, "HTTP API boundary");

      for (const mutated of [
        { ...rich, seam: "weakened seam" },
        { ...rich, catches: ["timeout regression"] },
        { ...rich, misses: ["changed blind spot"] },
        { ...rich, benchmarkRequirement: { ...benchmarkRequirement, minSamples: 1 } },
        {
          ...rich,
          benchmarkRequirement: { ...benchmarkRequirement, direction: "higher" as const },
        },
        { ...rich, requiredChecks: ["login", "persist", "extra"] },
        { ...rich, expectedProducer: "other-producer" },
        {
          scenarioId: rich.scenarioId,
          sessionId: rich.sessionId,
          repoPath: rich.repoPath,
          title: rich.title,
          expectedProducer: rich.expectedProducer,
          requiredChecks: rich.requiredChecks,
          misses: rich.misses,
          benchmarkRequirement: rich.benchmarkRequirement,
          verdict: rich.verdict,
          lastReceiptDigest: rich.lastReceiptDigest,
          updatedAt: 12,
        },
      ]) {
        assert.throws(() => ledger.putScenario(mutated), /SCENARIO_CONTRACT_LOCKED/u);
      }
      const afterRejects = ledger.getScenario(sessionId, "scn-rich");
      assert.equal(afterRejects?.seam, "HTTP API boundary");
      assert.deepEqual(afterRejects?.catches, rich.catches);
      assert.deepEqual(afterRejects?.benchmarkRequirement, benchmarkRequirement);
    } finally {
      handle.close();
    }
  });

  it("fails closed on corrupt catches/misses/requiredChecks JSON instead of degrading", () => {
    const handle = openLocalSqlite(":memory:");
    try {
      const ledger = createBelayLedger(handle.db);
      ledger.init();
      const sessionId = "ses_e4corrupt1";
      ledger.putSession({
        sessionId,
        repoPath: "/repo",
        targetBranch: "main",
        title: "Corrupt JSON",
        status: "active",
        baseSha: null,
        checkpointSha: null,
        createdAt: 1,
        updatedAt: 1,
      });
      ledger.putScenario({
        scenarioId: "scn-corrupt",
        sessionId,
        repoPath: "/repo",
        title: "Corrupt JSON scenario",
        expectedProducer: "probe",
        requiredChecks: ["ok"],
        catches: ["timeout"],
        misses: ["cold start"],
        verdict: "BLOCKED",
        lastReceiptDigest: null,
        updatedAt: 10,
      });
      const corruptValues = ["{}", "null", '["valid", 123]', "{not-json"];
      for (const bad of corruptValues) {
        for (const column of ["catches_json", "misses_json", "required_checks_json"]) {
          handle.db.exec(
            `UPDATE belay_acceptance_scenarios SET ${column} = '${bad.replaceAll("'", "''")}' WHERE session_id = '${sessionId}' AND scenario_id = 'scn-corrupt'`,
          );
          assert.throws(
            () => ledger.getScenario(sessionId, "scn-corrupt"),
            /CORRUPT_SCENARIO_JSON|JSON|Invalid|Unexpected/u,
            `${column}=${bad}`,
          );
        }
        handle.db.exec(
          `UPDATE belay_acceptance_scenarios SET required_checks_json = '["ok"]', catches_json = '["timeout"]', misses_json = '["cold start"]', benchmark_requirement_json = '${bad.replaceAll("'", "''")}' WHERE session_id = '${sessionId}' AND scenario_id = 'scn-corrupt'`,
        );
        assert.throws(
          () => ledger.getScenario(sessionId, "scn-corrupt"),
          /JSON|Invalid|Unexpected|Required|expected/u,
          `benchmark_requirement_json=${bad}`,
        );
        handle.db.exec(
          `UPDATE belay_acceptance_scenarios SET benchmark_requirement_json = NULL WHERE session_id = '${sessionId}' AND scenario_id = 'scn-corrupt'`,
        );
      }
    } finally {
      handle.close();
    }
  });
});

describe("Wave E4: commit reversibility persistence", () => {
  it("persists two_way, one_way, and omitted reversibility through guarded workspace.commit", async () => {
    const base = makeTempDir("belay-e4-rev-");
    const repo = path.join(base, "repo");
    const handle = openLocalSqlite(":memory:");
    try {
      const { headSha } = initRepo(repo);
      const stores = createBelayStores(handle.db);
      stores.init();
      const sessionId = "ses_e4rev0001";
      stores.ledger.putSession({
        sessionId,
        repoPath: repo,
        targetBranch: "main",
        title: "Reversibility session",
        status: "active",
        baseSha: headSha,
        checkpointSha: null,
        createdAt: 1,
        updatedAt: 1,
      });
      const host = createLocalHostPort({ hostDataDir: path.join(base, "host-data") });
      const service = createWorkspaceService({
        stores,
        hostRouter: createLocalHostRouter(host),
        clock: createLocalClock(),
        hash: createLocalHash(),
      });

      writeFileSync(path.join(repo, "notes.txt"), "one\n", "utf8");
      const c1 = await service.commit({
        sessionId,
        repoPath: repo,
        message: "feat: one_way commit",
        reversibility: "one_way",
      });
      assert.equal(c1.commit.reversibility, "one_way");

      writeFileSync(path.join(repo, "notes.txt"), "two\n", "utf8");
      const c2 = await service.commit({
        sessionId,
        repoPath: repo,
        message: "feat: two_way commit",
        reversibility: "two_way",
      });
      assert.equal(c2.commit.reversibility, "two_way");

      writeFileSync(path.join(repo, "notes.txt"), "three\n", "utf8");
      const c3 = await service.commit({
        sessionId,
        repoPath: repo,
        message: "chore: omitted reversibility",
      });
      assert.equal("reversibility" in c3.commit, false);

      const stored = stores.workspace.listCommits(sessionId);
      assert.equal(stored.length, 3);
      const byMessage = new Map(stored.map((c) => [c.message, c]));
      assert.equal(byMessage.get("feat: one_way commit")?.reversibility, "one_way");
      assert.equal(byMessage.get("feat: two_way commit")?.reversibility, "two_way");
      assert.equal("reversibility" in (byMessage.get("chore: omitted reversibility") ?? {}), false);
    } finally {
      handle.close();
      rmSync(base, { recursive: true, force: true });
    }
  });
});

describe("Wave E4: clean-tree verifyTreeInvariant", () => {
  it("accepts amended commits with identical tree and rejects dirty/untracked/mismatched trees", async () => {
    const base = makeTempDir("belay-e4-tree-");
    const repo = path.join(base, "repo");
    try {
      const { headSha, treeSha } = initRepo(repo, { gitignore: "ignored.log\n" });
      const pre = await captureArtifactFingerprint(repo);
      const contentDigest = hashCanonicalJson(extractCanonicalTreeAnchor(pre));

      const clean = await verifyTreeInvariant({
        repoPath: repo,
        expectedTreeSha: treeSha,
        expectedTreeContentDigest: contentDigest,
      });
      assert.equal(clean.ok, true);
      assert.equal(clean.expectedTreeSha, treeSha);
      assert.equal(clean.actualTreeSha, treeSha);
      assert.equal(clean.dirty, false);
      assert.equal(clean.untrackedCount, 0);
      assert.equal(clean.actualTreeContentDigest, contentDigest);
      assert.deepEqual(clean.reasons, []);

      // Commit history rewrite with identical tree SHA remains valid.
      runGit(repo, ["commit", "--amend", "--no-verify", "-m", "rewritten"]);
      const amendedHead = runGit(repo, ["rev-parse", "HEAD"]);
      assert.notEqual(amendedHead, headSha);
      assert.equal(runGit(repo, ["rev-parse", "HEAD^{tree}"]), treeSha);
      const afterAmend = await verifyTreeInvariant({
        repoPath: repo,
        expectedTreeSha: treeSha,
        expectedTreeContentDigest: contentDigest,
      });
      assert.equal(afterAmend.ok, true);
      assert.equal(afterAmend.actualTreeSha, treeSha);

      // Dirty tracked modification is rejected even when HEAD^{tree} matches.
      writeFileSync(path.join(repo, "README.md"), "# modified\n", "utf8");
      const dirty = await verifyTreeInvariant({ repoPath: repo, expectedTreeSha: treeSha });
      assert.equal(dirty.ok, false);
      assert.equal(dirty.actualTreeSha, treeSha);
      assert.equal(dirty.dirty, true);
      assert.ok(dirty.reasons.some((reason) => /working tree is dirty/u.test(reason)));
      assert.equal(
        dirty.reasons.some((reason) => /treeSha mismatch/u.test(reason)),
        false,
      );
      runGit(repo, ["checkout", "--", "README.md"]);

      // Non-ignored untracked file is rejected even when HEAD^{tree} matches.
      writeFileSync(path.join(repo, "scratch.txt"), "temp\n", "utf8");
      const untracked = await verifyTreeInvariant({ repoPath: repo, expectedTreeSha: treeSha });
      assert.equal(untracked.ok, false);
      assert.equal(untracked.actualTreeSha, treeSha);
      assert.equal(untracked.dirty, true);
      assert.equal(untracked.untrackedCount, 1);
      assert.ok(untracked.reasons.some((reason) => /1 non-ignored untracked file/u.test(reason)));
      unlinkSync(path.join(repo, "scratch.txt"));

      // .gitignore'd files do not dirty the invariant or content digest.
      writeFileSync(path.join(repo, "ignored.log"), "ignored output\n", "utf8");
      const ignoredOnly = await verifyTreeInvariant({
        repoPath: repo,
        expectedTreeSha: treeSha,
        expectedTreeContentDigest: contentDigest,
      });
      assert.equal(ignoredOnly.ok, true);
      assert.equal(ignoredOnly.dirty, false);
      assert.equal(ignoredOnly.untrackedCount, 0);
      assert.equal(ignoredOnly.actualTreeContentDigest, contentDigest);

      const wrongTree = await verifyTreeInvariant({
        repoPath: repo,
        expectedTreeSha: "0".repeat(40),
      });
      assert.equal(wrongTree.ok, false);
      assert.ok(wrongTree.reasons.some((reason) => /treeSha mismatch/u.test(reason)));

      const wrongDigest = await verifyTreeInvariant({
        repoPath: repo,
        expectedTreeSha: treeSha,
        expectedTreeContentDigest: "0".repeat(64),
      });
      assert.equal(wrongDigest.ok, false);
      assert.ok(wrongDigest.reasons.some((reason) => /treeContentDigest mismatch/u.test(reason)));

      // Workspace service validates the SHA and delegates to HostPort.
      const handle = openLocalSqlite(":memory:");
      try {
        const stores = createBelayStores(handle.db);
        stores.init();
        const service = createWorkspaceService({
          stores,
          hostRouter: createLocalHostRouter(
            createLocalHostPort({ hostDataDir: path.join(base, "host-data") }),
          ),
          clock: createLocalClock(),
          hash: createLocalHash(),
        });
        const viaService = await service.verifyTreeInvariant({
          repoPath: repo,
          expectedTreeSha: treeSha,
        });
        assert.equal(viaService.ok, true);
        await assert.rejects(() =>
          service.verifyTreeInvariant({ repoPath: repo, expectedTreeSha: "not-a-sha" }),
        );
      } finally {
        handle.close();
      }
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("rejects assume-unchanged, skip-worktree, and diff.ignoreSubmodules=all bypasses", async () => {
    const base = makeTempDir("belay-e4-tree-hardening-");
    const repo = path.join(base, "repo");
    try {
      const { treeSha } = initRepo(repo);
      const nested = path.join(repo, "nested");
      mkdirSync(nested, { recursive: true });
      const fromSubdir = await verifyTreeInvariant({ repoPath: nested, expectedTreeSha: treeSha });
      assert.equal(fromSubdir.ok, true);

      runGit(repo, ["update-index", "--assume-unchanged", "README.md"]);
      const flaggedClean = await verifyTreeInvariant({ repoPath: repo, expectedTreeSha: treeSha });
      assert.equal(flaggedClean.ok, false);
      assert.ok(
        flaggedClean.reasons.some((reason) => /assume-unchanged or skip-worktree/u.test(reason)),
      );
      writeFileSync(path.join(repo, "README.md"), "# hidden assume unchanged\n", "utf8");
      const assumeDirty = await verifyTreeInvariant({ repoPath: repo, expectedTreeSha: treeSha });
      assert.equal(assumeDirty.ok, false);
      assert.ok(
        assumeDirty.reasons.some((reason) => /assume-unchanged or skip-worktree/u.test(reason)),
      );
      writeFileSync(path.join(repo, "README.md"), "# wave e4\n", "utf8");
      runGit(repo, ["update-index", "--no-assume-unchanged", "README.md"]);

      runGit(repo, ["update-index", "--skip-worktree", "README.md"]);
      writeFileSync(path.join(repo, "README.md"), "# hidden skip worktree\n", "utf8");
      const skipDirty = await verifyTreeInvariant({ repoPath: repo, expectedTreeSha: treeSha });
      assert.equal(skipDirty.ok, false);
      assert.ok(
        skipDirty.reasons.some((reason) => /assume-unchanged or skip-worktree/u.test(reason)),
      );
      writeFileSync(path.join(repo, "README.md"), "# wave e4\n", "utf8");
      runGit(repo, ["update-index", "--no-skip-worktree", "README.md"]);

      const restored = await verifyTreeInvariant({ repoPath: repo, expectedTreeSha: treeSha });
      assert.equal(restored.ok, true);

      const subSource = path.join(base, "subsrc");
      initRepo(subSource);
      runGit(repo, ["-c", "protocol.file.allow=always", "submodule", "add", subSource, "sub"]);
      runGit(repo, ["add", "-A"]);
      runGit(repo, ["commit", "--no-verify", "-m", "chore: add submodule"]);
      const subTreeSha = runGit(repo, ["rev-parse", "HEAD^{tree}"]);
      runGit(repo, ["config", "diff.ignoreSubmodules", "all"]);
      writeFileSync(path.join(repo, "sub", "README.md"), "# dirty submodule\n", "utf8");
      assert.equal(runGit(repo, ["status", "--porcelain"]), "");
      const submodule = await verifyTreeInvariant({
        repoPath: repo,
        expectedTreeSha: subTreeSha,
      });
      assert.equal(submodule.ok, false);
      assert.equal(submodule.dirty, true);
      assert.ok(submodule.reasons.some((reason) => /working tree is dirty/u.test(reason)));
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });
});

describe("Wave E4: structured benchmark fail-closed enforcement", () => {
  const requirement: BenchmarkRequirement = {
    metric: "latency_ms",
    direction: "lower",
    minSamples: 5,
    maxSpreadPct: 10,
  };

  it("evaluates every benchmark failure mode deterministically", () => {
    assert.deepEqual(evaluateBenchmarkRequirement(requirement, undefined), {
      ok: false,
      verdict: "BLOCKED",
      reasons: ["benchmark report missing for scenario requiring metric 'latency_ms'"],
    });
    const cases: ReadonlyArray<{
      readonly name: string;
      readonly requirement: BenchmarkRequirement;
      readonly benchmark: Parameters<typeof evaluateBenchmarkRequirement>[1];
      readonly verdict: "PASS" | "FAIL" | "BLOCKED";
      readonly reasonPattern: RegExp;
    }> = [
      {
        name: "under-sampled",
        requirement,
        benchmark: { status: "faster", samples: 4, medianMs: 10, spreadPct: 2 },
        verdict: "BLOCKED",
        reasonPattern: /insufficient benchmark samples/u,
      },
      {
        name: "missing spread when bounded",
        requirement,
        benchmark: { status: "faster", samples: 5, medianMs: 10 },
        verdict: "BLOCKED",
        reasonPattern: /spreadPct missing/u,
      },
      {
        name: "excessive spread",
        requirement,
        benchmark: { status: "faster", samples: 5, medianMs: 10, spreadPct: 11 },
        verdict: "BLOCKED",
        reasonPattern: /exceeds maxSpreadPct/u,
      },
      {
        name: "inconclusive",
        requirement,
        benchmark: { status: "inconclusive", samples: 5, medianMs: 10, spreadPct: 2 },
        verdict: "BLOCKED",
        reasonPattern: /inconclusive/u,
      },
      {
        name: "slower regression",
        requirement,
        benchmark: { status: "slower", samples: 5, medianMs: 20, spreadPct: 2 },
        verdict: "FAIL",
        reasonPattern: /slower/u,
      },
      {
        name: "unchanged requires improvement",
        requirement,
        benchmark: { status: "unchanged", samples: 5, medianMs: 10, spreadPct: 2 },
        verdict: "FAIL",
        reasonPattern: /unchanged/u,
      },
      {
        name: "unchanged allowed explicitly",
        requirement: { ...requirement, allowUnchanged: true },
        benchmark: { status: "unchanged", samples: 5, medianMs: 10, spreadPct: 2 },
        verdict: "PASS",
        reasonPattern: /never/u,
      },
      {
        name: "faster within boundary",
        requirement,
        benchmark: { status: "faster", samples: 5, medianMs: 8, spreadPct: 10 },
        verdict: "PASS",
        reasonPattern: /never/u,
      },
      {
        name: "spread optional when unbounded",
        requirement: { metric: "latency_ms", direction: "lower", minSamples: 5 },
        benchmark: { status: "faster", samples: 5, medianMs: 8 },
        verdict: "PASS",
        reasonPattern: /never/u,
      },
      {
        name: "zero maxSpreadPct accepts zero spread",
        requirement: { ...requirement, maxSpreadPct: 0 },
        benchmark: { status: "faster", samples: 5, medianMs: 8, spreadPct: 0 },
        verdict: "PASS",
        reasonPattern: /never/u,
      },
      {
        name: "zero maxSpreadPct rejects positive spread",
        requirement: { ...requirement, maxSpreadPct: 0 },
        benchmark: { status: "faster", samples: 5, medianMs: 8, spreadPct: 0.5 },
        verdict: "BLOCKED",
        reasonPattern: /exceeds maxSpreadPct/u,
      },
      {
        name: "metric mismatch",
        requirement,
        benchmark: {
          status: "faster",
          samples: 5,
          medianMs: 8,
          spreadPct: 2,
          metric: "other_metric",
        },
        verdict: "BLOCKED",
        reasonPattern: /metric mismatch/u,
      },
      {
        name: "direction mismatch",
        requirement,
        benchmark: {
          status: "faster",
          samples: 5,
          medianMs: 8,
          spreadPct: 2,
          direction: "higher",
        },
        verdict: "BLOCKED",
        reasonPattern: /direction mismatch/u,
      },
    ];
    for (const item of cases) {
      const result = evaluateBenchmarkRequirement(item.requirement, item.benchmark);
      assert.equal(result.verdict, item.verdict, item.name);
      assert.equal(result.ok, item.verdict === "PASS", item.name);
      if (item.verdict === "PASS") {
        assert.deepEqual(result.reasons, [], item.name);
      } else {
        assert.ok(
          result.reasons.some((reason) => item.reasonPattern.test(reason)),
          `${item.name}: ${result.reasons.join("; ")}`,
        );
      }
    }
    const combo = evaluateBenchmarkRequirement(requirement, {
      status: "slower",
      samples: 2,
      medianMs: 50,
    });
    assert.equal(combo.verdict, "FAIL");
    assert.ok(combo.reasons.length >= 3);
  });

  it("enforces benchmark requirements end-to-end through runRegisteredProducerAccept", async () => {
    const base = makeTempDir("belay-e4-bench-");
    const repo = path.join(base, "repo");
    const handle = openLocalSqlite(":memory:");
    try {
      mkdirSync(repo, { recursive: true });
      runGit(repo, ["init", "-b", "main"]);
      runGit(repo, ["config", "user.name", "Belay Test"]);
      runGit(repo, ["config", "user.email", "test@example.invalid"]);
      writeFileSync(path.join(repo, "README.md"), "# bench repo\n", "utf8");
      const reports: Record<string, Record<string, unknown>> = {
        missing: { controlPassed: true, checks: { ok: true } },
        under: {
          controlPassed: true,
          checks: { ok: true },
          benchmark: { status: "faster", samples: 2, medianMs: 10, spreadPct: 2 },
        },
        spread_missing: {
          controlPassed: true,
          checks: { ok: true },
          benchmark: { status: "faster", samples: 5, medianMs: 10 },
        },
        spread_high: {
          controlPassed: true,
          checks: { ok: true },
          benchmark: { status: "faster", samples: 5, medianMs: 10, spreadPct: 25 },
        },
        inconclusive: {
          controlPassed: true,
          checks: { ok: true },
          benchmark: { status: "inconclusive", samples: 5, medianMs: 10, spreadPct: 2 },
        },
        slower: {
          controlPassed: true,
          checks: { ok: true },
          benchmark: { status: "slower", samples: 5, medianMs: 20, spreadPct: 2 },
        },
        unchanged: {
          controlPassed: true,
          checks: { ok: true },
          benchmark: { status: "unchanged", samples: 5, medianMs: 10, spreadPct: 2 },
        },
        faster: {
          controlPassed: true,
          checks: { ok: true },
          benchmark: { status: "faster", samples: 5, medianMs: 7, spreadPct: 2 },
        },
      };
      const producers: Record<string, { command: string[] }> = {};
      for (const [name, report] of Object.entries(reports)) {
        const payload = JSON.stringify(report);
        producers[name] = {
          command: [process.execPath, "-e", `console.log(${JSON.stringify(payload)})`],
        };
      }
      mkdirSync(path.join(repo, ".belay"), { recursive: true });
      writeFileSync(
        path.join(repo, ".belay/config.json"),
        `${JSON.stringify({ producers }, null, 2)}\n`,
        "utf8",
      );
      runGit(repo, ["add", "-A"]);
      runGit(repo, ["commit", "--no-verify", "-m", "chore: bench config"]);
      const headSha = runGit(repo, ["rev-parse", "HEAD"]);

      const ledger = createBelayLedger(handle.db);
      ledger.init();
      const sessionId = "ses_e4bench001";
      ledger.putSession({
        sessionId,
        repoPath: repo,
        targetBranch: "main",
        title: "Benchmark session",
        status: "active",
        baseSha: headSha,
        checkpointSha: null,
        createdAt: 1,
        updatedAt: 1,
      });
      const cases: ReadonlyArray<{
        readonly id: string;
        readonly producer: string;
        readonly requirement?: BenchmarkRequirement;
        readonly expected: "PASS" | "FAIL" | "BLOCKED";
        readonly reasonPattern?: RegExp;
      }> = [
        {
          id: "scn-missing",
          producer: "missing",
          requirement,
          expected: "BLOCKED",
          reasonPattern: /benchmark report missing/u,
        },
        {
          id: "scn-under",
          producer: "under",
          requirement,
          expected: "BLOCKED",
          reasonPattern: /insufficient benchmark samples/u,
        },
        {
          id: "scn-spread-missing",
          producer: "spread_missing",
          requirement,
          expected: "BLOCKED",
          reasonPattern: /spreadPct missing/u,
        },
        {
          id: "scn-spread-high",
          producer: "spread_high",
          requirement,
          expected: "BLOCKED",
          reasonPattern: /exceeds maxSpreadPct/u,
        },
        {
          id: "scn-inconclusive",
          producer: "inconclusive",
          requirement,
          expected: "BLOCKED",
          reasonPattern: /inconclusive/u,
        },
        {
          id: "scn-slower",
          producer: "slower",
          requirement,
          expected: "FAIL",
          reasonPattern: /slower/u,
        },
        {
          id: "scn-unchanged",
          producer: "unchanged",
          requirement,
          expected: "FAIL",
          reasonPattern: /unchanged/u,
        },
        {
          id: "scn-unchanged-allowed",
          producer: "unchanged",
          requirement: { ...requirement, allowUnchanged: true },
          expected: "PASS",
        },
        {
          id: "scn-faster",
          producer: "faster",
          requirement,
          expected: "PASS",
        },
        {
          id: "scn-no-requirement",
          producer: "missing",
          expected: "PASS",
        },
      ];
      for (const item of cases) {
        ledger.putScenario({
          scenarioId: item.id,
          sessionId,
          repoPath: repo,
          title: item.id,
          expectedProducer: item.producer,
          requiredChecks: ["ok"],
          ...(item.requirement !== undefined ? { benchmarkRequirement: item.requirement } : {}),
          verdict: "BLOCKED",
          lastReceiptDigest: null,
          updatedAt: 10,
        });
        const res = await runRegisteredProducerAccept({
          ledger,
          sessionId,
          sessionBaseSha: headSha,
          repoPath: repo,
          isGitRepo: true,
          scenarioId: item.id,
          producerId: item.producer,
          canonicalRepoRoot: repo,
          dbPath: path.join(base, "lease.db"),
          ownerPid: process.pid,
        });
        assert.equal(
          res.assessment.verdict,
          item.expected,
          `${item.id}: ${res.assessment.reasons.join("; ")}`,
        );
        assert.equal(
          ledger.getScenario(sessionId, item.id)?.verdict,
          item.expected,
          `${item.id} persisted verdict`,
        );
        if (item.reasonPattern !== undefined) {
          assert.ok(
            res.assessment.reasons.some((reason) => item.reasonPattern?.test(reason)),
            `${item.id}: ${res.assessment.reasons.join("; ")}`,
          );
        }
        if (item.id === "scn-faster") {
          assert.deepEqual(res.receipt?.benchmark, {
            status: "faster",
            samples: 5,
            medianMs: 7,
            spreadPct: 2,
          });
        }
      }
    } finally {
      handle.close();
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("enforces benchmarkRequirement on signed receipts fail-closed", async () => {
    const base = makeTempDir("belay-e4-signed-bench-");
    const repo = path.join(base, "repo");
    const keysDir = path.join(base, "keys");
    const handle = openLocalSqlite(":memory:");
    try {
      const { headSha } = initRepo(repo);
      const pair = generateEd25519KeyPair();
      addTrustedKey({ keyId: "k1", publicKeyPem: pair.publicKeyPem, keysDir });
      const fp = await captureArtifactFingerprint(repo);
      const fpDigest = hashArtifactFingerprint(fp);
      const ledger = createBelayLedger(handle.db);
      ledger.init();
      const sessionId = "ses_e4signed01";
      ledger.putSession({
        sessionId,
        repoPath: repo,
        targetBranch: "main",
        title: "Signed benchmark session",
        status: "active",
        baseSha: headSha,
        checkpointSha: null,
        createdAt: 1,
        updatedAt: 1,
      });
      const requirement: BenchmarkRequirement = {
        metric: "latency_ms",
        direction: "lower",
        minSamples: 5,
        maxSpreadPct: 10,
      };
      const addScenario = (scenarioId: string, verdict: "PASS" | "BLOCKED") => {
        ledger.putScenario({
          scenarioId,
          sessionId,
          repoPath: repo,
          title: scenarioId,
          expectedProducer: "probe",
          requiredChecks: ["ok"],
          benchmarkRequirement: requirement,
          verdict,
          lastReceiptDigest: null,
          updatedAt: 10,
        });
      };
      let seq = 0;
      const verifyWith = async (
        scenarioId: string,
        benchmark: AcceptBenchmarkReport | undefined,
      ) => {
        const signed = signReceipt(
          {
            scenarioId,
            producer: "probe",
            candidateSha: headSha,
            treeFingerprintDigest: fpDigest,
            artifactDigest: "a".repeat(64),
            controlPassed: true,
            checks: { ok: true },
            durationMs: 10,
            ...(benchmark !== undefined ? { benchmark } : {}),
          },
          { keyId: "k1", privateKeyPem: pair.privateKeyPem },
        );
        const receiptPath = path.join(base, `receipt-${seq++}.json`);
        writeFileSync(receiptPath, JSON.stringify(signed), "utf8");
        return verifySignedReceiptAccept({
          ledger,
          sessionId,
          repoPath: repo,
          scenarioId,
          receiptPath,
          keysDir,
        });
      };

      addScenario("scn-signed-missing", "PASS");
      const missing = await verifyWith("scn-signed-missing", undefined);
      assert.equal(missing.signatureValid, true);
      assert.equal(missing.assessment.verdict, "BLOCKED");
      assert.ok(missing.assessment.reasons.some((r) => /benchmark report missing/u.test(r)));
      assert.equal(ledger.getScenario(sessionId, "scn-signed-missing")?.verdict, "BLOCKED");

      addScenario("scn-signed-slower", "PASS");
      const slower = await verifyWith("scn-signed-slower", {
        status: "slower",
        samples: 5,
        medianMs: 20,
        spreadPct: 2,
      });
      assert.equal(slower.assessment.verdict, "FAIL");
      assert.ok(slower.assessment.reasons.some((r) => /slower/u.test(r)));
      assert.equal(ledger.getScenario(sessionId, "scn-signed-slower")?.verdict, "FAIL");

      addScenario("scn-signed-inconclusive", "PASS");
      const inconclusive = await verifyWith("scn-signed-inconclusive", {
        status: "inconclusive",
        samples: 5,
        medianMs: 10,
        spreadPct: 2,
      });
      assert.equal(inconclusive.assessment.verdict, "BLOCKED");
      assert.ok(inconclusive.assessment.reasons.some((r) => /inconclusive/u.test(r)));
      assert.equal(ledger.getScenario(sessionId, "scn-signed-inconclusive")?.verdict, "BLOCKED");

      addScenario("scn-signed-under", "PASS");
      const under = await verifyWith("scn-signed-under", {
        status: "faster",
        samples: 2,
        medianMs: 10,
        spreadPct: 2,
      });
      assert.equal(under.assessment.verdict, "BLOCKED");
      assert.ok(under.assessment.reasons.some((r) => /insufficient benchmark samples/u.test(r)));
      assert.equal(ledger.getScenario(sessionId, "scn-signed-under")?.verdict, "BLOCKED");

      addScenario("scn-signed-mismatch", "BLOCKED");
      const mismatch = await verifyWith("scn-signed-mismatch", {
        status: "faster",
        samples: 5,
        medianMs: 7,
        spreadPct: 2,
        metric: "other_metric",
      });
      assert.equal(mismatch.assessment.verdict, "BLOCKED");
      assert.ok(mismatch.assessment.reasons.some((r) => /metric mismatch/u.test(r)));
      assert.equal(ledger.getScenario(sessionId, "scn-signed-mismatch")?.verdict, "BLOCKED");

      addScenario("scn-signed-faster", "BLOCKED");
      const faster = await verifyWith("scn-signed-faster", {
        status: "faster",
        samples: 5,
        medianMs: 7,
        spreadPct: 2,
        metric: "latency_ms",
        direction: "lower",
      });
      assert.equal(faster.signatureValid, true);
      assert.equal(faster.assessment.verdict, "PASS");
      assert.deepEqual(faster.assessment.reasons, []);
      assert.equal(ledger.getScenario(sessionId, "scn-signed-faster")?.verdict, "PASS");
    } finally {
      handle.close();
      rmSync(base, { recursive: true, force: true });
    }
  });
});

describe("Wave E4: CLI and MCP surfaces", () => {
  it("wires CLI scenario add contract flags and verify-tree exit codes", () => {
    const base = makeTempDir("belay-e4-cli-");
    const repo = path.join(base, "repo");
    try {
      const { treeSha } = initRepo(repo);
      assert.equal(runCli(["init", "--repo", repo, "--branch", "main"]).status, 0);

      const add = runCli([
        "scenario",
        "add",
        "--repo",
        repo,
        "--id",
        "scn-cli",
        "--title",
        "CLI rich scenario",
        "--producer",
        "probe",
        "--checks",
        "login,persist",
        "--seam",
        "CLI boundary",
        "--catches",
        "timeout",
        "--catches",
        "401 redirect",
        "--misses",
        "cold cache",
        "--benchmark-metric",
        "latency_ms",
        "--benchmark-direction",
        "lower",
        "--benchmark-min-samples",
        "5",
        "--benchmark-max-spread-pct",
        "12",
        "--benchmark-allow-unchanged",
      ]);
      assert.equal(add.status, 0, add.stderr);

      const listed = runCli(["scenario", "list", "--repo", repo, "--json"]);
      assert.equal(listed.status, 0, listed.stderr);
      const scenarios = JSON.parse(listed.stdout) as Array<Record<string, unknown>>;
      const scenario = scenarios.find((item) => item.scenarioId === "scn-cli");
      assert.ok(scenario !== undefined);
      assert.equal(scenario.seam, "CLI boundary");
      assert.deepEqual(scenario.catches, ["timeout", "401 redirect"]);
      assert.deepEqual(scenario.misses, ["cold cache"]);
      assert.deepEqual(scenario.benchmarkRequirement, {
        metric: "latency_ms",
        direction: "lower",
        minSamples: 5,
        maxSpreadPct: 12,
        allowUnchanged: true,
      });

      const partial = runCli([
        "scenario",
        "add",
        "--repo",
        repo,
        "--id",
        "scn-partial",
        "--title",
        "Partial benchmark",
        "--producer",
        "probe",
        "--checks",
        "ok",
        "--benchmark-metric",
        "latency_ms",
      ]);
      assert.notEqual(partial.status, 0);
      assert.match(partial.stderr, /INVALID_INPUT/u);
      assert.match(partial.stderr, /Benchmark flags require/u);

      const weaken = runCli([
        "scenario",
        "add",
        "--repo",
        repo,
        "--id",
        "scn-cli",
        "--title",
        "Weakened",
        "--producer",
        "probe",
        "--checks",
        "login,persist",
      ]);
      assert.notEqual(weaken.status, 0);
      assert.match(weaken.stderr, /SCENARIO_CONTRACT_LOCKED/u);

      const cleanTree = runCli([
        "workspace",
        "verify-tree",
        "--repo",
        repo,
        "--expected-tree",
        treeSha,
        "--json",
      ]);
      assert.equal(cleanTree.status, 0, cleanTree.stderr);
      const cleanResult = JSON.parse(cleanTree.stdout) as {
        ok: boolean;
        actualTreeSha: string;
        dirty: boolean;
      };
      assert.equal(cleanResult.ok, true);
      assert.equal(cleanResult.actualTreeSha, treeSha);
      assert.equal(cleanResult.dirty, false);

      writeFileSync(path.join(repo, "untracked.txt"), "dirty\n", "utf8");
      const dirtyTree = runCli([
        "workspace",
        "verify-tree",
        "--repo",
        repo,
        "--expected-tree",
        treeSha,
        "--json",
      ]);
      assert.equal(dirtyTree.status, 1);
      const dirtyResult = JSON.parse(dirtyTree.stdout) as {
        ok: boolean;
        dirty: boolean;
        untrackedCount: number;
        reasons: string[];
      };
      assert.equal(dirtyResult.ok, false);
      assert.equal(dirtyResult.dirty, true);
      assert.equal(dirtyResult.untrackedCount, 1);
      assert.ok(dirtyResult.reasons.length > 0);
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("persists CLI commit reversibility and exposes full MCP Wave E4 wiring", async () => {
    const base = makeTempDir("belay-e4-surfaces-");
    const repo = path.join(base, "repo");
    try {
      const { treeSha } = initRepo(repo);
      assert.equal(runCli(["init", "--repo", repo, "--branch", "main"]).status, 0);
      writeFileSync(path.join(repo, "cli.txt"), "cli change\n", "utf8");
      const commit = runCli([
        "workspace",
        "commit",
        "--repo",
        repo,
        "-m",
        "feat: cli reversible commit",
        "--reversibility",
        "one_way",
        "--json",
      ]);
      assert.equal(commit.status, 0, commit.stderr);
      const commitJson = JSON.parse(commit.stdout) as {
        commit: { reversibility?: string; sha: string };
      };
      assert.equal(commitJson.commit.reversibility, "one_way");

      const main = await resolveMainRepositoryRoot(repo);
      const cliDb = openLocalSqlite(main.dbPath);
      try {
        const stores = createBelayStores(cliDb.db);
        stores.init();
        const session = stores.ledger.getLatestSession();
        assert.ok(session !== null);
        const rows = stores.workspace.listCommits(session.sessionId);
        assert.equal(rows[0]?.reversibility, "one_way");
      } finally {
        cliDb.close();
      }

      const currentTreeSha = runGit(repo, ["rev-parse", "HEAD^{tree}"]);
      assert.notEqual(currentTreeSha, treeSha);

      await withMcpClient({ repo }, async (client) => {
        const initRes = await client.callTool({
          name: "belay_session",
          arguments: { action: "init", title: "Wave E4 MCP session" },
        });
        assert.equal(initRes.isError ?? false, false, getText(initRes));

        const addRes = await client.callTool({
          name: "belay_verify",
          arguments: {
            action: "scenario_add",
            scenarioId: "scn-mcp",
            title: "MCP rich scenario",
            expectedProducer: "probe",
            requiredChecks: ["ok"],
            seam: "MCP seam",
            catches: ["c1", "c2"],
            misses: ["m1"],
            benchmarkRequirement: {
              metric: "p95",
              direction: "lower",
              minSamples: 3,
              maxSpreadPct: 5,
            },
          },
        });
        assert.equal(addRes.isError ?? false, false, getText(addRes));
        assert.match(getText(addRes), /scenario: scn-mcp/u);

        const badBench = await client.callTool({
          name: "belay_verify",
          arguments: {
            action: "scenario_add",
            scenarioId: "scn-mcp-bad",
            title: "Bad benchmark",
            expectedProducer: "probe",
            requiredChecks: ["ok"],
            benchmarkRequirement: { metric: "p95", direction: "lower", minSamples: 0 },
          },
        });
        assert.equal(badBench.isError, true);
        assert.match(getText(badBench), /INVALID_INPUT/u);

        const cleanTree = await client.callTool({
          name: "belay_workspace",
          arguments: { action: "verify_tree", expectedTreeSha: currentTreeSha },
        });
        assert.equal(cleanTree.isError ?? false, false, getText(cleanTree));
        const cleanText = getText(cleanTree);
        assert.match(cleanText, /ok: true/u);
        assert.match(cleanText, new RegExp(`expectedTreeSha: ${currentTreeSha}`, "u"));
        assert.match(cleanText, new RegExp(`actualTreeSha: ${currentTreeSha}`, "u"));
        assert.match(cleanText, /dirty: false/u);
        assert.match(cleanText, /untrackedCount: 0/u);
        assert.match(cleanText, /actualTreeContentDigest: [a-f0-9]{64}/u);

        writeFileSync(path.join(repo, "mcp-untracked.txt"), "dirty\n", "utf8");
        const dirtyTree = await client.callTool({
          name: "belay_workspace",
          arguments: { action: "verify_tree", expectedTreeSha: currentTreeSha },
        });
        assert.equal(dirtyTree.isError ?? false, false, getText(dirtyTree));
        const dirtyText = getText(dirtyTree);
        assert.match(dirtyText, /ok: false/u);
        assert.match(dirtyText, /dirty: true/u);
        assert.match(dirtyText, /untrackedCount: 1/u);
        assert.match(dirtyText, /reasons: .*untracked/u);
        unlinkSync(path.join(repo, "mcp-untracked.txt"));

        writeFileSync(path.join(repo, "mcp.txt"), "mcp change\n", "utf8");
        const mcpCommit = await client.callTool({
          name: "belay_workspace",
          arguments: {
            action: "commit",
            message: "feat: mcp reversible commit",
            reversibility: "two_way",
          },
        });
        assert.equal(mcpCommit.isError ?? false, false, getText(mcpCommit));
        assert.match(getText(mcpCommit), /commit_id: cmt_/u);
      });

      const mcpDb = openLocalSqlite(main.dbPath);
      try {
        const stores = createBelayStores(mcpDb.db);
        stores.init();
        const session = stores.ledger.getLatestSession();
        assert.ok(session !== null);
        const scenario = stores.ledger
          .listScenarios(session.sessionId)
          .find((item) => item.scenarioId === "scn-mcp");
        assert.ok(scenario !== undefined);
        assert.equal(scenario.seam, "MCP seam");
        assert.deepEqual(scenario.catches, ["c1", "c2"]);
        assert.deepEqual(scenario.misses, ["m1"]);
        assert.deepEqual(scenario.benchmarkRequirement, {
          metric: "p95",
          direction: "lower",
          minSamples: 3,
          maxSpreadPct: 5,
        });
        const mcpCommitRow = stores.workspace
          .listCommits(session.sessionId)
          .find((item) => item.message === "feat: mcp reversible commit");
        assert.equal(mcpCommitRow?.reversibility, "two_way");
      } finally {
        mcpDb.close();
      }
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });
});
