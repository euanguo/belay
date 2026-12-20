import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { createLocalHostPort } from "../src/adapters/local/host.ts";
import { signReceipt } from "../src/host/index.ts";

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
  cwd?: string,
  extraEnv?: Readonly<Record<string, string>>,
): {
  status: number | null;
  stdout: string;
  stderr: string;
} {
  const res = spawnSync(process.execPath, [CLI_BIN, ...args], {
    cwd: cwd ?? process.cwd(),
    encoding: "utf8",
    ...(extraEnv !== undefined ? { env: { ...process.env, ...extraEnv } } : {}),
  });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

describe("Belay Wave 1B modular CLI integration", () => {
  it("emits zero ExperimentalWarning on doctor, fingerprint, keys, skill, hooks, and --help (and no static node:sqlite import)", () => {
    const repo = makeTempDir("belay-cli-warn-");
    const keysDir = makeTempDir("belay-cli-keys-warn-");
    try {
      initRepo(repo);
      commitFile(repo, "README.md", "# test\n", "init");

      // Static ESM import graph check from compiled dist/cli/index.js (catches regressions on Node 24 too).
      const visited = new Set<string>();
      const queue = [CLI_BIN];
      const staticImportRe =
        /(?:^|\n)\s*(?:import|export)\s+(?:[^"'`]*?\s+from\s+)?["']([^"']+)["']/gu;
      while (queue.length > 0) {
        const current = queue.pop() as string;
        if (visited.has(current)) continue;
        visited.add(current);
        const src = readFileSync(current, "utf8");
        for (const match of src.matchAll(staticImportRe)) {
          const spec = match[1];
          if (spec === undefined) continue;
          assert.notEqual(
            spec,
            "node:sqlite",
            `static node:sqlite import reachable from dist/cli/index.js via ${path.relative(process.cwd(), current)}`,
          );
          if (spec.startsWith(".")) {
            const resolved = path.resolve(path.dirname(current), spec);
            if (resolved.endsWith(".js") && !visited.has(resolved)) {
              queue.push(resolved);
            }
          }
        }
      }
      assert.ok(visited.size >= 5, "expected to traverse compiled dist/cli import graph");

      const commands: readonly { readonly args: readonly string[]; readonly input?: string }[] = [
        { args: ["--help"] },
        { args: ["doctor", "--repo", repo] },
        { args: ["fingerprint", "--repo", repo, "--json"] },
        { args: ["audit", "--repo", repo] },
        { args: ["skill", "list", "--repo", repo] },
        { args: ["keys", "list", "--keys-dir", keysDir] },
        {
          args: ["hook", "pre-edit", "--repo", repo],
          input: JSON.stringify({ path: "README.md" }),
        },
        {
          args: ["hook", "post-edit", "--repo", repo],
          input: JSON.stringify({ path: "README.md" }),
        },
      ];
      for (const cmd of commands) {
        const res = spawnSync(process.execPath, [CLI_BIN, ...cmd.args], {
          cwd: repo,
          encoding: "utf8",
          ...(cmd.input !== undefined ? { input: cmd.input } : {}),
        });
        assert.equal(
          res.status,
          0,
          `expected exit 0 for ${cmd.args.join(" ")}, got stderr=${res.stderr}`,
        );
        assert.equal(
          res.stderr.includes("ExperimentalWarning"),
          false,
          `unexpected ExperimentalWarning for ${cmd.args.join(" ")}: ${res.stderr}`,
        );
      }
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(keysDir, { recursive: true, force: true });
    }
  });

  it("catches pre-committed it.skip after session.baseSha and handles --strict-langs", () => {
    const repo = makeTempDir("belay-cli-audit-");
    try {
      initRepo(repo);
      commitFile(repo, "app.test.ts", "test('ok', () => { expect(1).toBe(1); });\n", "base");
      const initRes = runCli(["init", "--repo", repo, "--branch", "main", "--title", "audit-test"]);
      assert.equal(initRes.status, 0, initRes.stderr);

      const skipSha = commitFile(
        repo,
        "app.test.ts",
        "it.skip('hidden', () => { expect(1).toBe(1); });\n",
        "skip",
      );

      const auditRes = runCli(["audit", "--repo", repo, "--json"]);
      assert.equal(auditRes.status, 1);
      const parsed = JSON.parse(auditRes.stdout) as {
        hasBlocking: boolean;
        findings: { ruleId: string }[];
      };
      assert.equal(parsed.hasBlocking, true);
      assert.ok(parsed.findings.some((f) => f.ruleId === "test_skipped"));

      commitFile(repo, "helper.py", "def ok(): return 1\n", "add py");
      const normalPy = runCli(["audit", "--repo", repo, "--base", skipSha, "--json"]);
      assert.equal(normalPy.status, 0, normalPy.stderr);
      const strictPy = runCli([
        "audit",
        "--repo",
        repo,
        "--base",
        skipSha,
        "--strict-langs",
        "--json",
      ]);
      assert.equal(strictPy.status, 1);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("shares <commonGitDir>/belay/belay.db across linked worktrees for branch debt", () => {
    const repo = makeTempDir("belay-cli-wt-main-");
    const wtParent = makeTempDir("belay-cli-wt-parent-");
    const wt = path.join(wtParent, "linked");
    try {
      initRepo(repo);
      commitFile(repo, "README.md", "init\n", "initial");
      execFileSync("git", ["worktree", "add", "-b", "feat/debt", wt], {
        cwd: repo,
        stdio: "ignore",
      });

      assert.equal(runCli(["init", "--repo", repo, "--branch", "main"]).status, 0);
      const addDebt = runCli([
        "debt",
        "add",
        "--repo",
        wt,
        "--kind",
        "deferred_scenario",
        "--scope",
        "scn-smoke",
        "--reason",
        "Temporary deferral pending staging deploy",
      ]);
      assert.equal(addDebt.status, 0, addDebt.stderr);

      const promo = runCli(["promote-check", "--repo", repo, "--branch", "main"]);
      assert.equal(promo.status, 1);
      assert.match(promo.stdout, /allowed=false/u);
    } finally {
      rmSync(wt, { recursive: true, force: true });
      rmSync(wtParent, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("runs registered producers via accept run, blocks drift/unregistered/malformed, and verifies debt resolve", () => {
    const repo = makeTempDir("belay-cli-accept-");
    const outside = makeTempDir("belay-cli-out-");
    try {
      initRepo(repo);
      const config = {
        protectedGlobs: [],
        protectedBranches: ["main"],
        maxDeferredDebtPerBranch: 3,
        gates: {},
        producers: {
          pass_runner: {
            command: [
              process.execPath,
              "-e",
              "console.log(JSON.stringify({controlPassed:true,checks:{login:true}}))",
            ],
          },
          drift_runner: {
            command: [
              process.execPath,
              "-e",
              "require('fs').writeFileSync('dirty.txt','mutated'); console.log(JSON.stringify({controlPassed:true,checks:{login:true}}))",
            ],
          },
          bad_output: {
            command: [process.execPath, "-e", "console.log('not-json')"],
          },
        },
      };
      commitFile(repo, ".gitignore", ".belay/artifacts/\n", "gitignore");
      commitFile(repo, ".belay/config.json", `${JSON.stringify(config, null, 2)}\n`, "config");
      commitFile(repo, "src/index.ts", "export const ok = true;\n", "src");

      assert.equal(runCli(["init", "--repo", repo, "--branch", "main"]).status, 0);
      assert.equal(
        runCli([
          "scenario",
          "add",
          "--repo",
          repo,
          "--id",
          "scn-login",
          "--title",
          "Login flow",
          "--producer",
          "pass_runner",
          "--checks",
          "login",
        ]).status,
        0,
      );

      const debtRes = runCli([
        "debt",
        "add",
        "--repo",
        repo,
        "--kind",
        "deferred_scenario",
        "--scope",
        "scn-login",
        "--reason",
        "Waiting for login verification receipt",
      ]);
      assert.equal(debtRes.status, 0, debtRes.stderr);
      const debtMatch = /debt: (dbt_[0-9a-f]+)/u.exec(debtRes.stdout);
      const debtId = debtMatch?.[1];
      assert.ok(debtId);

      // Fake --by resolution MUST fail
      const fakeResolve = runCli([
        "debt",
        "resolve",
        "--repo",
        repo,
        "--id",
        debtId,
        "--by",
        "fixed",
      ]);
      assert.equal(fakeResolve.status, 1);
      assert.match(fakeResolve.stderr, /EVIDENCE_VERIFICATION_FAILED/u);

      // Unregistered producer MUST fail
      const unreg = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-login",
        "--producer",
        "evil_shell",
      ]);
      assert.equal(unreg.status, 1);
      assert.match(unreg.stderr, /PRODUCER_NOT_REGISTERED/u);

      // Malformed output MUST fail
      const badOut = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-login",
        "--producer",
        "bad_output",
      ]);
      assert.equal(badOut.status, 1);
      assert.match(badOut.stderr, /MALFORMED_ACCEPT_OUTPUT/u);

      // Mid-run drift MUST fail
      const drifted = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-login",
        "--producer",
        "drift_runner",
      ]);
      assert.equal(drifted.status, 1);
      assert.match(drifted.stderr, /TREE_DRIFTED_DURING_RUN/u);
      rmSync(path.join(repo, "dirty.txt"), { force: true });

      // P0-1: --artifact outside repo MUST fail
      const outsideArtifact = path.join(outside, "artifact.txt");
      writeFileSync(outsideArtifact, "bundle\n", "utf8");
      const escArtifact = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-login",
        "--producer",
        "pass_runner",
        "--artifact",
        outsideArtifact,
      ]);
      assert.equal(escArtifact.status, 1);
      assert.match(escArtifact.stderr, /INVALID_ARTIFACT_PATH/u);

      // P0-1: --report override flag must no longer exist
      const reportFlag = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-login",
        "--producer",
        "pass_runner",
        "--report",
        outsideArtifact,
      ]);
      assert.notEqual(reportFlag.status, 0);

      // Valid registered producer PASS + ignored artifact inside repo
      const artifactRel = ".belay/artifacts/artifact.txt";
      const artifactFile = path.join(repo, artifactRel);
      mkdirSync(path.dirname(artifactFile), { recursive: true });
      writeFileSync(artifactFile, "bundle\n", "utf8");
      const accepted = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-login",
        "--producer",
        "pass_runner",
        "--artifact",
        artifactRel,
        "--json",
      ]);
      assert.equal(accepted.status, 0, accepted.stderr);
      const acceptPayload = JSON.parse(accepted.stdout) as {
        receiptDigest: string;
        assessment: { verdict: string };
      };
      assert.equal(acceptPayload.assessment.verdict, "PASS");
      // Remove the ad-hoc ignored artifact so the working tree matches the receipt's preFp
      rmSync(artifactFile, { force: true });

      // Real verified PASS receipt resolves debt
      const resolved = runCli([
        "debt",
        "resolve",
        "--repo",
        repo,
        "--id",
        debtId,
        "--evidence",
        acceptPayload.receiptDigest,
      ]);
      assert.equal(resolved.status, 0, resolved.stderr);
      assert.equal(runCli(["promote-check", "--repo", repo, "--branch", "main"]).status, 0);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("verifies Ed25519 signed receipts via keys init + accept verify and blocks tampered payloads", async () => {
    const repo = makeTempDir("belay-cli-keys-repo-");
    const keysDir = makeTempDir("belay-cli-keys-dir-");
    try {
      initRepo(repo);
      const headSha = commitFile(repo, "app.ts", "export const v = 1;\n", "initial");

      assert.equal(runCli(["keys", "init", "--id", "ci-key", "--keys-dir", keysDir]).status, 0);
      assert.equal(runCli(["init", "--repo", repo, "--branch", "main"]).status, 0);
      assert.equal(
        runCli([
          "scenario",
          "add",
          "--repo",
          repo,
          "--id",
          "scn-signed",
          "--title",
          "Signed receipt scenario",
          "--producer",
          "ci-runner",
          "--checks",
          "smoke",
        ]).status,
        0,
      );

      const fpRes = runCli(["fingerprint", "--repo", repo, "--json"]);
      assert.equal(fpRes.status, 0, fpRes.stderr);
      const fpPayload = JSON.parse(fpRes.stdout) as { digest: string };

      const privateKeyPem = readFileSync(path.join(keysDir, "ci-key.key"), "utf8");
      const signed = signReceipt(
        {
          scenarioId: "scn-signed",
          producer: "ci-runner",
          candidateSha: headSha,
          treeFingerprintDigest: fpPayload.digest,
          artifactDigest: "a".repeat(64),
          controlPassed: true,
          checks: { smoke: true },
          durationMs: 120,
        },
        { keyId: "ci-key", privateKeyPem },
      );
      const receiptPath = path.join(keysDir, "receipt.json");
      writeFileSync(receiptPath, JSON.stringify(signed, null, 2), "utf8");

      const okRes = runCli([
        "accept",
        "verify",
        "--repo",
        repo,
        "--scenario",
        "scn-signed",
        "--receipt",
        receiptPath,
        "--keys-dir",
        keysDir,
        "--json",
      ]);
      assert.equal(okRes.status, 0, okRes.stderr);
      const okJson = JSON.parse(okRes.stdout) as {
        signatureValid: boolean;
        assessment: { verdict: string };
      };
      assert.equal(okJson.signatureValid, true);
      assert.equal(okJson.assessment.verdict, "PASS");

      // Tamper with receipt payload after signing
      const tampered = { ...signed, durationMs: 999 };
      const tamperedPath = path.join(keysDir, "tampered.json");
      writeFileSync(tamperedPath, JSON.stringify(tampered, null, 2), "utf8");

      const badRes = runCli([
        "accept",
        "verify",
        "--repo",
        repo,
        "--scenario",
        "scn-signed",
        "--receipt",
        tamperedPath,
        "--keys-dir",
        keysDir,
        "--json",
      ]);
      assert.equal(badRes.status, 1);
      const badJson = JSON.parse(badRes.stdout) as {
        signatureValid: boolean;
        assessment: { verdict: string };
      };
      assert.equal(badJson.signatureValid, false);
      assert.equal(badJson.assessment.verdict, "BLOCKED");

      // Also exercise LocalHostPort wrapper
      const host = createLocalHostPort();
      const fp = await host.captureFingerprint({ repoPath: repo });
      assert.equal(fp.headSha, headSha);
      assert.deepEqual(await host.listSkills({ repoPath: repo, includeGlobal: false }), []);
      assert.deepEqual(await host.resolveSkillBundles({ repoPath: repo, names: ["missing"] }), []);
      const skillDir = path.join(repo, ".agents/skills/demo");
      mkdirSync(skillDir, { recursive: true });
      writeFileSync(
        path.join(skillDir, "SKILL.md"),
        "---\nname: demo\ndescription: Demo skill\n---\nHello\n",
        "utf8",
      );
      assert.deepEqual(await host.auditSkillDirectory({ repoPath: repo, dirPath: skillDir }), []);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(keysDir, { recursive: true, force: true });
    }
  });

  it("blocks dirty .belay/config.json, artifact overrides/symlinks/missing/case-collisions, stale PASS, and untrusted keys", () => {
    const repo = makeTempDir("belay-cli-adv-");
    const keysDir = makeTempDir("belay-cli-adv-keys-");
    const outside = makeTempDir("belay-cli-adv-out-");
    try {
      initRepo(repo);
      const config = {
        protectedGlobs: [],
        protectedBranches: ["main"],
        maxDeferredDebtPerBranch: 1,
        gates: {},
        producers: {
          ok_runner: {
            command: [
              process.execPath,
              "-e",
              "console.log(JSON.stringify({controlPassed:true,checks:{login:true}}))",
            ],
          },
          fail_no_json: {
            command: [process.execPath, "-e", "process.exit(1)"],
          },
          timeout_runner: {
            command: [process.execPath, "-e", "setTimeout(() => {}, 5000)"],
            timeoutSec: 1,
          },
          with_artifact: {
            command: [
              process.execPath,
              "-e",
              "console.log(JSON.stringify({controlPassed:true,checks:{login:true}}))",
            ],
            artifactPath: ".belay/artifacts/declared.bin",
          },
          bad_output: {
            command: [process.execPath, "-e", "console.log('not-json')"],
          },
        },
      };
      commitFile(repo, ".gitignore", ".belay/artifacts/\n", "gitignore");
      commitFile(repo, ".belay/config.json", `${JSON.stringify(config, null, 2)}\n`, "config");
      const headSha = commitFile(repo, "app.ts", "export const ok = true;\n", "app");
      assert.equal(runCli(["keys", "init", "--id", "k1", "--keys-dir", keysDir]).status, 0);
      assert.equal(runCli(["init", "--repo", repo, "--branch", "main"]).status, 0);
      assert.equal(
        runCli([
          "scenario",
          "add",
          "--repo",
          repo,
          "--id",
          "scn-a",
          "--title",
          "Scenario A",
          "--producer",
          "ok_runner",
          "--checks",
          "login",
        ]).status,
        0,
      );
      assert.equal(
        runCli([
          "scenario",
          "add",
          "--repo",
          repo,
          "--id",
          "scn-b",
          "--title",
          "Scenario B",
          "--producer",
          "ok_runner",
          "--checks",
          "login",
        ]).status,
        0,
      );

      // Reach PASS on both scn-a and scn-b
      assert.equal(
        runCli(["accept", "run", "--repo", repo, "--scenario", "scn-a", "--producer", "ok_runner"])
          .status,
        0,
      );
      assert.equal(
        runCli(["accept", "run", "--repo", repo, "--scenario", "scn-b", "--producer", "ok_runner"])
          .status,
        0,
      );

      const getVerdict = (id: string): string | undefined => {
        const res = runCli(["scenario", "list", "--repo", repo, "--json"]);
        assert.equal(res.status, 0, res.stderr);
        const list = JSON.parse(res.stdout) as { scenarioId: string; verdict: string }[];
        return list.find((item) => item.scenarioId === id)?.verdict;
      };

      // P1-1: mismatched receipt.scenarioId MUST NOT clobber scn-b; untrusted receipt MUST NOT downgrade scn-a
      const fpRes = runCli(["fingerprint", "--repo", repo, "--json"]);
      const fpDigest = (JSON.parse(fpRes.stdout) as { digest: string }).digest;
      const priv = readFileSync(path.join(keysDir, "k1.key"), "utf8");
      const wrongScn = signReceipt(
        {
          scenarioId: "scn-b",
          producer: "ok_runner",
          candidateSha: headSha,
          treeFingerprintDigest: fpDigest,
          artifactDigest: "a".repeat(64),
          controlPassed: true,
          checks: { login: true },
          durationMs: 10,
        },
        { keyId: "k1", privateKeyPem: priv },
      );
      const wrongPath = path.join(outside, "wrong-scn.json");
      writeFileSync(wrongPath, JSON.stringify(wrongScn), "utf8");
      const misRes = runCli([
        "accept",
        "verify",
        "--repo",
        repo,
        "--scenario",
        "scn-a",
        "--receipt",
        wrongPath,
        "--keys-dir",
        keysDir,
      ]);
      assert.equal(misRes.status, 1);
      assert.equal(getVerdict("scn-a"), "PASS");
      assert.equal(getVerdict("scn-b"), "PASS");

      const tamperedPath = path.join(outside, "tampered.json");
      writeFileSync(
        tamperedPath,
        JSON.stringify({ ...wrongScn, scenarioId: "scn-a", durationMs: 99 }),
        "utf8",
      );
      const untrustedRes = runCli([
        "accept",
        "verify",
        "--repo",
        repo,
        "--scenario",
        "scn-a",
        "--receipt",
        tamperedPath,
        "--keys-dir",
        keysDir,
      ]);
      assert.equal(untrustedRes.status, 1);
      assert.equal(getVerdict("scn-a"), "PASS");

      // P1-4: reject keyring inside target repo (both --keys-dir and BELAY_KEYS_DIR)
      const inRepoKeys = path.join(repo, ".belay/keys");
      mkdirSync(inRepoKeys, { recursive: true });
      const badKeysCli = runCli([
        "accept",
        "verify",
        "--repo",
        repo,
        "--scenario",
        "scn-a",
        "--receipt",
        wrongPath,
        "--keys-dir",
        inRepoKeys,
      ]);
      assert.equal(badKeysCli.status, 1);
      assert.match(badKeysCli.stderr, /UNTRUSTED_KEYS_DIR/u);
      const badKeysEnv = runCli(
        ["accept", "verify", "--repo", repo, "--scenario", "scn-a", "--receipt", wrongPath],
        repo,
        { BELAY_KEYS_DIR: inRepoKeys },
      );
      assert.equal(badKeysEnv.status, 1);
      assert.match(badKeysEnv.stderr, /UNTRUSTED_KEYS_DIR/u);

      // P0-1 & P1-3: artifact override, symlink artifact, missing artifact, case-insensitive tracked collision
      const overrideRes = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-a",
        "--producer",
        "with_artifact",
        "--artifact",
        ".belay/artifacts/other.bin",
      ]);
      assert.equal(overrideRes.status, 1);
      assert.match(overrideRes.stderr, /ARTIFACT_OVERRIDE_FORBIDDEN/u);

      const symArtifact = path.join(repo, ".belay/artifacts/sym.bin");
      mkdirSync(path.dirname(symArtifact), { recursive: true });
      symlinkSync(path.join(repo, "app.ts"), symArtifact);
      const symRes = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-a",
        "--producer",
        "ok_runner",
        "--artifact",
        ".belay/artifacts/sym.bin",
      ]);
      assert.equal(symRes.status, 1);
      assert.match(symRes.stderr, /INVALID_ARTIFACT_PATH/u);
      rmSync(symArtifact, { force: true });

      const prevIgnoreCase = execFileSync("git", ["config", "--get", "core.ignorecase"], {
        cwd: repo,
        encoding: "utf8",
      }).trim();
      if (prevIgnoreCase.toLowerCase() === "true") {
        const caseRes = runCli([
          "accept",
          "run",
          "--repo",
          repo,
          "--scenario",
          "scn-a",
          "--producer",
          "ok_runner",
          "--artifact",
          "APP.TS",
        ]);
        assert.equal(caseRes.status, 1);
        assert.match(caseRes.stderr, /INVALID_ARTIFACT_PATH/u);
      }

      // P1-3: missing declared artifact -> ARTIFACT_MISSING + BLOCKED
      const missingRes = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-a",
        "--producer",
        "with_artifact",
      ]);
      assert.equal(missingRes.status, 1);
      assert.match(missingRes.stderr, /ARTIFACT_MISSING/u);
      assert.equal(getVerdict("scn-a"), "BLOCKED");

      // P1-2: non-zero exit without JSON overwrites stale PASS -> FAIL; timeout/bad_output -> BLOCKED
      assert.equal(
        runCli(["accept", "run", "--repo", repo, "--scenario", "scn-a", "--producer", "ok_runner"])
          .status,
        0,
      );
      const failRes = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-a",
        "--producer",
        "fail_no_json",
      ]);
      assert.equal(failRes.status, 1);
      assert.equal(getVerdict("scn-a"), "FAIL");

      assert.equal(
        runCli(["accept", "run", "--repo", repo, "--scenario", "scn-a", "--producer", "ok_runner"])
          .status,
        0,
      );
      const badJsonRes = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-a",
        "--producer",
        "bad_output",
      ]);
      assert.equal(badJsonRes.status, 1);
      assert.equal(getVerdict("scn-a"), "BLOCKED");

      assert.equal(
        runCli(["accept", "run", "--repo", repo, "--scenario", "scn-a", "--producer", "ok_runner"])
          .status,
        0,
      );
      const timeoutRes = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-a",
        "--producer",
        "timeout_runner",
      ]);
      assert.equal(timeoutRes.status, 1);
      assert.match(timeoutRes.stderr, /PRODUCER_TIMEOUT/u);
      assert.equal(getVerdict("scn-a"), "BLOCKED");

      // P0-2: dirty .belay/config.json fails accept run with PROTECTED_CONFIG_DIRTY & keeps trusted cap in debt add
      const dirtyCfg = { ...config, maxDeferredDebtPerBranch: 100 };
      writeFileSync(
        path.join(repo, ".belay/config.json"),
        `${JSON.stringify(dirtyCfg, null, 2)}\n`,
        "utf8",
      );
      const dirtyAccept = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-b",
        "--producer",
        "ok_runner",
      ]);
      assert.equal(dirtyAccept.status, 1);
      assert.match(dirtyAccept.stderr, /PROTECTED_CONFIG_DIRTY/u);
      assert.equal(getVerdict("scn-b"), "BLOCKED");

      assert.equal(
        runCli([
          "debt",
          "add",
          "--repo",
          repo,
          "--kind",
          "deferred_review",
          "--scope",
          "rev-1",
          "--reason",
          "Valid first deferral under baseSha cap=1",
        ]).status,
        0,
      );
      const secondDebt = runCli([
        "debt",
        "add",
        "--repo",
        repo,
        "--kind",
        "deferred_gate",
        "--scope",
        "gate-1",
        "--reason",
        "Must fail because dirty cap=100 is ignored",
      ]);
      assert.equal(secondDebt.status, 1);
      assert.match(secondDebt.stderr, /DEBT_CAP_REACHED/u);

      // Restore config.json cleanly
      execFileSync("git", ["checkout", "--", ".belay/config.json"], { cwd: repo, stdio: "ignore" });

      // P0-4: non-canonical debt --scope bypasses blocked
      writeFileSync(path.join(repo, "a.test.ts"), "it.skip('x', () => {});\n", "utf8");
      for (const scope of ["./a.test.ts", "a.test.ts:1:1"]) {
        const res = runCli([
          "debt",
          "add",
          "--repo",
          repo,
          "--kind",
          "deferred_scenario",
          "--scope",
          scope,
          "--severity",
          "P3",
          "--rule",
          "style",
          "--reason",
          "Attempt P0 bypass via non-canonical scope",
        ]);
        assert.equal(res.status, 1, `scope ${scope} must be rejected`);
        assert.match(res.stderr, /P0_NOT_DEFERRABLE/u);
      }
      const spaceRule = runCli([
        "debt",
        "add",
        "--repo",
        repo,
        "--kind",
        "deferred_scenario",
        "--scope",
        "protected_path ",
        "--severity",
        "P3",
        "--rule",
        "style",
        "--reason",
        "Attempt rule bypass with trailing space",
      ]);
      assert.equal(spaceRule.status, 1);
      assert.match(spaceRule.stderr, /RULE_NOT_DEFERRABLE/u);
      rmSync(path.join(repo, "a.test.ts"), { force: true });

      // P1-5: debt resolve rejects closing deferred_review with scenario PASS receipt
      const passRes = runCli([
        "accept",
        "run",
        "--repo",
        repo,
        "--scenario",
        "scn-a",
        "--producer",
        "ok_runner",
        "--json",
      ]);
      assert.equal(passRes.status, 0, passRes.stderr);
      const passDigest = (JSON.parse(passRes.stdout) as { receiptDigest: string }).receiptDigest;
      const listRes = runCli(["debt", "list", "--repo", repo, "--json"]);
      const debts = JSON.parse(listRes.stdout) as { debtId: string; kind: string }[];
      const reviewDebtId = debts.find((d) => d.kind === "deferred_review")?.debtId;
      assert.ok(reviewDebtId);
      const badReviewResolve = runCli([
        "debt",
        "resolve",
        "--repo",
        repo,
        "--id",
        reviewDebtId,
        "--evidence",
        passDigest,
      ]);
      assert.equal(badReviewResolve.status, 1);
      assert.match(badReviewResolve.stderr, /AUTHORITY_REQUIRED/u);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(keysDir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("shares canonicalRepoRoot debt across --separate-git-dir worktrees and rejects branch mismatch on resolve", () => {
    const work = makeTempDir("belay-sep-work-");
    const sepGit = path.join(makeTempDir("belay-sep-git-"), "repo.git");
    const wt = path.join(makeTempDir("belay-sep-wt-"), "linked");
    try {
      execFileSync("git", ["init", "-b", "main", `--separate-git-dir=${sepGit}`], {
        cwd: work,
        stdio: "ignore",
      });
      execFileSync("git", ["config", "user.name", "Test User"], { cwd: work, stdio: "ignore" });
      execFileSync("git", ["config", "user.email", "test@example.invalid"], {
        cwd: work,
        stdio: "ignore",
      });
      const cfg = {
        protectedGlobs: [],
        protectedBranches: ["main"],
        maxDeferredDebtPerBranch: 3,
        gates: {},
        producers: {
          ok: {
            command: [
              process.execPath,
              "-e",
              "console.log(JSON.stringify({controlPassed:true,checks:{ok:true}}))",
            ],
          },
        },
      };
      commitFile(work, ".belay/config.json", `${JSON.stringify(cfg, null, 2)}\n`, "cfg");
      execFileSync("git", ["worktree", "add", "-b", "feat/other", wt], {
        cwd: work,
        stdio: "ignore",
      });

      assert.equal(runCli(["init", "--repo", work, "--branch", "main"]).status, 0);
      assert.equal(
        runCli([
          "scenario",
          "add",
          "--repo",
          work,
          "--id",
          "scn-x",
          "--title",
          "X",
          "--producer",
          "ok",
          "--checks",
          "ok",
        ]).status,
        0,
      );
      const added = runCli([
        "debt",
        "add",
        "--repo",
        wt,
        "--kind",
        "deferred_scenario",
        "--scope",
        "scn-x",
        "--reason",
        "Shared across separate git dir worktrees",
      ]);
      assert.equal(added.status, 0, added.stderr);
      const debtId = /debt: (dbt_[0-9a-f]+)/u.exec(added.stdout)?.[1];
      assert.ok(debtId);

      // Visible on main worktree
      const listed = runCli(["debt", "list", "--repo", work, "--json"]);
      assert.equal(listed.status, 0, listed.stderr);
      assert.equal((JSON.parse(listed.stdout) as unknown[]).length, 1);

      // P1-5: resolving from linked worktree on feat/other MUST fail branch check
      const passOnMain = runCli([
        "accept",
        "run",
        "--repo",
        work,
        "--scenario",
        "scn-x",
        "--producer",
        "ok",
        "--json",
      ]);
      assert.equal(passOnMain.status, 0, passOnMain.stderr);
      const digest = (JSON.parse(passOnMain.stdout) as { receiptDigest: string }).receiptDigest;
      const crossBranch = runCli([
        "debt",
        "resolve",
        "--repo",
        wt,
        "--id",
        debtId,
        "--evidence",
        digest,
      ]);
      assert.equal(crossBranch.status, 1);
      assert.match(crossBranch.stderr, /does not match debt branch/u);
    } finally {
      rmSync(wt, { recursive: true, force: true });
      rmSync(path.dirname(wt), { recursive: true, force: true });
      rmSync(work, { recursive: true, force: true });
      rmSync(path.dirname(sepGit), { recursive: true, force: true });
    }
  });
});
