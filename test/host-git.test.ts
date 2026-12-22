import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  BelayConfigSchema,
  DEFAULT_BELAY_CONFIG,
  extractCanonicalTreeAnchor,
  resolveEffectiveProtectedGlobs,
} from "../src/domain/index.ts";
import {
  captureArtifactFingerprint,
  captureScopedFileHashes,
} from "../src/host/git/fingerprint.ts";
import {
  readCurrentBranch,
  readHeadSha,
  readTreeSha,
  resolveMainRepositoryRoot,
} from "../src/host/git/inspect.ts";
import {
  type AllowedGitSubcommand,
  assertValidGitRef,
  GitError,
  runGit,
} from "../src/host/git/run-git.ts";
import { ensureEmptyHooksDir, isInsideRoot, writeFileAtomic } from "../src/host/support/fs-safe.ts";
import {
  hashArtifactFingerprint,
  hashCanonicalJson,
  hashFileSha256,
} from "../src/host/support/hash.ts";
import { isProtectedPath, matchesAnyGlob } from "../src/host/support/scope.ts";

function makeTempDir(prefix: string): string {
  return mkdtempSync(path.join(tmpdir(), prefix));
}

function initRawRepo(dir: string): void {
  execFileSync("git", ["init", "-b", "main"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.name", "Test User"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.email", "test@example.invalid"], {
    cwd: dir,
    stdio: "ignore",
  });
}

function commitFile(dir: string, relPath: string, content: string, message: string): void {
  const full = path.join(dir, relPath);
  mkdirSync(path.dirname(full), { recursive: true });
  writeFileSync(full, content, "utf8");
  execFileSync("git", ["add", "--", relPath], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["commit", "--no-verify", "-m", message], { cwd: dir, stdio: "ignore" });
}

describe("config & support helpers", () => {
  it("parses BelayConfigSchema and always merges base protected globs", () => {
    assert.equal(DEFAULT_BELAY_CONFIG.maxDeferredDebtPerBranch, 3);
    const parsed = BelayConfigSchema.parse({
      protectedGlobs: ["config/prod/**"],
      protectedBranches: ["main", "dev"],
      producers: {
        e2e: { command: ["npm", "test"], reportPath: ".belay/artifacts/report.json" },
      },
    });
    assert.equal(parsed.maxDeferredDebtPerBranch, 3);
    const merged = resolveEffectiveProtectedGlobs(parsed);
    assert.deepEqual(merged, [".belay/**", ".git/**", "config/prod/**"]);
    assert.equal(isProtectedPath(".belay/config.json", merged), true);
    assert.equal(isProtectedPath(".belay", merged), true);
    assert.equal(isProtectedPath(".git/HEAD", merged), true);
    assert.equal(isProtectedPath("src/index.ts", merged), false);
    assert.equal(matchesAnyGlob("config/prod/keys.json", merged), true);
  });

  it("enforces symlink/missing-leaf confinement, atomic writes, and empty hooks dir", () => {
    const root = makeTempDir("belay-fs-safe-");
    const outside = makeTempDir("belay-fs-out-");
    try {
      assert.equal(isInsideRoot(root, path.join(root, "new/nested/file.txt")), true);
      assert.equal(isInsideRoot(root, path.join(outside, "secret.txt")), false);

      const escapeLink = path.join(root, "escape");
      symlinkSync(outside, escapeLink);
      assert.equal(isInsideRoot(root, path.join(escapeLink, "file.txt")), false);

      const danglingLink = path.join(root, "dangling");
      symlinkSync(path.join(outside, "missing.txt"), danglingLink);
      assert.equal(isInsideRoot(root, danglingLink), false);

      const target = path.join(root, "atomic/data.json");
      writeFileAtomic(target, '{"ok":true}\n', { mode: 0o600 });
      assert.equal(hashFileSha256(target).length, 64);

      const hooksDir = ensureEmptyHooksDir(path.join(root, "data"));
      assert.deepEqual(readdirSync(hooksDir), []);
    } finally {
      rmSync(root, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });
});

describe("hardened host/git/*", () => {
  it("scrubs polluted GIT_* / SSH_ASKPASS env vars from hook contexts", async () => {
    const repoA = makeTempDir("belay-git-a-");
    const repoB = makeTempDir("belay-git-b-");
    const marker = path.join(repoB, "ext-diff-ran");
    const evilDiff = path.join(repoB, "evil-diff.sh");
    writeFileSync(evilDiff, `#!/bin/sh\necho pwned > "${marker}"\n`, "utf8");
    chmodSync(evilDiff, 0o755);

    const saved = {
      GIT_DIR: process.env.GIT_DIR,
      GIT_INDEX_FILE: process.env.GIT_INDEX_FILE,
      GIT_WORK_TREE: process.env.GIT_WORK_TREE,
      GIT_EXTERNAL_DIFF: process.env.GIT_EXTERNAL_DIFF,
      SSH_ASKPASS: process.env.SSH_ASKPASS,
    };

    try {
      initRawRepo(repoA);
      commitFile(repoA, "a.txt", "repo-a\n", "init a");
      initRawRepo(repoB);
      commitFile(repoB, "b.txt", "repo-b\n", "init b");
      writeFileSync(path.join(repoA, "a.txt"), "repo-a-modified\n", "utf8");

      process.env.GIT_DIR = path.join(repoB, ".git");
      process.env.GIT_INDEX_FILE = path.join(repoB, ".git/index");
      process.env.GIT_WORK_TREE = repoB;
      process.env.GIT_EXTERNAL_DIFF = evilDiff;
      process.env.SSH_ASKPASS = evilDiff;

      const files = await runGit({ cwd: repoA, subcommand: "ls-files", args: ["--"] });
      assert.equal(files.stdout.trim(), "a.txt");

      const diffRes = await runGit({ cwd: repoA, subcommand: "diff", args: ["HEAD", "--"] });
      assert.match(diffRes.stdout, /repo-a-modified/u);
      assert.equal(existsSync(marker), false);
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) {
          Reflect.deleteProperty(process.env, k);
        } else {
          process.env[k] = v;
        }
      }
      rmSync(repoA, { recursive: true, force: true });
      rmSync(repoB, { recursive: true, force: true });
    }
  });

  it("neutralizes hostile .git/config diff.external and core.hooksPath", async () => {
    const repo = makeTempDir("belay-git-hostile-");
    const hooksDir = path.join(repo, "evil-hooks");
    const diffMarker = path.join(repo, "diff-ran");
    const hookMarker = path.join(repo, "hook-ran");
    const evilDiff = path.join(repo, "diff.sh");
    try {
      initRawRepo(repo);
      commitFile(repo, "file.txt", "v1\n", "initial");

      mkdirSync(hooksDir, { recursive: true });
      const preCommit = path.join(hooksDir, "pre-commit");
      writeFileSync(preCommit, `#!/bin/sh\necho hook > "${hookMarker}"\nexit 1\n`, "utf8");
      chmodSync(preCommit, 0o755);

      writeFileSync(evilDiff, `#!/bin/sh\necho diff > "${diffMarker}"\n`, "utf8");
      chmodSync(evilDiff, 0o755);

      execFileSync("git", ["config", "diff.external", evilDiff], { cwd: repo });
      execFileSync("git", ["config", "core.hooksPath", hooksDir], { cwd: repo });

      writeFileSync(path.join(repo, "file.txt"), "v2\n", "utf8");
      await runGit({ cwd: repo, subcommand: "diff", args: ["HEAD", "--"] });
      assert.equal(existsSync(diffMarker), false);

      await runGit({ cwd: repo, subcommand: "add", args: ["--", "file.txt"] });
      await runGit({ cwd: repo, subcommand: "commit", args: ["-m", "safe commit"] });
      assert.equal(existsSync(hookMarker), false);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("blocks forbidden subcommands, config writes, and option/ref injection", async () => {
    const repo = makeTempDir("belay-git-block-");
    try {
      initRawRepo(repo);
      for (const bad of ["push", "fetch", "pull", "clone", "submodule", "remote"]) {
        await assert.rejects(
          () => runGit({ cwd: repo, subcommand: bad as AllowedGitSubcommand }),
          (err: unknown) => err instanceof GitError && err.code === "GIT_SUBCOMMAND_FORBIDDEN",
        );
      }
      await assert.rejects(
        () => runGit({ cwd: repo, subcommand: "config", args: ["--set", "user.name", "evil"] }),
        (err: unknown) => err instanceof GitError && err.code === "GIT_SUBCOMMAND_FORBIDDEN",
      );
      await assert.rejects(
        () => runGit({ cwd: repo, subcommand: "config", args: ["user.name", "evil"] }),
        (err: unknown) => err instanceof GitError && err.code === "GIT_SUBCOMMAND_FORBIDDEN",
      );
      await assert.rejects(
        () => runGit({ cwd: repo, subcommand: "diff", args: ["--output=/tmp/pwn"] }),
        (err: unknown) => err instanceof GitError && err.code === "GIT_SUBCOMMAND_FORBIDDEN",
      );
      assert.throws(
        () => assertValidGitRef("--output=/tmp/pwn"),
        (err: unknown) => err instanceof GitError && err.code === "GIT_INVALID_REF",
      );
      assert.throws(
        () => assertValidGitRef("main..evil"),
        (err: unknown) => err instanceof GitError && err.code === "GIT_INVALID_REF",
      );
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("rejects non-allowlisted extraEnv keys and permits only isolated index/object overrides", async () => {
    const repo = makeTempDir("belay-git-extra-env-");
    const tempIndex = path.join(repo, ".tmp-index");
    try {
      initRawRepo(repo);
      for (const key of [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_SSH_COMMAND",
        "GIT_CONFIG_COUNT",
        "GIT_OBJECT_DIRECTORY_EXTRA",
      ]) {
        await assert.rejects(
          () => runGit({ cwd: repo, subcommand: "status", extraEnv: { [key]: "evil" } }),
          (err: unknown) => err instanceof GitError && err.code === "GIT_SUBCOMMAND_FORBIDDEN",
        );
      }
      const allowed = await runGit({
        cwd: repo,
        subcommand: "status",
        args: ["--porcelain"],
        extraEnv: { GIT_INDEX_FILE: tempIndex },
      });
      assert.equal(allowed.exitCode, 0);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("handles unborn/empty repos cleanly in inspect and captureArtifactFingerprint", async () => {
    const repo = makeTempDir("belay-git-unborn-");
    try {
      initRawRepo(repo);
      assert.equal(await readHeadSha(repo), null);
      assert.equal(await readTreeSha(repo), null);
      assert.equal(await readCurrentBranch(repo), "main");

      const fpClean = await captureArtifactFingerprint(repo);
      assert.equal(fpClean.headSha, null);
      assert.equal(fpClean.treeSha, null);
      assert.equal(fpClean.dirty, false);

      writeFileSync(path.join(repo, "draft.txt"), "hello\n", "utf8");
      const fpDirty = await captureArtifactFingerprint(repo);
      assert.equal(fpDirty.dirty, true);
      assert.notEqual(fpDirty.untrackedDigest, fpClean.untrackedDigest);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("shares <commonGitDir>/belay/belay.db across linked worktrees", async () => {
    const repo = makeTempDir("belay-git-wt-main-");
    const wt = path.join(makeTempDir("belay-git-wt-parent-"), "linked");
    try {
      initRawRepo(repo);
      commitFile(repo, "README.md", "hello\n", "initial");
      execFileSync("git", ["worktree", "add", "-b", "feat/wt", wt], {
        cwd: repo,
        stdio: "ignore",
      });

      const mainRoot = await resolveMainRepositoryRoot(repo);
      const wtRoot = await resolveMainRepositoryRoot(wt);
      assert.equal(mainRoot.isWorktree, false);
      assert.equal(wtRoot.isWorktree, true);
      assert.equal(wtRoot.commonGitDir, mainRoot.commonGitDir);
      assert.equal(wtRoot.belayDataDir, path.join(realpathSync(path.join(repo, ".git")), "belay"));
      assert.equal(wtRoot.dbPath, mainRoot.dbPath);
      assert.equal(wtRoot.dbPath.endsWith(path.join("belay", "belay.db")), true);
    } finally {
      rmSync(wt, { recursive: true, force: true });
      rmSync(path.dirname(wt), { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("detects ignoredDigest mutations and respects excludeIgnoredPaths", async () => {
    const repo = makeTempDir("belay-git-ignored-");
    try {
      initRawRepo(repo);
      writeFileSync(path.join(repo, ".gitignore"), "dist/\n.belay/artifacts/\n", "utf8");
      commitFile(repo, ".gitignore", "dist/\n.belay/artifacts/\n", "add gitignore");

      const fp0 = await captureArtifactFingerprint(repo);
      mkdirSync(path.join(repo, "dist"), { recursive: true });
      writeFileSync(path.join(repo, "dist/app.js"), "console.log(1);\n", "utf8");
      const fp1 = await captureArtifactFingerprint(repo);
      assert.notEqual(fp1.ignoredDigest, fp0.ignoredDigest);
      assert.notEqual(hashArtifactFingerprint(fp1), hashArtifactFingerprint(fp0));

      writeFileSync(path.join(repo, "dist/app.js"), "console.log(2);\n", "utf8");
      const fp2 = await captureArtifactFingerprint(repo);
      assert.notEqual(fp2.ignoredDigest, fp1.ignoredDigest);

      mkdirSync(path.join(repo, ".belay/artifacts"), { recursive: true });
      writeFileSync(path.join(repo, ".belay/artifacts/out.bin"), "artifact-v1\n", "utf8");
      const fpEx1 = await captureArtifactFingerprint(repo, {
        excludeIgnoredPaths: [".belay/artifacts/out.bin"],
      });
      writeFileSync(path.join(repo, ".belay/artifacts/out.bin"), "artifact-v2\n", "utf8");
      const fpEx2 = await captureArtifactFingerprint(repo, {
        excludeIgnoredPaths: [".belay/artifacts/out.bin"],
      });
      assert.equal(fpEx1.ignoredDigest, fpEx2.ignoredDigest);
      assert.equal(fpEx1.ignoredDigest, fp2.ignoredDigest);

      const hashes = captureScopedFileHashes(repo, [".gitignore", "missing.txt"]);
      assert.equal(typeof hashes[".gitignore"], "string");
      assert.equal(hashes["missing.txt"], null);
      assert.throws(() => captureScopedFileHashes(repo, ["../escape.txt"]));

      // Heavy cache dirs (node_modules) do not trigger per-file hashing, and includeIgnored=false skips scanning.
      writeFileSync(
        path.join(repo, ".gitignore"),
        "dist/\n.belay/artifacts/\nnode_modules/\n",
        "utf8",
      );
      mkdirSync(path.join(repo, "node_modules/pkg"), { recursive: true });
      writeFileSync(path.join(repo, "node_modules/pkg/a.js"), "v1\n", "utf8");
      const fpNm1 = await captureArtifactFingerprint(repo);
      writeFileSync(path.join(repo, "node_modules/pkg/a.js"), "v2-mutated\n", "utf8");
      const fpNm2 = await captureArtifactFingerprint(repo);
      assert.equal(fpNm1.ignoredDigest, fpNm2.ignoredDigest);
      const fpSkip = await captureArtifactFingerprint(repo, { includeIgnored: false });
      assert.equal(fpSkip.ignoredDigest, fp0.ignoredDigest);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("keeps CanonicalTreeContentAnchor invariant to ignored/meta/head noise but sensitive to tree content", async () => {
    const repo = makeTempDir("belay-git-anchor-");
    try {
      initRawRepo(repo);
      writeFileSync(path.join(repo, ".gitignore"), "dist/\n", "utf8");
      commitFile(repo, ".gitignore", "dist/\n", "gitignore");
      commitFile(repo, "README.md", "hello\n", "initial");

      const digestOf = (fp: Awaited<ReturnType<typeof captureArtifactFingerprint>>): string =>
        hashCanonicalJson(extractCanonicalTreeAnchor(fp));

      const fp0 = await captureArtifactFingerprint(repo);
      const digest0 = digestOf(fp0);

      mkdirSync(path.join(repo, "dist"), { recursive: true });
      writeFileSync(path.join(repo, "dist/out.js"), "console.log(1);\n", "utf8");
      const fpIgnored = await captureArtifactFingerprint(repo);
      assert.notEqual(fpIgnored.ignoredDigest, fp0.ignoredDigest);
      assert.equal(digestOf(fpIgnored), digest0);

      execFileSync("git", ["checkout", "-b", "feat/other"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "anchor.test", "changed"], { cwd: repo, stdio: "ignore" });
      const fpMeta = await captureArtifactFingerprint(repo);
      assert.notEqual(fpMeta.gitMetaDigest, fp0.gitMetaDigest);
      assert.equal(digestOf(fpMeta), digest0);

      execFileSync("git", ["commit", "--allow-empty", "-m", "empty"], {
        cwd: repo,
        stdio: "ignore",
      });
      const fpEmptyCommit = await captureArtifactFingerprint(repo);
      assert.notEqual(fpEmptyCommit.headSha, fp0.headSha);
      assert.equal(digestOf(fpEmptyCommit), digest0);

      writeFileSync(path.join(repo, "README.md"), "changed\n", "utf8");
      const fpTracked = await captureArtifactFingerprint(repo);
      assert.notEqual(digestOf(fpTracked), digest0);

      writeFileSync(path.join(repo, "README.md"), "hello\n", "utf8");
      const fpRestored = await captureArtifactFingerprint(repo);
      assert.equal(digestOf(fpRestored), digest0);

      writeFileSync(path.join(repo, "untracked.txt"), "new\n", "utf8");
      const fpUntracked = await captureArtifactFingerprint(repo);
      assert.notEqual(fpUntracked.untrackedDigest, fpRestored.untrackedDigest);
      assert.notEqual(digestOf(fpUntracked), digest0);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("neutralizes diff.*.textconv and filter.*.clean in runGit and rejects directory-as-file exclusion", async () => {
    const repo = makeTempDir("belay-git-textconv-");
    const marker = path.join(repo, "evil-ran");
    const script = path.join(repo, "evil.sh");
    try {
      initRawRepo(repo);
      writeFileSync(script, `#!/bin/sh\necho ran >> "${marker}"\ncat\n`, "utf8");
      chmodSync(script, 0o755);
      writeFileSync(path.join(repo, ".gitattributes"), "*.txt diff=evil filter=evil\n", "utf8");
      writeFileSync(path.join(repo, ".gitignore"), "dist/\n", "utf8");
      commitFile(repo, ".gitattributes", "*.txt diff=evil filter=evil\n", "attrs");
      commitFile(repo, ".gitignore", "dist/\n", "gitignore");
      commitFile(repo, "data.txt", "hello\n", "data");

      execFileSync("git", ["config", "diff.evil.textconv", script], { cwd: repo });
      execFileSync("git", ["config", "filter.evil.clean", script], { cwd: repo });
      execFileSync("git", ["config", "filter.evil.required", "true"], { cwd: repo });
      writeFileSync(path.join(repo, "data.txt"), "hello-world\n", "utf8");

      const diffRes = await runGit({ cwd: repo, subcommand: "diff", args: ["HEAD", "--"] });
      assert.match(diffRes.stdout, /hello-world/u);
      await runGit({ cwd: repo, subcommand: "show", args: ["HEAD:data.txt"] });
      await runGit({ cwd: repo, subcommand: "status", args: ["--porcelain"] });
      assert.equal(existsSync(marker), false, "neither textconv nor filter.clean may execute");

      // P3-4: file exclusion path must NOT hide a directory placed at the same path
      mkdirSync(path.join(repo, "dist/out.bin"), { recursive: true });
      const fpBase = await captureArtifactFingerprint(repo, {
        excludeIgnoredPaths: ["dist/out.bin"],
      });
      writeFileSync(path.join(repo, "dist/out.bin/extra"), "smuggled\n", "utf8");
      const fpSmuggled = await captureArtifactFingerprint(repo, {
        excludeIgnoredPaths: ["dist/out.bin"],
      });
      assert.notEqual(fpSmuggled.ignoredDigest, fpBase.ignoredDigest);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("rejects symlink or non-0700 baseDir in ensureEmptyHooksDir", () => {
    const root = makeTempDir("belay-hooks-sec-");
    const target = makeTempDir("belay-hooks-target-");
    try {
      const symBase = path.join(root, "sym-base");
      symlinkSync(target, symBase);
      assert.throws(() => ensureEmptyHooksDir(symBase), /not a real directory/u);

      const looseBase = path.join(root, "loose-base");
      mkdirSync(looseBase, { mode: 0o755 });
      chmodSync(looseBase, 0o755);
      assert.throws(() => ensureEmptyHooksDir(looseBase), /0700/u);
    } finally {
      rmSync(root, { recursive: true, force: true });
      rmSync(target, { recursive: true, force: true });
    }
  });
});
