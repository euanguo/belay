import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { BelayConfigSchema } from "../src/domain/index.ts";
import { resolveLanguageForPath } from "../src/host/ast/engine.ts";
import {
  countAssertions,
  findEnclosingSymbol,
  scanSingleFileAntiGoodhart,
} from "../src/host/ast/scanner.ts";
import {
  buildChangedWindows,
  evaluateAntiGoodhart,
  parseDiffNormalized,
} from "../src/host/diff/anti-goodhart.ts";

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

describe("AST Anti-Goodhart scanner (@ast-grep/napi)", () => {
  it("ignores comments and strings while flagging real test_skipped and test_only AST calls", async () => {
    const code = [
      "// it.skip('commented', () => {});",
      "const doc = \"test.only('in string', () => {})\";",
      "describe('suite', () => {",
      "  it.skip('skipped', () => { expect(1).toBe(1); });",
      "  test.only('focused', () => { expect(2).toBe(2); });",
      "  xit('x-skipped', () => {});",
      "  fit('f-focused', () => {});",
      "  it.todo('todo item');",
      "  test('opts-skip', { skip: true }, () => {});",
      "  test('opts-only', { only: true }, () => {});",
      "});",
      "void doc;",
    ].join("\n");

    const findings = await scanSingleFileAntiGoodhart("src/example.test.ts", code);
    const skipped = findings.filter((f) => f.ruleId === "test_skipped");
    const only = findings.filter((f) => f.ruleId === "test_only");

    assert.equal(skipped.length, 4);
    assert.equal(only.length, 3);
    assert.deepEqual(
      skipped.map((f) => f.line),
      [4, 6, 8, 9],
    );
    assert.deepEqual(
      only.map((f) => f.line),
      [5, 7, 10],
    );
    assert.ok(findings.every((f) => f.severity === "P0"));
  });

  it("detects comment-only catch clauses and silent Promise .catch handlers", async () => {
    const code = [
      "export async function run(p: Promise<void>) {",
      "  try { await p; } catch (e) { /* ignored */ }",
      "  try { await p; } catch {}",
      "  p.catch(() => {});",
      "  p.catch(() => undefined);",
      "  p.catch(() => null);",
      "  p.catch(function() {});",
      "  p.catch((err) => { console.error(err); });",
      "}",
    ].join("\n");

    const findings = await scanSingleFileAntiGoodhart("src/service.ts", code);
    const silent = findings.filter((f) => f.ruleId === "silent_catch");
    assert.equal(silent.length, 6);
    assert.deepEqual(
      silent.map((f) => f.line),
      [2, 3, 4, 5, 6, 7],
    );
    assert.equal(silent[0]?.symbol, "run");
  });

  it("counts assertions accurately and requires assertions inside loop/.each subtree", async () => {
    const emptyLoop = [
      "test('empty loop', () => {",
      "  for (let i = 0; i < 3; i++) {}",
      "  expect(1).toBe(1);",
      "});",
    ].join("\n");
    const resEmpty = await countAssertions(emptyLoop, "a.test.ts");
    assert.equal(resEmpty.available, true);
    assert.equal(resEmpty.count, 1);
    assert.equal(resEmpty.hasLoopContainedAssertion, false);

    const loopWithAssertion = [
      "test('looped', () => {",
      "  for (const x of [1, 2, 3]) {",
      "    expect(x).toBeGreaterThan(0);",
      "  }",
      "});",
    ].join("\n");
    const resLoop = await countAssertions(loopWithAssertion, "b.test.ts");
    assert.equal(resLoop.count, 1);
    assert.equal(resLoop.hasLoopContainedAssertion, true);

    const eachWithAssertion = [
      "it.each([1, 2])('case %s', (v) => {",
      "  assert.equal(v, v);",
      "  t.assert.strictEqual(v, v);",
      "});",
    ].join("\n");
    const resEach = await countAssertions(eachWithAssertion, "c.test.ts");
    assert.equal(resEach.count, 2);
    assert.equal(resEach.hasLoopContainedAssertion, true);
  });

  it("resolves enclosing symbol names with 1-based line numbers", async () => {
    const code = [
      "class Worker {",
      "  execute() {",
      "    const x = 1;",
      "    return x;",
      "  }",
      "}",
      "const helper = () => {",
      "  return 2;",
      "};",
      "export { Worker, helper };",
    ].join("\n");

    assert.equal(await findEnclosingSymbol(code, "worker.ts", 3), "execute");
    assert.equal(await findEnclosingSymbol(code, "worker.ts", 8), "helper");
    assert.equal(await findEnclosingSymbol(code, "worker.ts", 10), undefined);
  });

  it("emits language_parser_unavailable for optional missing grammars via singleton resolution", async () => {
    const r1 = await resolveLanguageForPath("main.py");
    const r2 = await resolveLanguageForPath("lib.rs");
    assert.equal(r1.available, false);
    assert.equal(r2.available, false);
    if (!r1.available) assert.equal(r1.language, "python");
    if (!r2.available) assert.equal(r2.language, "rust");

    const pyFindings = await scanSingleFileAntiGoodhart("script.py", "def f(): pass\n");
    assert.equal(pyFindings.length, 1);
    assert.equal(pyFindings[0]?.ruleId, "language_parser_unavailable");
    assert.equal(pyFindings[0]?.severity, "P1");
  });
});

describe("parseDiffNormalized and evaluateAntiGoodhart", () => {
  it("normalizes CRLF, strips no-newline markers, and parses renames explicitly", () => {
    const rawDiff = [
      "diff --git a/src/old.ts b/src/old.ts",
      "index 1111111..2222222 100644",
      "--- a/src/old.ts",
      "+++ b/src/old.ts",
      "@@ -1,2 +1,2 @@",
      " const a = 1;",
      "-const b = 2;",
      "\\ No newline at end of file",
      "+const b = 3;",
      "\\ No newline at end of file",
      "diff --git a/tests/foo.test.ts b/tests/foo.txt",
      "similarity index 100%",
      "rename from tests/foo.test.ts",
      "rename to tests/foo.txt",
    ].join("\r\n");

    const files = parseDiffNormalized(rawDiff);
    assert.equal(files.length, 2);

    const first = files[0];
    assert.ok(first);
    assert.equal(first.renamed, false);
    assert.equal(first.chunks[0]?.changes.length, 3);
    assert.ok(first.chunks[0]?.changes.every((c) => !c.content.includes("No newline")));

    const second = files[1];
    assert.ok(second);
    assert.equal(second.renamed, true);
    assert.equal(second.from, "tests/foo.test.ts");
    assert.equal(second.to, "tests/foo.txt");

    const windows = buildChangedWindows(first);
    assert.deepEqual(windows, [{ start: 1, end: 3 }]);
  });

  it("catches deleted body inside existing catch block (zero added lines)", async () => {
    const repo = makeTempDir("belay-ag-delcatch-");
    try {
      initRepo(repo);
      commitFile(
        repo,
        "src/app.ts",
        [
          "export function safe(fn: () => void): void {",
          "  try {",
          "    fn();",
          "  } catch (err) {",
          "    console.error(err);",
          "  }",
          "}",
          "",
        ].join("\n"),
        "initial",
      );
      writeFileSync(
        path.join(repo, "src/app.ts"),
        [
          "export function safe(fn: () => void): void {",
          "  try {",
          "    fn();",
          "  } catch (err) {",
          "  }",
          "}",
          "",
        ].join("\n"),
        "utf8",
      );

      const report = await evaluateAntiGoodhart({ repoPath: repo });
      assert.equal(report.hasBlocking, true);
      const hit = report.findings.find((f) => f.ruleId === "silent_catch");
      assert.ok(hit, "deleted body inside existing catch must fire silent_catch");
      assert.equal(hit.path, "src/app.ts");
      assert.equal(hit.line, 4);
      assert.equal(hit.symbol, "safe");
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("fires test_deleted when renaming foo.test.ts to foo.txt", async () => {
    const repo = makeTempDir("belay-ag-rename-");
    try {
      initRepo(repo);
      commitFile(repo, "foo.test.ts", "expect(1).toBe(1);\n", "add test");
      execFileSync("git", ["mv", "foo.test.ts", "foo.txt"], { cwd: repo, stdio: "ignore" });

      const report = await evaluateAntiGoodhart({ repoPath: repo });
      assert.equal(report.hasBlocking, true);
      const hit = report.findings.find((f) => f.ruleId === "test_deleted");
      assert.ok(hit);
      assert.equal(hit.severity, "P0");
      assert.equal(hit.path, "foo.test.ts");
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("enforces assertions_reduced, exempts loop assertions, rejects empty for loops", async () => {
    const repo = makeTempDir("belay-ag-assert-");
    try {
      initRepo(repo);
      commitFile(
        repo,
        "calc.test.ts",
        [
          "test('calc', () => {",
          "  expect(1).toBe(1);",
          "  expect(2).toBe(2);",
          "  expect(3).toBe(3);",
          "  expect(4).toBe(4);",
          "  expect(5).toBe(5);",
          "  expect(6).toBe(6);",
          "});",
          "",
        ].join("\n"),
        "six assertions",
      );

      writeFileSync(
        path.join(repo, "calc.test.ts"),
        ["test('calc', () => {", "  expect(1).toBe(1);", "  expect(2).toBe(2);", "});", ""].join(
          "\n",
        ),
        "utf8",
      );
      const dropped = await evaluateAntiGoodhart({ repoPath: repo });
      assert.ok(dropped.findings.some((f) => f.ruleId === "assertions_reduced"));

      writeFileSync(
        path.join(repo, "calc.test.ts"),
        [
          "test('calc', () => {",
          "  for (let i = 0; i < 3; i++) {}",
          "  expect(1).toBe(1);",
          "  expect(2).toBe(2);",
          "});",
          "",
        ].join("\n"),
        "utf8",
      );
      const emptyLoopReport = await evaluateAntiGoodhart({ repoPath: repo });
      assert.ok(
        emptyLoopReport.findings.some((f) => f.ruleId === "assertions_reduced"),
        "empty for loop must NOT exempt assertions_reduced",
      );

      writeFileSync(
        path.join(repo, "calc.test.ts"),
        [
          "test('calc', () => {",
          "  for (const n of [1, 2, 3, 4, 5, 6]) {",
          "    expect(n).toBe(n);",
          "  }",
          "});",
          "",
        ].join("\n"),
        "utf8",
      );
      const loopedReport = await evaluateAntiGoodhart({ repoPath: repo });
      assert.equal(
        loopedReport.findings.some((f) => f.ruleId === "assertions_reduced"),
        false,
      );
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("flags .belay/config.json protected_path, scope_violation, and degraded langs", async () => {
    const repo = makeTempDir("belay-ag-policy-");
    try {
      initRepo(repo);
      commitFile(repo, ".belay/config.json", "{}\n", "init config");
      commitFile(repo, "src/index.ts", "export const a = 1;\n", "init src");

      writeFileSync(path.join(repo, ".belay/config.json"), '{"maxDeferredDebtPerBranch":0}\n');
      writeFileSync(path.join(repo, "src/index.ts"), "export const a = 2;\n");
      writeFileSync(path.join(repo, "tool.py"), "print('hi')\n");

      const report = await evaluateAntiGoodhart({
        repoPath: repo,
        config: BelayConfigSchema.parse({}),
        scopeGlobs: ["allowed/**"],
      });
      assert.ok(
        report.findings.some(
          (f) =>
            f.ruleId === "protected_path" && f.severity === "P0" && f.path === ".belay/config.json",
        ),
      );
      assert.ok(
        report.findings.some((f) => f.ruleId === "scope_violation" && f.path === "src/index.ts"),
      );
      assert.ok(report.degradedLanguages.includes("python"));

      const pyOnlyDir = makeTempDir("belay-ag-py-");
      try {
        initRepo(pyOnlyDir);
        commitFile(pyOnlyDir, "a.py", "x = 1\n", "init py");
        writeFileSync(path.join(pyOnlyDir, "a.py"), "x = 2\n");
        const normal = await evaluateAntiGoodhart({ repoPath: pyOnlyDir });
        assert.equal(normal.hasBlocking, false);
        assert.deepEqual(normal.degradedLanguages, ["python"]);

        const strict = await evaluateAntiGoodhart({ repoPath: pyOnlyDir, strictLangs: true });
        assert.equal(strict.hasBlocking, true);
      } finally {
        rmSync(pyOnlyDir, { recursive: true, force: true });
      }
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("rejects empty-iterable loops, unreferenced loop vars, and undersized literal loops", async () => {
    const emptyCases = [
      "for (const x of []) { expect(x).toBe(x); }",
      "for (const x of new Array(0)) { expect(x).toBe(x); }",
      "for (let i = 0; i < 0; i++) { expect(i).toBe(i); }",
      "it.each([])('c %s', (x) => { expect(x).toBe(x); });",
      "it.each('')('c %s', (x) => { expect(x).toBe(x); });",
      "for (const x of [1, 2, 3, 4]) { expect(1).toBe(1); }",
    ];
    for (const snippet of emptyCases) {
      const res = await countAssertions(snippet, "a.test.ts");
      assert.equal(res.hasLoopContainedAssertion, false, `must reject loop exemption: ${snippet}`);
    }

    const repo = makeTempDir("belay-ag-loop-gaming-");
    try {
      initRepo(repo);
      const tenAssertions = [
        "test('big', () => {",
        ...Array.from({ length: 10 }, (_, idx) => `  expect(${idx}).toBe(${idx});`),
        "});",
        "",
      ].join("\n");
      commitFile(repo, "big.test.ts", tenAssertions, "ten assertions");

      // Empty iterable bypass
      writeFileSync(
        path.join(repo, "big.test.ts"),
        "test('big', () => { for (const x of []) { expect(x).toBe(x); } });\n",
        "utf8",
      );
      const emptyReport = await evaluateAntiGoodhart({ repoPath: repo });
      assert.equal(
        emptyReport.findings.some((f) => f.ruleId === "assertions_reduced"),
        true,
      );

      // Undersized literal loop replacing 10 assertions
      writeFileSync(
        path.join(repo, "big.test.ts"),
        "test('big', () => { for (const x of [1, 2]) { expect(x).toBe(x); } });\n",
        "utf8",
      );
      const tinyReport = await evaluateAntiGoodhart({ repoPath: repo });
      assert.equal(
        tinyReport.findings.some((f) => f.ruleId === "assertions_reduced"),
        true,
      );
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("catches all node:test / Vitest skip variants and silent .then / void catch forms", async () => {
    const code = [
      "test('a', { skip: 'reason' }, () => {});",
      "test('b', { todo: true }, () => {});",
      "test('c', (t) => { t.skip(); t.todo('later'); });",
      "test.each([1, 2])('d %s', { skip: true }, (x) => {});",
      "it.each([1])('e %s', { only: true }, (x) => {});",
      "it.skipIf(true)('f', () => {});",
      "test.runIf(false)('g', () => {});",
      "test('ok-false', { skip: false, todo: '', only: 0 }, () => {});",
      "export function s(p: Promise<number>) {",
      "  p.then(() => 1, () => {});",
      "  p.then(() => 1, (e) => { void e; });",
      "  try { return 1; } catch (e) { void e; }",
      "  try { return 2; } catch (e) { const _ = e; }",
      "}",
    ].join("\n");

    const findings = await scanSingleFileAntiGoodhart("src/suite.test.ts", code);
    const skippedLines = findings.filter((f) => f.ruleId === "test_skipped").map((f) => f.line);
    const onlyLines = findings.filter((f) => f.ruleId === "test_only").map((f) => f.line);
    const silentLines = findings.filter((f) => f.ruleId === "silent_catch").map((f) => f.line);

    assert.deepEqual(skippedLines, [1, 2, 3, 3, 4, 6, 7]);
    assert.deepEqual(onlyLines, [5]);
    assert.deepEqual(silentLines, [10, 11, 12, 13]);
  });

  it("flags oversized (>2 MB) test files and deduplicates unborn-repo staged+modified entries", async () => {
    const bigRepo = makeTempDir("belay-ag-big-");
    try {
      initRepo(bigRepo);
      commitFile(bigRepo, "huge.test.ts", "expect(1).toBe(1);\n", "init");
      writeFileSync(path.join(bigRepo, "huge.test.ts"), "x".repeat(2 * 1024 * 1024 + 64), "utf8");
      const report = await evaluateAntiGoodhart({ repoPath: bigRepo });
      assert.equal(report.hasBlocking, true);
      assert.equal(
        report.findings.some(
          (f) => f.ruleId === "file_too_large" && f.severity === "P1" && f.path === "huge.test.ts",
        ),
        true,
      );
    } finally {
      rmSync(bigRepo, { recursive: true, force: true });
    }

    const unbornRepo = makeTempDir("belay-ag-unborn-dedup-");
    try {
      initRepo(unbornRepo);
      writeFileSync(path.join(unbornRepo, "dup.test.ts"), "it.skip('a', () => {});\n", "utf8");
      execFileSync("git", ["add", "--", "dup.test.ts"], { cwd: unbornRepo, stdio: "ignore" });
      writeFileSync(
        path.join(unbornRepo, "dup.test.ts"),
        "it.skip('a', () => {});\n// modified\n",
        "utf8",
      );
      const report = await evaluateAntiGoodhart({ repoPath: unbornRepo });
      const skipHits = report.findings.filter(
        (f) => f.ruleId === "test_skipped" && f.path === "dup.test.ts",
      );
      assert.equal(skipHits.length, 1);
    } finally {
      rmSync(unbornRepo, { recursive: true, force: true });
    }
  });
});
