import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { inspectStructure } from "../scripts/check-structure.mjs";

const DEPCRUISE_BIN = path.resolve("node_modules/.bin/depcruise");

describe("Day 1 chassis: dependency-cruiser & structure gate", () => {
  it("passes structure gate on the live belay repository", () => {
    const structure = inspectStructure();
    assert.deepEqual(structure.violations, []);
    assert.deepEqual(structure.warnings, []);
  });

  it("rejects SQLite drivers and host imports inside src/core/ via dependency-cruiser", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "belay-depcruise-"));
    try {
      mkdirSync(path.join(dir, "src/core"), { recursive: true });
      mkdirSync(path.join(dir, "src/host"), { recursive: true });
      writeFileSync(
        path.join(dir, "tsconfig.check.json"),
        JSON.stringify({
          compilerOptions: {
            target: "ES2023",
            module: "NodeNext",
            moduleResolution: "NodeNext",
            allowImportingTsExtensions: true,
            noEmit: true,
          },
          include: ["src/**/*.ts"],
        }),
      );
      writeFileSync(path.join(dir, "src/host/git.ts"), "export const x = 1;\n");
      writeFileSync(
        path.join(dir, "src/core/bad.ts"),
        'import { DatabaseSync } from "node:sqlite";\nimport {\n  x,\n} from "../host/git.ts";\nexport { DatabaseSync, x };\n',
      );
      let failed = false;
      let output = "";
      try {
        execFileSync(
          DEPCRUISE_BIN,
          ["src", "--config", path.resolve(".dependency-cruiser.cjs"), "--output-type", "err"],
          { cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
        );
      } catch (err) {
        failed = true;
        const e = err as { stdout?: string; stderr?: string };
        output = `${e.stdout ?? ""}\n${e.stderr ?? ""}`;
      }
      assert.equal(failed, true, "depcruise must fail on multi-line host/ and sqlite imports");
      assert.match(output, /pure-layers-no-node-or-sqlite/);
      assert.match(output, /core-no-host-or-adapters/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("emits non-blocking soft warnings above 1000 lines, honors dynamic overrides, and only blocks on explicit hard limit", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "belay-struct-"));
    try {
      mkdirSync(path.join(dir, "src/domain"), { recursive: true });
      writeFileSync(path.join(dir, "src/domain/cohesive.ts"), "export const a = 1;\n".repeat(1001));

      const softReport = inspectStructure(dir);
      assert.equal(softReport.violations.length, 0);
      assert.equal(softReport.warnings.length, 1);

      const cliSoft = execFileSync(
        process.execPath,
        [path.resolve("scripts/check-structure.mjs"), "--root", dir],
        { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
      );
      assert.match(cliSoft, /\[check-structure\] Passed/);

      mkdirSync(path.join(dir, ".belay"), { recursive: true });
      writeFileSync(
        path.join(dir, ".belay/structure.json"),
        JSON.stringify({ softLimit: 1000, overrides: { "src/domain/cohesive.ts": 1500 } }),
      );
      const overridden = inspectStructure(dir);
      assert.equal(overridden.violations.length, 0);
      assert.equal(overridden.warnings.length, 0);

      const hardReport = inspectStructure(dir, { hardLimit: 1000 });
      assert.equal(hardReport.violations.length, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
