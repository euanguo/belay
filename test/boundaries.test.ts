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

  it("rejects files over 500 lines", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "belay-struct-"));
    try {
      mkdirSync(path.join(dir, "src/domain"), { recursive: true });
      writeFileSync(path.join(dir, "src/domain/huge.ts"), "export const a = 1;\n".repeat(501));
      const report = inspectStructure(dir);
      assert.equal(report.violations.length, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
