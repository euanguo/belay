#!/usr/bin/env node

import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const MAX_FILE_LINES = 500;

function countLines(text) {
  if (text.length === 0) return 0;
  const lines = text.split("\n");
  return lines[lines.length - 1] === "" ? lines.length - 1 : lines.length;
}

export function inspectStructure(root = DEFAULT_ROOT) {
  const violations = [];
  let files = 0;
  let totalLines = 0;
  let maxLines = 0;

  function walk(rel) {
    const abs = path.join(root, rel);
    for (const entry of readdirSync(abs, { withFileTypes: true })) {
      if (entry.name.startsWith(".")) continue;
      const next = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (next === "dist" || next === "node_modules") continue;
        walk(next);
      } else if (entry.isFile() && next.endsWith(".ts")) {
        const lines = countLines(readFileSync(path.join(root, next), "utf8"));
        files += 1;
        totalLines += lines;
        if (lines > maxLines) maxLines = lines;
        if (lines > MAX_FILE_LINES) {
          violations.push(`${next}: ${lines} lines exceeds limit ${MAX_FILE_LINES}`);
        }
      }
    }
  }
  walk("src");
  return { files, totalLines, maxLines, violations };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const rootArg = process.argv.indexOf("--root");
  const root =
    rootArg >= 0 && process.argv[rootArg + 1]
      ? path.resolve(process.argv[rootArg + 1])
      : DEFAULT_ROOT;
  const report = inspectStructure(root);
  if (report.violations.length > 0) {
    console.error(`[check-structure] ${report.violations.length} violation(s):`);
    for (const v of report.violations) console.error(`  - ${v}`);
    process.exit(1);
  }
  console.log(
    `[check-structure] Passed (${report.files} file(s), ${report.totalLines} lines, max ${report.maxLines}/${MAX_FILE_LINES}).`,
  );
}
