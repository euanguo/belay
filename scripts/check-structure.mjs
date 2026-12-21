#!/usr/bin/env node

import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const DEFAULT_SOFT_FILE_LINES = 1000;
export const DEFAULT_HARD_FILE_LINES = null;

function countLines(text) {
  if (text.length === 0) return 0;
  const lines = text.split("\n");
  return lines[lines.length - 1] === "" ? lines.length - 1 : lines.length;
}

function parseLimit(raw, label) {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === "string") {
    const trimmed = raw.trim().toLowerCase();
    if (trimmed === "" || trimmed === "none" || trimmed === "off" || trimmed === "0") {
      return null;
    }
    const parsed = Number(trimmed);
    if (!Number.isInteger(parsed) || parsed < 1) {
      throw new Error(`Invalid ${label}: ${raw}`);
    }
    return parsed;
  }
  if (typeof raw === "number") {
    if (raw === 0) return null;
    if (!Number.isInteger(raw) || raw < 1) {
      throw new Error(`Invalid ${label}: ${raw}`);
    }
    return raw;
  }
  throw new Error(`Invalid ${label}: ${String(raw)}`);
}

function loadStructureConfig(root) {
  const configPath = path.join(root, ".belay", "structure.json");
  if (!existsSync(configPath)) return {};
  const parsed = JSON.parse(readFileSync(configPath, "utf8"));
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Invalid structure config (expected JSON object): ${configPath}`);
  }
  const overrides = {};
  if (
    parsed.overrides &&
    typeof parsed.overrides === "object" &&
    !Array.isArray(parsed.overrides)
  ) {
    for (const [relPath, rawLimit] of Object.entries(parsed.overrides)) {
      const normalized = relPath.replaceAll("\\", "/").replace(/^\.\//u, "");
      const limit = parseLimit(rawLimit, `overrides["${normalized}"]`);
      if (limit !== undefined) overrides[normalized] = limit;
    }
  }
  return {
    softLimit:
      parsed.softLimit === null ? null : parseLimit(parsed.softLimit, "structure.json softLimit"),
    hardLimit:
      parsed.hardLimit === null ? null : parseLimit(parsed.hardLimit, "structure.json hardLimit"),
    overrides,
  };
}

function resolveLimit(optionVal, envVal, fileVal, fallback) {
  if (optionVal !== undefined) return optionVal;
  if (envVal !== undefined) return envVal;
  if (fileVal !== undefined) return fileVal;
  return fallback;
}

export function inspectStructure(root = DEFAULT_ROOT, options = {}) {
  const fileConfig = loadStructureConfig(root);
  const envSoft = parseLimit(process.env.BELAY_SOFT_FILE_LINES, "BELAY_SOFT_FILE_LINES");
  const envHard = parseLimit(process.env.BELAY_HARD_FILE_LINES, "BELAY_HARD_FILE_LINES");

  const softLimit = resolveLimit(
    options.softLimit,
    envSoft,
    fileConfig.softLimit,
    DEFAULT_SOFT_FILE_LINES,
  );
  const hardLimit = resolveLimit(
    options.hardLimit,
    envHard,
    fileConfig.hardLimit,
    DEFAULT_HARD_FILE_LINES,
  );
  const overrides = { ...(fileConfig.overrides ?? {}), ...(options.overrides ?? {}) };
  const strict = options.strict === true;

  const warnings = [];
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

        const fileSoft = Object.hasOwn(overrides, next) ? overrides[next] : softLimit;
        if (hardLimit !== null && lines > hardLimit) {
          violations.push(`${next}: ${lines} lines exceeds hard limit ${hardLimit}`);
        } else if (fileSoft !== null && lines > fileSoft) {
          const msg = `${next}: ${lines} lines exceeds soft guideline ${fileSoft}`;
          if (strict) {
            violations.push(msg);
          } else {
            warnings.push(msg);
          }
        }
      }
    }
  }
  walk("src");
  return { files, totalLines, maxLines, softLimit, hardLimit, warnings, violations };
}

function parseCliArgs(argv) {
  let root = DEFAULT_ROOT;
  let softLimit;
  let hardLimit;
  let strict = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--root") {
      const value = argv[++i];
      if (!value) throw new Error("--root requires a directory path");
      root = path.resolve(value);
    } else if (arg === "--soft-limit") {
      softLimit = parseLimit(argv[++i], "--soft-limit");
    } else if (arg === "--hard-limit") {
      hardLimit = parseLimit(argv[++i], "--hard-limit");
    } else if (arg === "--strict") {
      strict = true;
    } else if (arg === "-h" || arg === "--help") {
      console.log(
        "Usage: node scripts/check-structure.mjs [--root <dir>] [--soft-limit <n|none>] [--hard-limit <n|none>] [--strict]",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return { root, softLimit, hardLimit, strict };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = parseCliArgs(process.argv.slice(2));
  const report = inspectStructure(args.root, args);
  if (report.warnings.length > 0) {
    console.warn(`[check-structure] ${report.warnings.length} soft warning(s) (non-blocking):`);
    for (const w of report.warnings) console.warn(`  - ${w}`);
  }
  if (report.violations.length > 0) {
    console.error(`[check-structure] ${report.violations.length} violation(s):`);
    for (const v of report.violations) console.error(`  - ${v}`);
    process.exit(1);
  }
  const softLabel = report.softLimit === null ? "off" : `${report.softLimit} soft`;
  const hardLabel = report.hardLimit === null ? "" : `, ${report.hardLimit} hard`;
  console.log(
    `[check-structure] Passed (${report.files} file(s), ${report.totalLines} lines, max ${report.maxLines}, limit ${softLabel}${hardLabel}).`,
  );
}
