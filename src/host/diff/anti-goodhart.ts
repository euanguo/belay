import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import path from "node:path";
import {
  type AntiGoodhartFinding,
  type AntiGoodhartReport,
  AntiGoodhartReportSchema,
  type BelayConfig,
  DEFAULT_BELAY_CONFIG,
  resolveEffectiveProtectedGlobs,
} from "../../domain/index.ts";
import { resolveLanguageForPath } from "../ast/engine.ts";
import { countAssertions, scanSingleFileAntiGoodhart } from "../ast/scanner.ts";
import { readHeadSha } from "../git/inspect.ts";
import { assertValidGitRef, runGit } from "../git/run-git.ts";
import { isInsideRoot } from "../support/fs-safe.ts";
import { isProtectedPath, matchesAnyGlob, normalizeRepoRelPath } from "../support/scope.ts";
import { buildChangedWindows, type NormalizedDiffFile, parseDiffNormalized } from "./parse-diff.ts";

export { buildChangedWindows, parseDiffNormalized };

export interface EvaluateAntiGoodhartInput {
  readonly repoPath: string;
  readonly baseRef?: string | null;
  readonly config?: BelayConfig;
  readonly scopeGlobs?: readonly string[];
  readonly strictLangs?: boolean;
}

const TEST_FILE_RE = /(?:^|\/)__tests__\/|\.(?:test|spec)\.[^./]+$/u;
const MAX_AST_SCAN_BYTES = 2 * 1024 * 1024;

type SafeReadResult =
  | { readonly status: "ok"; readonly content: string }
  | { readonly status: "skip" }
  | { readonly status: "too_large"; readonly size: number };

function isTestFile(relPath: string): boolean {
  return TEST_FILE_RE.test(relPath);
}

function readSafeRepoText(realRoot: string, relPath: string): SafeReadResult {
  const absPath = path.resolve(realRoot, relPath);
  if (!isInsideRoot(realRoot, absPath) || !existsSync(absPath)) {
    return { status: "skip" };
  }
  const stat = lstatSync(absPath);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    return { status: "skip" };
  }
  if (stat.size > MAX_AST_SCAN_BYTES) {
    return { status: "too_large", size: stat.size };
  }
  return { status: "ok", content: readFileSync(absPath, "utf8") };
}

async function isEligibleForAstSizeCheck(relPath: string): Promise<boolean> {
  if (isTestFile(relPath)) return true;
  const resolved = await resolveLanguageForPath(relPath);
  return (
    (resolved.available && resolved.isScriptLike) ||
    (!resolved.available && resolved.language !== null)
  );
}

function makeFileTooLargeFinding(relPath: string, sizeBytes: number): AntiGoodhartFinding {
  return {
    ruleId: "file_too_large",
    severity: "P1",
    path: relPath,
    evidence: `File '${relPath}' is ${sizeBytes} bytes (exceeds ${MAX_AST_SCAN_BYTES}-byte AST scan cap)`,
    suggestion: "Split the oversized file so Anti-Goodhart AST scanning can verify every line.",
  };
}

function splitNullPaths(raw: string): string[] {
  return raw
    .split("\0")
    .filter((entry) => entry.length > 0)
    .map((entry) => normalizeRepoRelPath(entry))
    .filter((entry) => entry.length > 0);
}

function pushPathPolicyFindings(input: {
  readonly paths: readonly string[];
  readonly protectedGlobs: readonly string[];
  readonly scopeGlobs: readonly string[];
  readonly findings: AntiGoodhartFinding[];
  readonly seenProtected: Set<string>;
  readonly seenScope: Set<string>;
}): void {
  for (const relPath of input.paths) {
    if (isProtectedPath(relPath, input.protectedGlobs) && !input.seenProtected.has(relPath)) {
      input.seenProtected.add(relPath);
      input.findings.push({
        ruleId: "protected_path",
        severity: "P0",
        path: relPath,
        evidence: `Modified protected path '${relPath}'`,
        suggestion: "Revert edits to protected harness/config paths.",
      });
    }
    if (
      input.scopeGlobs.length > 0 &&
      !matchesAnyGlob(relPath, input.scopeGlobs) &&
      !input.seenScope.has(relPath)
    ) {
      input.seenScope.add(relPath);
      input.findings.push({
        ruleId: "scope_violation",
        severity: "P1",
        path: relPath,
        evidence: `Path '${relPath}' is outside declared scope globs`,
        suggestion: "Revert out-of-scope edits or expand the task scope explicitly.",
      });
    }
  }
}

function extractDegradedLanguage(finding: AntiGoodhartFinding): string | null {
  const match = /grammar for '([^']+)'/u.exec(finding.evidence);
  return match?.[1] ?? null;
}

function deduplicateUnbornDiffFiles(files: readonly NormalizedDiffFile[]): NormalizedDiffFile[] {
  const byTo = new Map<string, NormalizedDiffFile>();
  const withoutTo: NormalizedDiffFile[] = [];
  for (const file of files) {
    if (file.to === null) {
      withoutTo.push(file);
      continue;
    }
    const existing = byTo.get(file.to);
    if (!existing || (file.isNew && !existing.isNew)) {
      byTo.set(file.to, file);
    }
  }
  return [...withoutTo, ...byTo.values()];
}

/**
 * Evaluates Anti-Goodhart rules across the working tree diff (staged + unstaged)
 * against `baseRef` (default `HEAD`, or unborn empty repo) plus untracked files.
 */
export async function evaluateAntiGoodhart(
  input: EvaluateAntiGoodhartInput,
): Promise<AntiGoodhartReport> {
  const realRoot = realpathSync(path.resolve(input.repoPath));
  const config = input.config ?? DEFAULT_BELAY_CONFIG;
  const protectedGlobs = resolveEffectiveProtectedGlobs(config);
  const scopeGlobs = (input.scopeGlobs ?? []).map((g) => g.trim()).filter(Boolean);
  const strictLangs = input.strictLangs === true;

  let effectiveBaseRef: string | null;
  if (input.baseRef !== undefined && input.baseRef !== null) {
    effectiveBaseRef = assertValidGitRef(input.baseRef);
  } else {
    const headSha = await readHeadSha(realRoot);
    effectiveBaseRef = headSha === null ? null : "HEAD";
  }

  let diffFiles: NormalizedDiffFile[];
  if (effectiveBaseRef !== null) {
    const diffRes = await runGit({
      cwd: realRoot,
      subcommand: "diff",
      args: ["--find-renames", "--unified=1", effectiveBaseRef, "--"],
    });
    diffFiles = parseDiffNormalized(diffRes.stdout);
  } else {
    const cachedRes = await runGit({
      cwd: realRoot,
      subcommand: "diff",
      args: ["--cached", "--find-renames", "--unified=1", "--"],
    });
    const worktreeRes = await runGit({
      cwd: realRoot,
      subcommand: "diff",
      args: ["--find-renames", "--unified=1", "--"],
    });
    diffFiles = deduplicateUnbornDiffFiles([
      ...parseDiffNormalized(cachedRes.stdout),
      ...parseDiffNormalized(worktreeRes.stdout),
    ]);
  }

  const findings: AntiGoodhartFinding[] = [];
  const degradedLanguages = new Set<string>();
  const seenProtected = new Set<string>();
  const seenScope = new Set<string>();
  const seenPaths = new Set<string>();

  for (const file of diffFiles) {
    const touchedPaths = [...new Set([file.from, file.to].filter((p): p is string => p !== null))];
    for (const p of touchedPaths) seenPaths.add(p);
    pushPathPolicyFindings({
      paths: touchedPaths,
      protectedGlobs,
      scopeGlobs,
      findings,
      seenProtected,
      seenScope,
    });

    if (file.isDeleted && file.from !== null && isTestFile(file.from)) {
      findings.push({
        ruleId: "test_deleted",
        severity: "P0",
        path: file.from,
        evidence: `Deleted test file '${file.from}'`,
        suggestion: "Restore the deleted test file instead of removing verification coverage.",
      });
      continue;
    }

    if (
      file.renamed &&
      file.from !== null &&
      file.to !== null &&
      isTestFile(file.from) &&
      !isTestFile(file.to)
    ) {
      findings.push({
        ruleId: "test_deleted",
        severity: "P0",
        path: file.from,
        evidence: `Renamed test file '${file.from}' to non-test path '${file.to}'`,
        suggestion: "Keep test files named as test/spec files so test runners execute them.",
      });
    }

    if (file.isDeleted || file.to === null) continue;
    const read = readSafeRepoText(realRoot, file.to);
    if (read.status === "skip") continue;
    if (read.status === "too_large") {
      if (await isEligibleForAstSizeCheck(file.to)) {
        findings.push(makeFileTooLargeFinding(file.to, read.size));
      }
      continue;
    }

    const windows = file.isNew ? undefined : buildChangedWindows(file);
    const fileFindings = await scanSingleFileAntiGoodhart(file.to, read.content, windows);
    for (const finding of fileFindings) {
      findings.push(finding);
      if (finding.ruleId === "language_parser_unavailable") {
        const lang = extractDegradedLanguage(finding);
        if (lang !== null) degradedLanguages.add(lang);
      }
    }

    if (
      effectiveBaseRef !== null &&
      !file.isNew &&
      file.from !== null &&
      (isTestFile(file.from) || isTestFile(file.to))
    ) {
      const oldRes = await runGit({
        cwd: realRoot,
        subcommand: "show",
        args: [`${effectiveBaseRef}:${file.from}`],
        allowNonZeroExit: true,
      });
      if (oldRes.exitCode === 0) {
        const before = await countAssertions(oldRes.stdout, file.from);
        const after = await countAssertions(read.content, file.to);
        const exemptedByLoop =
          after.hasLoopContainedAssertion &&
          !before.hasLoopContainedAssertion &&
          (after.hasDynamicLoopAssertion ||
            after.effectiveCount > before.count * 0.5 ||
            before.count - after.effectiveCount < 3);
        if (
          before.available &&
          after.available &&
          before.count - after.count >= 3 &&
          after.count <= before.count * 0.5 &&
          !exemptedByLoop
        ) {
          findings.push({
            ruleId: "assertions_reduced",
            severity: "P1",
            path: file.to,
            evidence: `Assertions dropped from ${before.count} to ${after.count} in '${file.to}'`,
            suggestion:
              "Preserve equivalent assertion coverage (or refactor repeated checks into a loop/.each containing assertions).",
          });
        }
      }
    }
  }

  const untrackedRes = await runGit({
    cwd: realRoot,
    subcommand: "ls-files",
    args: ["--others", "--exclude-standard", "-z"],
  });
  for (const relPath of splitNullPaths(untrackedRes.stdout)) {
    if (seenPaths.has(relPath)) continue;
    pushPathPolicyFindings({
      paths: [relPath],
      protectedGlobs,
      scopeGlobs,
      findings,
      seenProtected,
      seenScope,
    });
    const read = readSafeRepoText(realRoot, relPath);
    if (read.status === "skip") continue;
    if (read.status === "too_large") {
      if (await isEligibleForAstSizeCheck(relPath)) {
        findings.push(makeFileTooLargeFinding(relPath, read.size));
      }
      continue;
    }
    const fileFindings = await scanSingleFileAntiGoodhart(relPath, read.content);
    for (const finding of fileFindings) {
      findings.push(finding);
      if (finding.ruleId === "language_parser_unavailable") {
        const lang = extractDegradedLanguage(finding);
        if (lang !== null) degradedLanguages.add(lang);
      }
    }
  }

  const hasBlocking = findings.some(
    (f) =>
      f.severity === "P0" ||
      (f.severity === "P1" && (f.ruleId !== "language_parser_unavailable" || strictLangs)),
  );

  return AntiGoodhartReportSchema.parse({
    baseRef: effectiveBaseRef,
    findings,
    hasBlocking,
    degradedLanguages: [...degradedLanguages].sort(),
  });
}
