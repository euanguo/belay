import { lstatSync, readFileSync, realpathSync } from "node:fs";
import path from "node:path";
import { z } from "zod";
import { isInsideRoot, runGit } from "../../host/index.ts";
import { CliError } from "../shared.ts";

const AcceptReportSchema = z.strictObject({
  controlPassed: z.boolean(),
  checks: z.record(z.string().trim().min(1).max(120), z.boolean()),
});

export type AcceptReport = z.infer<typeof AcceptReportSchema>;

function getErrnoCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function assertNoSymlinkInRepoPath(realRepo: string, absPath: string, label: string): string {
  const lexRel = path.relative(realRepo, absPath);
  if (lexRel.startsWith("..") || path.isAbsolute(lexRel)) {
    throw new CliError("INVALID_ARTIFACT_PATH", `${label} escapes repository root`);
  }
  const parts = lexRel.split(path.sep).filter((part) => part.length > 0 && part !== ".");
  let current = realRepo;
  let existingDeepest = realRepo;
  const missingParts: string[] = [];
  for (const part of parts) {
    current = path.join(current, part);
    if (missingParts.length > 0) {
      missingParts.push(part);
      continue;
    }
    try {
      const stat = lstatSync(current);
      if (stat.isSymbolicLink()) {
        throw new CliError("INVALID_ARTIFACT_PATH", `${label} must not be or traverse a symlink`);
      }
      existingDeepest = current;
    } catch (err) {
      if (getErrnoCode(err) !== "ENOENT") {
        throw err;
      }
      missingParts.push(part);
    }
  }
  const realDeepest = realpathSync(existingDeepest);
  const canonical = missingParts.length > 0 ? path.join(realDeepest, ...missingParts) : realDeepest;
  if (!isInsideRoot(realRepo, canonical)) {
    throw new CliError("INVALID_ARTIFACT_PATH", `${label} escapes repository root`);
  }
  return canonical;
}

export async function assertNotTrackedAndCheckIgnored(
  repoPath: string,
  rawPath: string,
  label: string,
): Promise<{ readonly absPath: string; readonly ignoredRel: string | null }> {
  const realRepo = realpathSync(repoPath);
  const candidate = path.resolve(realRepo, rawPath);
  if (!isInsideRoot(realRepo, candidate)) {
    throw new CliError("INVALID_ARTIFACT_PATH", `${label} escapes repository root`);
  }
  const canonical = assertNoSymlinkInRepoPath(realRepo, candidate, label);
  const relPath = path.relative(realRepo, canonical).replaceAll("\\", "/");
  if (relPath.length === 0) {
    throw new CliError("INVALID_ARTIFACT_PATH", `${label} cannot point to repository root`);
  }
  const tracked = await runGit({
    cwd: realRepo,
    subcommand: "ls-files",
    args: ["--error-unmatch", "--", relPath],
    allowNonZeroExit: true,
  });
  if (tracked.exitCode === 0) {
    throw new CliError(
      "INVALID_ARTIFACT_PATH",
      `${label} '${relPath}' must not be a tracked source file`,
    );
  }
  const ignoreCaseRes = await runGit({
    cwd: realRepo,
    subcommand: "config",
    args: ["--get", "core.ignorecase"],
    allowNonZeroExit: true,
  });
  if (ignoreCaseRes.exitCode === 0 && ignoreCaseRes.stdout.trim().toLowerCase() === "true") {
    const allTrackedRes = await runGit({
      cwd: realRepo,
      subcommand: "ls-files",
      args: ["-z", "--"],
    });
    const relLower = relPath.toLowerCase();
    for (const entry of allTrackedRes.stdout.split("\0")) {
      if (entry.length > 0 && entry.replaceAll("\\", "/").toLowerCase() === relLower) {
        throw new CliError(
          "INVALID_ARTIFACT_PATH",
          `${label} '${relPath}' conflicts with tracked file '${entry}' on case-insensitive filesystem`,
        );
      }
    }
  }
  const ignored = await runGit({
    cwd: realRepo,
    subcommand: "check-ignore",
    args: ["-q", "--", relPath],
    allowNonZeroExit: true,
  });
  return { absPath: canonical, ignoredRel: ignored.exitCode === 0 ? relPath : null };
}

export function assertRegularNonSymlinkFile(filePath: string, code: string, label: string): void {
  let stat: ReturnType<typeof lstatSync>;
  try {
    stat = lstatSync(filePath);
  } catch {
    throw new CliError(code, `${label} not found: ${filePath}`);
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new CliError(code, `${label} must be a regular non-symlink file: ${filePath}`);
  }
}

export function parseAcceptReport(reportPath: string | undefined, stdout: string): AcceptReport {
  let rawText: string;
  if (reportPath !== undefined) {
    assertRegularNonSymlinkFile(reportPath, "MALFORMED_ACCEPT_OUTPUT", "Report file");
    rawText = readFileSync(reportPath, "utf8");
  } else {
    const lines = stdout
      .split(/\r?\n/u)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    const lastLine = lines[lines.length - 1];
    if (lastLine === undefined) {
      throw new CliError("MALFORMED_ACCEPT_OUTPUT", "Producer produced no JSON output line");
    }
    rawText = lastLine;
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawText);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new CliError("MALFORMED_ACCEPT_OUTPUT", `Invalid JSON acceptance report: ${detail}`);
  }
  const validated = AcceptReportSchema.safeParse(parsedJson);
  if (!validated.success) {
    throw new CliError(
      "MALFORMED_ACCEPT_OUTPUT",
      "Acceptance report must match { controlPassed: boolean, checks: Record<string, boolean> }",
    );
  }
  return validated.data;
}
