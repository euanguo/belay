import { existsSync, lstatSync, readFileSync } from "node:fs";
import path from "node:path";
import type { Command } from "commander";
import { z } from "zod";
import { isBelayConfigDirty, loadBelayConfig } from "../adapters/local/host.ts";
import {
  BELAY_BRANDING,
  DEFAULT_BELAY_CONFIG,
  resolveEffectiveProtectedGlobs,
} from "../domain/index.ts";
import { scanSingleFileAntiGoodhart } from "../host/ast/scanner.ts";
import { evaluateAntiGoodhart, isInsideRoot, readHeadSha, runGit } from "../host/index.ts";
import { resolveNativeRealPath } from "../host/support/fs-safe.ts";
import { isProtectedPath, matchesAnyGlob, normalizeRepoRelPath } from "../host/support/scope.ts";
import { evaluateBranchPromotion } from "../kernel/index.ts";
import { clearHookProtectedViolation, recordHookProtectedViolation } from "./hook-protected.ts";
import { runHookStop } from "./hook-stop.ts";
import { openLedgerLazy, resolveRepoContext } from "./shared.ts";

const MAX_HOOK_STDIN_BYTES = 4 * 1024 * 1024;
const MAX_POST_EDIT_FILE_BYTES = 2 * 1024 * 1024;

const PreEditInputSchema = z.object({
  path: z.string().min(1),
  scopeGlobs: z.array(z.string()).optional(),
});

const PostEditInputSchema = z.object({
  path: z.string().min(1),
  content: z.string().optional(),
});

function readBoundedStdin(maxBytes = MAX_HOOK_STDIN_BYTES): Promise<string> {
  return new Promise((resolve, reject) => {
    if (process.stdin.isTTY) {
      resolve("");
      return;
    }
    const chunks: Buffer[] = [];
    let total = 0;
    process.stdin.on("data", (chunk: Buffer | string) => {
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      total += buf.length;
      if (total > maxBytes) {
        process.stdin.destroy();
        reject(new Error(`HOOK_STDIN_TOO_LARGE: exceeded ${maxBytes} bytes`));
        return;
      }
      chunks.push(buf);
    });
    process.stdin.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    process.stdin.on("error", reject);
  });
}

function getErrnoCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function resolveDeepestRealPath(absTarget: string): string {
  let current = path.resolve(absTarget);
  const tail: string[] = [];
  while (true) {
    try {
      const resolved = resolveNativeRealPath(current);
      return tail.length > 0 ? path.join(resolved, ...tail) : resolved;
    } catch (err) {
      if (getErrnoCode(err) !== "ENOENT") {
        throw err;
      }
      const parent = path.dirname(current);
      if (parent === current) {
        return path.join(current, ...tail);
      }
      tail.unshift(path.basename(current));
      current = parent;
    }
  }
}

function denyPreEdit(reason: string): void {
  process.stdout.write(`${JSON.stringify({ decision: "deny", reason })}\n`);
}

function allowPreEdit(): void {
  process.stdout.write(`${JSON.stringify({ decision: "allow" })}\n`);
}

async function runPreEditHook(repoArg?: string): Promise<void> {
  const raw = (await readBoundedStdin()).trim();
  if (raw.length === 0) {
    denyPreEdit("EMPTY_INPUT: expected JSON payload { path, scopeGlobs? } on stdin");
    return;
  }
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(raw);
  } catch {
    denyPreEdit("INVALID_JSON: hook stdin must be valid JSON");
    return;
  }
  const parsed = PreEditInputSchema.safeParse(parsedJson);
  if (!parsed.success) {
    denyPreEdit("INVALID_INPUT: hook stdin must contain non-empty string 'path'");
    return;
  }
  if (parsed.data.path.includes("\0")) {
    denyPreEdit("INVALID_PATH: path contains NUL byte");
    return;
  }

  const ctx = await resolveRepoContext(repoArg);
  const realRepo = resolveNativeRealPath(ctx.repoPath);
  let ignoreCase = process.platform === "darwin" || process.platform === "win32";
  if (ctx.isGitRepo && !ignoreCase) {
    const icRes = await runGit({
      cwd: realRepo,
      subcommand: "config",
      args: ["--get", "core.ignorecase"],
      allowNonZeroExit: true,
    });
    if (icRes.exitCode === 0 && icRes.stdout.trim().toLowerCase() === "true") {
      ignoreCase = true;
    }
  }

  let config = DEFAULT_BELAY_CONFIG;
  if (ctx.isGitRepo) {
    const headSha = await readHeadSha(realRepo);
    const dirty = await isBelayConfigDirty(realRepo, headSha);
    if (dirty) {
      await recordHookProtectedViolation(ctx, realRepo, [".belay/config.json"], "pre_edit");
      denyPreEdit("PROTECTED_CONFIG_DIRTY: .belay/config.json is dirty, untracked, or symlinked");
      return;
    }
    try {
      config = loadBelayConfig(realRepo);
    } catch (err) {
      denyPreEdit(`INVALID_CONFIG: ${err instanceof Error ? err.message : String(err)}`);
      return;
    }
  } else {
    const belayDirPath = path.join(realRepo, BELAY_BRANDING.dataDirName);
    try {
      const dirStat = lstatSync(belayDirPath);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        await recordHookProtectedViolation(ctx, realRepo, [".belay"], "pre_edit");
        denyPreEdit("PROTECTED_CONFIG_DIRTY: .belay must be a real directory");
        return;
      }
    } catch (err) {
      if (getErrnoCode(err) !== "ENOENT") {
        denyPreEdit(`INVALID_CONFIG: ${err instanceof Error ? err.message : String(err)}`);
        return;
      }
    }
    const configPath = path.join(belayDirPath, "config.json");
    try {
      const stat = lstatSync(configPath);
      if (stat.isSymbolicLink() || !stat.isFile()) {
        await recordHookProtectedViolation(ctx, realRepo, [".belay/config.json"], "pre_edit");
        denyPreEdit("PROTECTED_CONFIG_DIRTY: .belay/config.json must be a regular file");
        return;
      }
      config = loadBelayConfig(realRepo);
    } catch (err) {
      if (getErrnoCode(err) !== "ENOENT") {
        denyPreEdit(`INVALID_CONFIG: ${err instanceof Error ? err.message : String(err)}`);
        return;
      }
    }
  }

  const absTarget = path.resolve(realRepo, parsed.data.path);
  const lexFromRoot = path.relative(realRepo, absTarget);
  if (lexFromRoot.startsWith("..") || path.isAbsolute(lexFromRoot)) {
    denyPreEdit(`PATH_ESCAPE: '${parsed.data.path}' escapes repository root`);
    return;
  }
  if (!isInsideRoot(realRepo, absTarget, { nocase: ignoreCase })) {
    denyPreEdit(`SYMLINK_ESCAPE: '${parsed.data.path}' resolves outside repository root`);
    return;
  }

  const lexRel = normalizeRepoRelPath(lexFromRoot);
  let realRel = lexRel;
  let canonicalTarget = absTarget;
  try {
    const canonical = resolveDeepestRealPath(absTarget);
    if (!isInsideRoot(realRepo, canonical, { nocase: ignoreCase })) {
      denyPreEdit(`SYMLINK_ESCAPE: '${parsed.data.path}' resolves outside repository root`);
      return;
    }
    canonicalTarget = canonical;
    realRel = normalizeRepoRelPath(path.relative(realRepo, canonical));
  } catch {
    denyPreEdit(`SYMLINK_ESCAPE: unable to safely resolve '${parsed.data.path}'`);
    return;
  }

  const protectedGlobs = resolveEffectiveProtectedGlobs(config);
  const candidateRels = [...new Set([lexRel, realRel].filter((rel) => rel.length > 0))];
  const matchedProtected: string[] = [];
  for (const rel of candidateRels) {
    if (isProtectedPath(rel, protectedGlobs, { nocase: ignoreCase })) {
      matchedProtected.push(rel);
    }
  }
  if (matchedProtected.length > 0) {
    await recordHookProtectedViolation(ctx, realRepo, matchedProtected, "pre_edit");
    denyPreEdit(`PROTECTED_PATH: '${matchedProtected[0] ?? ""}' matches protectedGlobs`);
    return;
  }

  const scopeGlobs = (parsed.data.scopeGlobs ?? []).map((g) => g.trim()).filter(Boolean);
  if (scopeGlobs.length > 0) {
    for (const rel of candidateRels) {
      if (!matchesAnyGlob(rel, scopeGlobs, { nocase: ignoreCase })) {
        denyPreEdit(`SCOPE_VIOLATION: '${rel}' is outside allowed scopeGlobs`);
        return;
      }
    }
  }

  if (existsSync(ctx.dbPath)) {
    const { assertNoConflictingRepoLease } = await import("../adapters/local/lease.ts");
    try {
      await assertNoConflictingRepoLease({
        canonicalRepoRoot: ctx.canonicalRepoRoot,
        dbPath: ctx.dbPath,
        ownerPid: process.pid,
        repoPath: realRepo,
        targetPath: canonicalTarget,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      denyPreEdit(msg.startsWith("SESSION_LEASE_HELD") ? msg : `SESSION_LEASE_HELD: ${msg}`);
      return;
    }
  }

  allowPreEdit();
}

async function runPostEditHook(repoArg?: string): Promise<void> {
  const raw = (await readBoundedStdin()).trim();
  if (raw.length === 0) {
    process.stdout.write(`${JSON.stringify({ decision: "allow", warnings: [] })}\n`);
    return;
  }
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(raw);
  } catch {
    process.stdout.write(
      `${JSON.stringify({ decision: "deny", reason: "INVALID_HOOK_INPUT: hook stdin must be valid JSON" })}\n`,
    );
    return;
  }
  const parsed = PostEditInputSchema.safeParse(parsedJson);
  if (!parsed.success) {
    process.stdout.write(
      `${JSON.stringify({ decision: "deny", reason: "INVALID_HOOK_INPUT: hook stdin must contain non-empty string 'path'" })}\n`,
    );
    return;
  }
  if (parsed.data.path.includes("\0")) {
    process.stdout.write(`${JSON.stringify({ decision: "allow", warnings: [] })}\n`);
    return;
  }

  const ctx = await resolveRepoContext(repoArg);
  const realRepo = resolveNativeRealPath(ctx.repoPath);
  const absTarget = path.resolve(realRepo, parsed.data.path);
  const lexFromRoot = path.relative(realRepo, absTarget);
  const relPath =
    !lexFromRoot.startsWith("..") && !path.isAbsolute(lexFromRoot)
      ? normalizeRepoRelPath(lexFromRoot)
      : path.basename(parsed.data.path);

  let content = parsed.data.content;
  if (content === undefined) {
    if (
      !lexFromRoot.startsWith("..") &&
      !path.isAbsolute(lexFromRoot) &&
      isInsideRoot(realRepo, absTarget)
    ) {
      try {
        const stat = lstatSync(absTarget);
        if (!stat.isSymbolicLink() && stat.isFile() && stat.size <= MAX_POST_EDIT_FILE_BYTES) {
          content = readFileSync(absTarget, "utf8");
        }
      } catch {
        content = undefined;
      }
    }
  }

  const warnings = content !== undefined ? await scanSingleFileAntiGoodhart(relPath, content) : [];
  process.stdout.write(`${JSON.stringify({ decision: "allow", warnings })}\n`);
}

async function runPreCommitHook(repoArg?: string): Promise<void> {
  const ctx = await resolveRepoContext(repoArg);
  let sessionBaseSha: string | null = null;
  let openDebtBlockingIds: readonly string[] = [];
  const blockingBranches = new Set<string>();

  if (existsSync(ctx.dbPath)) {
    try {
      const opened = await openLedgerLazy(ctx.dbPath);
      try {
        const session = opened.ledger.getLatestSession(ctx.canonicalRepoRoot);
        const branchesToCheck: string[] = [ctx.branch];
        if (session !== null) {
          sessionBaseSha = session.baseSha;
          if (session.targetBranch !== ctx.branch) {
            branchesToCheck.push(session.targetBranch);
          }
        }
        const blockingIdSet = new Set<string>();
        for (const branch of branchesToCheck) {
          const debts = opened.ledger.listDebts({
            repoPath: ctx.canonicalRepoRoot,
            targetBranch: branch,
            onlyOpen: true,
          });
          const promo = evaluateBranchPromotion({
            debts,
            repoPath: ctx.canonicalRepoRoot,
            targetBranch: branch,
          });
          if (!promo.allowed) {
            blockingBranches.add(branch);
            for (const id of promo.blockingDebtIds) {
              blockingIdSet.add(id);
            }
          }
        }
        openDebtBlockingIds = [...blockingIdSet];
      } finally {
        opened.close();
      }
    } catch (err) {
      const msg = (err instanceof Error ? err.message : String(err))
        .replace(/\s+/gu, " ")
        .trim()
        .slice(0, 200);
      process.stdout.write(`pre-commit: deny (LEDGER_CORRUPT: ${msg})\n`);
      process.exitCode = 1;
      return;
    }
  }

  const headSha = ctx.isGitRepo ? await readHeadSha(ctx.repoPath) : null;
  const trustedBaseRef = sessionBaseSha ?? headSha;
  if (ctx.isGitRepo && (await isBelayConfigDirty(ctx.repoPath, trustedBaseRef))) {
    await recordHookProtectedViolation(ctx, ctx.repoPath, [".belay/config.json"], "pre_commit");
    process.stdout.write(
      "pre-commit: deny (PROTECTED_CONFIG_DIRTY: .belay/config.json is modified or untracked)\n",
    );
    process.exitCode = 1;
    return;
  }

  const config = loadBelayConfig(ctx.repoPath);
  const report = ctx.isGitRepo
    ? await evaluateAntiGoodhart({
        repoPath: ctx.repoPath,
        ...(sessionBaseSha !== null ? { baseRef: sessionBaseSha } : {}),
        config,
      })
    : { baseRef: null, findings: [], hasBlocking: false, degradedLanguages: [] };

  const protectedPathFindings = report.findings
    .filter((finding) => finding.ruleId === "protected_path")
    .map((finding) => finding.path);
  if (protectedPathFindings.length > 0) {
    await recordHookProtectedViolation(ctx, ctx.repoPath, protectedPathFindings, "pre_commit");
  }

  const lines: string[] = [];
  if (report.hasBlocking) {
    lines.push(`pre-commit: deny anti_goodhart_blocking=true findings=${report.findings.length}`);
    for (const f of report.findings) {
      const loc = f.line !== undefined ? `${f.path}:${f.line}` : f.path;
      lines.push(`  [${f.severity}] ${f.ruleId} ${loc}: ${f.evidence}`);
    }
  }
  if (openDebtBlockingIds.length > 0) {
    lines.push(
      `pre-commit: deny open_branch_debt branch=${[...blockingBranches].join(",")} debts=${openDebtBlockingIds.join(",")}`,
    );
  }

  if (lines.length > 0) {
    process.stdout.write(`${lines.join("\n")}\n`);
    process.exitCode = 1;
    return;
  }
  if (
    protectedPathFindings.length === 0 &&
    ctx.isGitRepo &&
    ctx.repoPath === ctx.canonicalRepoRoot
  ) {
    await clearHookProtectedViolation(ctx, ctx.repoPath, "pre_commit");
  }
  process.stdout.write("pre-commit: allow\n");
}

export function registerHookCommands(program: Command): void {
  const hook = program
    .command("hook")
    .description("Agent hook entrypoints (pre-edit, post-edit, pre-commit, stop)");

  hook
    .command("pre-edit")
    .description("Validate target edit path against protectedGlobs and scopeGlobs")
    .option("--repo <path>", "Repository path")
    .action(async (opts: { repo?: string }) => {
      await runPreEditHook(opts.repo);
    });

  hook
    .command("post-edit")
    .description("Run fast single-file AST Anti-Goodhart scan (zero SQLite import)")
    .option("--repo <path>", "Repository path")
    .action(async (opts: { repo?: string }) => {
      await runPostEditHook(opts.repo);
    });

  hook
    .command("pre-commit")
    .description("Run full scrubbed-env Anti-Goodhart audit and open branch debt check")
    .option("--repo <path>", "Repository path")
    .action(async (opts: { repo?: string }) => {
      await runPreCommitHook(opts.repo);
    });

  hook
    .command("stop")
    .description("Check all active sessions for unresolved verification blockers")
    .option("--repo <path>", "Repository path")
    .option("--session <id>", "Target session ID")
    .action(async (opts: { repo?: string; session?: string }) => {
      await runHookStop(opts);
    });
}
