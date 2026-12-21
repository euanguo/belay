import { existsSync } from "node:fs";
import type { Command } from "commander";
import { isBelayConfigDirty, loadBelayConfig } from "../../adapters/local/host.ts";
import {
  captureArtifactFingerprint,
  evaluateAntiGoodhart,
  hashArtifactFingerprint,
  readHeadSha,
} from "../../host/index.ts";
import { clearHookProtectedViolation, recordHookProtectedViolation } from "../hook-protected.ts";
import { detectDefaultAuditBase, resolveRepoContext } from "../shared.ts";
import { registerAcceptCommands } from "./accept.ts";
import { registerKeysCommands } from "./keys.ts";

function collectList(value: string, previous: string[]): string[] {
  return [...previous, value];
}

export function registerVerifyCommands(program: Command): void {
  program
    .command("fingerprint")
    .description(
      "Capture deterministic workspace fingerprint (HEAD, tree, dirty, untracked, ignored)",
    )
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { repo?: string; json?: boolean }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const fp = await captureArtifactFingerprint(ctx.repoPath);
      const digest = hashArtifactFingerprint(fp);
      if (opts.json) {
        console.log(JSON.stringify({ ...fp, digest }, null, 2));
        return;
      }
      console.log(
        [
          `fingerprint: ${digest}`,
          `head: ${fp.headSha ?? "unborn"} tree=${fp.treeSha ?? "none"} dirty=${fp.dirty}`,
          `digests: status=${fp.statusDigest.slice(0, 12)} untracked=${fp.untrackedDigest.slice(0, 12)} ignored=${fp.ignoredDigest.slice(0, 12)}`,
        ].join("\n"),
      );
    });

  program
    .command("audit")
    .description("Run AST Anti-Goodhart audit against session baseSha or HEAD")
    .option("--repo <path>", "Repository path")
    .option("--base <ref>", "Git base ref override (defaults to active session baseSha or HEAD)")
    .option("--scope <glob>", "Allowed scope glob (repeatable)", collectList, [])
    .option("--strict-langs", "Treat missing optional tree-sitter grammars as blocking")
    .option("--json", "Emit JSON output")
    .action(
      async (opts: {
        repo?: string;
        base?: string;
        scope: string[];
        strictLangs?: boolean;
        json?: boolean;
      }) => {
        const ctx = await resolveRepoContext(opts.repo);
        const defaultBase = await detectDefaultAuditBase(ctx);
        const baseRef = opts.base ?? defaultBase;
        const headSha = ctx.isGitRepo ? await readHeadSha(ctx.repoPath) : null;
        const configDirty =
          ctx.isGitRepo && (await isBelayConfigDirty(ctx.repoPath, defaultBase ?? headSha));
        const hasDb = existsSync(ctx.dbPath);
        let config: ReturnType<typeof loadBelayConfig>;
        try {
          config = loadBelayConfig(ctx.repoPath);
        } catch (error) {
          if (hasDb && configDirty) {
            await recordHookProtectedViolation(ctx, ctx.repoPath, [".belay/config.json"], "audit");
          }
          throw error;
        }
        const report = await evaluateAntiGoodhart({
          repoPath: ctx.repoPath,
          ...(baseRef !== undefined ? { baseRef } : {}),
          config,
          ...(opts.scope.length > 0 ? { scopeGlobs: opts.scope } : {}),
          strictLangs: opts.strictLangs === true,
        });
        const protectedPaths = report.findings
          .filter((finding) => finding.ruleId === "protected_path")
          .map((finding) => finding.path);
        if (hasDb) {
          const violationPaths = [
            ...new Set([...(configDirty ? [".belay/config.json"] : []), ...protectedPaths]),
          ].sort();
          if (violationPaths.length > 0) {
            await recordHookProtectedViolation(ctx, ctx.repoPath, violationPaths, "audit");
          } else if (
            opts.base === undefined &&
            opts.scope.length === 0 &&
            ctx.isGitRepo &&
            ctx.repoPath === ctx.canonicalRepoRoot
          ) {
            await clearHookProtectedViolation(ctx, ctx.repoPath, "audit");
          }
        }
        if (opts.json) {
          console.log(JSON.stringify(report, null, 2));
        } else {
          console.log(
            `audit: base=${report.baseRef ?? "unborn"} findings=${report.findings.length} blocking=${report.hasBlocking}${
              report.degradedLanguages.length > 0
                ? ` degraded=${report.degradedLanguages.join(",")}`
                : ""
            }`,
          );
          for (const f of report.findings) {
            const loc = f.line !== undefined ? `${f.path}:${f.line}` : f.path;
            const sym = f.symbol !== undefined ? ` (${f.symbol})` : "";
            console.log(`  [${f.severity}] ${f.ruleId} ${loc}${sym}: ${f.evidence}`);
          }
        }
        if (report.hasBlocking) {
          process.exitCode = 1;
        }
      },
    );

  registerAcceptCommands(program);
  registerKeysCommands(program);
}
