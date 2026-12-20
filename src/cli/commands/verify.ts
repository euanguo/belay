import type { Command } from "commander";
import { loadBelayConfig } from "../../adapters/local/host.ts";
import {
  captureArtifactFingerprint,
  evaluateAntiGoodhart,
  hashArtifactFingerprint,
} from "../../host/index.ts";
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
        const config = loadBelayConfig(ctx.repoPath);
        const baseRef = opts.base ?? (await detectDefaultAuditBase(ctx));
        const report = await evaluateAntiGoodhart({
          repoPath: ctx.repoPath,
          ...(baseRef !== undefined ? { baseRef } : {}),
          config,
          ...(opts.scope.length > 0 ? { scopeGlobs: opts.scope } : {}),
          strictLangs: opts.strictLangs === true,
        });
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
