import type { Command } from "commander";
import type { SkillAuditFinding } from "../../domain/index.ts";
import { auditSkillDirectory, discoverAndAuditSkills } from "../../host/index.ts";
import { resolveRepoContext } from "../shared.ts";

export function registerSkillCommands(program: Command): void {
  const skill = program.command("skill").description("Discover and audit agentskills.io bundles");

  skill
    .command("list")
    .description("List discovered skills from .agents/skills, optional global root, and lockfile")
    .option("--repo <path>", "Repository path")
    .option("--global", "Include ~/.agents/skills")
    .option("--json", "Emit JSON output")
    .action(async (opts: { repo?: string; global?: boolean; json?: boolean }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const discovered = discoverAndAuditSkills({
        repoPath: ctx.repoPath,
        includeGlobal: opts.global === true,
      });
      if (opts.json) {
        console.log(
          JSON.stringify(
            discovered.bundles.map((b) => ({
              name: b.name,
              source: b.source,
              rootDir: b.rootDir,
              sha256: b.contentSha256,
              findings: b.auditFindings.length,
            })),
            null,
            2,
          ),
        );
        return;
      }
      console.log(`skills[${discovered.bundles.length}]:`);
      for (const b of discovered.bundles) {
        console.log(
          `  ${b.name} | ${b.source} | findings=${b.auditFindings.length} | ${b.rootDir}`,
        );
      }
    });

  skill
    .command("audit")
    .description("Audit a skill directory or all discovered repository skills")
    .argument("[path]", "Optional skill directory path")
    .option("--repo <path>", "Repository path")
    .option("--strict", "Treat warn findings as blocking")
    .option("--json", "Emit JSON output")
    .action(
      async (
        targetPath: string | undefined,
        opts: { repo?: string; strict?: boolean; json?: boolean },
      ) => {
        const ctx = await resolveRepoContext(opts.repo);
        const allFindings: SkillAuditFinding[] = [];
        if (targetPath !== undefined) {
          const result = auditSkillDirectory({
            repoPath: ctx.repoPath,
            dirPath: targetPath,
          });
          allFindings.push(...result.auditFindings);
        } else {
          const discovered = discoverAndAuditSkills({ repoPath: ctx.repoPath });
          allFindings.push(...discovered.lockfileFindings);
          for (const bundle of discovered.bundles) {
            allFindings.push(...bundle.auditFindings);
          }
        }

        const hasError = allFindings.some((f) => f.severity === "error");
        const hasWarn = allFindings.some((f) => f.severity === "warn");
        const failed = hasError || (opts.strict === true && hasWarn);

        if (opts.json) {
          console.log(JSON.stringify({ failed, findings: allFindings }, null, 2));
        } else {
          console.log(`skill audit: findings=${allFindings.length} failed=${failed}`);
          for (const f of allFindings) {
            console.log(`  [${f.severity}] ${f.ruleId} ${f.file}: ${f.evidence}`);
          }
        }
        if (failed) {
          process.exitCode = 1;
        }
      },
    );
}
