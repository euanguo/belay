#!/usr/bin/env node
import { Command } from "commander";
import { BELAY_BRANDING } from "../domain/index.ts";
import { registerCoreCommands } from "./commands/core.ts";
import { registerDecisionCommands } from "./commands/decision.ts";
import { registerGateCommands } from "./commands/gate.ts";
import { registerLoopCommands } from "./commands/loop.ts";
import { registerReviewCommands } from "./commands/review.ts";
import { registerSkillCommands } from "./commands/skill.ts";
import { registerVerifyCommands } from "./commands/verify.ts";
import { registerWorkspaceCommands } from "./commands/workspace.ts";
import { registerHookCommands } from "./hooks.ts";
import { formatCliError } from "./shared.ts";

async function main(): Promise<void> {
  const program = new Command();
  program
    .name(BELAY_BRANDING.cliBin)
    .description(
      `${BELAY_BRANDING.displayName} — minimal deterministic verification & anti-drift harness`,
    )
    .showHelpAfterError(false);

  registerCoreCommands(program);
  registerDecisionCommands(program);
  registerVerifyCommands(program);
  registerSkillCommands(program);
  registerGateCommands(program);
  registerLoopCommands(program);
  registerReviewCommands(program);
  registerWorkspaceCommands(program);
  registerHookCommands(program);

  await program.parseAsync(process.argv);
}

main().catch((error: unknown) => {
  const formatted = formatCliError(error);
  console.error(formatted.message);
  process.exitCode = formatted.exitCode;
});
