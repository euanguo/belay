#!/usr/bin/env node
import { Command } from "commander";
import { BELAY_BRANDING } from "../domain/index.ts";
import { registerCoreCommands } from "./commands/core.ts";
import { registerSkillCommands } from "./commands/skill.ts";
import { registerVerifyCommands } from "./commands/verify.ts";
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
  registerVerifyCommands(program);
  registerSkillCommands(program);

  await program.parseAsync(process.argv);
}

main().catch((error: unknown) => {
  const formatted = formatCliError(error);
  console.error(formatted.message);
  process.exitCode = formatted.exitCode;
});
