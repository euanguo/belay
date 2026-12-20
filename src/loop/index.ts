#!/usr/bin/env node
import { Command } from "commander";
import { registerLoopSubcommands } from "../cli/commands/loop.ts";
import { formatCliError } from "../cli/shared.ts";
import { BELAY_BRANDING } from "../domain/index.ts";

async function main(): Promise<void> {
  const program = new Command();
  program
    .name(`${BELAY_BRANDING.cliBin}-loop`)
    .description(`${BELAY_BRANDING.displayName} — minimal Mode B fresh-context loop runner`)
    .showHelpAfterError(false);

  registerLoopSubcommands(program);
  await program.parseAsync(process.argv);
}

main().catch((error: unknown) => {
  const formatted = formatCliError(error);
  console.error(formatted.message);
  process.exitCode = formatted.exitCode;
});
