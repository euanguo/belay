import path from "node:path";
import type { Command } from "commander";
import { createLocalHostPort, createLocalHostRouter } from "../../adapters/local/host.ts";
import { createLocalClock, createLocalHash } from "../../adapters/local/runtime.ts";
import { createGateService } from "../../core/index.ts";
import { GateTierSchema } from "../../domain/index.ts";
import { CliError, openStoresLazy, resolveRepoContext } from "../shared.ts";

function parseWaitSeconds(raw?: string): number | undefined {
  if (raw === undefined) return undefined;
  const num = Number(raw);
  if (!Number.isFinite(num) || num < 0 || num > 3600) {
    throw new CliError("INVALID_INPUT", "--wait must be a number between 0 and 3600 seconds.");
  }
  return num;
}

export function registerGateCommands(program: Command): void {
  const gate = program.command("gate").description("Run and inspect detached verification gates");

  gate
    .command("run")
    .description("Start a detached gate tier from .belay/config.json#gates")
    .requiredOption("--tier <tier>", "fast | milestone | holdout")
    .option("--wait <sec>", "Wait up to N seconds for completion")
    .option("--force", "Bypass fresh-passed gate reuse")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(
      async (opts: {
        tier: string;
        wait?: string;
        force?: boolean;
        repo?: string;
        json?: boolean;
      }) => {
        const tier = GateTierSchema.parse(opts.tier);
        const waitSec = parseWaitSeconds(opts.wait);
        const ctx = await resolveRepoContext(opts.repo);
        const opened = await openStoresLazy(ctx.dbPath);
        try {
          const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
          if (!session) {
            throw new CliError("NO_SESSION", "run `belay init` first.");
          }
          const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
          const service = createGateService({
            stores: opened.stores,
            hostRouter: createLocalHostRouter(host),
            clock: createLocalClock(),
            hash: createLocalHash(),
          });
          const res = await service.run({
            sessionId: session.sessionId,
            repoPath: ctx.repoPath,
            tier,
            ...(waitSec !== undefined ? { waitSec } : {}),
            ...(opts.force === true ? { force: true } : {}),
          });
          if (opts.json) {
            console.log(JSON.stringify(res, null, 2));
          } else {
            console.log(
              `gate: ${res.ledger.ledgerId} tier=${res.ledger.tier} status=${res.ledger.status} reused=${res.reused} asyncWakeup=${res.asyncWakeup}${
                res.ledger.jobId ? ` job=${res.ledger.jobId}` : ""
              }`,
            );
          }
          if (
            res.ledger.status === "failed" ||
            res.ledger.status === "timed_out" ||
            res.ledger.status === "cancelled"
          ) {
            process.exitCode = 1;
          }
        } finally {
          opened.close();
        }
      },
    );

  gate
    .command("status")
    .description("Check status of a gate ledger (latest by default)")
    .option("--id <ledgerId>", "Gate ledger ID")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { id?: string; repo?: string; json?: boolean }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openStoresLazy(ctx.dbPath);
      try {
        const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
        if (!session) {
          throw new CliError("NO_SESSION", "run `belay init` first.");
        }
        const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
        const service = createGateService({
          stores: opened.stores,
          hostRouter: createLocalHostRouter(host),
          clock: createLocalClock(),
          hash: createLocalHash(),
        });
        const ledger = await service.status({
          sessionId: session.sessionId,
          ...(opts.id !== undefined ? { ledgerId: opts.id } : {}),
        });
        if (opts.json) {
          console.log(JSON.stringify(ledger, null, 2));
          return;
        }
        console.log(
          `gate: ${ledger.ledgerId} tier=${ledger.tier} status=${ledger.status}${
            ledger.jobId ? ` job=${ledger.jobId}` : ""
          }${ledger.logPath ? ` log=${ledger.logPath}` : ""}`,
        );
      } finally {
        opened.close();
      }
    });

  gate
    .command("cancel")
    .description("Cancel a running detached gate job")
    .requiredOption("--id <ledgerId>", "Gate ledger ID")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { id: string; repo?: string; json?: boolean }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openStoresLazy(ctx.dbPath);
      try {
        const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
        if (!session) {
          throw new CliError("NO_SESSION", "run `belay init` first.");
        }
        const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
        const service = createGateService({
          stores: opened.stores,
          hostRouter: createLocalHostRouter(host),
          clock: createLocalClock(),
          hash: createLocalHash(),
        });
        const ledger = await service.cancel({
          sessionId: session.sessionId,
          ledgerId: opts.id,
        });
        if (opts.json) {
          console.log(JSON.stringify(ledger, null, 2));
          return;
        }
        console.log(`gate: ${ledger.ledgerId} status=${ledger.status}`);
      } finally {
        opened.close();
      }
    });
}
