import path from "node:path";
import type { Command } from "commander";
import { createLocalHostPort, createLocalHostRouter } from "../../adapters/local/host.ts";
import { createLocalClock, createLocalHash } from "../../adapters/local/runtime.ts";
import { createReviewService } from "../../core/index.ts";
import {
  FindingSeveritySchema,
  ReviewFindingStatusSchema,
  ReviewIsolationModeSchema,
} from "../../domain/index.ts";
import { CliError, openStoresLazy, resolveRepoContext } from "../shared.ts";

export function registerReviewCommands(program: Command): void {
  const review = program
    .command("review")
    .description("Manage blind review rounds, findings, and disputes");

  review
    .command("start")
    .description("Start a blind review round (requires configured VerifierPort in Wave 3)")
    .option("--isolation <mode>", "snapshot | inplace", "snapshot")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { isolation?: string; repo?: string; json?: boolean }) => {
      const isolationMode = ReviewIsolationModeSchema.parse(opts.isolation ?? "snapshot");
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openStoresLazy(ctx.dbPath);
      try {
        const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
        if (!session) {
          throw new CliError("NO_SESSION", "run `belay init` first.");
        }
        const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
        const service = createReviewService({
          stores: opened.stores,
          hostRouter: createLocalHostRouter(host),
          clock: createLocalClock(),
          hash: createLocalHash(),
        });
        const res = await service.start({
          sessionId: session.sessionId,
          repoPath: ctx.repoPath,
          seats: [],
          isolationMode,
        });
        if (opts.json) {
          console.log(JSON.stringify(res, null, 2));
          return;
        }
        console.log(`review: ${res.round.roundId} status=${res.round.status}`);
      } finally {
        opened.close();
      }
    });

  review
    .command("status")
    .description("Show status of a review round (latest by default)")
    .option("--id <roundId>", "Review round ID")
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
        const service = createReviewService({
          stores: opened.stores,
          hostRouter: createLocalHostRouter(host),
          clock: createLocalClock(),
          hash: createLocalHash(),
        });
        const res = service.status({
          sessionId: session.sessionId,
          ...(opts.id !== undefined ? { roundId: opts.id } : {}),
        });
        if (opts.json) {
          console.log(JSON.stringify(res, null, 2));
          return;
        }
        console.log(
          `review: ${res.round.roundId} status=${res.round.status} isolation=${res.round.isolationMode} seats=${res.seats.length}`,
        );
      } finally {
        opened.close();
      }
    });

  review
    .command("cancel")
    .description("Cancel a running review round and clean up its snapshot")
    .requiredOption("--id <roundId>", "Review round ID")
    .option("--reason <text>", "Cancellation reason")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { id: string; reason?: string; repo?: string; json?: boolean }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openStoresLazy(ctx.dbPath);
      try {
        const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
        if (!session) {
          throw new CliError("NO_SESSION", "run `belay init` first.");
        }
        const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
        const service = createReviewService({
          stores: opened.stores,
          hostRouter: createLocalHostRouter(host),
          clock: createLocalClock(),
          hash: createLocalHash(),
        });
        const res = await service.cancel({
          sessionId: session.sessionId,
          roundId: opts.id,
          ...(opts.reason !== undefined ? { reason: opts.reason } : {}),
        });
        if (opts.json) {
          console.log(JSON.stringify(res, null, 2));
          return;
        }
        console.log(`review: ${res.round.roundId} status=${res.round.status}`);
      } finally {
        opened.close();
      }
    });

  review
    .command("findings")
    .description("List review findings for the active session")
    .option("--status <status>", "open | fixed | disputed | closed")
    .option("--severity <severity>", "P0 | P1 | P2 | P3")
    .option("--key <findingKey>", "Filter by exact finding key")
    .option("--limit <n>", "Maximum rows to return")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(
      async (opts: {
        status?: string;
        severity?: string;
        key?: string;
        limit?: string;
        repo?: string;
        json?: boolean;
      }) => {
        const status =
          opts.status !== undefined ? ReviewFindingStatusSchema.parse(opts.status) : undefined;
        const severity =
          opts.severity !== undefined ? FindingSeveritySchema.parse(opts.severity) : undefined;
        const limit = opts.limit !== undefined ? Number(opts.limit) : undefined;
        if (limit !== undefined && (!Number.isInteger(limit) || limit < 1 || limit > 500)) {
          throw new CliError("INVALID_INPUT", "--limit must be an integer between 1 and 500.");
        }
        const ctx = await resolveRepoContext(opts.repo);
        const opened = await openStoresLazy(ctx.dbPath);
        try {
          const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
          if (!session) {
            throw new CliError("NO_SESSION", "run `belay init` first.");
          }
          const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
          const service = createReviewService({
            stores: opened.stores,
            hostRouter: createLocalHostRouter(host),
            clock: createLocalClock(),
            hash: createLocalHash(),
          });
          const rows = service.findings({
            sessionId: session.sessionId,
            ...(status !== undefined ? { status } : {}),
            ...(severity !== undefined ? { severity } : {}),
            ...(opts.key !== undefined ? { findingKey: opts.key } : {}),
            ...(limit !== undefined ? { limit } : {}),
          });
          if (opts.json) {
            console.log(JSON.stringify(rows, null, 2));
            return;
          }
          console.log(`findings[${rows.length}]:`);
          for (const f of rows) {
            console.log(`  ${f.findingKey} | ${f.severity} | ${f.status} | ${f.title}`);
          }
        } finally {
          opened.close();
        }
      },
    );

  review
    .command("dispute")
    .description("Dispute an open review finding with explicit rationale (>= 8 chars)")
    .requiredOption("--key <findingKey>", "Finding key")
    .requiredOption("--reason <text>", "Dispute reason (>= 8 chars)")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { key: string; reason: string; repo?: string; json?: boolean }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openStoresLazy(ctx.dbPath);
      try {
        const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
        if (!session) {
          throw new CliError("NO_SESSION", "run `belay init` first.");
        }
        const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
        const service = createReviewService({
          stores: opened.stores,
          hostRouter: createLocalHostRouter(host),
          clock: createLocalClock(),
          hash: createLocalHash(),
        });
        const finding = service.dispute({
          sessionId: session.sessionId,
          findingKey: opts.key,
          reason: opts.reason,
        });
        if (opts.json) {
          console.log(JSON.stringify(finding, null, 2));
          return;
        }
        console.log(
          `dispute: ${finding.findingKey} status=${finding.status} count=${finding.disputeCount}`,
        );
      } finally {
        opened.close();
      }
    });
}
