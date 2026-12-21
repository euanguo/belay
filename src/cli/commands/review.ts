import path from "node:path";
import type { Command } from "commander";
import {
  createLocalHostPort,
  createLocalHostRouter,
  isBelayConfigDirty,
  loadBelayConfig,
} from "../../adapters/local/host.ts";
import { createLocalClock, createLocalHash } from "../../adapters/local/runtime.ts";
import { createSubprocessVerifier } from "../../adapters/local/subprocess-verifier.ts";
import { BelayServiceError, createReviewService } from "../../core/index.ts";
import {
  FindingSeveritySchema,
  type LensTag,
  LensTagSchema,
  ReviewDiffScopeInputSchema,
  ReviewFindingStatusSchema,
  ReviewIsolationModeSchema,
  ReviewRoundModeSchema,
} from "../../domain/index.ts";
import { readHeadSha } from "../../host/index.ts";
import { CliError, openStoresLazy, resolveRepoContext } from "../shared.ts";

function collectOption(value: string, previous: string[]): string[] {
  return [...previous, value];
}

function parseSeatOption(raw: string): {
  readonly seatKey: string;
  readonly templateId: string;
  readonly lens?: LensTag;
} {
  const parts = raw.split(":");
  if (parts.length < 2 || parts.length > 3) {
    throw new CliError("INVALID_INPUT", "--seat must be <key:template[:lens]>");
  }
  const seatKey = (parts[0] ?? "").trim();
  const templateId = (parts[1] ?? "").trim();
  if (seatKey.length === 0 || templateId.length === 0) {
    throw new CliError("INVALID_INPUT", "--seat requires non-empty key and template");
  }
  const lensRaw = parts[2]?.trim();
  return {
    seatKey,
    templateId,
    ...(lensRaw !== undefined && lensRaw.length > 0 ? { lens: LensTagSchema.parse(lensRaw) } : {}),
  };
}

export function registerReviewCommands(program: Command): void {
  const review = program
    .command("review")
    .description("Manage blind review rounds, findings, and disputes");

  review
    .command("start")
    .description(
      "Start a blind review round (uses trusted verifierTemplates via --template or --seat)",
    )
    .option("--isolation <mode>", "snapshot | inplace", "snapshot")
    .option("--mode <mode>", "review | disprove", "review")
    .option(
      "--target <findingKey>",
      "Repeatable target finding key (disprove mode)",
      collectOption,
      [],
    )
    .option("--template <name>", "Verifier template name from trusted .belay/config.json")
    .option("--seat-key <key>", "Seat key when starting via --template", "seat-1")
    .option("--seat <key:template[:lens]>", "Repeatable seat spec", collectOption, [])
    .option("--intent <text>", "Round intent (<= 500 chars)")
    .option("--diff-scope <scope>", "Diff window: wave | session", "wave")
    .option("--instructions-file <relPath>", "Snapshot instructions file for seats")
    .option("--skill <name>", "Repeatable audited skill name", collectOption, [])
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(
      async (opts: {
        isolation?: string;
        mode?: string;
        target?: string[];
        template?: string;
        seatKey?: string;
        seat?: string[];
        intent?: string;
        diffScope?: string;
        instructionsFile?: string;
        skill?: string[];
        repo?: string;
        json?: boolean;
      }) => {
        const isolationMode = ReviewIsolationModeSchema.parse(opts.isolation ?? "snapshot");
        const mode = ReviewRoundModeSchema.parse(opts.mode ?? "review");
        const diffScope = ReviewDiffScopeInputSchema.parse(opts.diffScope ?? "wave");
        const targetFindingKeys = opts.target ?? [];
        const seatOptions = opts.seat ?? [];
        if (seatOptions.length > 0 && opts.template !== undefined) {
          throw new CliError("INVALID_INPUT", "Use either --seat or --template, not both.");
        }
        const requestedSeats = seatOptions.map(parseSeatOption);
        if (opts.template !== undefined) {
          requestedSeats.push({
            seatKey: opts.seatKey?.trim() || "seat-1",
            templateId: opts.template,
          });
        }
        const skillNames = opts.skill ?? [];
        const ctx = await resolveRepoContext(opts.repo);
        const opened = await openStoresLazy(ctx.dbPath);
        try {
          const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
          if (!session) {
            throw new CliError("NO_SESSION", "run `belay init` first.");
          }
          const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
          let verifier: ReturnType<typeof createSubprocessVerifier> | undefined;
          let seats: {
            readonly seatKey: string;
            readonly templateId: string;
            readonly lens?: LensTag;
            readonly instructionsFile?: string;
            readonly skillNames?: readonly string[];
          }[] = [];
          if (requestedSeats.length > 0) {
            const headSha = ctx.isGitRepo ? await readHeadSha(ctx.repoPath) : null;
            if (
              ctx.isGitRepo &&
              (await isBelayConfigDirty(ctx.repoPath, session.baseSha ?? headSha))
            ) {
              throw new BelayServiceError(
                "PROTECTED_CONFIG_DIRTY",
                ".belay/config.json is untracked, ignored, symlinked, or modified since baseSha",
              );
            }
            const config = loadBelayConfig(ctx.repoPath);
            const templates = config.verifierTemplates;
            for (const seat of requestedSeats) {
              const template =
                templates !== undefined && Object.hasOwn(templates, seat.templateId)
                  ? templates[seat.templateId]
                  : undefined;
              if (template === undefined) {
                throw new CliError(
                  "TEMPLATE_NOT_FOUND",
                  `Verifier template "${seat.templateId}" is not configured in .belay/config.json#verifierTemplates`,
                );
              }
            }
            verifier = createSubprocessVerifier({ templates: templates ?? {} });
            seats = requestedSeats.map((seat) => ({
              seatKey: seat.seatKey,
              templateId: seat.templateId,
              ...(seat.lens !== undefined ? { lens: seat.lens } : {}),
              ...(opts.instructionsFile !== undefined
                ? { instructionsFile: opts.instructionsFile }
                : {}),
              ...(skillNames.length > 0 ? { skillNames } : {}),
            }));
          }
          const service = createReviewService({
            stores: opened.stores,
            hostRouter: createLocalHostRouter(host),
            clock: createLocalClock(),
            hash: createLocalHash(),
            ...(verifier !== undefined ? { verifier } : {}),
          });
          let cleanupSignals: (() => void) | undefined;
          if (verifier !== undefined) {
            const activeVerifier = verifier;
            let stopping = false;
            const handleSignal = (sig: NodeJS.Signals): void => {
              if (stopping) return;
              stopping = true;
              void activeVerifier.stopAll().finally(() => {
                cleanupSignals?.();
                process.exit(sig === "SIGINT" ? 130 : 143);
              });
            };
            const onSigint = () => handleSignal("SIGINT");
            const onSigterm = () => handleSignal("SIGTERM");
            cleanupSignals = () => {
              process.off("SIGINT", onSigint);
              process.off("SIGTERM", onSigterm);
            };
            process.on("SIGINT", onSigint);
            process.on("SIGTERM", onSigterm);
          }
          let res: Awaited<ReturnType<typeof service.start>>;
          try {
            res = await service.start({
              sessionId: session.sessionId,
              repoPath: ctx.repoPath,
              seats,
              isolationMode,
              mode,
              ...(targetFindingKeys.length > 0 ? { targetFindingKeys } : {}),
              ...(opts.intent !== undefined ? { intent: opts.intent } : {}),
              diffScope,
            });
          } catch (err) {
            cleanupSignals?.();
            if (verifier !== undefined) {
              await verifier.stopAll().catch(() => undefined);
            }
            throw err;
          }
          if (verifier !== undefined && cleanupSignals !== undefined) {
            const drop = cleanupSignals;
            void verifier.waitAll().finally(drop);
          }
          if (opts.json) {
            console.log(JSON.stringify(res, null, 2));
            return;
          }
          console.log(
            `review: ${res.round.roundId} mode=${res.round.mode ?? "review"} status=${res.round.status} diff_scope=${res.round.diffScope ?? "wave"}`,
          );
          for (const warning of res.warnings) {
            console.log(`warning: ${warning}`);
          }
        } finally {
          opened.close();
        }
      },
    );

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
          `review: ${res.round.roundId} mode=${res.round.mode ?? "review"} status=${res.round.status} isolation=${res.round.isolationMode} seats=${res.seats.length}`,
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
    .option("--status <status>", "open | fixed | disputed | disproved_candidate | closed")
    .option("--severity <severity>", "P0 | P1 | P2 | P3")
    .option("--key <findingKey>", "Filter by exact finding key")
    .option("--lens <tag>", "Filter by raisedByLenses tag")
    .option("--limit <n>", "Maximum rows to return")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(
      async (opts: {
        status?: string;
        severity?: string;
        key?: string;
        lens?: string;
        limit?: string;
        repo?: string;
        json?: boolean;
      }) => {
        const status =
          opts.status !== undefined ? ReviewFindingStatusSchema.parse(opts.status) : undefined;
        const severity =
          opts.severity !== undefined ? FindingSeveritySchema.parse(opts.severity) : undefined;
        const lens = opts.lens !== undefined ? LensTagSchema.parse(opts.lens) : undefined;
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
            ...(lens !== undefined ? { lens } : {}),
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
