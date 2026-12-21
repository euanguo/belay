import path from "node:path";
import type { Command } from "commander";
import { createLocalHostPort, createLocalHostRouter } from "../../adapters/local/host.ts";
import { createLocalClock, createLocalHash } from "../../adapters/local/runtime.ts";
import { createLocalSpillPort } from "../../adapters/local/spill.ts";
import { createDecisionService, formatToonTable } from "../../core/index.ts";
import {
  type DecisionEvidenceRef,
  DecisionEvidenceRefSchema,
  DecisionIdSchema,
  type DecisionInput,
  DecisionKindSchema,
  DecisionOutcomeSchema,
  ReversibilitySchema,
  SessionIdSchema,
} from "../../domain/index.ts";
import { readHeadSha } from "../../host/index.ts";
import {
  CliError,
  type OpenedStores,
  openStoresLazy,
  type RepoContext,
  resolveRepoContext,
} from "../shared.ts";

async function openDecisionRuntime(opts: { readonly repo?: string }) {
  const ctx = await resolveRepoContext(opts.repo);
  const opened = await openStoresLazy(ctx.dbPath);
  const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
  const service = createDecisionService({
    stores: opened.stores,
    hostRouter: createLocalHostRouter(host),
    clock: createLocalClock(),
    hash: createLocalHash(),
    spillPort: createLocalSpillPort(path.dirname(ctx.dbPath)),
  });
  return { ctx, opened, service };
}

function resolveCliSession(opened: OpenedStores, ctx: RepoContext, rawSessionId?: string) {
  const session =
    rawSessionId !== undefined
      ? opened.stores.ledger.getSessionById(SessionIdSchema.parse(rawSessionId))
      : opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
  if (session === null) {
    throw new CliError("NO_SESSION", "run `belay init` first.");
  }
  return session;
}

function parseEvidence(opts: {
  readonly evidenceKind?: string;
  readonly evidenceRef?: string;
  readonly evidenceSha?: string;
}): DecisionEvidenceRef | undefined {
  if (opts.evidenceKind === undefined && opts.evidenceRef === undefined) return undefined;
  if (opts.evidenceKind === undefined || opts.evidenceRef === undefined) {
    throw new CliError(
      "INVALID_INPUT",
      "--evidence-kind and --evidence-ref must be provided together.",
    );
  }
  return DecisionEvidenceRefSchema.parse({
    kind: opts.evidenceKind,
    ref: opts.evidenceRef,
    ...(opts.evidenceSha !== undefined ? { sha: opts.evidenceSha } : {}),
  });
}

export function registerDecisionCommands(program: Command): void {
  program
    .command("resume")
    .description("Render the compact deterministic resume capsule (Dead-End Guard included)")
    .option("--detailed", "Use the detailed 4,000-byte budget")
    .option("--json", "Emit JSON output")
    .option("--repo <path>", "Repository path")
    .option("--session <id>", "Session ID")
    .action(
      async (opts: { detailed?: boolean; json?: boolean; repo?: string; session?: string }) => {
        const runtime = await openDecisionRuntime(opts);
        try {
          const session = resolveCliSession(runtime.opened, runtime.ctx, opts.session);
          const format = opts.detailed === true ? "detailed" : "concise";
          const capsule = await runtime.service.buildResume({
            sessionId: session.sessionId,
            format,
          });
          if (opts.json === true) {
            console.log(JSON.stringify({ sessionId: session.sessionId, format, capsule }, null, 2));
            return;
          }
          console.log(capsule);
        } finally {
          runtime.opened.close();
        }
      },
    );

  const decision = program.command("decision").description("Append immutable decisions");
  decision
    .command("add")
    .description("Append an immutable decision (actorKind is derived server-side)")
    .requiredOption("--kind <kind>", "decision | experiment")
    .requiredOption("--outcome <outcome>", "accepted | rejected | reverted | blocked | open")
    .requiredOption("--reversibility <level>", "two_way | one_way")
    .requiredOption("--title <text>", "Decision title (1..120 chars)")
    .requiredOption("--rationale <text>", "Decision rationale (4..600 chars)")
    .option(
      "--evidence-kind <kind>",
      "gate | review | commit | debt | decision | receipt | finding | file | test",
    )
    .option("--evidence-ref <ref>", "Structured evidence reference")
    .option("--evidence-sha <sha>", "Optional git SHA for the evidence reference")
    .option("--supersedes <id>", "Decision ID to supersede")
    .option("--repo <path>", "Repository path")
    .option("--session <id>", "Session ID")
    .action(
      async (opts: {
        kind: string;
        outcome: string;
        reversibility: string;
        title: string;
        rationale: string;
        evidenceKind?: string;
        evidenceRef?: string;
        evidenceSha?: string;
        supersedes?: string;
        repo?: string;
        session?: string;
      }) => {
        const evidenceRef = parseEvidence(opts);
        const supersedesId =
          opts.supersedes !== undefined ? DecisionIdSchema.parse(opts.supersedes) : undefined;
        const input: DecisionInput = {
          kind: DecisionKindSchema.parse(opts.kind),
          outcome: DecisionOutcomeSchema.parse(opts.outcome),
          reversibility: ReversibilitySchema.parse(opts.reversibility),
          title: opts.title,
          rationale: opts.rationale,
          ...(evidenceRef !== undefined ? { evidenceRef } : {}),
          ...(supersedesId !== undefined ? { supersedesId } : {}),
        };
        const runtime = await openDecisionRuntime(opts);
        try {
          const session = resolveCliSession(runtime.opened, runtime.ctx, opts.session);
          const headSha = runtime.ctx.isGitRepo ? await readHeadSha(runtime.ctx.repoPath) : null;
          const result = runtime.service.add({
            sessionId: session.sessionId,
            actorKind: "agent",
            decision: input,
            headSha,
          });
          console.log(
            `decision: ${result.decision.decisionId} seq=${result.decision.seq} kind=${result.decision.kind} outcome=${result.decision.outcome} rev=${result.decision.reversibility}`,
          );
          if (result.warning !== null) console.log(`warning: ${result.warning}`);
        } finally {
          runtime.opened.close();
        }
      },
    );

  decision
    .command("list")
    .description("List immutable decisions for the active session")
    .option("--active", "Only unsuperseded decisions")
    .option("--kind <kind>", "decision | experiment")
    .option("--outcome <outcome>", "accepted | rejected | reverted | blocked | open")
    .option("--reversibility <level>", "two_way | one_way")
    .option("--limit <n>", "Maximum rows")
    .option("--json", "Emit JSON output")
    .option("--repo <path>", "Repository path")
    .option("--session <id>", "Session ID")
    .action(
      async (opts: {
        active?: boolean;
        kind?: string;
        outcome?: string;
        reversibility?: string;
        limit?: string;
        json?: boolean;
        repo?: string;
        session?: string;
      }) => {
        const runtime = await openDecisionRuntime(opts);
        try {
          const session = resolveCliSession(runtime.opened, runtime.ctx, opts.session);
          let limit: number | undefined;
          if (opts.limit !== undefined) {
            const parsedLimit = Number(opts.limit);
            if (!Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > 500) {
              throw new CliError("INVALID_INPUT", "--limit must be an integer between 1 and 500.");
            }
            limit = parsedLimit;
          }
          const rows = runtime.service.list({
            sessionId: session.sessionId,
            ...(opts.active === true ? { onlyActive: true } : {}),
            ...(opts.kind !== undefined ? { kind: DecisionKindSchema.parse(opts.kind) } : {}),
            ...(opts.outcome !== undefined
              ? { outcome: DecisionOutcomeSchema.parse(opts.outcome) }
              : {}),
            ...(opts.reversibility !== undefined
              ? { reversibility: ReversibilitySchema.parse(opts.reversibility) }
              : {}),
            ...(limit !== undefined ? { limit } : {}),
          });
          if (opts.json === true) {
            console.log(JSON.stringify(rows, null, 2));
            return;
          }
          console.log(
            formatToonTable(
              "decisions",
              ["id", "seq", "kind", "outcome", "rev", "actor", "title"],
              rows.map((row) => [
                row.decisionId,
                row.seq,
                row.kind,
                row.outcome,
                row.reversibility,
                row.actorKind,
                row.title,
              ]),
            ),
          );
        } finally {
          runtime.opened.close();
        }
      },
    );
}
