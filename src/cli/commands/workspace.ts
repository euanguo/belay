import path from "node:path";
import type { Command } from "commander";
import { createLocalHostPort, createLocalHostRouter } from "../../adapters/local/host.ts";
import { createLocalClock, createLocalHash } from "../../adapters/local/runtime.ts";
import { createWorkspaceService } from "../../core/index.ts";
import { ReversibilitySchema } from "../../domain/index.ts";
import { CliError, openStoresLazy, resolveRepoContext } from "../shared.ts";

/** Lazily imports `lease.ts` so non-DB CLI commands never load `node:sqlite`. */
async function withLazyRepoLease<T>(
  input: {
    readonly canonicalRepoRoot: string;
    readonly dbPath: string;
    readonly sessionId: string;
    readonly repoPath?: string;
    readonly allowDelegation: boolean;
  },
  fn: () => Promise<T>,
): Promise<T> {
  const { withScopedRepoLease } = await import("../../adapters/local/lease.ts");
  return withScopedRepoLease({ ...input, ownerPid: process.pid }, fn);
}

export function registerWorkspaceCommands(program: Command): void {
  const ws = program
    .command("workspace")
    .description("Manage checkpoints, rollbacks, scoped commits, and worktrees");

  ws.command("checkpoint")
    .description("Create a local checkpoint ref without mutating working tree or index")
    .option("--label <text>", "Checkpoint label")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { label?: string; repo?: string; json?: boolean }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openStoresLazy(ctx.dbPath);
      try {
        const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
        if (!session) throw new CliError("NO_SESSION", "run `belay init` first.");
        const cp = await withLazyRepoLease(
          {
            canonicalRepoRoot: ctx.canonicalRepoRoot,
            dbPath: ctx.dbPath,
            sessionId: session.sessionId,
            repoPath: ctx.repoPath,
            allowDelegation: true,
          },
          async () => {
            const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
            const service = createWorkspaceService({
              stores: opened.stores,
              hostRouter: createLocalHostRouter(host),
              clock: createLocalClock(),
              hash: createLocalHash(),
            });
            return service.checkpoint({
              sessionId: session.sessionId,
              repoPath: ctx.repoPath,
              ...(opts.label !== undefined ? { label: opts.label } : {}),
            });
          },
        );
        if (opts.json) {
          console.log(JSON.stringify(cp, null, 2));
          return;
        }
        console.log(`checkpoint: ${cp.checkpointId} sha=${cp.sha} ref=${cp.refName}`);
      } finally {
        opened.close();
      }
    });

  ws.command("rollback")
    .description("Rollback HEAD to a verified checkpoint or ancestor commit")
    .option("--sha <sha>", "Target commit SHA (defaults to session checkpointSha)")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { sha?: string; repo?: string; json?: boolean }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openStoresLazy(ctx.dbPath);
      try {
        const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
        if (!session) throw new CliError("NO_SESSION", "run `belay init` first.");
        const res = await withLazyRepoLease(
          {
            canonicalRepoRoot: ctx.canonicalRepoRoot,
            dbPath: ctx.dbPath,
            sessionId: session.sessionId,
            repoPath: ctx.repoPath,
            allowDelegation: true,
          },
          async () => {
            const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
            const service = createWorkspaceService({
              stores: opened.stores,
              hostRouter: createLocalHostRouter(host),
              clock: createLocalClock(),
              hash: createLocalHash(),
            });
            return service.rollback({
              sessionId: session.sessionId,
              repoPath: ctx.repoPath,
              ...(opts.sha !== undefined ? { targetSha: opts.sha } : {}),
            });
          },
        );
        if (opts.json) {
          console.log(JSON.stringify(res, null, 2));
          return;
        }
        console.log(`rollback: head=${res.headSha}`);
      } finally {
        opened.close();
      }
    });

  ws.command("commit")
    .description("Create a local guarded commit (optionally scoped to --paths)")
    .requiredOption("-m, --message <msg>", "Commit message")
    .option("--paths <list>", "Comma-separated repo-relative paths/globs to slice")
    .option("--expected-head <sha>", "Optimistic HEAD SHA lock")
    .option("--reversibility <level>", "two_way | one_way")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(
      async (opts: {
        message: string;
        paths?: string;
        expectedHead?: string;
        reversibility?: string;
        repo?: string;
        json?: boolean;
      }) => {
        const ctx = await resolveRepoContext(opts.repo);
        const opened = await openStoresLazy(ctx.dbPath);
        try {
          const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
          if (!session) throw new CliError("NO_SESSION", "run `belay init` first.");
          const res = await withLazyRepoLease(
            {
              canonicalRepoRoot: ctx.canonicalRepoRoot,
              dbPath: ctx.dbPath,
              sessionId: session.sessionId,
              repoPath: ctx.repoPath,
              allowDelegation: true,
            },
            async () => {
              const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
              const service = createWorkspaceService({
                stores: opened.stores,
                hostRouter: createLocalHostRouter(host),
                clock: createLocalClock(),
                hash: createLocalHash(),
              });
              const paths = opts.paths
                ? opts.paths
                    .split(",")
                    .map((p) => p.trim())
                    .filter(Boolean)
                : undefined;
              const reversibility =
                opts.reversibility !== undefined
                  ? ReversibilitySchema.parse(opts.reversibility)
                  : undefined;
              return service.commit({
                sessionId: session.sessionId,
                repoPath: ctx.repoPath,
                message: opts.message,
                ...(paths !== undefined ? { paths } : {}),
                ...(opts.expectedHead !== undefined ? { expectedHeadSha: opts.expectedHead } : {}),
                ...(reversibility !== undefined ? { reversibility } : {}),
              });
            },
          );
          if (opts.json) {
            console.log(JSON.stringify(res, null, 2));
            return;
          }
          console.log(
            `commit: ${res.commit.commitId} sha=${res.commit.sha} files=${res.commit.paths.length}`,
          );
        } finally {
          opened.close();
        }
      },
    );

  ws.command("verify-tree")
    .description("Verify clean working tree matches expected tree SHA and content digest")
    .requiredOption("--expected-tree <sha>", "Expected HEAD^{tree} SHA")
    .option("--expected-content-digest <sha256>", "Expected canonical tree content digest")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(
      async (opts: {
        expectedTree: string;
        expectedContentDigest?: string;
        repo?: string;
        json?: boolean;
      }) => {
        const ctx = await resolveRepoContext(opts.repo);
        const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
        const result = await host.verifyTreeInvariant({
          repoPath: ctx.repoPath,
          expectedTreeSha: opts.expectedTree,
          ...(opts.expectedContentDigest !== undefined
            ? { expectedTreeContentDigest: opts.expectedContentDigest }
            : {}),
        });
        if (opts.json) {
          console.log(JSON.stringify(result, null, 2));
        } else {
          console.log(
            `verify-tree: ok=${result.ok} expected=${result.expectedTreeSha} actual=${result.actualTreeSha ?? "none"} dirty=${result.dirty} untracked=${result.untrackedCount} digest=${result.actualTreeContentDigest}`,
          );
          for (const reason of result.reasons) {
            console.log(`  - ${reason}`);
          }
        }
        if (!result.ok) {
          process.exitCode = 1;
        }
      },
    );

  const wt = ws.command("worktree").description("Manage isolated slice worktrees");

  wt.command("create")
    .description("Create an isolated managed worktree for the active session")
    .requiredOption("--label <name>", "Worktree slice label")
    .option("--base <ref>", "Base git ref (defaults to HEAD)")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { label: string; base?: string; repo?: string; json?: boolean }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openStoresLazy(ctx.dbPath);
      try {
        const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
        if (!session) throw new CliError("NO_SESSION", "run `belay init` first.");
        const record = await withLazyRepoLease(
          {
            canonicalRepoRoot: ctx.canonicalRepoRoot,
            dbPath: ctx.dbPath,
            sessionId: session.sessionId,
            allowDelegation: false,
          },
          async () => {
            const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
            const service = createWorkspaceService({
              stores: opened.stores,
              hostRouter: createLocalHostRouter(host),
              clock: createLocalClock(),
              hash: createLocalHash(),
            });
            return service.worktreeCreate({
              sessionId: session.sessionId,
              repoPath: ctx.repoPath,
              label: opts.label,
              ...(opts.base !== undefined ? { baseRef: opts.base } : {}),
            });
          },
        );
        if (opts.json) {
          console.log(JSON.stringify(record, null, 2));
          return;
        }
        console.log(
          `worktree: ${record.worktreeId} branch=${record.branch} path=${record.worktreePath}`,
        );
      } finally {
        opened.close();
      }
    });

  wt.command("list")
    .description("List managed worktrees for the active session")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(async (opts: { repo?: string; json?: boolean }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openStoresLazy(ctx.dbPath);
      try {
        const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
        if (!session) throw new CliError("NO_SESSION", "run `belay init` first.");
        const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
        const service = createWorkspaceService({
          stores: opened.stores,
          hostRouter: createLocalHostRouter(host),
          clock: createLocalClock(),
          hash: createLocalHash(),
        });
        const rows = service.worktreeList({ sessionId: session.sessionId });
        if (opts.json) {
          console.log(JSON.stringify(rows, null, 2));
          return;
        }
        console.log(`worktrees[${rows.length}]:`);
        for (const row of rows) {
          console.log(`  ${row.worktreeId} | ${row.status} | ${row.branch} | ${row.worktreePath}`);
        }
      } finally {
        opened.close();
      }
    });

  wt.command("merge")
    .description("Merge a clean committed slice worktree back into targetBranch")
    .requiredOption("--id <wtId>", "Worktree ID")
    .option("--message <msg>", "Merge commit message")
    .option("--expected-head <sha>", "Optimistic HEAD SHA lock")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(
      async (opts: {
        id: string;
        message?: string;
        expectedHead?: string;
        repo?: string;
        json?: boolean;
      }) => {
        const ctx = await resolveRepoContext(opts.repo);
        const opened = await openStoresLazy(ctx.dbPath);
        try {
          const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
          if (!session) throw new CliError("NO_SESSION", "run `belay init` first.");
          const res = await withLazyRepoLease(
            {
              canonicalRepoRoot: ctx.canonicalRepoRoot,
              dbPath: ctx.dbPath,
              sessionId: session.sessionId,
              allowDelegation: false,
            },
            async () => {
              const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
              const service = createWorkspaceService({
                stores: opened.stores,
                hostRouter: createLocalHostRouter(host),
                clock: createLocalClock(),
                hash: createLocalHash(),
              });
              return service.worktreeMerge({
                sessionId: session.sessionId,
                worktreeId: opts.id,
                ...(opts.message !== undefined ? { message: opts.message } : {}),
                ...(opts.expectedHead !== undefined ? { expectedHeadSha: opts.expectedHead } : {}),
              });
            },
          );
          if (opts.json) {
            console.log(JSON.stringify(res, null, 2));
            return;
          }
          console.log(
            `worktree merged: ${res.worktree.worktreeId} head=${res.merge.headSha ?? "none"}`,
          );
        } finally {
          opened.close();
        }
      },
    );

  wt.command("cleanup")
    .description("Remove a managed slice worktree")
    .requiredOption("--id <wtId>", "Worktree ID")
    .option("--delete-branch", "Delete the managed slice branch")
    .option("--force", "Mark ledger record cleaned even if directory already absent")
    .option("--repo <path>", "Repository path")
    .option("--json", "Emit JSON output")
    .action(
      async (opts: {
        id: string;
        deleteBranch?: boolean;
        force?: boolean;
        repo?: string;
        json?: boolean;
      }) => {
        const ctx = await resolveRepoContext(opts.repo);
        const opened = await openStoresLazy(ctx.dbPath);
        try {
          const session = opened.stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
          if (!session) throw new CliError("NO_SESSION", "run `belay init` first.");
          const res = await withLazyRepoLease(
            {
              canonicalRepoRoot: ctx.canonicalRepoRoot,
              dbPath: ctx.dbPath,
              sessionId: session.sessionId,
              allowDelegation: false,
            },
            async () => {
              const host = createLocalHostPort({ hostDataDir: path.dirname(ctx.dbPath) });
              const service = createWorkspaceService({
                stores: opened.stores,
                hostRouter: createLocalHostRouter(host),
                clock: createLocalClock(),
                hash: createLocalHash(),
              });
              return service.worktreeCleanup({
                sessionId: session.sessionId,
                worktreeId: opts.id,
                ...(opts.deleteBranch === true ? { deleteBranch: true } : {}),
                ...(opts.force === true ? { force: true } : {}),
              });
            },
          );
          if (opts.json) {
            console.log(JSON.stringify(res, null, 2));
            return;
          }
          console.log(
            `worktree cleanup: ${res.worktree.worktreeId} cleaned=${res.cleaned} branch_deleted=${res.branchDeleted}`,
          );
        } finally {
          opened.close();
        }
      },
    );
}
