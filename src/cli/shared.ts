import { existsSync, realpathSync } from "node:fs";
import path from "node:path";
import { ZodError } from "zod";
import type { BelayLedger, BelayStores } from "../core/index.ts";
import { BELAY_BRANDING } from "../domain/index.ts";
import { AstEngineError } from "../host/ast/engine.ts";
import { GitError, readCurrentBranch, resolveMainRepositoryRoot } from "../host/index.ts";

export class CliError extends Error {
  readonly code: string;
  readonly exitCode: number;

  constructor(code: string, message: string, exitCode = 1) {
    super(message);
    this.name = "CliError";
    this.code = code;
    this.exitCode = exitCode;
  }
}

export interface RepoContext {
  readonly repoPath: string;
  readonly canonicalRepoRoot: string;
  readonly dbPath: string;
  readonly isGitRepo: boolean;
  readonly branch: string;
}

export interface OpenedLedger {
  readonly ledger: BelayLedger;
  close(): void;
}

export interface OpenedStores {
  readonly stores: BelayStores;
  close(): void;
}

/**
 * Resolves repository root and shared `<commonGitDir>/belay/belay.db` path.
 * Normalizes `canonicalRepoRoot` to the main checkout directory when `commonGitDir`
 * ends in `/.git`, so linked worktrees share `(repoPath, targetBranch)` debt.
 * Falls back to `<repoPath>/.belay/belay.db` only outside git repositories.
 */
export async function resolveRepoContext(rawRepo?: string): Promise<RepoContext> {
  const absInput = path.resolve(rawRepo ?? process.cwd());
  const repoPath = existsSync(absInput) ? realpathSync(absInput) : absInput;

  try {
    const main = await resolveMainRepositoryRoot(repoPath);
    const canonicalRepoRoot =
      path.basename(main.commonGitDir) === ".git"
        ? path.dirname(main.commonGitDir)
        : realpathSync(main.commonGitDir);
    const branch = (await readCurrentBranch(main.repoRoot)) ?? "HEAD";
    return {
      repoPath: main.repoRoot,
      canonicalRepoRoot,
      dbPath: main.dbPath,
      isGitRepo: true,
      branch,
    };
  } catch (err) {
    if (
      err instanceof GitError &&
      err.code === "GIT_COMMAND_FAILED" &&
      err.exitCode === 128 &&
      /not a git repository/iu.test(err.stderr ?? "")
    ) {
      return {
        repoPath,
        canonicalRepoRoot: repoPath,
        dbPath: path.join(repoPath, BELAY_BRANDING.dataDirName, BELAY_BRANDING.dbFileName),
        isGitRepo: false,
        branch: "main",
      };
    }
    throw err;
  }
}

/**
 * Lazily imports `node:sqlite` via `src/adapters/local/sqlite.ts` so non-DB
 * commands (`doctor`, `fingerprint`, `audit` without DB, `skill`, `keys`, `--help`)
 * emit zero `ExperimentalWarning: SQLite` warnings.
 */
export async function openLedgerLazy(dbPath: string): Promise<OpenedLedger> {
  const [{ openLocalSqlite }, { createBelayLedger }] = await Promise.all([
    import("../adapters/local/sqlite.ts"),
    import("../core/index.ts"),
  ]);
  const handle = openLocalSqlite(dbPath);
  const ledger = createBelayLedger(handle.db);
  ledger.init();
  return {
    ledger,
    close: () => handle.close(),
  };
}

/** Lazily opens all split Belay ledger stores (`ledger`, `review`, `workspace`). */
export async function openStoresLazy(dbPath: string): Promise<OpenedStores> {
  const [{ openLocalSqlite }, { createBelayStores }] = await Promise.all([
    import("../adapters/local/sqlite.ts"),
    import("../core/index.ts"),
  ]);
  const handle = openLocalSqlite(dbPath);
  const stores = createBelayStores(handle.db);
  stores.init();
  return {
    stores,
    close: () => handle.close(),
  };
}

/** Reads `session.baseSha` if the shared ledger DB already exists; avoids loading SQLite otherwise. */
export async function detectDefaultAuditBase(ctx: RepoContext): Promise<string | undefined> {
  if (!existsSync(ctx.dbPath)) {
    return undefined;
  }
  const opened = await openLedgerLazy(ctx.dbPath);
  try {
    const session = opened.ledger.getLatestSession(ctx.canonicalRepoRoot);
    return session?.baseSha ?? undefined;
  } finally {
    opened.close();
  }
}

export function formatCliError(error: unknown): {
  readonly message: string;
  readonly exitCode: number;
} {
  if (error instanceof CliError) {
    return { message: `Error (${error.code}): ${error.message}`, exitCode: error.exitCode };
  }
  if (typeof error === "object" && error !== null) {
    const maybeCode = (error as { code?: unknown }).code;
    const maybeMsg = (error as { message?: unknown }).message;
    if (
      typeof maybeCode === "string" &&
      /^[A-Z][A-Z0-9_]+$/u.test(maybeCode) &&
      typeof maybeMsg === "string"
    ) {
      return { message: `Error (${maybeCode}): ${maybeMsg}`, exitCode: 1 };
    }
  }
  if (error instanceof GitError) {
    return { message: `Error (${error.code}): ${error.message}`, exitCode: 1 };
  }
  if (error instanceof AstEngineError) {
    return { message: `Error (${error.code}): ${error.message}`, exitCode: 1 };
  }
  if (error instanceof ZodError) {
    const summary = error.issues
      .map((issue) => `${issue.path.join(".") || "(root)"}: ${issue.message}`)
      .join("; ");
    return { message: `Error (INVALID_INPUT): ${summary}`, exitCode: 1 };
  }
  if (error instanceof Error) {
    const prefixed = /^([A-Z][A-Z0-9_]+):\s*(.+)$/su.exec(error.message);
    if (prefixed?.[1] !== undefined && prefixed[2] !== undefined) {
      return { message: `Error (${prefixed[1]}): ${prefixed[2]}`, exitCode: 1 };
    }
    return { message: `Error (CLI_ERROR): ${error.message}`, exitCode: 1 };
  }
  return { message: `Error (CLI_ERROR): ${String(error)}`, exitCode: 1 };
}
