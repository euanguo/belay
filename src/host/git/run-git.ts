import { tmpdir } from "node:os";
import path from "node:path";
import { execa } from "execa";
import { BELAY_BRANDING, GitRefSchema } from "../../domain/index.ts";
import { ensureEmptyHooksDir } from "../support/fs-safe.ts";

const ALLOWED_GIT_SUBCOMMANDS = [
  "status",
  "diff",
  "log",
  "show",
  "rev-parse",
  "ls-files",
  "ls-tree",
  "cat-file",
  "add",
  "commit",
  "reset",
  "checkout",
  "switch",
  "branch",
  "worktree",
  "stash",
  "apply",
  "write-tree",
  "update-ref",
  "merge",
  "merge-base",
  "config",
  "symbolic-ref",
  "check-ignore",
  "hash-object",
  "rm",
  "mv",
] as const;

export type AllowedGitSubcommand = (typeof ALLOWED_GIT_SUBCOMMANDS)[number];

const ALLOWED_SUBCOMMAND_SET = new Set<string>(ALLOWED_GIT_SUBCOMMANDS);

const ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "TMPDIR",
  "LANG",
  "LC_ALL",
  "SystemRoot",
  "USER",
  "LOGNAME",
] as const;

const FORBIDDEN_OPTION_EXACT = new Set([
  "-c",
  "-C",
  "--output",
  "--exec",
  "--upload-pack",
  "--receive-pack",
  "--ext-diff",
  "--config-env",
  "--git-dir",
  "--work-tree",
  "--exec-path",
  "--namespace",
  "--super-prefix",
  "--no-index",
]);

const FORBIDDEN_OPTION_PREFIXES = [
  "--output=",
  "--exec=",
  "--upload-pack=",
  "--receive-pack=",
  "--config-env=",
  "--git-dir=",
  "--work-tree=",
  "--exec-path=",
  "--namespace=",
  "--super-prefix=",
] as const;

const DEFAULT_GIT_TIMEOUT_MS = 30_000;
const MAX_GIT_BUFFER_BYTES = 64 * 1024 * 1024;

export type GitErrorCode =
  "GIT_SUBCOMMAND_FORBIDDEN" | "GIT_INVALID_REF" | "GIT_TIMEOUT" | "GIT_COMMAND_FAILED";

export class GitError extends Error {
  readonly code: GitErrorCode;
  readonly exitCode?: number;
  readonly stderr?: string;

  constructor(
    code: GitErrorCode,
    message: string,
    details?: { readonly exitCode?: number; readonly stderr?: string },
  ) {
    super(message);
    this.name = "GitError";
    this.code = code;
    if (details?.exitCode !== undefined) {
      this.exitCode = details.exitCode;
    }
    if (details?.stderr !== undefined) {
      this.stderr = details.stderr;
    }
  }
}

export interface GitInvocation {
  readonly cwd: string;
  readonly subcommand: AllowedGitSubcommand;
  readonly args?: readonly string[];
  readonly gitIndexFile?: string;
  readonly identity?: { readonly name: string; readonly email: string };
  readonly timeoutMs?: number;
  readonly allowNonZeroExit?: boolean;
}

export interface GitResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

/** Validates a git ref against `GitRefSchema` to block option and traversal injection. */
export function assertValidGitRef(ref: string): string {
  const parsed = GitRefSchema.safeParse(ref);
  if (!parsed.success) {
    throw new GitError("GIT_INVALID_REF", `Unsafe or invalid git ref: ${ref}`);
  }
  return parsed.data;
}

function assertReadOnlyConfigArgs(args: readonly string[]): void {
  if (args.length === 0) {
    throw new GitError("GIT_SUBCOMMAND_FORBIDDEN", "git config requires --get or --list");
  }
  const first = args[0];
  if (first === "--list") {
    for (const flag of args.slice(1)) {
      if (flag !== "--local" && flag !== "--null" && flag !== "-z") {
        throw new GitError(
          "GIT_SUBCOMMAND_FORBIDDEN",
          `Disallowed git config --list flag: ${flag}`,
        );
      }
    }
    return;
  }
  if (first === "--get") {
    const rest = args.slice(1);
    const keyArgs = rest.filter((arg) => arg !== "--local" && arg !== "--null" && arg !== "-z");
    if (keyArgs.length !== 1) {
      throw new GitError(
        "GIT_SUBCOMMAND_FORBIDDEN",
        "git config --get accepts exactly one config key",
      );
    }
    const key = keyArgs[0] ?? "";
    if (key.length === 0 || key.startsWith("-")) {
      throw new GitError("GIT_SUBCOMMAND_FORBIDDEN", `Invalid git config --get key: ${key}`);
    }
    return;
  }
  throw new GitError(
    "GIT_SUBCOMMAND_FORBIDDEN",
    `Disallowed git config mode: ${first ?? "(empty)"}`,
  );
}

function assertSafeArgs(subcommand: AllowedGitSubcommand, args: readonly string[]): void {
  if (subcommand === "config") {
    assertReadOnlyConfigArgs(args);
    return;
  }
  for (const arg of args) {
    if (arg === "--") {
      break;
    }
    if (arg === "--git-dir" && subcommand === "rev-parse") {
      continue;
    }
    if (
      FORBIDDEN_OPTION_EXACT.has(arg) ||
      FORBIDDEN_OPTION_PREFIXES.some((prefix) => arg.startsWith(prefix))
    ) {
      throw new GitError("GIT_SUBCOMMAND_FORBIDDEN", `Disallowed git option before '--': ${arg}`);
    }
  }
}

function buildScrubbedEnv(invocation: GitInvocation): Record<string, string> {
  const env: Record<string, string> = {};
  for (const key of ENV_ALLOWLIST) {
    const value = process.env[key];
    if (value !== undefined) {
      env[key] = value;
    }
  }
  env.GIT_TERMINAL_PROMPT = "0";
  env.GIT_CONFIG_NOSYSTEM = "1";
  if (invocation.gitIndexFile !== undefined) {
    env.GIT_INDEX_FILE = path.resolve(invocation.gitIndexFile);
  }
  if (invocation.subcommand === "commit") {
    const name = invocation.identity?.name ?? BELAY_BRANDING.commitIdentityName;
    const email = invocation.identity?.email ?? BELAY_BRANDING.commitIdentityEmail;
    env.GIT_AUTHOR_NAME = name;
    env.GIT_AUTHOR_EMAIL = email;
    env.GIT_COMMITTER_NAME = name;
    env.GIT_COMMITTER_EMAIL = email;
  }
  return env;
}

function resolveEmptyHooksPath(): string {
  const uid = typeof process.getuid === "function" ? String(process.getuid()) : "user";
  return ensureEmptyHooksDir(path.join(tmpdir(), `belay-hooks-${uid}`));
}

/**
 * Runs git with an explicit subcommand allowlist, zero caller global flags,
 * full `GIT_*` / `SSH_ASKPASS` environment scrubbing, and neutralized hooks/diff config.
 */
export async function runGit(invocation: GitInvocation): Promise<GitResult> {
  const subcommand = invocation.subcommand as string;
  if (!ALLOWED_SUBCOMMAND_SET.has(subcommand)) {
    throw new GitError("GIT_SUBCOMMAND_FORBIDDEN", `Git subcommand is forbidden: ${subcommand}`);
  }
  const rawArgs = invocation.args ?? [];
  assertSafeArgs(invocation.subcommand, rawArgs);

  const emptyHooksDir = resolveEmptyHooksPath();
  const prefixArgs = [
    "-c",
    `core.hooksPath=${emptyHooksDir}`,
    "-c",
    "core.quotepath=false",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "diff.external=",
    "-c",
    "protocol.file.allow=never",
  ];

  const subcommandFlags: string[] = [];
  if (invocation.subcommand === "diff" || invocation.subcommand === "show") {
    subcommandFlags.push("--no-ext-diff");
  }
  if (invocation.subcommand === "commit") {
    subcommandFlags.push("--no-verify", "--no-gpg-sign");
  }

  const argv = [...prefixArgs, invocation.subcommand, ...subcommandFlags, ...rawArgs];
  const env = buildScrubbedEnv(invocation);

  const result = await execa("git", argv, {
    cwd: path.resolve(invocation.cwd),
    env,
    extendEnv: false,
    reject: false,
    timeout: invocation.timeoutMs ?? DEFAULT_GIT_TIMEOUT_MS,
    stripFinalNewline: false,
    buffer: true,
    maxBuffer: MAX_GIT_BUFFER_BYTES,
  });

  if (result.timedOut) {
    throw new GitError(
      "GIT_TIMEOUT",
      `git ${invocation.subcommand} timed out after ${invocation.timeoutMs ?? DEFAULT_GIT_TIMEOUT_MS}ms`,
    );
  }
  const exitCode = result.exitCode ?? 1;
  const stdout = typeof result.stdout === "string" ? result.stdout : "";
  const stderr = typeof result.stderr === "string" ? result.stderr : "";
  if (exitCode !== 0 && !invocation.allowNonZeroExit) {
    throw new GitError(
      "GIT_COMMAND_FAILED",
      `git ${invocation.subcommand} failed (exit ${exitCode}): ${stderr.trim()}`,
      { exitCode, stderr },
    );
  }
  return { exitCode, stdout, stderr };
}
