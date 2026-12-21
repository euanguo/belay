import { existsSync, lstatSync, readFileSync } from "node:fs";
import path from "node:path";
import {
  BELAY_BRANDING,
  type BelayConfig,
  BelayConfigSchema,
  DEFAULT_BELAY_CONFIG,
} from "../../domain/index.ts";
import { assertValidGitRef, runGit } from "../../host/git/run-git.ts";
import {
  auditSkillDirectory,
  captureArtifactFingerprint,
  cleanupReviewSnapshot,
  cleanupWorktree,
  createHostJobManager,
  createReviewSnapshot,
  createWorktree,
  discoverAndAuditSkills,
  evaluateAntiGoodhart,
  localCommit,
  mergeWorktree,
  prepareCheckpoint,
  pruneReviewSnapshots,
  readBoundedTextFile,
  readCurrentBranch,
  readDiff,
  readTreeDiff,
  resolveMainRepositoryRoot,
  rollbackToSha,
  verifyTreeInvariant,
} from "../../host/index.ts";
import type { HostPort, HostRouter } from "../../ports/index.ts";

const CONFIG_REL_PATH = `${BELAY_BRANDING.dataDirName}/config.json`;

/**
 * Checks whether `.belay/config.json` is symlinked, untracked/ignored, staged,
 * modified in the working tree, or changed since `baseRef`.
 */
export async function isBelayConfigDirty(
  repoPath: string,
  baseRef: string | null,
): Promise<boolean> {
  const configPath = path.join(path.resolve(repoPath), BELAY_BRANDING.dataDirName, "config.json");
  let existsOnDisk = false;
  try {
    const stat = lstatSync(configPath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      return true;
    }
    existsOnDisk = true;
  } catch (err) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? (err as { code?: unknown }).code
        : undefined;
    if (code !== "ENOENT") {
      return true;
    }
  }
  if (baseRef === null) {
    return existsOnDisk;
  }
  if (existsOnDisk) {
    const trackedRes = await runGit({
      cwd: repoPath,
      subcommand: "ls-files",
      args: ["--error-unmatch", "--", CONFIG_REL_PATH],
      allowNonZeroExit: true,
    });
    if (trackedRes.exitCode !== 0) {
      return true;
    }
  }
  const statusRes = await runGit({
    cwd: repoPath,
    subcommand: "status",
    args: ["--porcelain=v1", "-z", "--", CONFIG_REL_PATH],
  });
  if (statusRes.stdout.length > 0) {
    return true;
  }
  const diffRes = await runGit({
    cwd: repoPath,
    subcommand: "diff",
    args: ["--quiet", assertValidGitRef(baseRef), "--", CONFIG_REL_PATH],
    allowNonZeroExit: true,
  });
  return diffRes.exitCode !== 0;
}

/** Loads `.belay/config.json` strictly from a committed git ref (or defaults if absent). */
export async function loadBelayConfigFromRef(
  repoPath: string,
  ref: string | null,
): Promise<BelayConfig> {
  if (ref === null) {
    return DEFAULT_BELAY_CONFIG;
  }
  const safeRef = assertValidGitRef(ref);
  const res = await runGit({
    cwd: repoPath,
    subcommand: "show",
    args: [`${safeRef}:${CONFIG_REL_PATH}`],
    allowNonZeroExit: true,
  });
  if (res.exitCode !== 0) {
    return DEFAULT_BELAY_CONFIG;
  }
  const parsed: unknown = JSON.parse(res.stdout);
  return BelayConfigSchema.parse(parsed);
}

/**
 * Loads and validates `<repoPath>/.belay/config.json`.
 * Returns `DEFAULT_BELAY_CONFIG` when absent; throws on malformed JSON or schema violations.
 */
export function loadBelayConfig(repoPath: string): BelayConfig {
  const configPath = path.join(path.resolve(repoPath), BELAY_BRANDING.dataDirName, "config.json");
  if (!existsSync(configPath)) {
    return DEFAULT_BELAY_CONFIG;
  }
  const raw = readFileSync(configPath, "utf8");
  const parsed: unknown = JSON.parse(raw);
  return BelayConfigSchema.parse(parsed);
}

export interface LocalHostPortOptions {
  readonly hostDataDir?: string;
}

/** Creates a local filesystem-backed `HostPort` implementation. */
export function createLocalHostPort(options: LocalHostPortOptions = {}): HostPort {
  const jobManager = createHostJobManager(
    options.hostDataDir !== undefined ? { hostDataDir: options.hostDataDir } : {},
  );
  const defaultHostDataDir = options.hostDataDir;

  return {
    captureFingerprint: ({ repoPath }) => captureArtifactFingerprint(repoPath),
    readCurrentBranch: ({ repoPath }) => readCurrentBranch(repoPath),
    loadTrustedConfig: async ({ repoPath, baseRef }) => {
      const ref = baseRef ?? null;
      const dirty = await isBelayConfigDirty(repoPath, ref);
      const config = dirty
        ? await loadBelayConfigFromRef(repoPath, ref)
        : loadBelayConfig(repoPath);
      return { config, dirty };
    },
    evaluateAntiGoodhart: (input) => evaluateAntiGoodhart(input),
    listSkills: async ({ repoPath, includeGlobal }) => {
      const discovered = discoverAndAuditSkills({
        repoPath,
        ...(includeGlobal !== undefined ? { includeGlobal } : {}),
      });
      return discovered.bundles.map((bundle) => ({
        name: bundle.name,
        rootDir: bundle.rootDir,
        entryPath: bundle.entryPath,
        frontmatter: bundle.frontmatter,
        source: bundle.source,
      }));
    },
    resolveSkillBundles: async ({ repoPath, names }) => {
      const wanted = new Set(names);
      const discovered = discoverAndAuditSkills({ repoPath, includeGlobal: true });
      return discovered.bundles.filter((bundle) => wanted.has(bundle.name));
    },
    auditSkillDirectory: async ({ repoPath, dirPath }) => {
      return auditSkillDirectory({ repoPath, dirPath }).auditFindings;
    },
    hostJobStart: async (input) => jobManager.start(input),
    hostJobStatus: async (input) => jobManager.status(input),
    hostJobCancel: (input) => jobManager.cancel(input),
    createReviewSnapshot: (input) =>
      createReviewSnapshot({
        ...input,
        ...(input.hostDataDir === undefined && defaultHostDataDir !== undefined
          ? { hostDataDir: defaultHostDataDir }
          : {}),
      }),
    cleanupReviewSnapshot: (input) =>
      cleanupReviewSnapshot({
        ...input,
        ...(input.hostDataDir === undefined && defaultHostDataDir !== undefined
          ? { hostDataDir: defaultHostDataDir }
          : {}),
      }),
    pruneReviewSnapshots: async (input) => {
      let hostDataDir = input.hostDataDir ?? defaultHostDataDir;
      if (hostDataDir === undefined && input.repoPath !== undefined) {
        const main = await resolveMainRepositoryRoot(input.repoPath);
        hostDataDir = main.belayDataDir;
      }
      return pruneReviewSnapshots({
        ...input,
        ...(hostDataDir !== undefined ? { hostDataDir } : {}),
      });
    },
    createWorktree: (input) =>
      createWorktree({
        ...input,
        ...(input.hostDataDir === undefined && defaultHostDataDir !== undefined
          ? { hostDataDir: defaultHostDataDir }
          : {}),
      }),
    mergeWorktree: (input) => mergeWorktree(input),
    cleanupWorktree: (input) =>
      cleanupWorktree({
        ...input,
        ...(input.hostDataDir === undefined && defaultHostDataDir !== undefined
          ? { hostDataDir: defaultHostDataDir }
          : {}),
      }),
    prepareCheckpoint: (input) =>
      prepareCheckpoint({
        ...input,
        ...(input.hostDataDir === undefined && defaultHostDataDir !== undefined
          ? { hostDataDir: defaultHostDataDir }
          : {}),
      }),
    rollbackToSha: (input) => rollbackToSha(input),
    localCommit: (input) => localCommit(input),
    readDiff: (input) =>
      readDiff({
        ...input,
        ...(input.hostDataDir === undefined && defaultHostDataDir !== undefined
          ? { hostDataDir: defaultHostDataDir }
          : {}),
      }),
    readTreeDiff: (input) => readTreeDiff(input),
    readBoundedTextFile: async (input) => readBoundedTextFile(input),
    verifyTreeInvariant: (input) => verifyTreeInvariant(input),
  };
}

/** Single-host `HostRouter` wrapping a local `HostPort`. */
export function createLocalHostRouter(host: HostPort, hostId = "local"): HostRouter {
  return {
    forHost: (requestedId) => {
      if (requestedId !== hostId) {
        throw new Error(`UNKNOWN_HOST: host "${requestedId}" is not available locally`);
      }
      return host;
    },
    resolveDefaultHostId: async (preferredHostId) => {
      if (preferredHostId !== undefined && preferredHostId !== null && preferredHostId !== hostId) {
        throw new Error(`UNKNOWN_HOST: host "${preferredHostId}" is not available locally`);
      }
      return hostId;
    },
  };
}
