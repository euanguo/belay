import { existsSync } from "node:fs";
import { createLocalClock, createLocalHash } from "../adapters/local/runtime.ts";
import {
  type ProtectedViolationSource,
  recordProtectedViolation,
  recordProtectedViolationCleared,
} from "../core/index.ts";
import { extractCanonicalTreeAnchor } from "../domain/index.ts";
import { captureArtifactFingerprint, hashCanonicalJson } from "../host/index.ts";
import { openStoresLazy, type RepoContext } from "./shared.ts";

interface HookAnchor {
  readonly headSha: string | null;
  readonly treeContentDigest: string;
}

async function captureHookAnchor(
  repoPath: string,
  hash: ReturnType<typeof createLocalHash>,
): Promise<HookAnchor> {
  try {
    const fp = await captureArtifactFingerprint(repoPath);
    return {
      headSha: fp.headSha,
      treeContentDigest: hashCanonicalJson(extractCanonicalTreeAnchor(fp)),
    };
  } catch {
    return {
      headSha: null,
      treeContentDigest: hashCanonicalJson(
        extractCanonicalTreeAnchor({
          treeSha: null,
          statusDigest: hash.sha256Hex("unavailable"),
          untrackedDigest: hash.sha256Hex("unavailable"),
        }),
      ),
    };
  }
}

async function withActiveHookSession(
  ctx: RepoContext,
  realRepo: string,
  run: (input: {
    readonly stores: Awaited<ReturnType<typeof openStoresLazy>>["stores"];
    readonly sessionId: string;
    readonly repoPath: string;
    readonly clock: ReturnType<typeof createLocalClock>;
    readonly hash: ReturnType<typeof createLocalHash>;
    readonly anchor: HookAnchor;
  }) => void,
): Promise<void> {
  if (!existsSync(ctx.dbPath)) return;
  let opened: Awaited<ReturnType<typeof openStoresLazy>> | null = null;
  try {
    opened = await openStoresLazy(ctx.dbPath);
    const activeSessions = opened.stores.ledger.listActiveSessions(ctx.canonicalRepoRoot);
    if (activeSessions.length === 0) return;
    const explicit = process.env.BELAY_SESSION_ID?.trim();
    const targeted =
      explicit !== undefined && explicit.length > 0
        ? activeSessions.find((session) => session.sessionId === explicit)
        : undefined;
    const sessions = targeted !== undefined ? [targeted] : activeSessions;
    const hash = createLocalHash();
    const clock = createLocalClock();
    const anchor = await captureHookAnchor(realRepo, hash);
    for (const session of sessions) {
      run({
        stores: opened.stores,
        sessionId: session.sessionId,
        repoPath: session.repoPath,
        clock,
        hash,
        anchor,
      });
    }
  } catch {
    /* hook denial already decided; never crash or mask it on ledger side-effect failure */
  } finally {
    opened?.close();
  }
}

export async function recordHookProtectedViolation(
  ctx: RepoContext,
  realRepo: string,
  paths: readonly string[],
  source: ProtectedViolationSource,
): Promise<void> {
  await withActiveHookSession(
    ctx,
    realRepo,
    ({ stores, sessionId, repoPath, clock, hash, anchor }) => {
      recordProtectedViolation(
        { stores, clock, hash },
        {
          sessionId,
          repoPath,
          headSha: anchor.headSha,
          treeContentDigest: anchor.treeContentDigest,
          paths,
          source,
        },
      );
    },
  );
}

export async function clearHookProtectedViolation(
  ctx: RepoContext,
  realRepo: string,
  source: ProtectedViolationSource,
): Promise<void> {
  if (!ctx.isGitRepo || realRepo !== ctx.canonicalRepoRoot) return;
  await withActiveHookSession(
    ctx,
    realRepo,
    ({ stores, sessionId, repoPath, clock, hash, anchor }) => {
      recordProtectedViolationCleared(
        { stores, clock, hash },
        {
          sessionId,
          repoPath,
          headSha: anchor.headSha,
          treeContentDigest: anchor.treeContentDigest,
          source,
        },
      );
    },
  );
}
