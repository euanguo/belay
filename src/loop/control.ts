import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, readlinkSync } from "node:fs";
import path from "node:path";
import { z } from "zod";
import { MAX_RECEIPT_BYTES, readRegularFileNoFollow } from "../adapters/local/accept-helpers.ts";
import { createLocalAuthorityPort } from "../adapters/local/authority.ts";
import { resolveBelayKeysDir } from "../adapters/local/keys.ts";
import { createLocalClock, createLocalHash } from "../adapters/local/runtime.ts";
import { resolveRepoContext } from "../cli/shared.ts";
import { createBelayStores } from "../core/index.ts";
import { canonicalJson } from "../domain/index.ts";
import { isInsideRoot, runGit } from "../host/index.ts";
import {
  type CircuitBreakerState,
  createInitialCircuitBreakerState,
  normalizeCircuitBreakerState,
  resetCircuitBreaker,
} from "../kernel/index.ts";

const MAX_UNTRACKED_HASH_BYTES = 2 * 1024 * 1024;

const CircuitBreakerStateSchema = z.strictObject({
  status: z.enum(["CLOSED", "HALF_OPEN", "TRIPPED"]),
  lastProgressDigest: z.string().nullable(),
  seenProgressDigests: z.array(z.string()),
  seenFailedKeys: z.array(z.string()).optional(),
  passedScenarioIds: z.array(z.string()),
  everPassedScenarioIds: z.array(z.string()),
  lastErrorSignature: z.string().nullable(),
  consecutiveNoProgressCount: z.number().int().nonnegative(),
  consecutiveSameErrorCount: z.number().int().nonnegative(),
  tripReason: z
    .enum(["OSCILLATION_DETECTED", "NO_PROGRESS_LIMIT", "REPEATED_ERROR_LIMIT"])
    .nullable(),
  tripDetail: z.string().nullable(),
  totalIterations: z.number().int().nonnegative(),
  updatedAt: z.number().int().nonnegative(),
});

const ProofNonceSchema = z.object({ nonce: z.string().trim().min(1).max(256) });

export interface LoopStatusResult {
  readonly sessionId: string | null;
  readonly repoPath: string;
  readonly targetBranch: string;
  readonly breaker: CircuitBreakerState;
  readonly scenarios: {
    readonly pass: number;
    readonly fail: number;
    readonly blocked: number;
    readonly total: number;
  };
  readonly lease: {
    readonly sessionId: string;
    readonly ownerPid: number;
    readonly expiresAt: number;
  } | null;
}

export interface ResetLoopBreakerOptions {
  readonly repoPath?: string;
  readonly proofPath: string;
  readonly keysDir?: string;
}

export function formatLoopError(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function computeBreakerResetScopeDigest(
  sessionId: string,
  canonicalRepoRoot: string,
  sha256Hex: (value: string) => string,
): string {
  return sha256Hex(
    canonicalJson({
      action: "breaker_reset",
      canonicalRepoRoot: path.resolve(canonicalRepoRoot),
      sessionId,
    }),
  ).toLowerCase();
}

export function loadBreakerState(rawJson: string | null, nowMs: number): CircuitBreakerState {
  if (rawJson === null) {
    return createInitialCircuitBreakerState(nowMs);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(`CORRUPT_LOOP_STATE: invalid JSON (${formatLoopError(err)})`);
  }
  return normalizeCircuitBreakerState(CircuitBreakerStateSchema.parse(parsed));
}

/**
 * Deterministic diff+untracked digest relative to `baseSha` (strips volatile git
 * `index <old>..<new>` lines so `A -> B -> A` oscillation yields identical digests,
 * includes `--binary` diffs, and caps untracked file reads at 2 MB).
 */
export async function computeNormalizedWorktreeDiffHash(
  worktreePath: string,
  baseSha: string,
  sha256Hex: (value: string) => string,
): Promise<string> {
  const diffRes = await runGit({
    cwd: worktreePath,
    subcommand: "diff",
    args: ["--no-color", "--no-ext-diff", "--binary", baseSha, "--"],
    timeoutMs: 60_000,
    allowNonZeroExit: true,
  });
  const normalizedDiff = diffRes.stdout
    .replaceAll("\r\n", "\n")
    .split("\n")
    .filter((line) => !line.startsWith("index "))
    .join("\n");

  const untrackedRes = await runGit({
    cwd: worktreePath,
    subcommand: "ls-files",
    args: ["-z", "--others", "--exclude-standard"],
    timeoutMs: 30_000,
    allowNonZeroExit: true,
  });
  const untrackedPaths = untrackedRes.stdout
    .split("\0")
    .filter((p) => p.length > 0)
    .sort();
  const untrackedEntries: Array<{ readonly path: string; readonly digest: string }> = [];
  for (const rel of untrackedPaths) {
    const abs = path.join(worktreePath, rel);
    if (!isInsideRoot(worktreePath, abs)) continue;
    try {
      const stat = lstatSync(abs);
      if (stat.isSymbolicLink()) {
        untrackedEntries.push({ path: rel, digest: sha256Hex(`symlink:${readlinkSync(abs)}`) });
      } else if (stat.isFile()) {
        const digest =
          stat.size > MAX_UNTRACKED_HASH_BYTES
            ? sha256Hex(`oversized:${stat.size}:${Math.trunc(stat.mtimeMs)}`)
            : createHash("sha256").update(readFileSync(abs)).digest("hex");
        untrackedEntries.push({ path: rel, digest });
      }
    } catch {
      /* ignore vanished temp file */
    }
  }
  return sha256Hex(canonicalJson({ diff: normalizedDiff, untracked: untrackedEntries }));
}

export async function getLoopStatus(repoPath?: string): Promise<LoopStatusResult> {
  const ctx = await resolveRepoContext(repoPath);
  if (!existsSync(ctx.dbPath)) {
    return {
      sessionId: null,
      repoPath: ctx.canonicalRepoRoot,
      targetBranch: ctx.branch,
      breaker: createInitialCircuitBreakerState(0),
      scenarios: { pass: 0, fail: 0, blocked: 0, total: 0 },
      lease: null,
    };
  }
  const { openLocalSqlite } = await import("../adapters/local/sqlite.ts");
  const handle = openLocalSqlite(ctx.dbPath);
  try {
    const stores = createBelayStores(handle.db);
    stores.init();
    const session = stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
    if (!session) {
      throw new Error("NO_SESSION: run `belay init` first.");
    }
    const breaker = loadBreakerState(
      stores.loop.getLoopState(session.sessionId)?.stateJson ?? null,
      Date.now(),
    );
    const scenarios = stores.ledger.listScenarios(session.sessionId);
    const lease = stores.loop.getRepoLease(path.resolve(ctx.canonicalRepoRoot));
    return {
      sessionId: session.sessionId,
      repoPath: session.repoPath,
      targetBranch: session.targetBranch,
      breaker,
      scenarios: {
        pass: scenarios.filter((s) => s.verdict === "PASS").length,
        fail: scenarios.filter((s) => s.verdict === "FAIL").length,
        blocked: scenarios.filter((s) => s.verdict === "BLOCKED").length,
        total: scenarios.length,
      },
      lease:
        lease !== null
          ? { sessionId: lease.sessionId, ownerPid: lease.ownerPid, expiresAt: lease.expiresAt }
          : null,
    };
  } finally {
    handle.close();
  }
}

export async function resetLoopBreaker(options: ResetLoopBreakerOptions): Promise<{
  readonly sessionId: string;
  readonly breaker: CircuitBreakerState;
  /** Reset interactive breaker state (`scope = "interactive"`), when that row exists. */
  readonly interactiveBreaker?: CircuitBreakerState;
  readonly actorId?: string;
}> {
  const ctx = await resolveRepoContext(options.repoPath);
  const { openLocalSqlite } = await import("../adapters/local/sqlite.ts");
  const { withScopedRepoLease } = await import("../adapters/local/lease.ts");
  const clock = createLocalClock();
  const hash = createLocalHash();

  let sessionId: string;
  const probe = openLocalSqlite(ctx.dbPath);
  try {
    const stores = createBelayStores(probe.db);
    stores.init();
    const session = stores.ledger.getLatestSession(ctx.canonicalRepoRoot);
    if (!session) {
      throw new Error("NO_SESSION: run `belay init` first.");
    }
    sessionId = session.sessionId;
  } finally {
    probe.close();
  }

  return withScopedRepoLease(
    {
      canonicalRepoRoot: ctx.canonicalRepoRoot,
      dbPath: ctx.dbPath,
      sessionId,
      ownerPid: process.pid,
      allowDelegation: false,
    },
    async () => {
      const handle = openLocalSqlite(ctx.dbPath);
      try {
        const stores = createBelayStores(handle.db);
        stores.init();
        const current = loadBreakerState(
          stores.loop.getLoopState(sessionId)?.stateJson ?? null,
          clock.nowMs(),
        );
        // The interactive breaker (long-horizon Server sessions) shares the same
        // `breaker_reset` AuthorityPort proof and MUST have a legal reset channel.
        const interactiveRow = stores.loop.getLoopState(sessionId, "interactive");
        const currentInteractive =
          interactiveRow === null
            ? null
            : loadBreakerState(interactiveRow.stateJson, clock.nowMs());
        let rawProof: unknown;
        try {
          const text = readRegularFileNoFollow(
            path.resolve(options.proofPath),
            "AUTHORITY_REQUIRED",
            "Authority proof file",
            MAX_RECEIPT_BYTES,
            [ctx.repoPath, ctx.canonicalRepoRoot],
          );
          rawProof = JSON.parse(text);
        } catch (err) {
          throw new Error(`AUTHORITY_REQUIRED: ${formatLoopError(err)}`);
        }
        const nonceParsed = ProofNonceSchema.safeParse(rawProof);
        if (!nonceParsed.success) {
          throw new Error("AUTHORITY_REQUIRED: missing or invalid proof nonce");
        }
        resolveBelayKeysDir(options.keysDir, ctx.canonicalRepoRoot);
        if (path.resolve(ctx.repoPath) !== path.resolve(ctx.canonicalRepoRoot)) {
          resolveBelayKeysDir(options.keysDir, ctx.repoPath);
        }
        const scopeDigest = computeBreakerResetScopeDigest(
          sessionId,
          ctx.canonicalRepoRoot,
          hash.sha256Hex,
        );
        const authority = createLocalAuthorityPort({
          ...(options.keysDir !== undefined ? { keysDir: options.keysDir } : {}),
          nowMs: () => clock.nowMs(),
        });
        const decision = await authority.authorize("breaker_reset", {
          sessionId,
          repoPath: ctx.canonicalRepoRoot,
          scopeDigest,
          nonce: nonceParsed.data.nonce,
          trustedChannel: false,
          proof: rawProof,
        });
        if (!decision.granted) {
          throw new Error(`AUTHORITY_REQUIRED: ${decision.reason ?? "breaker_reset proof denied"}`);
        }
        const now = clock.nowMs();
        const next = resetCircuitBreaker(current, { authorityGranted: true, nowMs: now });
        const nextInteractive =
          currentInteractive === null
            ? null
            : resetCircuitBreaker(currentInteractive, { authorityGranted: true, nowMs: now });
        const persistReset = (): void => {
          stores.loop.putLoopState({
            sessionId,
            scope: "loop",
            stateJson: JSON.stringify(next),
            updatedAt: now,
          });
          if (nextInteractive !== null) {
            stores.loop.putLoopState({
              sessionId,
              scope: "interactive",
              stateJson: JSON.stringify(nextInteractive),
              updatedAt: now,
            });
          }
          stores.ledger.appendEvent({
            eventId: hash.randomId("evt"),
            sessionId,
            eventType: "circuit_breaker_reset",
            payload: {
              actorId: decision.actorId ?? null,
              challengeDigest: decision.challengeDigest ?? null,
              previousStatus: current.status,
              previousTripReason: current.tripReason,
              previousInteractiveStatus: currentInteractive?.status ?? null,
              previousInteractiveTripReason: currentInteractive?.tripReason ?? null,
            },
            nowMs: now,
          });
        };
        if (handle.db.withTx) {
          handle.db.withTx(persistReset);
        } else {
          persistReset();
        }
        return {
          sessionId,
          breaker: next,
          ...(nextInteractive !== null ? { interactiveBreaker: nextInteractive } : {}),
          ...(decision.actorId !== undefined ? { actorId: decision.actorId } : {}),
        };
      } finally {
        handle.close();
      }
    },
  );
}
