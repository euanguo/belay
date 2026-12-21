#!/usr/bin/env node
import path from "node:path";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  ReadResourceRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { createLocalHostPort, createLocalHostRouter } from "../adapters/local/host.ts";
import { createLocalClock, createLocalHash } from "../adapters/local/runtime.ts";
import { createLocalSpillPort } from "../adapters/local/spill.ts";
import { createSubprocessVerifier } from "../adapters/local/subprocess-verifier.ts";
import { resolveRepoContext } from "../cli/shared.ts";
import {
  createBelayStores,
  createBreakerService,
  createDecisionService,
  createGateService,
  createLifecycleService,
  createReviewService,
  createSessionService,
  createWorkspaceService,
  gateResultErrorSignature,
  type LifecycleService,
  wrapServicesWithInteractiveBreaker,
} from "../core/index.ts";
import { BELAY_BRANDING } from "../domain/index.ts";
import { listResourcesForSeat, readBelayResource } from "./resources.ts";
import type { McpRole } from "./schemas.ts";
import { resolveSeatAuth } from "./seat-auth.ts";
import { buildToolRegistry, type McpRuntime } from "./tools.ts";

interface CliOptions {
  readonly role: McpRole;
  readonly repo?: string;
}

function parseArgs(argv: readonly string[]): CliOptions {
  const envRoleRaw = process.env.BELAY_MCP_ROLE;
  let cliRoleRaw: string | undefined;
  let repo: string | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--role") {
      const value = argv[i + 1];
      if (!value) throw new Error("INVALID_ARGS: --role requires parent|worker");
      cliRoleRaw = value;
      i += 1;
      continue;
    }
    if (arg?.startsWith("--role=")) {
      cliRoleRaw = arg.slice("--role=".length);
      continue;
    }
    if (arg === "--repo") {
      const value = argv[i + 1];
      if (!value) throw new Error("INVALID_ARGS: --repo requires a path");
      repo = value;
      i += 1;
      continue;
    }
    if (arg?.startsWith("--repo=")) {
      repo = arg.slice("--repo=".length);
      continue;
    }
    throw new Error(`INVALID_ARGS: unrecognized option "${arg ?? ""}"`);
  }

  if (envRoleRaw !== undefined && cliRoleRaw !== undefined) {
    const envNorm = envRoleRaw.trim();
    const cliNorm = cliRoleRaw.trim();
    if (envNorm !== cliNorm) {
      throw new Error(
        `ROLE_CONFLICT: --role "${cliNorm}" conflicts with BELAY_MCP_ROLE "${envNorm}"`,
      );
    }
  }

  const normalizedRole = (cliRoleRaw ?? envRoleRaw ?? "parent").trim();
  if (normalizedRole !== "parent" && normalizedRole !== "worker") {
    throw new Error(
      `INVALID_ARGS: role must be "parent" or "worker", received "${normalizedRole}"`,
    );
  }
  return {
    role: normalizedRole,
    ...(repo !== undefined ? { repo } : {}),
  };
}

async function main(): Promise<void> {
  const opts = parseArgs(process.argv.slice(2));
  const repoCtx = await resolveRepoContext(opts.repo);
  const belayDataDir = path.dirname(repoCtx.dbPath);
  const spillPort = createLocalSpillPort(belayDataDir);
  const seatAuth = await resolveSeatAuth(repoCtx.dbPath);
  if (seatAuth.kind === "invalid") {
    process.stderr.write(`[belay-mcp] seat auth rejected: ${seatAuth.reason}\n`);
  }

  let sqliteClose: (() => void) | null = null;
  let runtimePromise: Promise<McpRuntime> | null = null;
  let subprocessVerifier: ReturnType<typeof createSubprocessVerifier> | null = null;
  let lifecycleService: LifecycleService | null = null;

  const getRuntime = (): Promise<McpRuntime> => {
    if (runtimePromise !== null) {
      return runtimePromise;
    }
    runtimePromise = (async () => {
      const { openLocalSqlite } = await import("../adapters/local/sqlite.ts");
      const handle = openLocalSqlite(repoCtx.dbPath);
      sqliteClose = () => handle.close();
      const stores = createBelayStores(handle.db);
      stores.init();
      const host = createLocalHostPort({ hostDataDir: belayDataDir });
      const hostRouter = createLocalHostRouter(host);
      const clock = createLocalClock();
      const hash = createLocalHash();
      const verifier = createSubprocessVerifier({
        resolveTemplate: async (name, req) => {
          const session = stores.ledger.getSessionById(req.sessionId);
          let baseRef = session?.baseSha ?? null;
          if (baseRef === null) {
            const fingerprint = await host.captureFingerprint({
              repoPath: repoCtx.canonicalRepoRoot,
            });
            baseRef = fingerprint.headSha;
          }
          const trusted = await host.loadTrustedConfig({
            repoPath: repoCtx.canonicalRepoRoot,
            baseRef,
          });
          if (trusted.dirty) {
            throw new Error(
              "PROTECTED_CONFIG_DIRTY: .belay/config.json is dirty, untracked, ignored, symlinked, or modified since baseSha",
            );
          }
          const templates = trusted.config.verifierTemplates;
          if (templates === undefined || !Object.hasOwn(templates, name)) {
            throw new Error(
              `TEMPLATE_NOT_FOUND: verifier template "${name}" is not configured in .belay/config.json#verifierTemplates`,
            );
          }
          return templates[name];
        },
      });
      subprocessVerifier = verifier;
      const serviceCtx = { stores, hostRouter, clock, hash, spillPort, verifier };
      // MCP sessions share the ONE core interactive circuit breaker: guarded mutations call
      // `assertAllows`, settlements feed failure signatures, and `submitSeat` stays exempt.
      const breakerService = createBreakerService(serviceCtx);
      const services = wrapServicesWithInteractiveBreaker(
        {
          session: createSessionService(serviceCtx),
          decision: createDecisionService(serviceCtx),
          gate: createGateService(serviceCtx),
          review: createReviewService(serviceCtx),
          workspace: createWorkspaceService(serviceCtx),
        },
        breakerService,
      );
      // Core-owned lifecycle: async settle wakeups, review watchdogs, restart reconciliation.
      // Background terminal gates feed the SAME interactive breaker so drift is detected even
      // when the gate settles after the synchronous tool call already returned `running`.
      const lifecycle = createLifecycleService({
        ...serviceCtx,
        resolveMinBlockingSeverity: (sessionId) => breakerService.minBlockingSeverity(sessionId),
        // Best-effort trusted-config policy: a config failure falls back to Core defaults
        // (LifecycleService also guards this resolver with try/catch).
        resolveLifecyclePolicy: async (sessionId) => {
          try {
            const session = stores.ledger.getSessionById(sessionId);
            if (session === null) return {};
            const trusted = await host.loadTrustedConfig({
              repoPath: session.repoPath,
              baseRef: session.baseSha,
            });
            return {
              autoArchiveReviewSeats: trusted.config.autoArchiveReviewSeats,
              notifyParentOnAsyncSettle: trusted.config.notifyParentOnAsyncSettle,
            };
          } catch {
            return {};
          }
        },
        onGateTerminal: async (ledger) => {
          await breakerService.evaluate({
            sessionId: ledger.sessionId,
            errorSignature: gateResultErrorSignature(ledger),
            ...(ledger.treeContentDigest !== null
              ? { progressDigest: ledger.treeContentDigest }
              : {}),
          });
        },
        timers: {
          // Never keep the stdio MCP process alive just for a watchdog.
          setTimeout: (callback, ms) => {
            const timer = setTimeout(callback, ms);
            timer.unref?.();
            return timer;
          },
          clearTimeout: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
        },
      });
      lifecycleService = lifecycle;
      return { stores, host, spillPort, services, lifecycle };
    })();
    return runtimePromise;
  };

  const registry = buildToolRegistry({
    role: opts.role,
    seatAuth,
    handlerCtx: { repoCtx, seatAuth, getRuntime },
  });

  const server = new Server(
    { name: BELAY_BRANDING.id, version: "0.1.0" },
    { capabilities: { tools: {}, resources: {} } },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: registry.listTools(),
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const res = await registry.callTool(request.params.name, request.params.arguments);
    return {
      content: [...res.content],
      ...(res.isError ? { isError: true } : {}),
    };
  });

  server.setRequestHandler(ListResourcesRequestSchema, async () => ({
    resources: listResourcesForSeat(seatAuth),
  }));

  server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
    const res = await readBelayResource(request.params.uri, {
      repoCtx,
      seatAuth,
      spillPort,
      openStores: getRuntime,
    });
    return {
      contents: [...res.contents],
    };
  });

  let closed = false;
  const shutdown = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    if (runtimePromise !== null) {
      try {
        await runtimePromise;
      } catch {
        /* ignore runtime init errors during shutdown */
      }
    }
    if (subprocessVerifier !== null) {
      try {
        await subprocessVerifier.stopAll();
      } catch {
        /* ignore verifier stop errors */
      }
    }
    if (lifecycleService !== null) {
      try {
        lifecycleService.dispose();
      } catch {
        /* ignore watchdog dispose errors */
      }
      lifecycleService = null;
    }
    try {
      await server.close();
    } catch {
      /* ignore close errors */
    }
    if (sqliteClose !== null) {
      try {
        sqliteClose();
      } catch {
        /* ignore close errors */
      }
      sqliteClose = null;
    }
  };

  process.once("SIGINT", () => {
    void shutdown().finally(() => process.exit(0));
  });
  process.once("SIGTERM", () => {
    void shutdown().finally(() => process.exit(0));
  });
  process.stdin.once("end", () => {
    void shutdown();
  });

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[belay-mcp] fatal: ${msg}\n`);
  process.exit(1);
});
