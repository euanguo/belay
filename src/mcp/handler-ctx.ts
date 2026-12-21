import type { RepoContext } from "../cli/shared.ts";
import {
  type AciFormat,
  BelayServiceError,
  type BelayStores,
  type DecisionService,
  formatAciOutput,
  type GateService,
  type LifecycleService,
  type ReviewService,
  type SessionService,
  type WorkspaceService,
} from "../core/index.ts";
import type { HostPort, SpillPort } from "../ports/index.ts";
import type { SeatAuthState } from "./seat-auth.ts";

export interface McpRuntime {
  readonly stores: BelayStores;
  readonly host: HostPort;
  readonly spillPort: SpillPort;
  readonly lifecycle: LifecycleService;
  readonly services: {
    readonly session: SessionService;
    readonly decision: DecisionService;
    readonly gate: GateService;
    readonly review: ReviewService;
    readonly workspace: WorkspaceService;
  };
}

export interface HandlerContext {
  readonly repoCtx: RepoContext;
  readonly seatAuth: SeatAuthState;
  readonly getRuntime: () => Promise<McpRuntime>;
}

export function getAction(rawArgs: unknown): string {
  if (typeof rawArgs === "object" && rawArgs !== null && "action" in rawArgs) {
    const val = (rawArgs as { action?: unknown }).action;
    if (typeof val === "string") return val;
  }
  throw new BelayServiceError("INVALID_INPUT", "Missing string field 'action'.");
}

export function resolveSession(stores: BelayStores, repoPath: string, sessionId?: string) {
  const session =
    sessionId !== undefined
      ? stores.ledger.getSessionById(sessionId)
      : stores.ledger.getLatestSession(repoPath);
  if (session === null) {
    throw new BelayServiceError("NO_SESSION", "No active session found; call belay_session init.");
  }
  if (sessionId !== undefined && session.repoPath !== repoPath) {
    throw new BelayServiceError(
      "NO_SESSION",
      `Session "${sessionId}" does not belong to repository "${repoPath}".`,
    );
  }
  return session;
}

export async function emitAci(
  rt: McpRuntime,
  spillName: string,
  text: string,
  format?: AciFormat,
): Promise<string> {
  return formatAciOutput({
    text,
    format: format ?? "concise",
    spillName,
    spillPort: rt.spillPort,
  });
}
