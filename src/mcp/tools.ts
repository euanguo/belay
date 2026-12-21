import { formatAciError, getBelayToolActionUsage } from "../core/index.ts";
import type { HandlerContext, McpRuntime } from "./handler-ctx.ts";
import { handleReviewTool, handleSessionTool, handleSubmitReviewTool } from "./handlers.ts";
import { handleVerifyTool } from "./handlers-verify.ts";
import { handleWorkspaceTool } from "./handlers-workspace.ts";
import {
  type McpRole,
  ReviewToolSchema,
  SessionToolSchema,
  SubmitReviewToolSchema,
  toMcpJsonSchema,
  VerifyToolParentSchema,
  VerifyToolWorkerSchema,
  WorkspaceToolSchema,
} from "./schemas.ts";
import type { SeatAuthState } from "./seat-auth.ts";

interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
}

interface McpToolCallResult {
  readonly content: readonly [{ readonly type: "text"; readonly text: string }];
  readonly isError?: boolean;
}

export interface McpToolRegistry {
  listTools(): McpToolDefinition[];
  callTool(name: string, rawArgs: unknown): Promise<McpToolCallResult>;
}

function okResult(text: string): McpToolCallResult {
  return { content: [{ type: "text", text }] };
}

function errResult(error: unknown, usageHint?: string): McpToolCallResult {
  return {
    content: [{ type: "text", text: formatAciError(error, usageHint) }],
    isError: true,
  };
}

function actionOf(rawArgs: unknown): string | undefined {
  if (typeof rawArgs !== "object" || rawArgs === null || !("action" in rawArgs)) return undefined;
  const action = (rawArgs as { readonly action?: unknown }).action;
  return typeof action === "string" ? action : undefined;
}

/**
 * Builds the role-scoped MCP tool registry with structural Poka-Yoke omission:
 * - Valid running seat token -> ONLY `belay_submit_review`.
 * - Invalid/forged seat env -> zero tools (fail closed; never escalates to parent/worker).
 * - Worker -> `belay_session`, `belay_verify` (without `scenario_add`), `belay_workspace`.
 * - Parent -> `belay_session`, `belay_verify` (with `scenario_add`), `belay_review`, `belay_workspace`.
 * High-authority actions (`p0_waiver`, `policy_relaxation`, `debt_waive`, `keys add`, etc.)
 * are permanently absent from all tool schemas.
 */
export function buildToolRegistry(input: {
  readonly role: McpRole;
  readonly seatAuth: SeatAuthState;
  readonly handlerCtx: HandlerContext;
}): McpToolRegistry {
  const definitions: McpToolDefinition[] = [];
  const handlers = new Map<string, (rawArgs: unknown) => Promise<string>>();

  if (input.seatAuth.kind === "seat") {
    definitions.push({
      name: "belay_submit_review",
      description:
        "Submit blind-review findings and closures for your assigned seat. Single-use token is invalidated on submit.",
      inputSchema: toMcpJsonSchema(SubmitReviewToolSchema),
    });
    handlers.set("belay_submit_review", (rawArgs) =>
      handleSubmitReviewTool(input.handlerCtx, rawArgs),
    );
  } else if (input.seatAuth.kind === "invalid") {
    // Fail closed: expose zero tools when seat token env var was supplied but invalid.
  } else {
    definitions.push({
      name: "belay_session",
      description: "Initialize, inspect, list, finish sessions, and list/audit skills.",
      inputSchema: toMcpJsonSchema(SessionToolSchema),
    });
    handlers.set("belay_session", (rawArgs) => handleSessionTool(input.handlerCtx, rawArgs));

    definitions.push({
      name: "belay_verify",
      description:
        input.role === "parent"
          ? "Run Anti-Goodhart audits, detached gates, manage acceptance scenarios, and verify registered producers/receipts."
          : "Run Anti-Goodhart audits, detached gates, list acceptance scenarios, and verify registered producers/receipts.",
      inputSchema: toMcpJsonSchema(
        input.role === "parent" ? VerifyToolParentSchema : VerifyToolWorkerSchema,
      ),
    });
    handlers.set("belay_verify", (rawArgs) => {
      if (
        input.role === "worker" &&
        typeof rawArgs === "object" &&
        rawArgs !== null &&
        (rawArgs as { action?: unknown }).action === "scenario_add"
      ) {
        throw new Error("ROLE_FORBIDDEN: scenario_add is restricted to parent/CLI role.");
      }
      return handleVerifyTool(input.handlerCtx, rawArgs);
    });

    if (input.role === "parent") {
      definitions.push({
        name: "belay_review",
        description: "Orchestrate blind review rounds, inspect findings, and dispute findings.",
        inputSchema: toMcpJsonSchema(ReviewToolSchema),
      });
      handlers.set("belay_review", (rawArgs) => handleReviewTool(input.handlerCtx, rawArgs));
    }

    definitions.push({
      name: "belay_workspace",
      description:
        "Capture fingerprints, checkpoints, rollbacks, manage worktrees, local commits, and branch debt.",
      inputSchema: toMcpJsonSchema(WorkspaceToolSchema),
    });
    handlers.set("belay_workspace", (rawArgs) => handleWorkspaceTool(input.handlerCtx, rawArgs));
  }

  return {
    listTools: () => definitions,
    async callTool(name: string, rawArgs: unknown): Promise<McpToolCallResult> {
      const handler = handlers.get(name);
      if (handler === undefined) {
        return errResult(
          new Error(
            input.seatAuth.kind === "invalid"
              ? `INVALID_SEAT_TOKEN: seat authentication rejected (${input.seatAuth.reason}).`
              : `TOOL_NOT_FOUND: tool "${name}" is not available in this role.`,
          ),
        );
      }
      const usageHint = getBelayToolActionUsage(name, actionOf(rawArgs));
      try {
        const text = await handler(rawArgs ?? {});
        return okResult(text);
      } catch (err) {
        return errResult(err, usageHint);
      }
    },
  };
}

export type { McpRuntime };
