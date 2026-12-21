import { existsSync } from "node:fs";
import type { RepoContext } from "../cli/shared.ts";
import { formatAciOutput, formatKv, formatSessionStatus, formatToonTable } from "../core/index.ts";
import type { SpillPort } from "../ports/index.ts";
import type { SeatAuthState } from "./seat-auth.ts";

export interface ResourceDescriptor {
  readonly uri: string;
  readonly name: string;
  readonly description: string;
  readonly mimeType: string;
}

export interface ResourceReadDeps {
  readonly repoCtx: RepoContext;
  readonly seatAuth: SeatAuthState;
  readonly spillPort: SpillPort;
  readonly openStores: () => Promise<{
    readonly stores: import("../core/index.ts").BelayStores;
    readonly services: {
      readonly session: ReturnType<typeof import("../core/index.ts").createSessionService>;
      readonly decision: ReturnType<typeof import("../core/index.ts").createDecisionService>;
    };
  }>;
}

const STATUS_RESOURCE: ResourceDescriptor = {
  uri: "belay://status",
  name: "Belay status anchor",
  description: "Compact session status anchor (<= 1,500 chars).",
  mimeType: "text/plain",
};

const RESUME_RESOURCE: ResourceDescriptor = {
  uri: "belay://resume",
  name: "Belay resume capsule",
  description: "UTF-8 byte-budgeted resume capsule with Dead-End Guard (<= 1,500 bytes).",
  mimeType: "text/plain",
};

const SCENARIOS_RESOURCE: ResourceDescriptor = {
  uri: "belay://scenarios",
  name: "Belay acceptance scenarios",
  description: "Flat acceptance scenarios and current PASS | FAIL | BLOCKED states.",
  mimeType: "text/plain",
};

export function listResourcesForSeat(seatAuth: SeatAuthState): ResourceDescriptor[] {
  if (seatAuth.kind === "seat" || seatAuth.kind === "invalid") {
    return [STATUS_RESOURCE];
  }
  return [STATUS_RESOURCE, SCENARIOS_RESOURCE, RESUME_RESOURCE];
}

export async function readBelayResource(
  uri: string,
  deps: ResourceReadDeps,
): Promise<{
  readonly contents: readonly [
    { readonly uri: string; readonly mimeType: string; readonly text: string },
  ];
}> {
  if (uri === STATUS_RESOURCE.uri) {
    let text: string;
    if (deps.seatAuth.kind === "seat") {
      text = formatKv([
        ["mode", "seat"],
        ["round_id", deps.seatAuth.roundId],
        ["seat_key", deps.seatAuth.seatKey],
        ["tool", "belay_submit_review"],
      ]);
    } else if (deps.seatAuth.kind === "invalid") {
      text = formatKv([
        ["mode", "denied"],
        ["reason", deps.seatAuth.reason],
      ]);
    } else if (!existsSync(deps.repoCtx.dbPath)) {
      text = formatKv([
        ["session", "none"],
        ["repo", deps.repoCtx.canonicalRepoRoot],
        ["branch", deps.repoCtx.branch],
        ["hint", "call belay_session with action=init"],
      ]);
    } else {
      const runtime = await deps.openStores();
      const latest = runtime.stores.ledger.getLatestSession(deps.repoCtx.canonicalRepoRoot);
      if (latest === null) {
        text = formatKv([
          ["session", "none"],
          ["repo", deps.repoCtx.canonicalRepoRoot],
          ["branch", deps.repoCtx.branch],
          ["hint", "call belay_session with action=init"],
        ]);
      } else {
        const status = await runtime.services.session.inspectLiveStatus({
          sessionId: latest.sessionId,
        });
        text = formatSessionStatus(status);
      }
    }
    const formatted = await formatAciOutput({
      text,
      format: "concise",
      spillName: "resource-status",
      spillPort: deps.spillPort,
      conciseLimit: 1500,
    });
    return {
      contents: [{ uri, mimeType: STATUS_RESOURCE.mimeType, text: formatted }],
    };
  }

  if (uri === RESUME_RESOURCE.uri) {
    if (deps.seatAuth.kind === "seat" || deps.seatAuth.kind === "invalid") {
      throw new Error(`ROLE_FORBIDDEN: resource "${uri}" is not accessible in this mode`);
    }
    if (!existsSync(deps.repoCtx.dbPath)) {
      return {
        contents: [
          {
            uri,
            mimeType: RESUME_RESOURCE.mimeType,
            text: formatKv([
              ["session", "none"],
              ["repo", deps.repoCtx.canonicalRepoRoot],
              ["branch", deps.repoCtx.branch],
              ["hint", "call belay_session with action=init"],
            ]),
          },
        ],
      };
    }
    const runtime = await deps.openStores();
    const latest = runtime.stores.ledger.getLatestSession(deps.repoCtx.canonicalRepoRoot);
    if (latest === null) {
      return {
        contents: [
          {
            uri,
            mimeType: RESUME_RESOURCE.mimeType,
            text: formatKv([
              ["session", "none"],
              ["repo", deps.repoCtx.canonicalRepoRoot],
              ["branch", deps.repoCtx.branch],
              ["hint", "call belay_session with action=init"],
            ]),
          },
        ],
      };
    }
    const capsule = await runtime.services.decision.buildResume({
      sessionId: latest.sessionId,
      format: "concise",
    });
    return {
      contents: [{ uri, mimeType: RESUME_RESOURCE.mimeType, text: capsule }],
    };
  }

  if (uri === SCENARIOS_RESOURCE.uri) {
    if (deps.seatAuth.kind === "seat" || deps.seatAuth.kind === "invalid") {
      throw new Error(`ROLE_FORBIDDEN: resource "${uri}" is not accessible in this mode`);
    }
    let text: string;
    if (!existsSync(deps.repoCtx.dbPath)) {
      text = formatToonTable("scenarios", ["id", "verdict", "producer", "checks", "title"], []);
    } else {
      const runtime = await deps.openStores();
      const latest = runtime.stores.ledger.getLatestSession(deps.repoCtx.canonicalRepoRoot);
      const scenarios = latest ? runtime.stores.ledger.listScenarios(latest.sessionId) : [];
      text = formatToonTable(
        "scenarios",
        ["id", "verdict", "producer", "checks", "title"],
        scenarios.map((s) => [
          s.scenarioId,
          s.verdict,
          s.expectedProducer,
          s.requiredChecks.join("|"),
          s.title,
        ]),
      );
    }
    const formatted = await formatAciOutput({
      text,
      format: "concise",
      spillName: "resource-scenarios",
      spillPort: deps.spillPort,
      conciseLimit: 1500,
    });
    return {
      contents: [{ uri, mimeType: SCENARIOS_RESOURCE.mimeType, text: formatted }],
    };
  }

  throw new Error(`RESOURCE_NOT_FOUND: unknown resource URI "${uri}"`);
}
