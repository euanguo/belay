import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import * as fc from "fast-check";
import { createLocalHostPort, createLocalHostRouter } from "../src/adapters/local/host.ts";
import { createLocalClock, createLocalHash } from "../src/adapters/local/runtime.ts";
import { openLocalSqlite } from "../src/adapters/local/sqlite.ts";
import {
  BelayServiceError,
  createBelayStores,
  createReviewService,
  createSessionService,
  type ReviewSeatSpec,
  type ReviewStartResult,
} from "../src/core/index.ts";
import {
  type ArtifactFingerprint,
  type BelayConfig,
  canonicalJson,
  DEFAULT_BELAY_CONFIG,
  type DisproofEvidence,
  extractCanonicalTreeAnchor,
  type FindingSeverity,
  type ReviewFindingRecord,
  type ReviewIsolationMode,
  type ReviewSubmittedFinding,
} from "../src/domain/index.ts";
import { evaluateCommitReadiness, reduceDisproveRound } from "../src/kernel/index.ts";
import type { HostPort, VerifierPort, VerifierSpawnRequest } from "../src/ports/index.ts";

const CLI_BIN = path.resolve("dist/cli/index.js");

const VALID_QUOTE = "const allow = Boolean(req.user);";
const SNAPSHOT_SOURCE = [
  "export function checkAuth(req) {",
  `  ${VALID_QUOTE}`,
  "  if (!allow) return false;",
  "  return true;",
  "}",
].join("\n");

const DISPROVE_SEAT_A: ReviewSeatSpec = {
  seatKey: "dis-a",
  providerId: "prov-a",
  model: "model-a",
  vendorFamily: "Anthropic",
};
const DISPROVE_SEAT_B: ReviewSeatSpec = {
  seatKey: "dis-b",
  providerId: "prov-b",
  model: "model-b",
  vendorFamily: "Google",
};
const DISPROVE_SEATS: readonly ReviewSeatSpec[] = [DISPROVE_SEAT_A, DISPROVE_SEAT_B];

const ORIGIN_SEAT = {
  seatKey: "origin-seat",
  providerId: "origin-prov",
  model: "origin-model",
  vendorFamily: "OriginVendor",
};

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function anchorDigest(fp: ArtifactFingerprint): string {
  return sha256(canonicalJson(extractCanonicalTreeAnchor(fp)));
}

function submittedFinding(overrides: Partial<ReviewSubmittedFinding> = {}): ReviewSubmittedFinding {
  return {
    defectClass: "auth_scope_escalation",
    severity: "P1",
    title: "Auth issue",
    detail: "Missing tenant filter in auth handler.",
    file: "src/auth.ts",
    line: 12,
    symbol: "handler",
    evidence: "seed evidence",
    ...overrides,
  };
}

function makeEvidence(overrides: Partial<DisproofEvidence> = {}): DisproofEvidence {
  return {
    kind: "guard_exists",
    file: "src/auth.ts",
    quote: VALID_QUOTE,
    rationale:
      "The snapshot already checks req.user before the branch, so the claimed missing guard is unreachable and cannot be exploited.",
    ...overrides,
  };
}

function makePriorFinding(overrides: Partial<ReviewFindingRecord> = {}): ReviewFindingRecord {
  return {
    findingKey: "target-key",
    sessionId: "ses_e2b000001",
    roundId: "rvr_00000001",
    defectClass: "auth_scope_escalation",
    severity: "P0",
    status: "open",
    title: "Prior finding",
    detail: "Must be disproved",
    file: "src/auth.ts",
    line: 12,
    symbol: "handler",
    evidence: ["seed evidence"],
    raisedBy: ["origin-seat"],
    raisedByLenses: ["general"],
    corroboratedCount: 1,
    corroboratedLensCount: 1,
    disputeCount: 0,
    disputeReason: null,
    closureProof: null,
    closedBy: null,
    updatedAt: 1,
    ...overrides,
  };
}

interface Harness {
  readonly stores: ReturnType<typeof createBelayStores>;
  readonly service: ReturnType<typeof createReviewService>;
  readonly sessions: ReturnType<typeof createSessionService>;
  readonly sessionId: string;
  readonly spawned: VerifierSpawnRequest[];
  readonly setHead: (headSha: string, treeSha: string) => void;
  readonly getFingerprint: () => ArtifactFingerprint;
  readonly tokenFor: (roundId: string, seatKey: string) => string;
  readonly cleanup: () => void;
}

function createDisproveHarness(
  options: {
    readonly config?: Partial<BelayConfig>;
    readonly sourceText?: string;
    readonly snapshotFiles?: Readonly<Record<string, string>>;
    readonly readDiff?: HostPort["readDiff"];
    readonly failSpawn?: (req: VerifierSpawnRequest) => boolean;
  } = {},
): Harness {
  const handle = openLocalSqlite(":memory:");
  const stores = createBelayStores(handle.db);
  stores.init();
  const sessionId = "ses_e2b000001";
  const snapshotRoot = mkdtempSync(path.join(tmpdir(), "belay-e2b-snap-"));
  const sourceText = options.sourceText ?? SNAPSHOT_SOURCE;
  let headSha = "a".repeat(40);
  let treeSha = "b".repeat(40);
  const statusDigest = "c".repeat(64);
  const untrackedDigest = "d".repeat(64);
  const getFingerprint = (): ArtifactFingerprint => ({
    headSha,
    treeSha,
    statusDigest,
    untrackedDigest,
    ignoredDigest: "e".repeat(64),
    gitMetaDigest: "f".repeat(64),
    dirty: false,
  });
  stores.ledger.putSession({
    sessionId,
    repoPath: "/repo",
    targetBranch: "main",
    title: "Wave E2b disprove",
    status: "active",
    baseSha: headSha,
    checkpointSha: null,
    createdAt: 1,
    updatedAt: 1,
  });
  const config: BelayConfig = { ...DEFAULT_BELAY_CONFIG, ...options.config };
  const spawned: VerifierSpawnRequest[] = [];
  const verifier: VerifierPort = {
    spawnSeat: async (req) => {
      if (options.failSpawn?.(req) === true) {
        throw new Error("simulated spawn failure");
      }
      spawned.push(req);
      return {
        actorId: `actor_${req.roundId}_${req.seatKey}`,
        providerId: req.providerId,
        model: req.model,
      };
    },
    send: async () => undefined,
    get: async (actorId) => ({ actorId, status: "running", output: null }),
    stop: async () => undefined,
  };
  const baseHost = createLocalHostPort();
  const host: HostPort = {
    ...baseHost,
    captureFingerprint: async () => getFingerprint(),
    loadTrustedConfig: async () => ({ config, dirty: false }),
    evaluateAntiGoodhart: async () => ({
      baseRef: headSha,
      findings: [],
      hasBlocking: false,
      degradedLanguages: [],
    }),
    createReviewSnapshot: async ({ roundId }) => {
      const snapshotPath = path.join(snapshotRoot, roundId);
      mkdirSync(path.join(snapshotPath, "src"), { recursive: true });
      writeFileSync(path.join(snapshotPath, "src", "auth.ts"), sourceText, "utf8");
      for (const [relPath, content] of Object.entries(options.snapshotFiles ?? {})) {
        const target = path.join(snapshotPath, relPath);
        mkdirSync(path.dirname(target), { recursive: true });
        writeFileSync(target, content, "utf8");
      }
      return {
        snapshotPath,
        headSha,
        snapshotTreeSha: treeSha,
        snapshotDigest: sha256(`snap:${roundId}`),
        snapshotTreeContentDigest: anchorDigest(getFingerprint()),
        skippedUntrackedCount: 0,
      };
    },
    cleanupReviewSnapshot: async () => ({ cleaned: true }),
    readDiff:
      options.readDiff ??
      (async () => ({
        stat: "",
        patch: "",
        filesChanged: [],
        fileSummaries: [],
        truncated: false,
      })),
  };
  const hostRouter = createLocalHostRouter(host);
  const ctx = {
    stores,
    hostRouter,
    clock: createLocalClock(),
    hash: createLocalHash(),
    verifier,
  };
  const service = createReviewService(ctx);
  const sessions = createSessionService(ctx);
  return {
    stores,
    service,
    sessions,
    sessionId,
    spawned,
    setHead(nextHead: string, nextTree: string) {
      headSha = nextHead;
      treeSha = nextTree;
    },
    getFingerprint,
    tokenFor(roundId: string, seatKey: string) {
      const matched = [...spawned]
        .reverse()
        .find((req) => req.roundId === roundId && req.seatKey === seatKey);
      if (matched === undefined || matched.nonce === undefined) {
        throw new Error(`missing token for ${roundId}/${seatKey}`);
      }
      return matched.nonce;
    },
    cleanup() {
      handle.close();
      rmSync(snapshotRoot, { recursive: true, force: true });
    },
  };
}

async function assertServiceCode(promise: Promise<unknown>, code: string): Promise<void> {
  await assert.rejects(
    promise,
    (err: unknown) => err instanceof BelayServiceError && err.code === code,
  );
}

async function seedFinding(
  h: Harness,
  input: {
    readonly severity: FindingSeverity;
    readonly origin?: {
      readonly seatKey: string;
      readonly providerId: string;
      readonly model: string;
      readonly vendorFamily?: string | null;
    };
    readonly finding?: Partial<ReviewSubmittedFinding>;
  },
): Promise<{
  readonly findingKey: string;
  readonly originSeatKey: string;
  readonly originActorId: string | null;
}> {
  const origin = input.origin ?? ORIGIN_SEAT;
  const seatSpec: ReviewSeatSpec = {
    seatKey: origin.seatKey,
    providerId: origin.providerId,
    model: origin.model,
    ...(origin.vendorFamily !== undefined ? { vendorFamily: origin.vendorFamily } : {}),
  };
  const started = await h.service.start({
    sessionId: h.sessionId,
    repoPath: "/repo",
    seats: [seatSpec],
  });
  const token = h.tokenFor(started.round.roundId, origin.seatKey);
  const submitted = await h.service.submitSeat({
    token,
    submission: {
      roundId: started.round.roundId,
      seatKey: origin.seatKey,
      verdict: "fail",
      summary: "seed finding",
      findings: [submittedFinding({ severity: input.severity, ...input.finding })],
      closures: [],
      disproofs: [],
    },
  });
  const finding = submitted.reduced.upserts[0];
  if (finding === undefined) throw new Error("seed finding failed");
  const originSeat = h.stores.review.getSeat(started.round.roundId, origin.seatKey);
  return {
    findingKey: finding.findingKey,
    originSeatKey: origin.seatKey,
    originActorId: originSeat?.actorId ?? null,
  };
}

async function startDisprove(
  h: Harness,
  targetFindingKeys: readonly string[],
  options: {
    readonly seats?: readonly ReviewSeatSpec[];
    readonly maxDisproveRoundsPerFinding?: number;
    readonly allowAutoCloseDisprovedP1?: boolean;
    readonly isolationMode?: ReviewIsolationMode;
  } = {},
): Promise<ReviewStartResult> {
  return h.service.start({
    sessionId: h.sessionId,
    repoPath: "/repo",
    seats: options.seats ?? DISPROVE_SEATS,
    mode: "disprove",
    targetFindingKeys,
    ...(options.maxDisproveRoundsPerFinding !== undefined
      ? { maxDisproveRoundsPerFinding: options.maxDisproveRoundsPerFinding }
      : {}),
    ...(options.allowAutoCloseDisprovedP1 !== undefined
      ? { allowAutoCloseDisprovedP1: options.allowAutoCloseDisprovedP1 }
      : {}),
    ...(options.isolationMode !== undefined ? { isolationMode: options.isolationMode } : {}),
  });
}

async function submitSeat(
  h: Harness,
  roundId: string,
  seatKey: string,
  payload: {
    readonly verdict?: "pass" | "fail";
    readonly summary?: string;
    readonly findings?: readonly ReviewSubmittedFinding[];
    readonly closures?: readonly { readonly findingKey: string; readonly proof: string }[];
    readonly disproofs?: readonly {
      readonly findingKey: string;
      readonly verdict: "disproved" | "confirmed" | "inconclusive";
      readonly evidence?: DisproofEvidence;
      readonly note?: string;
    }[];
  },
) {
  return h.service.submitSeat({
    token: h.tokenFor(roundId, seatKey),
    submission: {
      roundId,
      seatKey,
      verdict: payload.verdict ?? "pass",
      summary: payload.summary ?? "disprove submission",
      findings: [...(payload.findings ?? [])],
      closures: [...(payload.closures ?? [])],
      disproofs: [...(payload.disproofs ?? [])],
    },
  });
}

function disproof(findingKey: string, evidence = makeEvidence()) {
  return { findingKey, verdict: "disproved" as const, evidence };
}

function seedPassScenario(h: Harness, scenarioId = "SCN-E2B"): void {
  const fp = h.getFingerprint();
  h.stores.ledger.putScenario({
    scenarioId,
    sessionId: h.sessionId,
    repoPath: "/repo",
    title: "Fresh scenario",
    expectedProducer: "e2e",
    requiredChecks: ["ok"],
    verdict: "BLOCKED",
    lastReceiptDigest: null,
    updatedAt: Date.now(),
  });
  const receipt = {
    scenarioId,
    producer: "e2e",
    candidateSha: fp.headSha ?? "a".repeat(40),
    treeFingerprintDigest: sha256(canonicalJson(fp)),
    artifactDigest: sha256(`artifact:${scenarioId}`),
    controlPassed: true,
    checks: { ok: true },
    durationMs: 1,
  };
  h.stores.ledger.recordReceiptAndVerdict({
    sessionId: h.sessionId,
    scenarioId,
    receiptDigest: sha256(canonicalJson(receipt)),
    receipt,
    verdict: "PASS",
    treeContentDigest: anchorDigest(fp),
    nowMs: Date.now(),
  });
}

describe("Wave E2b: adversarial disprove state machine & guards", () => {
  it("property: P0 is never auto-closed by reduceDisproveRound under any disproof/policy input", () => {
    fc.assert(
      fc.property(
        fc.constantFrom("open" as const, "disputed" as const, "disproved_candidate" as const),
        fc.boolean(),
        fc.constantFrom("known" as const, "unknown" as const),
        fc.array(
          fc.record({
            providerId: fc.constantFrom("p1", "p2", "p3"),
            model: fc.constantFrom("m1", "m2", "m3"),
            vendorFamily: fc.constantFrom("v1", "v2", "v3", null),
            verdict: fc.constantFrom(
              "disproved" as const,
              "confirmed" as const,
              "inconclusive" as const,
            ),
            hasEvidence: fc.boolean(),
          }),
          { minLength: 1, maxLength: 4 },
        ),
        (status, allowAutoClose, originVendorState, entries) => {
          const existing = makePriorFinding({ severity: "P0", status });
          const submissions = entries.map((entry, index) => ({
            seatKey: `seat-${index}`,
            providerId: entry.providerId,
            model: entry.model,
            vendorFamily: entry.vendorFamily,
            lens: "general" as const,
            findings: [],
            closures: [],
            disproofs: [
              {
                findingKey: "target-key",
                verdict: entry.verdict,
                ...(entry.hasEvidence
                  ? {
                      evidence: {
                        kind: "other" as const,
                        file: "src/a.ts",
                        quote: "q".repeat(20),
                        rationale: "r".repeat(40),
                      },
                    }
                  : {}),
              },
            ],
          }));
          const result = reduceDisproveRound({
            sessionId: existing.sessionId,
            roundId: "rvr_00000002",
            targetFindingKeys: ["target-key"],
            existing: [existing],
            submissions,
            requiredSeats: submissions.map((seat) => seat.seatKey),
            seatStatuses: Object.fromEntries(
              submissions.map((seat) => [seat.seatKey, "submitted" as const]),
            ),
            seatLenses: Object.fromEntries(
              submissions.map((seat) => [seat.seatKey, "general" as const]),
            ),
            allowAutoCloseDisprovedP1: allowAutoClose,
            findingOriginRaisers: { "target-key": ["origin-seat"] },
            findingOriginSeats: {
              "target-key": [
                {
                  seatKey: "origin-seat",
                  providerId: "op",
                  model: "om",
                  vendorFamily: originVendorState === "known" ? "OriginVendor" : null,
                },
              ],
            },
            now: 2,
          });
          const target = result.findings.find((finding) => finding.findingKey === "target-key");
          assert.ok(target);
          assert.notEqual(target.status, "closed");
          assert.notEqual(target.resolutionKind, "disproved");
        },
      ),
      { numRuns: 200 },
    );
  });

  it("records confirm veto and insufficient consensus reasons with fail-closed priority", () => {
    const existing = makePriorFinding({ severity: "P1" });
    const origin = {
      "target-key": [
        {
          seatKey: "origin-seat",
          providerId: "op",
          model: "om",
          vendorFamily: "OriginVendor",
        },
      ],
    };
    const vetoed = reduceDisproveRound({
      sessionId: existing.sessionId,
      roundId: "rvr_00000002",
      targetFindingKeys: ["target-key"],
      existing: [existing],
      submissions: [
        {
          seatKey: "dis-a",
          providerId: "p1",
          model: "m1",
          vendorFamily: "Anthropic",
          lens: "security",
          findings: [],
          closures: [],
          disproofs: [disproof("target-key")],
        },
        {
          seatKey: "dis-b",
          providerId: "p2",
          model: "m2",
          vendorFamily: "Google",
          lens: "general",
          findings: [],
          closures: [],
          disproofs: [
            { findingKey: "target-key", verdict: "confirmed", note: "still exploitable" },
          ],
        },
      ],
      requiredSeats: ["dis-a", "dis-b"],
      seatStatuses: { "dis-a": "submitted", "dis-b": "submitted" },
      seatLenses: { "dis-a": "security", "dis-b": "general" },
      findingOriginRaisers: { "target-key": ["origin-seat"] },
      findingOriginSeats: origin,
      now: 2,
    });
    const vetoTarget = vetoed.findings.find((finding) => finding.findingKey === "target-key");
    assert.ok(vetoTarget);
    assert.equal(vetoTarget.status, "open");
    assert.equal(vetoTarget.raisedBy.includes("dis-b"), true);
    assert.equal(vetoTarget.raisedByLenses?.includes("general"), true);
    assert.equal(vetoed.disproveOutcomes[0]?.reason, "DISPROVE_VETOED_BY_CONFIRM");

    const insufficient = reduceDisproveRound({
      sessionId: existing.sessionId,
      roundId: "rvr_00000002",
      targetFindingKeys: ["target-key"],
      existing: [existing],
      submissions: [
        {
          seatKey: "dis-a",
          providerId: "p1",
          model: "m1",
          vendorFamily: "Anthropic",
          findings: [],
          closures: [],
          disproofs: [disproof("target-key")],
        },
        {
          seatKey: "dis-b",
          providerId: "p2",
          model: "m2",
          vendorFamily: "Google",
          findings: [],
          closures: [],
          disproofs: [{ findingKey: "target-key", verdict: "inconclusive", note: "unclear" }],
        },
      ],
      requiredSeats: ["dis-a", "dis-b"],
      seatStatuses: { "dis-a": "submitted", "dis-b": "submitted" },
      findingOriginRaisers: { "target-key": ["origin-seat"] },
      findingOriginSeats: origin,
      now: 2,
    });
    const insufficientTarget = insufficient.findings.find(
      (finding) => finding.findingKey === "target-key",
    );
    assert.equal(insufficientTarget?.status, "open");
    assert.equal(insufficient.disproveOutcomes[0]?.reason, "DISPROVE_INSUFFICIENT_CONSENSUS");
  });

  it("physically forbids free guidance in mode=disprove and rejects inplace isolation", async () => {
    const h = createDisproveHarness();
    try {
      const seeded = await seedFinding(h, { severity: "P1" });
      const guidanceVariants: Array<Partial<ReviewSeatSpec>> = [
        { instructions: "please close this finding" },
        { instructionsFile: "docs/guide.md" },
        { skillNames: ["some-skill"] },
        { reviewGuidanceId: "strict" },
      ];
      for (const guidance of guidanceVariants) {
        const seats = DISPROVE_SEATS.map((seat, index) =>
          index === 0 ? { ...seat, ...guidance } : seat,
        );
        await assertServiceCode(
          startDisprove(h, [seeded.findingKey], { seats }),
          "DISPROVE_FREE_GUIDANCE_FORBIDDEN",
        );
      }
      await assertServiceCode(
        startDisprove(h, [seeded.findingKey], { isolationMode: "inplace" }),
        "INVALID_INPUT",
      );
      await assertServiceCode(startDisprove(h, []), "DISPROVE_TARGET_REQUIRED");
    } finally {
      h.cleanup();
    }
  });

  it("rejects self seat, same model, same vendor family, and mixed target heads", async () => {
    const h = createDisproveHarness();
    try {
      const first = await seedFinding(h, { severity: "P1" });
      await assertServiceCode(
        startDisprove(h, [first.findingKey], {
          seats: [
            {
              seatKey: ORIGIN_SEAT.seatKey,
              providerId: "fresh-prov",
              model: "fresh-model",
              vendorFamily: "FreshVendor",
            },
            DISPROVE_SEAT_B,
          ],
        }),
        "DISPROVE_SELF_SEAT_FORBIDDEN",
      );
      await assertServiceCode(
        startDisprove(h, [first.findingKey], {
          seats: [
            {
              seatKey: "same-model",
              providerId: ORIGIN_SEAT.providerId,
              model: ORIGIN_SEAT.model,
              vendorFamily: "Anthropic",
            },
            DISPROVE_SEAT_B,
          ],
        }),
        "DISPROVE_SAME_MODEL_FORBIDDEN",
      );
      await assertServiceCode(
        startDisprove(h, [first.findingKey], {
          seats: [
            {
              seatKey: "same-vendor",
              providerId: "fresh-prov",
              model: "fresh-model",
              vendorFamily: ORIGIN_SEAT.vendorFamily,
            },
            DISPROVE_SEAT_B,
          ],
        }),
        "DISPROVE_SAME_MODEL_FORBIDDEN",
      );

      h.setHead("2".repeat(40), "3".repeat(40));
      const second = await seedFinding(h, {
        severity: "P2",
        finding: {
          defectClass: "other_defect",
          title: "Other finding",
          detail: "Different defect in another file.",
          file: "src/other.ts",
          line: 30,
          symbol: "other",
        },
      });
      await assertServiceCode(
        startDisprove(h, [first.findingKey, second.findingKey]),
        "DISPROVE_MIXED_TARGET_HEADS",
      );
    } finally {
      h.cleanup();
    }
  });

  it("atomically enforces disprove_attempts limit on sequential and concurrent starts", async () => {
    const h = createDisproveHarness();
    try {
      const seeded = await seedFinding(h, { severity: "P2" });
      const first = await startDisprove(h, [seeded.findingKey]);
      assert.equal(first.round.mode, "disprove");
      await assertServiceCode(startDisprove(h, [seeded.findingKey]), "DISPROVE_LIMIT_REACHED");

      const secondHarness = createDisproveHarness();
      try {
        const seeded2 = await seedFinding(secondHarness, { severity: "P2" });
        const results = await Promise.allSettled([
          startDisprove(secondHarness, [seeded2.findingKey]),
          startDisprove(secondHarness, [seeded2.findingKey]),
        ]);
        const fulfilled = results.filter((result) => result.status === "fulfilled");
        const rejected = results.filter(
          (result): result is PromiseRejectedResult => result.status === "rejected",
        );
        assert.equal(fulfilled.length, 1);
        assert.equal(rejected.length, 1);
        assert.equal(
          rejected[0]?.reason instanceof BelayServiceError &&
            rejected[0].reason.code === "DISPROVE_LIMIT_REACHED",
          true,
        );
      } finally {
        secondHarness.cleanup();
      }
    } finally {
      h.cleanup();
    }
  });

  it("rejects head drift, closures smuggling, out-of-target disproofs, and forged quotes", async () => {
    const h = createDisproveHarness();
    try {
      const seeded = await seedFinding(h, { severity: "P2" });
      const started = await startDisprove(h, [seeded.findingKey], {
        seats: [DISPROVE_SEAT_A],
      });

      await assertServiceCode(
        submitSeat(h, started.round.roundId, DISPROVE_SEAT_A.seatKey, {
          closures: [{ findingKey: seeded.findingKey, proof: "smuggled closure proof text" }],
          disproofs: [disproof(seeded.findingKey)],
        }),
        "DISPROVE_CLOSURES_FORBIDDEN",
      );
      await assertServiceCode(
        submitSeat(h, started.round.roundId, DISPROVE_SEAT_A.seatKey, {
          disproofs: [disproof("other-finding-key")],
        }),
        "DISPROVE_TARGET_MISMATCH",
      );
      await assertServiceCode(
        submitSeat(h, started.round.roundId, DISPROVE_SEAT_A.seatKey, {
          disproofs: [
            disproof(
              seeded.findingKey,
              makeEvidence({ quote: "this forged quote never appears in the snapshot file" }),
            ),
          ],
        }),
        "DISPROVE_UNVERIFIED_QUOTE",
      );
      await assertServiceCode(
        submitSeat(h, started.round.roundId, DISPROVE_SEAT_A.seatKey, {
          disproofs: [disproof(seeded.findingKey, makeEvidence({ file: "src/missing.ts" }))],
        }),
        "DISPROVE_UNVERIFIED_QUOTE",
      );

      h.setHead("9".repeat(40), "8".repeat(40));
      await assertServiceCode(
        submitSeat(h, started.round.roundId, DISPROVE_SEAT_A.seatKey, {
          disproofs: [disproof(seeded.findingKey)],
        }),
        "DISPROVE_HEAD_DRIFT",
      );
    } finally {
      h.cleanup();
    }
  });

  it("allows equal-tree amend disproof while real byte edits reject with DISPROVE_HEAD_DRIFT", async () => {
    const h = createDisproveHarness();
    try {
      const seeded = await seedFinding(h, { severity: "P2" });
      const started = await startDisprove(h, [seeded.findingKey], { seats: [DISPROVE_SEAT_A] });
      const before = h.getFingerprint();
      // Equal-tree amend: HEAD moves but the tree bytes are identical.
      h.setHead("7".repeat(40), before.treeSha ?? "b".repeat(40));
      const submitted = await submitSeat(h, started.round.roundId, DISPROVE_SEAT_A.seatKey, {
        disproofs: [disproof(seeded.findingKey)],
      });
      assert.equal(submitted.reduced.roundStatus, "passed");
      assert.equal(h.stores.review.getFinding(h.sessionId, seeded.findingKey)?.status, "closed");

      const second = await seedFinding(h, {
        severity: "P2",
        finding: {
          defectClass: "other_defect",
          title: "Other finding",
          detail: "Different defect in another file.",
          file: "src/other.ts",
          line: 30,
          symbol: "other",
        },
      });
      const startedSecond = await startDisprove(h, [second.findingKey], {
        seats: [DISPROVE_SEAT_A],
      });
      // Real byte edit in the live workspace must still fail closed.
      h.setHead("9".repeat(40), "8".repeat(40));
      await assertServiceCode(
        submitSeat(h, startedSecond.round.roundId, DISPROVE_SEAT_A.seatKey, {
          disproofs: [disproof(second.findingKey)],
        }),
        "DISPROVE_HEAD_DRIFT",
      );
    } finally {
      h.cleanup();
    }
  });
});

describe("Wave E2b: end-to-end disprove state transitions and anti-anchoring", () => {
  it("P0 unanimous heterogeneous disproof stays disproved_candidate and blocks commit/finish", async () => {
    const h = createDisproveHarness();
    try {
      const seeded = await seedFinding(h, { severity: "P0" });
      const started = await startDisprove(h, [seeded.findingKey]);
      const first = await submitSeat(h, started.round.roundId, "dis-a", {
        disproofs: [disproof(seeded.findingKey)],
      });
      assert.equal(first.round.status, "running");
      const second = await submitSeat(h, started.round.roundId, "dis-b", {
        disproofs: [disproof(seeded.findingKey)],
      });
      assert.equal(second.round.status, "failed");
      const finding = h.stores.review.getFinding(h.sessionId, seeded.findingKey);
      assert.ok(finding);
      assert.equal(finding.status, "disproved_candidate");
      assert.equal(finding.resolutionKind ?? null, null);
      assert.equal(finding.disprovedBy?.length, 2);
      assert.equal(finding.disproofEvidence?.length, 1);
      assert.equal(finding.evidence.includes("seed evidence"), true);

      const findings = h.stores.review.listFindings({ sessionId: h.sessionId });
      const decision = evaluateCommitReadiness({
        message: "test commit",
        repoPath: "/repo",
        targetBranch: "main",
        actualHeadSha: h.getFingerprint().headSha,
        reviewFindings: findings,
      });
      assert.equal(decision.ok, false);
      if (!decision.ok) assert.equal(decision.code, "OPEN_BLOCKING_FINDINGS");

      seedPassScenario(h);
      await assertServiceCode(
        h.sessions.finish({
          sessionId: h.sessionId,
          repoPath: "/repo",
          status: "completed",
        }),
        "OPEN_BLOCKING_FINDINGS",
      );
    } finally {
      h.cleanup();
    }
  });

  it("P1 defaults to disproved_candidate; explicit policy + single-seat origin + 2 hetero vendors closes", async () => {
    const defaultHarness = createDisproveHarness();
    try {
      const seeded = await seedFinding(defaultHarness, { severity: "P1" });
      const started = await startDisprove(defaultHarness, [seeded.findingKey]);
      await submitSeat(defaultHarness, started.round.roundId, "dis-a", {
        disproofs: [disproof(seeded.findingKey)],
      });
      const settled = await submitSeat(defaultHarness, started.round.roundId, "dis-b", {
        disproofs: [disproof(seeded.findingKey)],
      });
      assert.equal(settled.round.status, "failed");
      const finding = defaultHarness.stores.review.getFinding(
        defaultHarness.sessionId,
        seeded.findingKey,
      );
      assert.equal(finding?.status, "disproved_candidate");
      assert.equal(finding?.resolutionKind ?? null, null);
    } finally {
      defaultHarness.cleanup();
    }

    const enabledHarness = createDisproveHarness();
    try {
      const seeded = await seedFinding(enabledHarness, { severity: "P1" });
      const started = await startDisprove(enabledHarness, [seeded.findingKey], {
        allowAutoCloseDisprovedP1: true,
      });
      await submitSeat(enabledHarness, started.round.roundId, "dis-a", {
        disproofs: [disproof(seeded.findingKey)],
      });
      const settled = await submitSeat(enabledHarness, started.round.roundId, "dis-b", {
        disproofs: [disproof(seeded.findingKey)],
      });
      assert.equal(settled.round.status, "passed");
      const finding = enabledHarness.stores.review.getFinding(
        enabledHarness.sessionId,
        seeded.findingKey,
      );
      assert.equal(finding?.status, "closed");
      assert.equal(finding?.resolutionKind, "disproved");
      assert.equal(finding?.disprovedBy?.length, 2);
    } finally {
      enabledHarness.cleanup();
    }
  });

  it("P2 closes on independent heterogeneous disproof, but stays candidate when origin vendorFamily is missing", async () => {
    const knownHarness = createDisproveHarness();
    try {
      const seeded = await seedFinding(knownHarness, { severity: "P2" });
      const started = await startDisprove(knownHarness, [seeded.findingKey], {
        seats: [DISPROVE_SEAT_A],
      });
      const settled = await submitSeat(
        knownHarness,
        started.round.roundId,
        DISPROVE_SEAT_A.seatKey,
        {
          disproofs: [disproof(seeded.findingKey)],
        },
      );
      assert.equal(settled.round.status, "passed");
      const finding = knownHarness.stores.review.getFinding(
        knownHarness.sessionId,
        seeded.findingKey,
      );
      assert.equal(finding?.status, "closed");
      assert.equal(finding?.resolutionKind, "disproved");
    } finally {
      knownHarness.cleanup();
    }

    const unknownVendorHarness = createDisproveHarness();
    try {
      const seeded = await seedFinding(unknownVendorHarness, {
        severity: "P2",
        origin: {
          seatKey: "legacy-seat",
          providerId: "legacy-prov",
          model: "legacy-model",
          vendorFamily: null,
        },
      });
      const started = await startDisprove(unknownVendorHarness, [seeded.findingKey], {
        seats: [DISPROVE_SEAT_A],
      });
      await submitSeat(unknownVendorHarness, started.round.roundId, DISPROVE_SEAT_A.seatKey, {
        disproofs: [disproof(seeded.findingKey)],
      });
      const finding = unknownVendorHarness.stores.review.getFinding(
        unknownVendorHarness.sessionId,
        seeded.findingKey,
      );
      assert.equal(finding?.status, "disproved_candidate");
      assert.equal(finding?.resolutionKind ?? null, null);
    } finally {
      unknownVendorHarness.cleanup();
    }
  });

  it("same-round confirmed veto forces disproved_candidate back to open", async () => {
    const h = createDisproveHarness({ config: { maxDisproveRoundsPerFinding: 2 } });
    try {
      const seeded = await seedFinding(h, { severity: "P0" });
      const firstRound = await startDisprove(h, [seeded.findingKey]);
      await submitSeat(h, firstRound.round.roundId, "dis-a", {
        disproofs: [disproof(seeded.findingKey)],
      });
      await submitSeat(h, firstRound.round.roundId, "dis-b", {
        disproofs: [disproof(seeded.findingKey)],
      });
      const candidate = h.stores.review.getFinding(h.sessionId, seeded.findingKey);
      assert.equal(candidate?.status, "disproved_candidate");

      const secondRound = await startDisprove(h, [seeded.findingKey]);
      await submitSeat(h, secondRound.round.roundId, "dis-a", {
        disproofs: [disproof(seeded.findingKey)],
      });
      const vetoed = await submitSeat(h, secondRound.round.roundId, "dis-b", {
        disproofs: [
          {
            findingKey: seeded.findingKey,
            verdict: "confirmed",
            note: "confirmed exploitable",
          },
        ],
      });
      assert.equal(vetoed.round.status, "failed");
      const finding = h.stores.review.getFinding(h.sessionId, seeded.findingKey);
      assert.equal(finding?.status, "open");
      assert.equal(finding?.resolutionKind ?? null, null);
      assert.equal(finding?.raisedBy.includes("dis-b"), true);
      assert.deepEqual(finding?.disproofEvidence, []);
      assert.deepEqual(finding?.disprovedBy, []);
    } finally {
      h.cleanup();
    }
  });

  it("re-raises disproved_candidate to open, or closes it via new HEAD+tree trusted review closure", async () => {
    const reRaiseHarness = createDisproveHarness();
    try {
      const seeded = await seedFinding(reRaiseHarness, { severity: "P0" });
      const started = await startDisprove(reRaiseHarness, [seeded.findingKey]);
      await submitSeat(reRaiseHarness, started.round.roundId, "dis-a", {
        disproofs: [disproof(seeded.findingKey)],
      });
      await submitSeat(reRaiseHarness, started.round.roundId, "dis-b", {
        disproofs: [disproof(seeded.findingKey)],
      });
      reRaiseHarness.setHead("4".repeat(40), "5".repeat(40));
      const reviewRound = await reRaiseHarness.service.start({
        sessionId: reRaiseHarness.sessionId,
        repoPath: "/repo",
        seats: [{ seatKey: "reviewer-seat", providerId: "review-prov", model: "review-model" }],
      });
      const token = reRaiseHarness.tokenFor(reviewRound.round.roundId, "reviewer-seat");
      const reRaised = await reRaiseHarness.service.submitSeat({
        token,
        submission: {
          roundId: reviewRound.round.roundId,
          seatKey: "reviewer-seat",
          verdict: "fail",
          summary: "re-raised finding",
          findings: [submittedFinding({ severity: "P0" })],
          closures: [],
          disproofs: [],
        },
      });
      const target = reRaised.reduced.findings.find(
        (finding) => finding.findingKey === seeded.findingKey,
      );
      assert.equal(target?.status, "open");
      assert.equal(target?.resolutionKind ?? null, null);
    } finally {
      reRaiseHarness.cleanup();
    }

    const closeHarness = createDisproveHarness();
    try {
      const seeded = await seedFinding(closeHarness, { severity: "P0" });
      const started = await startDisprove(closeHarness, [seeded.findingKey]);
      await submitSeat(closeHarness, started.round.roundId, "dis-a", {
        disproofs: [disproof(seeded.findingKey)],
      });
      await submitSeat(closeHarness, started.round.roundId, "dis-b", {
        disproofs: [disproof(seeded.findingKey)],
      });
      closeHarness.setHead("6".repeat(40), "7".repeat(40));
      const reviewRound = await closeHarness.service.start({
        sessionId: closeHarness.sessionId,
        repoPath: "/repo",
        seats: [
          {
            seatKey: seeded.originSeatKey,
            providerId: ORIGIN_SEAT.providerId,
            model: ORIGIN_SEAT.model,
            vendorFamily: ORIGIN_SEAT.vendorFamily,
          },
        ],
      });
      const token = closeHarness.tokenFor(reviewRound.round.roundId, seeded.originSeatKey);
      const closed = await closeHarness.service.submitSeat({
        token,
        submission: {
          roundId: reviewRound.round.roundId,
          seatKey: seeded.originSeatKey,
          verdict: "pass",
          summary: "verified fix in new tree",
          findings: [],
          closures: [
            {
              findingKey: seeded.findingKey,
              proof: "verified fix in new commit with tests",
            },
          ],
          disproofs: [],
        },
      });
      assert.equal(closed.reduced.rejectedClosures.length, 0);
      const finding = closeHarness.stores.review.getFinding(
        closeHarness.sessionId,
        seeded.findingKey,
      );
      assert.equal(finding?.status, "closed");
      assert.equal(finding?.resolutionKind, "fixed_closure");
    } finally {
      closeHarness.cleanup();
    }
  });

  it("disprove prompt includes target context without leaking origin seat identity", async () => {
    const h = createDisproveHarness();
    try {
      const seeded = await seedFinding(h, { severity: "P1" });
      const started = await startDisprove(h, [seeded.findingKey]);
      const request = h.spawned.find(
        (req) => req.roundId === started.round.roundId && req.seatKey === "dis-a",
      );
      assert.ok(request);
      const prompt = request.prompt;
      assert.match(prompt, /- mode: disprove/u);
      assert.match(prompt, /finding_key:/u);
      assert.match(prompt, /severity: P1/u);
      assert.match(prompt, /defect_class: auth_scope_escalation/u);
      assert.match(prompt, /Missing tenant filter in auth handler\./u);
      assert.match(prompt, /src\/auth\.ts/u);
      assert.match(prompt, /symbol: handler/u);
      assert.match(prompt, /disproofs\[\]/u);
      assert.match(prompt, /closures/u);
      assert.equal(prompt.includes(ORIGIN_SEAT.seatKey), false);
      assert.equal(prompt.includes(ORIGIN_SEAT.providerId), false);
      assert.equal(prompt.includes(ORIGIN_SEAT.model), false);
      assert.equal(prompt.includes(ORIGIN_SEAT.vendorFamily), false);
    } finally {
      h.cleanup();
    }
  });
});

describe("Wave E2b remediation: P1/P2/P3 adversarial regressions", () => {
  it("P1 confirmed veto raises corroboratedCount and permanently blocks auto-close", async () => {
    const h = createDisproveHarness({ config: { maxDisproveRoundsPerFinding: 2 } });
    try {
      const seeded = await seedFinding(h, { severity: "P1" });
      const firstRound = await startDisprove(h, [seeded.findingKey], {
        allowAutoCloseDisprovedP1: true,
      });
      await submitSeat(h, firstRound.round.roundId, "dis-a", {
        disproofs: [disproof(seeded.findingKey)],
      });
      const vetoed = await submitSeat(h, firstRound.round.roundId, "dis-b", {
        disproofs: [
          {
            findingKey: seeded.findingKey,
            verdict: "confirmed",
            note: "confirmed still exploitable",
          },
        ],
      });
      assert.equal(vetoed.round.status, "failed");
      const afterVeto = h.stores.review.getFinding(h.sessionId, seeded.findingKey);
      assert.equal(afterVeto?.status, "open");
      assert.equal(afterVeto?.corroboratedCount, 2);
      assert.equal(afterVeto?.raisedBy.includes("dis-b"), true);
      assert.deepEqual(afterVeto?.disproofEvidence, []);
      assert.deepEqual(afterVeto?.disprovedBy, []);

      const secondSeats: readonly ReviewSeatSpec[] = [
        {
          seatKey: "dis-c",
          providerId: "prov-c",
          model: "model-c",
          vendorFamily: "Anthropic",
        },
        {
          seatKey: "dis-d",
          providerId: "prov-d",
          model: "model-d",
          vendorFamily: "Google",
        },
      ];
      const secondRound = await startDisprove(h, [seeded.findingKey], {
        seats: secondSeats,
        allowAutoCloseDisprovedP1: true,
      });
      await submitSeat(h, secondRound.round.roundId, "dis-c", {
        disproofs: [disproof(seeded.findingKey)],
      });
      const settled = await submitSeat(h, secondRound.round.roundId, "dis-d", {
        disproofs: [disproof(seeded.findingKey)],
      });
      assert.equal(settled.round.status, "failed");
      const afterSecond = h.stores.review.getFinding(h.sessionId, seeded.findingKey);
      assert.equal(afterSecond?.status, "disproved_candidate");
      assert.equal(afterSecond?.resolutionKind ?? null, null);
      assert.equal(afterSecond?.corroboratedCount, 2);
    } finally {
      h.cleanup();
    }
  });

  it("verifies quotes past 16 KB and scopes diff fallback to evidence.file", async () => {
    const largeContent = `${"x".repeat(26_000)}\n${VALID_QUOTE}\n`;
    const h = createDisproveHarness({ sourceText: largeContent });
    try {
      const seeded = await seedFinding(h, { severity: "P2" });
      const started = await startDisprove(h, [seeded.findingKey], {
        seats: [DISPROVE_SEAT_A],
      });
      const settled = await submitSeat(h, started.round.roundId, DISPROVE_SEAT_A.seatKey, {
        disproofs: [disproof(seeded.findingKey, makeEvidence({ quote: VALID_QUOTE }))],
      });
      assert.equal(settled.round.status, "passed");
      const finding = h.stores.review.getFinding(h.sessionId, seeded.findingKey);
      assert.equal(finding?.status, "closed");
    } finally {
      h.cleanup();
    }

    const diffCalls: Parameters<HostPort["readDiff"]>[0][] = [];
    const spoofHarness = createDisproveHarness({
      snapshotFiles: {
        "src/file-a.ts": `// file a\n${VALID_QUOTE}\n`,
        "src/file-b.ts": "b".repeat(300_000),
      },
      readDiff: async (input) => {
        diffCalls.push(input);
        const scopedToB = input.scopes?.includes("src/file-b.ts") === true;
        return {
          stat: "",
          patch: scopedToB ? "" : `diff --git a/src/file-a.ts b/src/file-a.ts\n+${VALID_QUOTE}\n`,
          filesChanged: scopedToB ? [] : ["src/file-a.ts"],
          fileSummaries: [],
          truncated: false,
        };
      },
    });
    try {
      const seeded = await seedFinding(spoofHarness, { severity: "P2" });
      const started = await startDisprove(spoofHarness, [seeded.findingKey], {
        seats: [DISPROVE_SEAT_A],
      });
      await assertServiceCode(
        submitSeat(spoofHarness, started.round.roundId, DISPROVE_SEAT_A.seatKey, {
          disproofs: [
            disproof(
              seeded.findingKey,
              makeEvidence({ file: "src/file-b.ts", quote: VALID_QUOTE }),
            ),
          ],
        }),
        "DISPROVE_UNVERIFIED_QUOTE",
      );
      assert.equal(
        diffCalls.some((call) => call.scopes?.includes("src/file-b.ts") === true),
        true,
      );
    } finally {
      spoofHarness.cleanup();
    }
  });

  it("P3 stays disproved_candidate when origin vendorFamily is unknown", async () => {
    const h = createDisproveHarness();
    try {
      const seeded = await seedFinding(h, {
        severity: "P3",
        origin: {
          seatKey: "legacy-seat",
          providerId: "legacy-prov",
          model: "legacy-model",
          vendorFamily: null,
        },
      });
      const started = await startDisprove(h, [seeded.findingKey], {
        seats: [DISPROVE_SEAT_A],
      });
      await submitSeat(h, started.round.roundId, DISPROVE_SEAT_A.seatKey, {
        disproofs: [disproof(seeded.findingKey)],
      });
      const finding = h.stores.review.getFinding(h.sessionId, seeded.findingKey);
      assert.equal(finding?.status, "disproved_candidate");
      assert.equal(finding?.resolutionKind ?? null, null);
    } finally {
      h.cleanup();
    }
  });

  it("releases disprove_attempts after spawn_failed rollback so disprove can be retried", async () => {
    let failNextSpawn = false;
    const h = createDisproveHarness({
      failSpawn: () => {
        if (!failNextSpawn) return false;
        failNextSpawn = false;
        return true;
      },
    });
    try {
      const seeded = await seedFinding(h, { severity: "P2" });
      failNextSpawn = true;
      await assertServiceCode(startDisprove(h, [seeded.findingKey]), "SEAT_SPAWN_FAILED");
      const afterFail = h.stores.review.getFinding(h.sessionId, seeded.findingKey);
      assert.equal(afterFail?.disproveAttempts, 0);
      const retried = await startDisprove(h, [seeded.findingKey]);
      assert.equal(retried.round.mode, "disprove");
      const afterRetry = h.stores.review.getFinding(h.sessionId, seeded.findingKey);
      assert.equal(afterRetry?.disproveAttempts, 1);
    } finally {
      h.cleanup();
    }
  });

  it('rejects targetFindingKeys in mode="review" and reopens with cleared disproof fields', async () => {
    const h = createDisproveHarness();
    try {
      const seeded = await seedFinding(h, { severity: "P0" });
      await assertServiceCode(
        h.service.start({
          sessionId: h.sessionId,
          repoPath: "/repo",
          seats: [DISPROVE_SEAT_A],
          mode: "review",
          targetFindingKeys: [seeded.findingKey],
        }),
        "INVALID_INPUT",
      );
      const started = await startDisprove(h, [seeded.findingKey]);
      await submitSeat(h, started.round.roundId, "dis-a", {
        disproofs: [disproof(seeded.findingKey)],
      });
      await submitSeat(h, started.round.roundId, "dis-b", {
        disproofs: [disproof(seeded.findingKey)],
      });
      const candidate = h.stores.review.getFinding(h.sessionId, seeded.findingKey);
      assert.equal(candidate?.status, "disproved_candidate");
      assert.equal(candidate?.disproofEvidence?.length, 1);
      assert.equal(candidate?.disprovedBy?.length, 2);

      h.setHead("4".repeat(40), "5".repeat(40));
      const reviewRound = await h.service.start({
        sessionId: h.sessionId,
        repoPath: "/repo",
        seats: [{ seatKey: "reviewer-seat", providerId: "review-prov", model: "review-model" }],
      });
      const token = h.tokenFor(reviewRound.round.roundId, "reviewer-seat");
      await h.service.submitSeat({
        token,
        submission: {
          roundId: reviewRound.round.roundId,
          seatKey: "reviewer-seat",
          verdict: "fail",
          summary: "reopened finding",
          findings: [submittedFinding({ severity: "P0" })],
          closures: [],
          disproofs: [],
        },
      });
      const reopened = h.stores.review.getFinding(h.sessionId, seeded.findingKey);
      assert.equal(reopened?.status, "open");
      assert.deepEqual(reopened?.disproofEvidence, []);
      assert.deepEqual(reopened?.disprovedBy, []);
    } finally {
      h.cleanup();
    }
  });

  it("treats explicit findingKey finding hits as confirmed veto", () => {
    const existing = makePriorFinding({ severity: "P1", findingKey: "target-key" });
    const result = reduceDisproveRound({
      sessionId: existing.sessionId,
      roundId: "rvr_00000002",
      targetFindingKeys: ["target-key"],
      existing: [existing],
      submissions: [
        {
          seatKey: "dis-a",
          providerId: "p1",
          model: "m1",
          vendorFamily: "Anthropic",
          lens: "security",
          findings: [
            {
              findingKey: "target-key",
              defectClass: "other_defect",
              severity: "P2",
              title: "Different identity",
              detail: "Different identity but explicit findingKey hits target.",
              file: "src/other.ts",
              line: 99,
            },
          ],
          closures: [],
          disproofs: [],
        },
      ],
      requiredSeats: ["dis-a"],
      seatStatuses: { "dis-a": "submitted" },
      findingOriginRaisers: { "target-key": ["origin-seat"] },
      findingOriginSeats: {
        "target-key": [
          {
            seatKey: "origin-seat",
            providerId: "op",
            model: "om",
            vendorFamily: "OriginVendor",
          },
        ],
      },
      now: 2,
    });
    const target = result.findings.find((finding) => finding.findingKey === "target-key");
    assert.equal(target?.status, "open");
    assert.equal(
      result.disproveOutcomes.find((outcome) => outcome.findingKey === "target-key")?.reason,
      "DISPROVE_VETOED_BY_CONFIRM",
    );
  });

  it("forbids parentActorId or disproof seat actorId matching origin seat actorId", async () => {
    const h = createDisproveHarness();
    try {
      const seeded = await seedFinding(h, { severity: "P2" });
      assert.ok(seeded.originActorId);
      await assertServiceCode(
        h.service.start({
          sessionId: h.sessionId,
          repoPath: "/repo",
          seats: DISPROVE_SEATS,
          mode: "disprove",
          targetFindingKeys: [seeded.findingKey],
          parentActorId: seeded.originActorId,
        }),
        "DISPROVE_SELF_SEAT_FORBIDDEN",
      );
      await assertServiceCode(
        h.service.start({
          sessionId: h.sessionId,
          repoPath: "/repo",
          seats: [{ ...DISPROVE_SEAT_A, actorId: seeded.originActorId }, DISPROVE_SEAT_B],
          mode: "disprove",
          targetFindingKeys: [seeded.findingKey],
        }),
        "DISPROVE_SELF_SEAT_FORBIDDEN",
      );
    } finally {
      h.cleanup();
    }
  });
});

describe("Wave E2b: disproved_candidate blocks belay hook stop", () => {
  it("hook stop denies with open_blocking_findings when only a disproved_candidate exists", () => {
    const repo = mkdtempSync(path.join(tmpdir(), "belay-e2b-hook-"));
    try {
      execFileSync("git", ["init", "-b", "main"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.name", "Test User"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.email", "test@example.invalid"], {
        cwd: repo,
        stdio: "ignore",
      });
      mkdirSync(path.join(repo, ".belay"), { recursive: true });
      writeFileSync(path.join(repo, ".belay", "config.json"), "{}\n", "utf8");
      writeFileSync(path.join(repo, "README.md"), "# e2b\n", "utf8");
      execFileSync("git", ["add", "--", "README.md", ".belay/config.json"], {
        cwd: repo,
        stdio: "ignore",
      });
      execFileSync("git", ["commit", "--no-verify", "-m", "init"], { cwd: repo, stdio: "ignore" });
      const initRes = spawnSync(
        process.execPath,
        [CLI_BIN, "init", "--repo", repo, "--title", "E2B hook stop"],
        { cwd: repo, encoding: "utf8" },
      );
      assert.equal(initRes.status, 0, initRes.stderr);
      const dbPath = path.join(repo, ".git", "belay", "belay.db");
      const handle = openLocalSqlite(dbPath);
      try {
        const stores = createBelayStores(handle.db);
        stores.init();
        const session = stores.ledger.getLatestSession();
        assert.ok(session);
        const now = Date.now();
        stores.review.upsertFindings(
          [
            makePriorFinding({
              sessionId: session.sessionId,
              roundId: "rvr_00000001",
              severity: "P1",
              status: "disproved_candidate",
              disproofEvidence: [makeEvidence()],
              disprovedBy: ["dis-a", "dis-b"],
              updatedAt: now,
            }),
          ],
          now,
        );
      } finally {
        handle.close();
      }
      const stopRes = spawnSync(process.execPath, [CLI_BIN, "hook", "stop", "--repo", repo], {
        cwd: repo,
        encoding: "utf8",
      });
      assert.equal(stopRes.status, 0, stopRes.stderr);
      const parsed = JSON.parse(stopRes.stdout) as {
        readonly decision: string;
        readonly blockers?: readonly string[];
      };
      assert.equal(parsed.decision, "deny");
      assert.equal(
        parsed.blockers?.some((blocker) => blocker.includes("open_blocking_findings(1)")),
        true,
      );
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });
});
