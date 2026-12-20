import {
  CLOSURE_PROOF_MIN_LEN,
  type FindingSeverity,
  type ReviewClosure,
  type ReviewFindingRecord,
  type ReviewRoundStatus,
  type ReviewSeatStatus,
  type ReviewSubmittedFinding,
} from "../domain/index.ts";

/**
 * Pure deterministic review finding reducer.
 *
 * Deduplicates cross-seat findings by normalized `(defectClass, file, symbol/line-bucket)`,
 * merges evidence and severities (highest wins — `P0` can never be downgraded),
 * enforces explicit `closures[]` across rounds (silence never closes a finding),
 * and computes round settlement verdict.
 */

export const SEVERITY_RANK: Readonly<Record<FindingSeverity, number>> = {
  P0: 0,
  P1: 1,
  P2: 2,
  P3: 3,
};

export interface SeatSubmissionInput {
  readonly seatKey: string;
  readonly findings: readonly ReviewSubmittedFinding[];
  readonly closures: readonly ReviewClosure[];
}

export interface RejectedClosure {
  readonly findingKey: string;
  readonly seatKey: string;
  readonly reason: "unknown_finding" | "thin_proof" | "dispute_open" | "cross_seat_veto";
}

export interface ReduceRoundInput {
  readonly sessionId: string;
  readonly roundId: string;
  readonly existing: readonly ReviewFindingRecord[];
  readonly submissions: readonly SeatSubmissionInput[];
  readonly requiredSeats: readonly string[];
  readonly seatStatuses: Readonly<Record<string, ReviewSeatStatus>>;
  readonly minBlockingSeverity?: Exclude<FindingSeverity, "P3">;
  readonly now: number;
}

export interface ReduceRoundResult {
  readonly findings: readonly ReviewFindingRecord[];
  readonly upserts: readonly ReviewFindingRecord[];
  readonly roundStatus: ReviewRoundStatus;
  readonly openBlocking: number;
  readonly openP0: number;
  readonly openP1: number;
  readonly openP2: number;
  readonly openP3: number;
  readonly rejectedClosures: readonly RejectedClosure[];
}

const LINE_BUCKET_SIZE = 5;
const MAX_EVIDENCE_ITEMS = 16;

function normalizeSlug(raw: string, maxLen = 64): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/gu, "-")
    .replace(/^-+|-+$/gu, "");
  return cleaned.slice(0, maxLen);
}

function normalizeFilePath(raw: string | undefined): string {
  if (raw === undefined) return "";
  let normalized = raw.replaceAll("\\", "/").trim().toLowerCase();
  while (normalized.startsWith("./")) {
    normalized = normalized.slice(2);
  }
  return normalized;
}

export function normalizeFindingKey(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._:/-]+/gu, "-")
    .replace(/^-+|-+$/gu, "");
  return (cleaned.length > 0 ? cleaned : "finding").slice(0, 128);
}

function lineBucket(line: number | undefined | null): number | null {
  if (line === undefined || line === null || !Number.isFinite(line) || line <= 0) {
    return null;
  }
  return Math.floor((line - 1) / LINE_BUCKET_SIZE);
}

/**
 * Derives a canonical cross-seat deduplication key from `(defectClass, file, symbol|line-bucket)`.
 * Explicit `findingKey` is checked separately during lookup so closures can address existing rows.
 */
export function deriveCanonicalFindingKey(input: {
  readonly defectClass: string;
  readonly file?: string | undefined | null;
  readonly line?: number | undefined | null;
  readonly symbol?: string | undefined | null;
}): string {
  const cls = normalizeSlug(input.defectClass, 32) || "general";
  const file = normalizeFilePath(input.file ?? undefined);
  const filePart = file.length > 0 ? normalizeSlug(file.replaceAll("/", "_"), 56) : "global";
  const sym = input.symbol?.trim().toLowerCase();
  if (sym !== undefined && sym.length > 0) {
    const symPart = normalizeSlug(sym, 32) || "sym";
    return normalizeFindingKey(`${cls}:${filePart}:s_${symPart}`);
  }
  const bucket = lineBucket(input.line);
  if (bucket !== null) {
    return normalizeFindingKey(`${cls}:${filePart}:b${bucket}`);
  }
  return normalizeFindingKey(`${cls}:${filePart}:all`);
}

export function strongerSeverity(left: FindingSeverity, right: FindingSeverity): FindingSeverity {
  return SEVERITY_RANK[left] <= SEVERITY_RANK[right] ? left : right;
}

/**
 * Blocking check: `P3` never blocks.
 * Open findings with rank `<= minBlockingSeverity` block; `disputed` P0 also remains blocking.
 */
export function isBlockingFinding(
  finding: Pick<ReviewFindingRecord, "status" | "severity">,
  minBlockingSeverity: Exclude<FindingSeverity, "P3"> = "P1",
): boolean {
  if (finding.severity === "P3") return false;
  const active =
    finding.status === "open" || (finding.status === "disputed" && finding.severity === "P0");
  if (!active) return false;
  return SEVERITY_RANK[finding.severity] <= SEVERITY_RANK[minBlockingSeverity];
}

export function countOpenBySeverity(
  findings: readonly Pick<ReviewFindingRecord, "status" | "severity">[],
): {
  readonly openP0: number;
  readonly openP1: number;
  readonly openP2: number;
  readonly openP3: number;
} {
  let openP0 = 0;
  let openP1 = 0;
  let openP2 = 0;
  let openP3 = 0;
  for (const finding of findings) {
    if (
      finding.status !== "open" &&
      !(finding.status === "disputed" && finding.severity === "P0")
    ) {
      continue;
    }
    if (finding.severity === "P0") openP0 += 1;
    else if (finding.severity === "P1") openP1 += 1;
    else if (finding.severity === "P2") openP2 += 1;
    else openP3 += 1;
  }
  return { openP0, openP1, openP2, openP3 };
}

function mergeUniqueStrings(
  existing: readonly string[],
  incoming: readonly string[],
  limit?: number,
): string[] {
  const seen = new Set<string>(existing);
  const out = [...existing];
  for (const raw of incoming) {
    const item = raw.trim();
    if (item.length === 0 || seen.has(item)) continue;
    seen.add(item);
    out.push(item);
    if (limit !== undefined && out.length >= limit) break;
  }
  return out;
}

function matchesNormalizedIdentity(
  existing: ReviewFindingRecord,
  incoming: ReviewSubmittedFinding,
): boolean {
  if (incoming.findingKey !== undefined) {
    if (normalizeFindingKey(incoming.findingKey) === existing.findingKey) {
      return true;
    }
  }
  const existingClass = normalizeSlug(existing.defectClass, 32) || "general";
  const incomingClass = normalizeSlug(incoming.defectClass, 32) || "general";
  if (existingClass !== incomingClass) return false;

  const existingFile = normalizeFilePath(existing.file ?? undefined);
  const incomingFile = normalizeFilePath(incoming.file);
  if (existingFile !== incomingFile) return false;

  const existingSym = existing.symbol?.trim().toLowerCase() ?? "";
  const incomingSym = incoming.symbol?.trim().toLowerCase() ?? "";
  if (existingSym.length > 0 && incomingSym.length > 0) {
    return existingSym === incomingSym;
  }

  const existingBucket = lineBucket(existing.line);
  const incomingBucket = lineBucket(incoming.line);
  if (existingBucket !== null && incomingBucket !== null) {
    return existingBucket === incomingBucket;
  }

  return deriveCanonicalFindingKey(existing) === deriveCanonicalFindingKey(incoming);
}

function findMatchingFinding(
  ledger: ReadonlyMap<string, ReviewFindingRecord>,
  incoming: ReviewSubmittedFinding,
): ReviewFindingRecord | undefined {
  if (incoming.findingKey !== undefined) {
    const direct = ledger.get(normalizeFindingKey(incoming.findingKey));
    if (direct !== undefined) return direct;
  }
  const canonicalKey = deriveCanonicalFindingKey(incoming);
  const byCanonical = ledger.get(canonicalKey);
  if (byCanonical !== undefined) return byCanonical;
  for (const existing of ledger.values()) {
    if (matchesNormalizedIdentity(existing, incoming)) {
      return existing;
    }
  }
  return undefined;
}

function mergeSeatFindings(
  ledger: Map<string, ReviewFindingRecord>,
  input: ReduceRoundInput,
): Set<string> {
  const touched = new Set<string>();
  for (const seat of input.submissions) {
    for (const incoming of seat.findings) {
      const incomingEvidence = incoming.evidence !== undefined ? [incoming.evidence] : [];
      const match = findMatchingFinding(ledger, incoming);
      if (match === undefined) {
        const key =
          incoming.findingKey !== undefined
            ? normalizeFindingKey(incoming.findingKey)
            : deriveCanonicalFindingKey(incoming);
        const created: ReviewFindingRecord = {
          findingKey: key,
          sessionId: input.sessionId,
          roundId: input.roundId,
          defectClass: normalizeSlug(incoming.defectClass, 80) || "general",
          severity: incoming.severity,
          status: "open",
          title: incoming.title.trim(),
          detail: incoming.detail.trim(),
          file: incoming.file !== undefined ? incoming.file.replaceAll("\\", "/").trim() : null,
          line: incoming.line ?? null,
          symbol: incoming.symbol?.trim() ?? null,
          evidence: mergeUniqueStrings([], incomingEvidence, MAX_EVIDENCE_ITEMS),
          raisedBy: [seat.seatKey],
          disputeCount: 0,
          disputeReason: null,
          closureProof: null,
          closedBy: null,
          updatedAt: input.now,
        };
        ledger.set(created.findingKey, created);
        touched.add(created.findingKey);
        continue;
      }

      const escalated = SEVERITY_RANK[incoming.severity] < SEVERITY_RANK[match.severity];
      const reopened = match.status === "closed" || match.status === "fixed";
      const nextStatus = reopened ? "open" : match.status;
      const nextDetail =
        incoming.detail.trim().length > match.detail.length ? incoming.detail.trim() : match.detail;
      const merged: ReviewFindingRecord = {
        ...match,
        severity: strongerSeverity(match.severity, incoming.severity),
        status: escalated && match.status !== "disputed" ? "open" : nextStatus,
        detail: nextDetail,
        file: match.file ?? (incoming.file?.replaceAll("\\", "/").trim() || null),
        line: match.line ?? incoming.line ?? null,
        symbol: match.symbol ?? incoming.symbol?.trim() ?? null,
        evidence: mergeUniqueStrings(match.evidence, incomingEvidence, MAX_EVIDENCE_ITEMS),
        raisedBy: mergeUniqueStrings(match.raisedBy, [seat.seatKey]),
        closureProof: reopened ? null : match.closureProof,
        closedBy: reopened ? null : match.closedBy,
        updatedAt: input.now,
      };
      ledger.set(match.findingKey, merged);
      touched.add(match.findingKey);
    }
  }
  return touched;
}

function resolveSettlementStatus(input: {
  readonly requiredSeats: readonly string[];
  readonly seatStatuses: Readonly<Record<string, ReviewSeatStatus>>;
  readonly openBlocking: number;
}): ReviewRoundStatus {
  if (input.requiredSeats.length === 0) {
    return "failed";
  }
  const statuses = input.requiredSeats.map((seatKey) => input.seatStatuses[seatKey]);
  if (statuses.some((status) => status === "running" || status === undefined)) {
    return "running";
  }
  if (statuses.some((status) => status === "cancelled")) {
    return "cancelled";
  }
  if (statuses.some((status) => status !== "submitted")) {
    return "failed";
  }
  return input.openBlocking === 0 ? "passed" : "failed";
}

/** Reduces cross-seat findings and explicit closures into the updated ledger and round verdict. */
export function reduceReviewRound(input: ReduceRoundInput): ReduceRoundResult {
  const minBlockingSeverity = input.minBlockingSeverity ?? "P1";
  const ledger = new Map<string, ReviewFindingRecord>(
    input.existing.map((finding) => [finding.findingKey, { ...finding }]),
  );

  const touched = mergeSeatFindings(ledger, input);
  const rejectedClosures: RejectedClosure[] = [];
  const handledClosures = new Set<string>();

  for (const seat of input.submissions) {
    for (const closure of seat.closures) {
      const normalized = normalizeFindingKey(closure.findingKey);
      const target = ledger.get(normalized);
      if (target === undefined) {
        rejectedClosures.push({
          findingKey: closure.findingKey,
          seatKey: seat.seatKey,
          reason: "unknown_finding",
        });
        continue;
      }
      if (target.status === "closed" || handledClosures.has(target.findingKey)) {
        continue;
      }
      if (closure.proof.trim().length < CLOSURE_PROOF_MIN_LEN) {
        rejectedClosures.push({
          findingKey: closure.findingKey,
          seatKey: seat.seatKey,
          reason: "thin_proof",
        });
        continue;
      }
      if (target.status === "disputed") {
        rejectedClosures.push({
          findingKey: closure.findingKey,
          seatKey: seat.seatKey,
          reason: "dispute_open",
        });
        continue;
      }
      const vetoed = input.submissions.some(
        (other) =>
          other.seatKey !== seat.seatKey &&
          other.findings.some((finding) => matchesNormalizedIdentity(target, finding)),
      );
      if (vetoed) {
        rejectedClosures.push({
          findingKey: closure.findingKey,
          seatKey: seat.seatKey,
          reason: "cross_seat_veto",
        });
        continue;
      }
      handledClosures.add(target.findingKey);
      ledger.set(target.findingKey, {
        ...target,
        status: "closed",
        closureProof: closure.proof.trim(),
        closedBy: seat.seatKey,
        updatedAt: input.now,
      });
      touched.add(target.findingKey);
    }
  }

  const findings = [...ledger.values()].sort((a, b) => a.findingKey.localeCompare(b.findingKey));
  const counts = countOpenBySeverity(findings);
  const openBlocking = findings.filter((finding) =>
    isBlockingFinding(finding, minBlockingSeverity),
  ).length;
  const roundStatus = resolveSettlementStatus({
    requiredSeats: input.requiredSeats,
    seatStatuses: input.seatStatuses,
    openBlocking,
  });

  return {
    findings,
    upserts: findings.filter((finding) => touched.has(finding.findingKey)),
    roundStatus,
    openBlocking,
    ...counts,
    rejectedClosures,
  };
}
