import type { Command } from "commander";
import {
  isBelayConfigDirty,
  loadBelayConfig,
  loadBelayConfigFromRef,
} from "../../adapters/local/host.ts";
import { createLocalClock, createLocalHash } from "../../adapters/local/runtime.ts";
import {
  type AntiGoodhartFinding,
  DebtKindSchema,
  type FindingSeverity,
  FindingSeveritySchema,
} from "../../domain/index.ts";
import {
  captureArtifactFingerprint,
  evaluateAntiGoodhart,
  hashArtifactFingerprint,
  readHeadSha,
} from "../../host/index.ts";
import { normalizeRepoRelPath } from "../../host/support/scope.ts";
import {
  assertDeferrable,
  NON_DEFERRABLE_VIOLATIONS,
  openDebtsForBranch,
} from "../../kernel/index.ts";
import { CliError, openLedgerLazy, resolveRepoContext } from "../shared.ts";

const SEVERITY_RANK: Readonly<Record<FindingSeverity, number>> = {
  P0: 0,
  P1: 1,
  P2: 2,
  P3: 3,
};

function tryNormalizePath(raw: string): string | null {
  try {
    const normalized = normalizeRepoRelPath(raw);
    return normalized.length > 0 ? normalized : null;
  } catch {
    return null;
  }
}

function buildScopeCandidates(scopeRef: string): {
  readonly trimmed: string;
  readonly pathCandidates: ReadonlySet<string>;
} {
  const trimmed = scopeRef.trim();
  const pathCandidates = new Set<string>();
  const rawNorm = tryNormalizePath(trimmed);
  if (rawNorm !== null) pathCandidates.add(rawNorm);

  const locMatch = /^(.*?):(\d+)(?::(\d+))?$/u.exec(trimmed);
  if (locMatch?.[1] !== undefined) {
    const strippedNorm = tryNormalizePath(locMatch[1]);
    if (strippedNorm !== null) pathCandidates.add(strippedNorm);
  }
  return { trimmed, pathCandidates };
}

function deriveDebtPolicyFromFindings(input: {
  readonly scopeRef: string;
  readonly findings: readonly AntiGoodhartFinding[];
  readonly fallbackSeverity?: FindingSeverity;
  readonly fallbackRule?: string;
}): { readonly severity?: FindingSeverity; readonly violationRule?: string } {
  const nonDeferrableSet = new Set<string>(NON_DEFERRABLE_VIOLATIONS);
  const { trimmed, pathCandidates } = buildScopeCandidates(input.scopeRef);
  const trimmedFallbackRule = input.fallbackRule?.trim();
  const matching = input.findings.filter((f) => {
    if (f.ruleId === trimmed) return true;
    const normFindingPath = tryNormalizePath(f.path);
    if (normFindingPath !== null && pathCandidates.has(normFindingPath)) return true;
    if (f.path === trimmed) return true;
    return f.line !== undefined && `${f.path}:${f.line}` === trimmed;
  });

  if (matching.length === 0) {
    if (nonDeferrableSet.has(trimmed)) {
      return {
        ...(input.fallbackSeverity !== undefined ? { severity: input.fallbackSeverity } : {}),
        violationRule: trimmed,
      };
    }
    return {
      ...(input.fallbackSeverity !== undefined ? { severity: input.fallbackSeverity } : {}),
      ...(trimmedFallbackRule !== undefined ? { violationRule: trimmedFallbackRule } : {}),
    };
  }

  let worstSeverity = matching[0]?.severity ?? "P3";
  let derivedRule = matching[0]?.ruleId;
  for (const finding of matching) {
    if (SEVERITY_RANK[finding.severity] < SEVERITY_RANK[worstSeverity]) {
      worstSeverity = finding.severity;
    }
    if (nonDeferrableSet.has(finding.ruleId)) {
      derivedRule = finding.ruleId;
    }
  }

  const effectiveSeverity =
    input.fallbackSeverity !== undefined &&
    SEVERITY_RANK[input.fallbackSeverity] < SEVERITY_RANK[worstSeverity]
      ? input.fallbackSeverity
      : worstSeverity;

  const effectiveRule =
    derivedRule !== undefined && nonDeferrableSet.has(derivedRule)
      ? derivedRule
      : (derivedRule ?? trimmedFallbackRule);

  return {
    severity: effectiveSeverity,
    ...(effectiveRule !== undefined ? { violationRule: effectiveRule } : {}),
  };
}

export function registerDebtCommands(program: Command): void {
  const debt = program.command("debt").description("Manage cross-session branch debt");
  debt
    .command("add")
    .description("Record deferred debt (derives severity/rule from live audit findings)")
    .requiredOption("--kind <kind>", "deferred_review | deferred_gate | deferred_scenario")
    .requiredOption("--scope <ref>", "Path, rule, or scenario reference")
    .requiredOption("--reason <text>", "Justification (>= 8 chars)")
    .option("--severity <severity>", "Fallback severity if no live finding matches")
    .option("--rule <id>", "Fallback rule if no live finding matches")
    .option("--repo <path>", "Repository path")
    .action(
      async (opts: {
        kind: string;
        scope: string;
        reason: string;
        severity?: string;
        rule?: string;
        repo?: string;
      }) => {
        const ctx = await resolveRepoContext(opts.repo);
        const opened = await openLedgerLazy(ctx.dbPath);
        try {
          const session = opened.ledger.getLatestSession(ctx.canonicalRepoRoot);
          if (!session) {
            throw new CliError("NO_SESSION", "run `belay init` first.");
          }
          const { withScopedRepoLease } = await import("../../adapters/local/lease.ts");
          await withScopedRepoLease(
            {
              canonicalRepoRoot: ctx.canonicalRepoRoot,
              dbPath: ctx.dbPath,
              sessionId: session.sessionId,
              ownerPid: process.pid,
              allowDelegation: false,
            },
            async () => {
              const headSha = ctx.isGitRepo ? await readHeadSha(ctx.repoPath) : null;
              const trustedBaseRef = session.baseSha ?? headSha;
              const config =
                ctx.isGitRepo && (await isBelayConfigDirty(ctx.repoPath, trustedBaseRef))
                  ? await loadBelayConfigFromRef(ctx.repoPath, trustedBaseRef)
                  : loadBelayConfig(ctx.repoPath);
              const trimmedScope = opts.scope.trim();
              const kind = DebtKindSchema.parse(opts.kind);
              const fallbackSeverity = opts.severity
                ? FindingSeveritySchema.parse(opts.severity)
                : undefined;
              const liveFindings = ctx.isGitRepo
                ? (
                    await evaluateAntiGoodhart({
                      repoPath: ctx.repoPath,
                      ...(session.baseSha !== null ? { baseRef: session.baseSha } : {}),
                      config,
                    })
                  ).findings
                : [];
              const derived = deriveDebtPolicyFromFindings({
                scopeRef: trimmedScope,
                findings: liveFindings,
                ...(fallbackSeverity !== undefined ? { fallbackSeverity } : {}),
                ...(opts.rule !== undefined ? { fallbackRule: opts.rule.trim() } : {}),
              });
              const active = openDebtsForBranch(
                opened.ledger.listDebts({
                  repoPath: ctx.canonicalRepoRoot,
                  targetBranch: session.targetBranch,
                }),
                ctx.canonicalRepoRoot,
                session.targetBranch,
              );
              const check = assertDeferrable({
                ...(derived.severity !== undefined ? { severity: derived.severity } : {}),
                ...(derived.violationRule !== undefined
                  ? { violationRule: derived.violationRule }
                  : {}),
                activeDebtCountOnBranch: active.length,
                maxDeferredDebtPerBranch: config.maxDeferredDebtPerBranch,
              });
              if (!check.allowed) {
                throw new CliError(
                  check.code ?? "NOT_DEFERRABLE",
                  check.reason ?? "cannot defer debt",
                );
              }
              const debtId = createLocalHash().randomId("dbt");
              opened.ledger.putDebt({
                debtId,
                repoPath: ctx.canonicalRepoRoot,
                targetBranch: session.targetBranch,
                originSessionId: session.sessionId,
                kind,
                scopeRef: trimmedScope,
                reason: opts.reason,
                createdAt: createLocalClock().nowMs(),
                resolvedBy: null,
                resolvedAt: null,
              });
              console.log(`debt: ${debtId} [${kind}] branch=${session.targetBranch}`);
            },
          );
        } finally {
          opened.close();
        }
      },
    );

  debt
    .command("list")
    .description("List deferred debt on the active target branch")
    .option("--repo <path>", "Repository path")
    .option("--all", "Include resolved debt records")
    .option("--json", "Emit JSON output")
    .action(async (opts: { repo?: string; all?: boolean; json?: boolean }) => {
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openLedgerLazy(ctx.dbPath);
      try {
        const session = opened.ledger.getLatestSession(ctx.canonicalRepoRoot);
        if (!session) {
          throw new CliError("NO_SESSION", "run `belay init` first.");
        }
        const debts = opened.ledger.listDebts({
          repoPath: ctx.canonicalRepoRoot,
          targetBranch: session.targetBranch,
          onlyOpen: !opts.all,
        });
        if (opts.json) {
          console.log(JSON.stringify(debts, null, 2));
          return;
        }
        console.log(`debts[${debts.length}]:`);
        for (const d of debts) {
          console.log(
            `  ${d.debtId} | ${d.resolvedAt === null ? "open" : "resolved"} | ${d.kind} | ${d.scopeRef}`,
          );
        }
      } finally {
        opened.close();
      }
    });

  debt
    .command("resolve")
    .description("Resolve open debt strictly using a verified PASS receipt bound to HEAD")
    .requiredOption("--id <dbt_id>", "Debt ID to resolve")
    .option("--evidence <receiptDigest>", "Verified PASS receipt digest in ledger")
    .option("--by <legacy>", "Legacy alias (still strictly verified against ledger receipts)")
    .option("--repo <path>", "Repository path")
    .action(async (opts: { id: string; evidence?: string; by?: string; repo?: string }) => {
      const evidenceRef = (opts.evidence ?? opts.by ?? "").trim();
      if (evidenceRef.length === 0) {
        throw new CliError(
          "MISSING_ARGS",
          "--evidence <receiptDigest> referencing a verified PASS receipt is required.",
        );
      }
      const ctx = await resolveRepoContext(opts.repo);
      const opened = await openLedgerLazy(ctx.dbPath);
      try {
        const latestSession = opened.ledger.getLatestSession(ctx.canonicalRepoRoot);
        const record = opened.ledger.getDebtById(opts.id);
        if (!record || record.resolvedAt !== null || record.repoPath !== ctx.canonicalRepoRoot) {
          throw new CliError("DEBT_NOT_OPEN", `${opts.id} not found or already resolved.`);
        }
        const { withScopedRepoLease } = await import("../../adapters/local/lease.ts");
        await withScopedRepoLease(
          {
            canonicalRepoRoot: ctx.canonicalRepoRoot,
            dbPath: ctx.dbPath,
            sessionId: latestSession?.sessionId ?? record.originSessionId,
            ownerPid: process.pid,
            allowDelegation: false,
          },
          async () => {
            const headSha = ctx.isGitRepo ? await readHeadSha(ctx.repoPath) : null;
            if (headSha === null) {
              throw new CliError(
                "EVIDENCE_VERIFICATION_FAILED",
                "Cannot verify receipt against an unborn HEAD.",
              );
            }
            const fpDigest = hashArtifactFingerprint(
              await captureArtifactFingerprint(ctx.repoPath),
            );
            const receipt = opened.ledger.getReceiptByDigest(evidenceRef);
            if (!receipt) {
              throw new CliError(
                "EVIDENCE_VERIFICATION_FAILED",
                `Receipt '${evidenceRef}' does not exist in ledger.`,
              );
            }
            const receiptSession = opened.ledger.getSessionById(receipt.sessionId);
            if (!receiptSession || receiptSession.repoPath !== ctx.canonicalRepoRoot) {
              throw new CliError(
                "EVIDENCE_VERIFICATION_FAILED",
                "Receipt does not belong to this repository.",
              );
            }
            if (receiptSession.targetBranch !== record.targetBranch) {
              throw new CliError(
                "EVIDENCE_VERIFICATION_FAILED",
                `Receipt session branch '${receiptSession.targetBranch}' does not match debt branch '${record.targetBranch}'.`,
              );
            }
            if (ctx.branch !== record.targetBranch) {
              throw new CliError(
                "EVIDENCE_VERIFICATION_FAILED",
                `Current branch '${ctx.branch}' does not match debt branch '${record.targetBranch}'.`,
              );
            }
            if (receipt.verdict !== "PASS" || receipt.controlPassed !== true) {
              throw new CliError(
                "EVIDENCE_VERIFICATION_FAILED",
                `Receipt verdict is ${receipt.verdict} (controlPassed=${receipt.controlPassed}); PASS required.`,
              );
            }
            if (receipt.candidateSha.toLowerCase() !== headSha.toLowerCase()) {
              throw new CliError(
                "EVIDENCE_VERIFICATION_FAILED",
                `Receipt candidateSha ${receipt.candidateSha.slice(0, 12)} does not match HEAD ${headSha.slice(0, 12)}.`,
              );
            }
            if (receipt.treeFingerprintDigest.toLowerCase() !== fpDigest.toLowerCase()) {
              throw new CliError(
                "EVIDENCE_VERIFICATION_FAILED",
                "Receipt treeFingerprintDigest does not match current working tree fingerprint.",
              );
            }
            if (record.kind === "deferred_review") {
              throw new CliError(
                "AUTHORITY_REQUIRED",
                "Resolving deferred_review debt requires a passed review round; scenario receipts cannot close review debt.",
              );
            }
            if (record.kind === "deferred_gate") {
              throw new CliError(
                "AUTHORITY_REQUIRED",
                "Resolving deferred_gate debt requires matching gate ledger evidence; scenario receipts cannot close gate debt.",
              );
            }
            if (receipt.scenarioId !== record.scopeRef) {
              throw new CliError(
                "EVIDENCE_VERIFICATION_FAILED",
                `Receipt scenario '${receipt.scenarioId}' does not match debt scope '${record.scopeRef}'.`,
              );
            }
            const updated = opened.ledger.resolveDebt(
              record.debtId,
              receipt.receiptDigest,
              createLocalClock().nowMs(),
            );
            if (!updated) {
              throw new CliError("DEBT_NOT_OPEN", `${opts.id} could not be resolved.`);
            }
            console.log(`debt resolved: ${record.debtId} evidence=${receipt.receiptDigest}`);
          },
        );
      } finally {
        opened.close();
      }
    });
}
