# Belay 1→2 Evolution Master Plan & Architecture Spec (Rev 2 — Post-Review)

> **Status**: Design Frozen & Post-Review Hardened (Architecture Plan Only — **No code changes yet**)  
> **Authority**: Single Source of Truth for `@euanguo/belay` (Upstream Core, CLI, MCP, Hooks, Mode B Loop) and its downstream thin BB plugin mirror (`euanguo-plugins/plugins/belay/`).  
> **Baseline**: 0→1 Complete (Waves 0–3 landed; see [`ARCHITECTURE.md`](ARCHITECTURE.md), [`PLAN_0_TO_1.md`](PLAN_0_TO_1.md), [`MCP_AND_CLI_CONTRACT.md`](MCP_AND_CLI_CONTRACT.md)). Every landed Evolution Wave updates those living docs in the same change.  
> **Revision Log**: Incorporates all 6 P0 blockers, 13 P1 contract/security fixes, and accepted P2/P3 simplifications from the independent adversarial plan review.

---

## 0. First-Principles Filter & Non-Negotiable Invariants

Every concept added to `src/domain/`, `src/kernel/`, `src/ports/`, or `src/core/` must pass Belay's core test (`AGENTS.md`):
> *"Would this constraint still be needed if models were 10x smarter?"*

### 0.1 What Passes Into the Belay Kernel vs. What Stays Out

| Belongs in Belay Kernel (`@euanguo/belay`) ✅ | Stays in Downstream BB Plugin or Application Layer ❌ |
| --- | --- |
| **Canonical Tree Anchor & Version-Locked Evidence** (`CanonicalTreeContentAnchor`, `stale_gate`, `stale_scenario`, `protected_violation`, dual-anchor `stale_head_closure` for P0+P1) — time & tree mutation are physical facts, not model intelligence | Specific workflow methodologies (`poteto-flow`, `release-story-hunt`, `architect-arena`, `hillclimb`, `retro`) and prompt prose |
| **Independent Adversarial Disproof & Pluggable Lenses** (`mode: "review" \| "disprove"`, P0 never AI-auto-closed, free-form `seat.lens`, trust-tiered guidance, independent corroboration) — separation of duties is governance physics | Hardcoded methodology enums (`standards`/`spec`, `scope`/`workaround`/`tooling`) inside `src/domain/` or `src/kernel/` |
| **Immutable Decision Ledger & Pure Resume Capsule** (`belay_decisions` append-only with minimal `kind: decision \| experiment` + pure `buildResumeCapsuleData` + `SpillPort` formatter) — finite context windows & fresh-context handoffs are physical limits | Heavy multi-agent DAG orchestrators or `dependsOn` task graphs |
| **Bounded Physical Contracts** (`HostPort.readBoundedTextFile`, `seam`/`catches`/`misses`, `reversibility: two_way \| one_way`, clean-tree `verifyTreeInvariant`, structured `benchmarkRequirement` + `AcceptReport.benchmark`, `belay hook stop`) | UI-only conveniences: BB `policy.producers` fallback, 6-stage SDLC visual coverage matrix, Composer `@belay` picker, and BB frozen-v1 + append-only SQLite migrations |

### 0.2 Hard Engineering Walls (Both Repositories)

1. **Five primitives & 4+1 tool ceiling**: Keep `belay_session`, `belay_verify`, `belay_review`, `belay_workspace` + seat-only `belay_submit_review`. Never add a 6th MCP/agent tool.
2. **One-way dependency wall** (`.dependency-cruiser.cjs` + mirrored downstream `check-boundaries.mjs`):
   - `src/{domain,kernel,ports,core}/` stay 100% pure (zero `node:*`, zero SQLite drivers);
   - **`src/kernel/` imports `src/domain/` ONLY** (never `src/ports/` or `src/core/`); downstream `plugins/belay/scripts/check-boundaries.mjs` and `sync-belay-core.mjs` enforce the identical `belay-core/kernel` isolation rule;
   - `src/core/` never imports `src/host/`; `node:sqlite` lives strictly inside `src/adapters/local/`; `@ast-grep/napi` lives strictly inside `src/host/ast/`.
3. **Zero dead exports (`knip` = `error`)**: Every new domain type, kernel reducer, store method, service API, and `HostPort` method added to `@euanguo/belay` **must be wired end-to-end across Belay's own surfaces (`cli`, `mcp`, `loop`, `hook`, `adapters/local`)** — never leave upstream-unused exports solely for a downstream mirror.
4. **Decoupled SQLite Lifecycle Across Repos (Fixes P0-3 & P0-4)**:
   - **Upstream `@euanguo/belay`**: `src/core/ledger/schema.ts` keeps **one single clean baseline DDL** (zero stacked legacy shims). `src/adapters/local/sqlite.ts` sets `PRAGMA recursive_triggers = ON` and tracks **`PRAGMA user_version`** (`BELAY_LOCAL_SCHEMA_VERSION`). Opening an older local `<commonGitDir>/belay/belay.db` fails closed with **`BELAY_DB_SCHEMA_OUTDATED`** and explicit one-shot reset/rebuild guidance (clean-break pre-release policy).
   - **Downstream `euanguo-plugins/plugins/belay/`**: Mirrors `belay-core/` and `belay-host/` strictly via `npm run sync:core` (never hand-edited). Because BB SDK `bb.storage.migrate` hashes statements by index and is strictly append-only, downstream **freezes the historical v1 baseline into a downstream-owned constant `BELAY_BB_V1_FROZEN_STATEMENTS`** (decoupled from mirrored `belay-core/core/ledger/schema.ts`), appends only v2/v3/v4 migration statements after it, and routes `options.db` through the exact same versioned migrator (never bare-looping DDL on restart).
5. **Strict static gates & wave discipline**: Every production `.ts`/`.tsx` file stays `<= 500` lines (`scripts/check-structure.mjs`, zero exemptions); each wave stays `<= 18` production files per repo; strict TS (`exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`, `verbatimModuleSyntax`, `erasableSyntaxOnly`); Biome strict; `fast-check` property tests for pure reducers.

### 0.3 Confirmed Architecture Decisions (Locked)

| # | Decision | Locked Choice | Consequence Across Both Repos |
| --- | --- | --- | --- |
| **D1** | Global `minSeatCount` & `minDistinctVendorFamilies` floor + authority hardening | **Default `1`** (project/config policy monotonically tightens via `Math.max` to `2+`), paired with promoting BB `profile.upsert` to `ui_only_high_authority`, unifying `seats[]` & `profileIds[]` validation, and backfilling omitted `reasoningLevel` from matched profile | Preserves single-seat fast-tier reviews (`light`) without opening profile-tampering or `reasoningLevel`-downgrade bypasses |
| **D2** | `allowAutoCloseDisprovedP1` default | **`false`** | **Any P0** is NEVER auto-closed by AI (always `disproved_candidate`, blocking); **P1** defaults to `disproved_candidate` (auto-close only if explicitly enabled by policy + single-seat origin + known `vendorFamily` + ≥2 heterogeneous unanimous disprovers + zero confirm veto); P2/P3 may close on valid independent heterogeneous disproof |
| **D3** | `instructionsFile` & blind-review guidance trust boundary | **Wave E2a via `HostPort.readBoundedTextFile` + Trust-Tiered Guidance** | **`mode="disprove"`** physically forbids free `instructions`/`instructionsFile`/`skillNames` (server fixed adversarial prompt only). **`mode="review"`** allows trusted templates (`reviewGuidanceId`) & audited skills (`guidanceTrust: "trusted"`); agent-supplied free `instructions` or snapshot `instructionsFile` is allowed only as **`guidanceTrust: "untrusted_agent"`** (XML-escaped, redacted, and **stripped of authority to close prior-round P0/P1 findings**) |
| **D4** | `stale_head_closure` & canonical tree anchor | **Covers both `P0` and `P1` with `(headSha, treeContentDigest)` `\|\|` rejection** | Rejects prior-round P0/P1 closure whenever `roundHeadSha === createdHeadSha \|\| roundTreeContentDigest === createdTreeContentDigest` (requires BOTH a new HEAD and a real canonical tree content delta, blocking dirty-tree AND empty-commit bypasses) |
| **D5** | Decision ledger first-principles slimming | **`kind: "decision" \| "experiment"`, zero event dual-write, structured `evidenceRef`** | Removes methodology enums (`scope`/`workaround`/`tooling`) from kernel, drops redundant `decision_recorded` mirror into `belay_events`, and replaces regex `evidenceRef` with structured `{ kind, ref, sha? }` validated against ledger/snapshot |
| **D6** | Existing upstream primitives (`belay_repo_leases`, `verifierTemplates`, `CircuitBreaker`) | **Keep & extend (all actively used in upstream)** | Extend `BelayVerifierTemplate` with `vendorFamily?` / `reasoningLevel?`, wire multi-template `SubprocessVerifier` into upstream MCP, and wire `CircuitBreaker` into BB runtime wrappers with separate `interactive` vs `loop` scope |

---

## 1. End-to-End Dual-Repo Architecture Map

```mermaid
flowchart TB
  subgraph UPSTREAM["@euanguo/belay (Source of Truth · Single Baseline DDL + PRAGMA user_version · knip=error)"]
    subgraph SURFACES["4 Native Entrypoints"]
      CLI["dist/cli/index.js\nstatus / promote-check / resume / decision / review / hook stop"]
      MCP["dist/mcp/index.js\n4+1 Tools + VerifierPort + belay://status,scenarios,resume"]
      LOOP["dist/loop/index.js\nMode B Fresh-Context Loop + Merged-Tree Anchor + Dead-End Capsule"]
      HOOK["belay hook\npre-edit / post-edit / pre-commit / stop (allow|deny)"]
    end
    subgraph ADAPTER["src/adapters/local/"]
      LHOST["local HostPort (CanonicalTreeContentAnchor, readBoundedTextFile) & Multi-Template SubprocessVerifier"]
      LDB["node:sqlite (PRAGMA user_version + recursive_triggers=ON) + lease"]
    end
    subgraph PURE["Pure Core & Non-Native Host (Mirrored via sync:core)"]
      DOM["src/domain/ (operations, evidence, config, decision, skill, redact)"]
      KER["src/kernel/ (domain-only: finding-reducer, disprove-reducer, commit-guard, circuit-breaker, decision, resume-capsule)"]
      CORE["src/core/ (clean baseline schema, store-decision, services, format/resume-capsule-format, review-prompt-builder)"]
      HOST["src/host/ (git, fingerprint + canonical-anchor, read-diff, read-bounded, snapshot, worktree, detached-gates, skills, crypto)"]
    end
  end

  subgraph DOWNSTREAM["euanguo-plugins/plugins/belay/ (Thin BB Plugin Adapter)"]
    SYNC["belay-core/ + belay-host/ (SHA-256 mirror via npm run sync:core + kernel boundary check)"]
    BBADAPT["server/ + host/ + lib/\nFrozen-v1 + Append-Only Migrations · Runtime CircuitBreaker · policy.producers Host RPC · UI-Only profile.upsert · SeatProfile Floor · Watchdog · @belay full|index"]
    BBUI["components/ (@bb-ui/*)\nCockpit Resume & Decisions · UI-Only Disproof Confirm · 6-Stage SDLC Skill Coverage"]
    RECIPES["Application Layer (Zero Kernel Coupling)\npoteto-flow 2.0 · release-story-hunt 2.0 · architect-arena · hillclimb · retro · Trigger-Index Principles"]
  end

  SURFACES --> ADAPTER
  SURFACES --> PURE
  ADAPTER --> PURE
  PURE -. "npm run sync:core" .-> SYNC
  BBADAPT --> SYNC
  BBUI --> BBADAPT
  RECIPES --> BBADAPT
```

---

## 2. Evolution Roadmap Overview (Waves E0 → E4)

Splitting pre-refactor work into **Wave E0** and dividing E1/E2 into **E1a/E1b** and **E2a/E2b** keeps every wave within **`<= 18` production files per repo** and strictly under the **`<= 500` lines/file** ceiling from the very first commit.

| Wave | Scope & Repo | Primary Deliverables | Prod Files Budget |
| --- | --- | --- | --- |
| **Wave E0** | **Pre-Refactor File Splitting** (Both repos, zero behavior change) | Split high-watermark files BEFORE adding features: downstream `runtime.ts`(483), `action-handlers-high.ts`(482), `agent-tools.ts`(470), `action-router.ts`(455); upstream `review-service.ts`(481), `store-review.ts`(406), `workspace-service.ts`(397) as needed; add `belay-core/kernel` isolation check to BB `check-boundaries.mjs` & `sync-belay-core.mjs` | Upstream `<= 8` / BB `<= 12` |
| **Wave E1a** | **Upstream Verification Integrity** (`@euanguo/belay`) | `CanonicalTreeContentAnchor` (`treeContentDigest`) & Loop merged-tree receipt check; `PRAGMA user_version` + `recursive_triggers=ON`; `SessionService.inspectLiveStatus()` + internal live capture in `finish()` + `stale_scenario` + `protected_violation` event lifecycle; `minBlockingSeverity` persisted on rounds & propagated across `commit-guard`/`loop`/`debt`/`workspace` + disputed P2 fix; `stale_head_closure` P0+P1 `\|\|` dual-anchor; `vendor_family` on seats + `BelayVerifierTemplate` metadata; `belay status`/`promote-check` unification + `belay hook stop` (`allow\|deny`, lazy SQLite) | Upstream `<= 16` |
| **Wave E1b** | **Downstream Foundation & Hardening** (`plugins/belay`) | `sync:core`; frozen `BELAY_BB_V1_FROZEN_STATEMENTS` + append-only v2 migrations + unified `options.db` migrator; remove `session-detail.ts` `auditStatus` override & move `revokeEscalatedWaivers` before `inspectLiveStatus`; `runtime-breaker` wrapping all mutating direct tool paths + async `jobProgress` reconcile + separate `interactive` scope; `policy.producers` Host RPC; `review-seat-policy.ts` (`minSeatCount=1`, unified `seats[]`/`profileIds[]`, `reasoningLevel` backfill, UI-Only `profile.upsert`, remove fake `"primary"/"secondary"` `vendorFamily`); tracked timeout watchdog with nonce revocation & seat-excluded `thread.idle` | BB `<= 16` |
| **Wave E2a** | **Pluggable Lenses, `readBoundedTextFile` & Prompt Builder** (Upstream → BB) | `HostPort.readBoundedTextFile` (fd-level `O_NOFOLLOW\|O_NONBLOCK`, `.md`/`.txt` allowlist, snapshot-read, UTF-8 safe cap, all Host implementations & test fakes + BB `host-contract`/`host-schemas`/`host.ts`/`bb-adapters`); `src/domain/redact.ts`; `review-prompt-builder.ts` (trust-tiered `<seat_guidance>`, full-diff spill, uniform XML escape/redact); multi-template `SubprocessVerifier` wired into upstream **MCP** (`src/mcp/index.ts`) + `templateId` server-side `vendorFamily` resolution; free-form `LensTagSchema`, independent `corroboratedCount`, `lensVerdicts`, and P2/P3-only cross-round rule ③ | Upstream `<= 14` / BB `<= 12` |
| **Wave E2b** | **Independent Adversarial Disproof (`mode="disprove"`)** (Upstream → BB) | `disprove-reducer.ts`, `review-disprove-guards.ts`; `disproved_candidate` across domain/reducer/store/waiver/UI; atomic `disprove_attempts` check-and-increment in `start` tx; two-point live anchor check (`start` + pre-`submitSeat`) & snapshot file/quote authenticity check; `mode="disprove"` physically forbids free guidance; BB `disproofs[]` passthrough (`agent-tools`/`runtime`/`bb-domain`/`session-detail`/`action-router`/`handleReviewWaive`) + Cockpit 1-click UI-Only confirm | Upstream `<= 12` / BB `<= 12` |
| **Wave E3** | **Immutable Decision Ledger & Pure Resume Capsule** (Upstream → BB) | `belay_decisions` (`kind: decision\|experiment`, structured `evidence_ref_json`, triggers + `ON DELETE RESTRICT`, zero event dual-write); supersede authority guards (Agent cannot supersede `system`/`ui_human`/`reviewer`/`reverted`/`blocked`/`one_way`); pure domain-only `src/kernel/resume-capsule.ts` + `src/core/format/resume-capsule-format.ts` (UTF-8 byte caps, `SpillPort` direct write); CLI/MCP/Loop wiring + `belay://resume` (hidden from review seats) + blind-review `<decision_audit_digest>`; BB migration + `bb belay resume/decision` + Cockpit Decisions tab | Upstream `<= 15` / BB `<= 12` |
| **Wave E4** | **Contract Honesty, Dual-Layer Skill Dispatch & SDLC Coverage** (Upstream → BB) | `seam`/`catches`/`misses` persisted in `store.ts` & locked under `SCENARIO_CONTRACT_LOCKED`; `reversibility` persisted on `belay_commits` & `BelaySignoffSchema`; clean-tree `verifyTreeInvariant`; machine-readable `benchmarkRequirement` + `AcceptReport.benchmark` (both upstream & downstream `accept-helpers.ts`); BB `BelayRecipe.requiredSkills` UI/launch gate; `@belay full\|index` advisory index; 6-stage SDLC `SkillsAuditView`; application-layer Recipes | Upstream `<= 12` / BB `<= 14` |

---

## 3. Detailed Wave Specifications

### Wave E0: Pre-Refactor File Splitting & Boundary Sync (Zero Behavior Change)

To prevent breaching the 500-line ceiling (`scripts/check-structure.mjs`) in E1/E2, split high-watermark files first with zero behavioral change and green regression suites:

- **Downstream `plugins/belay/`**:
  - `server/runtime.ts` (483) → extract `server/runtime-review.ts` (review lifecycle, seat submission, future watchdog) and `server/runtime-breaker.ts` (service-layer breaker wrapper stub); target `< 320` lines each.
  - `server/action-handlers-high.ts` (482) → extract `server/action-handlers-accept.ts` (accept/gate high-authority handlers) and `server/action-handlers-review.ts` (waive/dispute/profile handlers); target `< 300` lines each.
  - `server/agent-tools.ts` (470) → extract `server/agent-tool-session.ts` (`belay_session` handlers); target `< 340` lines each.
  - `server/action-router.ts` (455) → extract `server/action-serializers.ts` (`toRoundDetail` and DTO mappers); target `< 340` lines each.
  - **Boundary gate parity (Fixes P2-12)**: Add `belay-core/kernel/**` → `belay-core/(core|ports|host)/**` prohibition to `plugins/belay/scripts/check-boundaries.mjs` and `scripts/sync-belay-core.mjs` (`validateFileImports`).
- **Upstream `@euanguo/belay`**:
  - `src/core/services/review-service.ts` (481) → prepare clean split points for `review-prompt-builder.ts` and `review-disprove-guards.ts` (or extract seat-launch orchestration into `review-launch.ts` if > 430 lines).
  - `src/core/ledger/store-review.ts` (406) → extract row mappers into `store-review-mappers.ts` so E1a/E2 columns stay `< 380` lines.
  - `src/core/services/workspace-service.ts` (397) → extract read/verify helpers if approaching 430 lines.

---

### Wave E1a: Upstream Verification Integrity (`@euanguo/belay`)

1. **`CanonicalTreeContentAnchor` & Loop Merged-Tree Equivalence (Fixes P0-2)**:
   - Define `CanonicalTreeContentAnchor` in `src/domain/evidence.ts` and compute in `src/host/git/fingerprint.ts`:
     - Fields: `treeSha` (`HEAD^{tree}`), `trackedDiffDigest` (SHA-256 of canonical tracked staged+unstaged diff), `untrackedContentDigest` (SHA-256 of sorted non-ignored untracked file paths + contents).
     - Explicitly **excludes** `branch`, `gitMetaDigest` (`localConfig`), `ignoredDigest`, and `dirty` metadata noise.
     - Deterministic hash: `treeContentDigest = hashCanonicalJson(anchor)`.
   - Persist `tree_content_digest TEXT` alongside existing `tree_fingerprint_digest` on `belay_gate_runs`, `belay_scenarios` (latest receipt), `belay_review_rounds`, and `belay_events` (protected violations).
   - **Mode B Loop merge integrity (`src/loop/iteration.ts`)**: When Mode B accepts a scenario in a slice worktree and fast-forwards/merges onto `targetBranch`, record/verify the merged commit's `treeContentDigest` (proving `mergeTreeContentDigest === acceptedSliceTreeContentDigest` and `candidateSha` is an ancestor of merged `HEAD`). Gate freshness (`stale_gate`) compares `treeContentDigest` so ignored build/coverage outputs emitted during gate execution never false-trigger `stale_gate`.
2. **Version-Locked Live Status, `finish()` Fail-Closed, & `protected_violation` Lifecycle (Fixes P1-1, P1-2, P2-1, P2-3)**:
   - Add **`stale_scenario`** to `AuditStatusSchema` (`src/domain/evidence.ts`) and `stale: number` / `staleScenarioIds: string[]` to `SessionStatusResult`.
   - Unified audit priority chain:
     `protected_violation > open_blocking_findings > gate_failed > stale_gate > stale_scenario > verified_with_debt > unverified_commit > verified`.
   - **`protected_violation` persistence & clearing**:
     - Write structured `protected_violation` event (`sessionId`, `repoPath`, `headSha`, `treeContentDigest`, `paths[]`, `source: "pre_edit" | "pre_commit" | "commit" | "worktree_merge" | "audit"`, `blockedAt`) whenever any protected-path guard rejects or `audit` detects a violation.
     - Cleared ONLY when a subsequent clean `audit` (or clean `pre-commit`/`commit` audit) runs on a tree with 0 protected violations and writes `protected_violation_cleared` bound to that `treeContentDigest` (must match current live `treeContentDigest` or later clean tree).
   - **No caller-supplied optional digest (eliminates fail-open & TOCTOU)**:
     - `SessionService.finish(status="completed")` internally resolves the host via `ctx.hostRouter` and captures live `CanonicalTreeContentAnchor`; rejects `protected_violation`, `open_blocking_findings`, `gate_failed`, `stale_gate`, and `stale_scenario` (`STALE_SCENARIO_RECEIPT`).
     - Add async **`SessionService.inspectLiveStatus({ sessionId, hostId?, minBlockingSeverity? })`** returning live `auditStatus`, `scenarioCounts` (incl. `stale`), `staleScenarioIds`, `staleGateTiers`, `protectedViolations`, `openBlockingFindings`, and `breaker` state. Keep sync `status()` explicitly scoped to ledger-only reads (no stale/live claim).
     - Wire CLI `belay status`, CLI `belay promote-check` (clarifying `evaluateBranchPromotion` as debt-admission helper while exposing unified `auditStatus`), MCP `belay_session(status)` + `belay://status` to `inspectLiveStatus()`.
3. **Full `minBlockingSeverity` Propagation & Disputed P2 Fix (Fixes P1-3, P3-4)**:
   - Persist `min_blocking_severity TEXT NOT NULL DEFAULT 'P1'` on `belay_review_rounds` at `ReviewService.start()` (computed via monotonic tightening `Math.max` of `.belay/config.json#minBlockingSeverity` and caller policy) so synchronous `settleRoundInTransaction` reads it directly from the round row with zero async I/O.
   - Thread `minBlockingSeverity` into `CommitReadinessInput` (`commit-guard.ts`), `SessionService`, `workspace-service.ts`, `workspace-debt-service.ts`, and `loop/iteration.ts` (`advanceLoopBreaker` + `evaluateCommitReadiness`).
   - Update `isDisputedBlocking` and `countOpenBySeverity` (`finding-reducer.ts`) to check `SEVERITY_RANK[severity] <= SEVERITY_RANK[minBlockingSeverity]` (fixing disputed P2 bypass and updating stale comments).
4. **Hardened `stale_head_closure` for P0 + P1 with `||` Logic (Fixes P0-1, D4)**:
   - Extend `stale_head_closure` in `src/kernel/finding-reducer.ts` to cover **both `P0` and `P1`**.
   - Rejection condition is strictly logical OR (**`||`**):
     `roundHeadSha === createdHeadSha || roundTreeContentDigest === createdTreeContentDigest`
     (requires BOTH a new `HEAD` commit AND a real canonical tree content change — blocks dirty-working-tree-same-HEAD AND empty-commit-same-tree bypasses).
   - Pass `findingCreatedTreeContentDigests` (derived from each finding's origin round in `review-settle-service.ts`) into `reduceReviewRound`.
5. **Local SQLite `PRAGMA user_version` + `vendor_family` Baseline (Fixes P0-4, P1-10)**:
   - Upstream `src/core/ledger/schema.ts` adds `min_blocking_severity` & `tree_content_digest` to `belay_review_rounds`, `vendor_family TEXT` to `belay_review_seats`, `tree_content_digest` to `belay_gate_runs` & `belay_scenarios`, and `scope TEXT NOT NULL DEFAULT 'loop'` to `belay_loop_state`.
   - `src/adapters/local/sqlite.ts` sets `PRAGMA recursive_triggers = ON` and checks `PRAGMA user_version`: fresh DB initializes schema and sets `BELAY_LOCAL_SCHEMA_VERSION`; existing DB with an older version fails closed with `BELAY_DB_SCHEMA_OUTDATED` and explicit rebuild command.
   - Extend `BelayVerifierTemplateSchema` (`src/domain/config.ts`) with optional `vendorFamily?: string`, `reasoningLevel?: string`, and `CoreServiceContext` with optional `spillPort?: SpillPort`.
6. **`belay hook stop` (`src/cli/hook-stop.ts`, Fixes P2-2, P3-2)**:
   - Output matches existing hook contract (`docs/MCP_AND_CLI_CONTRACT.md`): `{ decision: "allow" | "deny", reason?: string, blockers?: string[], next?: string }`.
   - Uses lazy dynamic import of local SQLite adapter only when `belay.db` exists (preserving zero-SQLite warning behavior for `pre-edit`).
   - Fail-closed checks across **all active sessions** in the repo (or explicitly targeted `BELAY_SESSION_ID`): blocks when DB exists but is corrupted/unreadable, or any active session has 0 scenarios, failing/blocked/stale scenarios, `stale_gate`, `protected_violation`, `openBlockingFindings > 0`, open debts, running rounds/gates, `TRIPPED` breaker, or active uncleaned worktrees. Allows cleanly when no `belay.db` or zero active sessions exist.

---

### Wave E1b: Downstream BB Plugin Foundation & Hardening (`plugins/belay/`)

Runs after `npm run sync:core` from Wave E1a:

1. **Frozen v1 Migration Snapshot & Unified Migrator (Fixes P0-3)**:
   - Create `plugins/belay/server/bb-sqlite-migrations.ts`: freeze the exact pre-E1 `BELAY_SCHEMA_V1_STATEMENTS` + `BELAY_BB_META_STATEMENTS` verbatim into **`BELAY_BB_V1_FROZEN_STATEMENTS`** (zero runtime import from mirrored `belay-core/core/ledger/schema.ts` for migration history).
   - Append Wave E1b migration statements (v2 block: `ALTER TABLE` for `vendor_family`, `min_blocking_severity`, `tree_content_digest`, `belay_loop_state.scope`).
   - Route BOTH production `bb.storage.migrate` AND injected `options.db` in `runtime.ts` through the same versioned migration runner (tracking applied migration index in `_bb_migrations` so `options.db` never re-executes `ALTER TABLE` on restart).
2. **Async `inspectLiveStatus` & Waiver Order Fix (Fixes P1-1, P3-4)**:
   - Update `buildSessionDetail`, `action-router.ts`, and `cli-register.ts` to call `revokeEscalatedWaivers` **first**, then await `sessions.inspectLiveStatus(...)` (using session's bound `hostId` and project's tightened `minBlockingSeverity`).
   - Remove the manual `auditStatus` override in `session-detail.ts:233` so `protected_violation` is never downgraded to `open_blocking_findings`.
3. **Bypass-Proof Interactive `CircuitBreaker` (`server/runtime-breaker.ts`, Fixes P1-7)**:
   - Wrap ALL mutating runtime service entrypoints (`workspace.commit`, `workspace.worktreeCreate`, `workspace.worktreeMerge`, `reviews.start`, `reviews.submitSeat` / `submitSeatFromTool`, `gates.run`, `accept.run`) with the `TRIPPED` guard (`CIRCUIT_BREAKER_TRIPPED`), allowing only read actions, `workspace.rollback`, and UI-Only `loop.reset_breaker`.
   - Evaluate `evaluateCircuitBreaker` under `scope = "interactive"` (isolated from Mode B `"loop"`) on terminal outcomes AND inside `runtime.ts` `jobProgress` async gate reconciliation.
4. **Zero-Intrusion `policy.producers` Over Host RPC (Fixes P1-8)**:
   - Add `policyProducers` (`z.record(z.string(), BelayProducerConfigSchema)` — strictly argv-only) to `runRegisteredProducerInputSchema` in `lib/host-contract.ts` & `lib/host-schemas.ts`.
   - Server loads UI-Only `policy.producers` and passes them in `action-handlers-accept.ts`; Host `host/accept-bridge.ts` merges after clean repo `.belay/config.json` producers (repo config wins on collision).
5. **Seat Floor, Anti-Downgrade, & `profile.upsert` Lockout (Fixes P1-13, P1-4, D1)**:
   - New `server/review-seat-policy.ts`: monotonic `minSeatCount` (global default **`1`**) and `minDistinctVendorFamilies` (global default **`1`**).
   - Unify validation across BOTH `seats[]` AND `profileIds[]` (`action-router.ts:328-343`): deduplicate `seatKey`, check provider/model allowlist, enforce `minSeatCount` & `minDistinctVendorFamilies`, **backfill missing `reasoningLevel` from matched `SeatProfile`**, and fail closed on unknown `reasoningLevel` strings or ranks below floor (`minimal:0 < low:1 < medium:2 < high:3 < xhigh:4 < max:5`).
   - **Promote `profile.upsert`** in `lib/rpc-schemas-ops.ts` to **`access: "ui_only_high_authority"`** so Agent/standard callers cannot tamper with `vendorFamily`, `reasoningLevel`, or `enabled`.
   - Remove fabricated `"primary"` / `"secondary"` `vendorFamily` strings from `DEFAULT_SEAT_PROFILES` (`lib/bb-policy.ts`): derive from verified provider metadata or leave `null` (fail-closed).
6. **Tracked Review Timeout Watchdog & Seat-Excluded Soft Alert (Fixes P2-11)**:
   - Maintain a per-round `Map<roundId, { softTimer, hardTimer }>` inside `server/runtime-review.ts`, deterministically cleared on `submit`, `cancel`, `settle`, and `dispose`.
   - Hard timeout executes unified `failRound` (DB conditional `status = 'running'` guard against submit race) + `stop actors` + `spawnNonces.revokeSeat` + `cleanup snapshot` + audit event.
   - Main-thread `thread.idle` soft reminder explicitly skips any thread matching `findRunningSeatByActorId` / authorized seat actors.

---

### Wave E2a: Pluggable Lenses, `readBoundedTextFile`, Trust-Tiered Prompt Builder & MCP `VerifierPort`

1. **Hardened `HostPort.readBoundedTextFile` & Full Wiring (Fixes P1-6, P2-12, D3)**:
   - Pure/Node implementation in `src/host/support/read-bounded.ts` (automatically mirrored into BB `belay-host/support/`):
     - Reuses fd-level `open(O_NOFOLLOW | O_NONBLOCK)` + `fstat` (`isFile()`, rejecting symlinks, FIFOs, devices) + bounded `read` (sharing the pattern from `src/adapters/local/accept-helpers.ts`).
     - POSIX path normalization: rejects `\`, NUL bytes, drive letters, `..`, absolute paths, hidden/sensitive paths (case-insensitive `.git`, `.env*`, `.npmrc`, `.netrc`, `.aws`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`, `*credentials*`, `*secret*`, `.belay/config.json`), binary content (NUL byte detection), AND enforces a strict **extension allowlist** (`.md`, `.txt`, `.markdown`) for review instructions files.
     - Validates integer `1 <= maxBytes <= 16_384`, performs **UTF-8 code-point-safe truncation**, and returns `{ content, truncated, bytes, totalBytes, contentSha256 }` (SHA-256 of returned bounded content).
   - **Always reads `instructionsFile` from the review snapshot** (not the live repo) so prompt bytes match the snapshot seen by the reviewer.
   - **Complete wiring list (both repos)**: `src/ports/host.ts`, `src/adapters/local/host.ts`, upstream test fakes, plus BB `lib/host-contract.ts`, `lib/host-schemas.ts`, `host/workspace-inspect.ts`, `host.ts`, `server/bb-adapters.ts`, and `test/belay-server-e2e.test.ts` `createFakeHost`.
2. **Shared Pure Sanitizer (`src/domain/redact.ts`, Fixes P1-9, P2-9)**:
   - Move `redactSecrets()` from `src/core/format/aci.ts` into `src/domain/redact.ts` (zero `node:*`) and expand patterns (PEM, Bearer, `sk-`, GitHub/GitLab/AWS/Slack/Stripe/npm tokens, `BELAY_` tokens, basic-auth URLs) + export `escapePromptData()` (escapes `</` closing tags & folds control characters).
3. **Trust-Tiered `review-prompt-builder.ts` (Fixes P0-5, P2-9, D3)**:
   - 6-section layout:
     1. Immutable System Contract Header (locks `mode`/`roundId`/`seatKey`/`lens`, read-only snapshot rule, anti-override rule)
     2. Mandatory Defect Rubric (`renderReviewRubricMarkdown()`)
     3. `<round_intent>` (≤500 chars, `escapePromptData` + `redactSecrets`)
     4. `<seat_guidance trust="trusted|untrusted_agent">`:
        - Trusted sources: `reviewGuidanceId` resolved from protected `.belay/config.json` / built-in recipes, or `skillNames` (≤5, audited via `resolveSkillBundles`; any skill with `severity === "error"` fails closed with `POLICY_VIOLATION`).
        - Agent-supplied free `instructions` (≤4,000 chars) or non-protected snapshot `instructionsFile` (≤16 KB): **only allowed in `mode="review"`**, marks seat **`guidanceTrust: "untrusted_agent"`**, wraps text with non-overriding untrusted-data framing (`escapePromptData` + `redactSecrets`), and **strips that seat's authority to close prior-round P0/P1 findings** in `finding-reducer.ts`.
        - Hash all resolved guidance inputs into `seat.instructionsDigest`.
     5. `<decision_audit_digest>` (connected in Wave E3, ≤900 chars, escaped + redacted)
     6. `<target_context>`: requests full diff from `host.readDiff`/`readTreeDiff` (high host cap), slices to 16 KB in `review-prompt-builder.ts`, and spills the **complete** untruncated diff via `spillPort` + read-only `git diff` hint.
4. **Multi-Template `SubprocessVerifier` Wired Into Upstream MCP (Fixes P1-4)**:
   - Wire `createSubprocessVerifier({ templates })` into **`src/mcp/index.ts`** (loading `verifierTemplates` from protected `.belay/config.json`) so MCP `belay_review(start)` runs end-to-end instead of failing with `NO_SEAT_PROVIDER`.
   - Add `templateId?: string` to `ReviewSeatSpec` / `ReviewStartSchema`: server resolves `(providerId, model, vendorFamily, reasoningLevel)` from the trusted template catalog; Agent **cannot** pass `vendorFamily` directly.
5. **Free-Form `seat.lens`, Independent `corroboratedCount`, `lensVerdicts`, & P2/P3-Only Rule ③ (Fixes P0-6, P2-5)**:
   - `LensTagSchema`: `/^[a-z0-9][a-z0-9._-]{0,47}$/u` (default `"general"`). Zero methodology enums in domain/kernel.
   - `deriveCanonicalFindingKey` excludes `lens`; cross-lens hits merge into one finding, taking `strongerSeverity`, accumulating `raisedBy`, `raisedByLenses`, and **independent `corroboratedCount`** counted by **distinct known `vendorFamily`** (falling back to distinct `actorId`/round when `vendorFamily` is absent — never raw `seatKey` inflation).
   - **Cross-round `closures[]` authority** (checked AFTER P0+P1 `stale_head_closure` `||` dual-anchor AND rejecting any seat with `guidanceTrust === "untrusted_agent"` for P0/P1):
     - **P0 / P1**: ONLY ① original raiser seat (trusted) OR ② unanimous all-seat consensus across `requiredSeats` (all trusted, with independence check).
     - **P2 / P3 only (Rule ③ narrowed — Fixes P0-6)**: ①, ②, OR ③ every lens in `target.raisedByLenses` is covered by a valid closer seat sharing that `lens`.
   - **Deterministic `lensVerdicts`**: Group `requiredSeats` by sorted `lens` (`failed` > `cancelled` > `running` > `passed`); `roundStatus === "passed"` requires all lenses `passed`, all required seats submitted, **and** session-wide `openBlocking === 0`.

---

### Wave E2b: Independent Adversarial Disproof (`mode="disprove"`)

1. **Anti-Laundering Threat Model & Hard Invariants (`review-disprove-guards.ts`, Fixes P0-5, P1-5, P2-6)**:

| Constraint | Fail-Closed Rule | Rejection Code |
| --- | --- | --- |
| Target scope | `targetFindingKeys` required (`1..10`), existing in session, `status ∈ {open, disputed, disproved_candidate}` | `DISPROVE_TARGET_REQUIRED` / `DISPROVE_TARGET_INVALID_STATE` |
| Zero agent guidance injection | `instructions`, `instructionsFile`, and `skillNames` are **physically forbidden** in `mode="disprove"` (server fixed adversarial template only) | `DISPROVE_FREE_GUIDANCE_FORBIDDEN` |
| Snapshot-derived dual anchor (2-point check) | Round anchor `(headSha, treeContentDigest)` is derived from **snapshot creation result** and verified equal to all target origins `(createdHeadSha, createdTreeContentDigest)` AND equal to live workspace at **both `start()` and pre-`submitSeat()`**; forces `isolationMode = "snapshot"` | `DISPROVE_MIXED_TARGET_HEADS` / `DISPROVE_HEAD_DRIFT` |
| Seat & actor exclusion | `seatKey ∉ union(target.raisedBy)`; known `actorId` cannot match raiser `actorId` or `originThreadId` | `DISPROVE_SELF_SEAT_FORBIDDEN` |
| Heterogeneous vendor | For P0/P1: `(providerId, model)` must differ from all target raisers; when raiser `vendorFamily` is known, disprover `vendorFamily` must differ (server-resolved only). For P2/P3: requires ≥1 independent disprover with distinct `(providerId, model)` and distinct `vendorFamily` when known. Missing legacy `vendorFamily` forces conservative `disproved_candidate` | `DISPROVE_SAME_MODEL_FORBIDDEN` / `DISPROVE_UNKNOWN_VENDOR_FAMILY` |
| Scope & closure isolation | `closures[]` must be empty in `mode="disprove"`; `disproofs[].findingKey ⊆ targetFindingKeys`; new `findings[]` allowed fail-closed | `DISPROVE_CLOSURES_FORBIDDEN` / `DISPROVE_TARGET_MISMATCH` |
| Atomic anti-retry-shopping | Inside `start()` SQLite transaction: `UPDATE belay_findings SET disprove_attempts = disprove_attempts + 1 WHERE session_id = ? AND canonical_key = ? AND disprove_attempts < ?` (`changes === 1` required per target; default `maxDisproveRoundsPerFinding = 1`, monotonic `Math.min`) | `DISPROVE_LIMIT_REACHED` |
| Authentic snapshot evidence | `verdict === "disproved"` requires `DisproofEvidenceSchema`: `kind`, relative `file`, `quote` (≥20 non-ws chars), `rationale` (≥40 non-ws chars), optional redacted `commandExcerpt`; **pre-settle verifies `file` exists inside target snapshot via `readBoundedTextFile` and normalized `quote` actually occurs in that snapshot file or target diff**, persisting `evidenceDigest` | `DISPROVE_THIN_EVIDENCE` / `DISPROVE_UNVERIFIED_QUOTE` |

2. **Layered Asymmetric State Machine (`src/kernel/disprove-reducer.ts`, `allowAutoCloseDisprovedP1 = false`)**:

```mermaid
stateDiagram-v2
    [*] --> open : "review / disprove raises finding"
    open --> disputed : "review.dispute (<= maxDisputes)"
    open --> closed : "review valid closures[] (fixed_closure)"
    open --> closed : "UI-Only / AuthorityPort waive (ui_waiver)"
    open --> disproved_candidate : "disprove: any P0 or default P1 (remains blocking)"
    open --> closed : "disprove: P2/P3 independent hetero OR policy-enabled single-seat P1 2x hetero unanimous (disproved)"

    disputed --> open : "disprove confirmed / severity escalated"
    disputed --> disproved_candidate : "disprove: any P0 or default P1 (remains blocking)"
    disputed --> closed : "UI-Only / AuthorityPort waive (ui_waiver)"

    disproved_candidate --> open : "any seat confirmed / re-raised / severity escalated"
    disproved_candidate --> closed : "UI-Only / AuthorityPort waive confirms disproof (ui_waiver)"
    disproved_candidate --> closed : "new (HEAD + treeContent) trusted review valid closures[] (fixed_closure)"

    closed --> open : "later round re-raises canonical key (auto-revokes waiver)"
```

- **Same-round arbitration (Fail-Closed)**: `confirmed` (or re-raise in `findings[]`) vetoes all `disproved` (`DISPROVE_VETOED_BY_CONFIRM`, adds confirmer to `raisedBy`/`raisedByLenses`, forces `open`) > any `inconclusive` keeps blocking (`DISPROVE_INSUFFICIENT_CONSENSUS`) > unanimous valid `disproved` applies layered transition.
- **Complete `disproved_candidate` & Strict-Schema Wiring (Fixes P2-4, P2-10)**:
  - Upstream: update `REVIEW_FINDING_STATUSES`, `ReviewFindingRecordSchema`, `ReviewRoundRecordSchema`, `ReviewSeatRecordSchema` (`domain/operations.ts`), `isBlockingFinding`/`countOpenBySeverity`/`mergeSeatFindings` reopen (`finding-reducer.ts`), `store-review.ts`/`store-findings.ts`, `schema.ts` (note: `vendor_family` already added in E1a — do not duplicate!), CLI (`belay review start --mode disprove --target ...`), and MCP (`belay_review`, `belay_submit_review`).
  - Downstream BB: append v3 DDL in `server/bb-sqlite-migrations.ts` + backfill `resolution_kind`; update `revokeEscalatedWaivers` to cover `open | disputed | disproved_candidate`; `markFindingWaived` writes `resolution_kind = "ui_waiver"` preserving disproof evidence; wire `disproofs[]` and new fields through `lib/bb-domain.ts`, `lib/rpc-schemas-ops.ts`, `server/tool-schemas.ts`, `server/agent-tools.ts`, `server/runtime-review.ts` (`submitSeatFromTool`), `server/action-serializers.ts` (`toRoundDetail`), `server/session-detail.ts` (`projectFindingView`), `server/action-handlers-review.ts` (`handleReviewWaive`), `server/agent-format.ts`, and Cockpit UI.

---

### Wave E3: Immutable Decision Ledger (`belay_decisions`) & Pure Resume Capsule

1. **Lean First-Principles `belay_decisions` Table (`src/core/ledger/schema.ts`, Fixes P1-10, P2-8, D5)**:

```sql
CREATE TABLE IF NOT EXISTS belay_decisions (
  decision_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  seq INTEGER NOT NULL CHECK(seq >= 1),
  kind TEXT NOT NULL CHECK(kind IN ('decision', 'experiment')),
  outcome TEXT NOT NULL CHECK(outcome IN ('accepted', 'rejected', 'reverted', 'blocked', 'open')),
  reversibility TEXT NOT NULL CHECK(reversibility IN ('two_way', 'one_way')),
  actor_kind TEXT NOT NULL CHECK(actor_kind IN ('agent', 'reviewer', 'ui_human', 'system')),
  title TEXT NOT NULL CHECK(length(trim(title)) BETWEEN 1 AND 120),
  rationale TEXT NOT NULL CHECK(length(trim(rationale)) BETWEEN 4 AND 600),
  evidence_ref_json TEXT,
  supersedes_id TEXT CHECK(supersedes_id IS NULL OR supersedes_id <> decision_id),
  head_sha TEXT CHECK(head_sha IS NULL OR length(head_sha) BETWEEN 7 AND 64),
  created_at INTEGER NOT NULL CHECK(created_at >= 0),
  UNIQUE(session_id, seq),
  UNIQUE(session_id, decision_id),
  FOREIGN KEY(session_id) REFERENCES belay_sessions(session_id) ON DELETE RESTRICT,
  FOREIGN KEY(session_id, supersedes_id) REFERENCES belay_decisions(session_id, decision_id)
);

CREATE INDEX IF NOT EXISTS idx_belay_decisions_session_seq
  ON belay_decisions(session_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_belay_decisions_session_outcome
  ON belay_decisions(session_id, outcome, seq DESC);
CREATE INDEX IF NOT EXISTS idx_belay_decisions_session_rev
  ON belay_decisions(session_id, reversibility, seq DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_belay_decisions_supersedes_unique
  ON belay_decisions(session_id, supersedes_id) WHERE supersedes_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_belay_decisions_no_update
  BEFORE UPDATE ON belay_decisions
BEGIN SELECT RAISE(ABORT, 'DECISION_IMMUTABLE: belay_decisions is append-only'); END;

CREATE TRIGGER IF NOT EXISTS trg_belay_decisions_no_delete
  BEFORE DELETE ON belay_decisions
BEGIN SELECT RAISE(ABORT, 'DECISION_IMMUTABLE: belay_decisions is append-only'); END;
```

- **Hardened immutability & anti-tampering invariants (`src/domain/decision.ts`, `src/kernel/decision.ts`, `src/core/services/decision-service.ts`)**:
  - **Zero `decision_recorded` event dual-write** (D5 / P2-8): `belay_decisions` is the single source of truth; UI & capsules query `DecisionStore` directly.
  - **No `INSERT OR REPLACE` bypass (P1-10)**: `PRAGMA recursive_triggers = ON` is enabled on all SQLite connections (set in E1a/E1b), and `store-decision.ts` uses plain `INSERT` only (physically zero `update`/`delete`/`replace` methods).
  - **Supersede authority boundary (P1-10)**: Agents (`actorKind === "agent"`) may ONLY supersede their own `actorKind === "agent"` decisions that are NOT `outcome ∈ {"reverted", "blocked"}` and NOT `reversibility === "one_way"`. Superseding `system`, `ui_human`, `reviewer`, `reverted`/`blocked` dead-ends, or `one_way` decisions requires `AuthorityPort` / UI-Only action (`actorKind = "ui_human"`), preventing Agents from erasing Dead-End Guard entries.
  - **Structured `evidenceRef` (D5 / P1-10)**: `{ kind: "gate" | "review" | "commit" | "debt" | "decision" | "receipt" | "finding" | "file" | "test", ref: string, sha?: string }` (validated by `z.strictObject`; `file` refs normalized and reject `..`/absolute paths; ledger kinds verified against actual store rows to compute `[UNANCHORED]`). Mandatory for `outcome === "reverted"` or `kind === "experiment" && outcome === "accepted"`.
  - `actorKind` is **derived server-side**; `title` & `rationale` pass through `src/domain/redact.ts` before persistence; soft cap `50` / hard cap `100` (`DECISION_CAP_REACHED`); audit all test cleanup helpers for `ON DELETE RESTRICT`.

2. **Pure Domain-Only `resume-capsule` & UTF-8 Byte-Capped Formatter (Fixes P1-9, P2-7)**:
   - **`src/kernel/resume-capsule.ts`** (imports **`src/domain/` ONLY**, 100% depcruise-compliant): Pure function `buildResumeCapsuleData(input)` sorts deterministically and returns structured `{ tier1, tier2, tier3, tier4, tier5, foldedCounts, spillRecords }` with **hard per-field caps** on Tier 1 & Tier 2 (basename/truncated repoPath, capped branch/title, top-N blockers + count) so worst-case Unicode input can never blow the budget.
   - **`src/core/format/resume-capsule-format.ts`**: Formats `ResumeCapsuleData` into comma-separated TOON using **UTF-8 `Buffer.byteLength` as the single budget unit** (`concise <= 1,500 B`, `detailed <= 4,000 B`):
     - Pass A reserves slots (`findings: 2`, `scenarios: 2`, `debt: 1`, active `round`/`wt`: `1` each, `dead_ends: 2`, `one_way: 1–2`) so Dead-End Guard is never starved.
     - Pass B fills remaining atomic rows without mid-line cuts, writes full un-folded ledger via `SpillPort` (never losing body text to `formatAciOutput` overflow; when `SpillPort` is absent, appends deterministic `spill: unavailable (truncated)`), and runs `redactSecrets()` on all rendered text.
     - Tier 2 `next:` explicitly distinguishes `open/disputed` blockers from `disproved_candidate`-only blockers (directing UI-Only `review.waive` confirm rather than re-fixing a disproved finding).

3. **Full Upstream & Downstream Wiring (Zero Dead Exports + Blind-Review Isolation)**:
   - **CLI**: `belay resume [--detailed] [--json]`, `belay decision add|list`.
   - **MCP**: Extend `belay_session` with `resume`, `decision_add`, `decision_list`; add read-only resource **`belay://resume`** — **explicitly hidden from review seat sessions** in `listResourcesForSeat` / `readBelayResource` (Fixes P2-7).
   - **Mode B Loop (`src/loop/iteration.ts`)**: Inject redacted `resume-capsule` into `buildWorkerPrompt`; on failed/reverted iteration rollback, auto-append a `system` decision (`kind="experiment"`, `outcome="reverted"`, structured `evidenceRef`).
   - **Blind Review Anti-Anchoring (`review-prompt-builder.ts`)**: Inject `<= 900 chars` `<decision_audit_digest>` (active `one_way`, ledger-checked `evidenceRef` flagged `[UNANCHORED]`/`[STALE_HEAD]`, recent `reverted`/`blocked`), **stripping agent `rationale`**, with `escapePromptData` + `redactSecrets`.
   - **Downstream BB**: Append v4 `belay_decisions` migration in `bb-sqlite-migrations.ts`; add `server/action-handlers-decision.ts`, `bb belay resume/decision`, and Cockpit `components/cockpit/ResumeAndDecisions.tsx` (Header "Copy Resume Capsule" button + dedicated "Decisions" tab; no `EventsBlock` de-dup needed since dual-write was dropped).

---

### Wave E4: Contract Honesty, Dual-Layer Skill Dispatch & SDLC Coverage

1. **Upstream `@euanguo/belay` Changes (Fixes P1-12)**:
   - **Acceptance Seam & Blind-Spot Persistence (`domain/evidence.ts`, `schema.ts`, `core/ledger/store.ts`, CLI/MCP)**: Add optional `seam?: string` (≤120 chars), `catches?: readonly string[]` (≤8), `misses?: readonly string[]` (≤8), and **`benchmarkRequirement?: { metric: string, direction: "lower" | "higher", minSamples: number, maxSpreadPct?: number }`** to `AcceptanceScenarioSchema`; map/persist in `store.ts` (`mapScenario`/`putScenario`) and lock `catches`/`misses`/`benchmarkRequirement` under **`SCENARIO_CONTRACT_LOCKED`** (cannot be weakened post-creation).
   - **Reversibility Persistence (`domain/operations.ts`, `schema.ts`, `store-workspace.ts`, CLI/MCP)**: Add optional `reversibility?: "two_way" | "one_way"` column to `belay_commits` DDL, `CommitRecordSchema`, `putCommit`, and guarded commit/signoff flows.
   - **Clean-Tree `verifyTreeInvariant` (`host/git/fingerprint.ts`, `workspace-service.ts`, CLI/MCP)**: Verify `expectedTreeSha` AND require **`dirty === false` with zero non-ignored untracked files** (or exact `treeContentDigest` match) — proves commit history rewrite / rebase / squash changed zero working-tree bytes without being bypassed by dirty files.
   - **Structured Benchmark Evidence (`domain/evidence.ts`, `adapters/local/accept-helpers.ts`)**: Extend `AcceptReport` with optional `benchmark?: { status: "faster" | "slower" | "unchanged" | "inconclusive", samples: number, medianMs: number, spreadPct?: number, limiter?: string }`. When scenario defines `benchmarkRequirement`, fail closed if `benchmark` is missing, `samples < minSamples`, `spreadPct > maxSpreadPct`, or `status ∈ {"inconclusive", "slower"}` (or `"unchanged"` when speedup required).
2. **Downstream `plugins/belay/` Alignment (Fixes P1-12, P3-3)**:
   - Mirror & migrate (`belay_scenarios` + `belay_commits` columns); update **`host/accept-helpers.ts`**, **`host/accept-bridge.ts`**, and **`lib/bb-domain.ts`** (`BelaySignoffSchema.reversibility`).
   - **Recipe Readiness Gate (`lib/belay-recipes.ts`)**: Add optional `requiredSkills`, `recommendedSkills`, `defaultSeatLenses` to `BelayRecipeSchema`; evaluated explicitly in the Composer recipe picker & pre-launch modal (blocking launch with clear missing/error skill diagnostics).
   - **Dual-Layer `@belay` Mention (`server/mention-provider.ts`)**: Support `full` (fair-budget body) and `index` (lightweight advisory trigger index `name + trigger + read_file path` instructing the agent to `read_file` before applying).
   - **6-Stage SDLC Skill Coverage View (`components/skills/SkillsAuditView.tsx`)**: Read optional `agentskills.io` `frontmatter.metadata` (`sdlcStage`, `invocation`, `strictness`) with strict whitelist & graceful fallback (`"anytime"` / `"unknown"`) on malformed metadata so invalid frontmatter never breaks the page.
   - **Application-Layer Recipes (Zero Kernel Coupling)**: Upgrade `poteto-flow` 2.0 and `release-story-hunt` 2.0, plus optional `architect-arena`, `hillclimb/overnight`, `post-session-retro`, and Trigger-Index engineering principles.

---

## 4. File Cap (`<= 500` Lines) & Module Split Blueprint

### 4.1 Upstream `@euanguo/belay` Hotspots
| Existing File | Current Lines | Wave | Split Strategy |
| --- | ---: | --- | --- |
| `src/core/services/review-service.ts` | 481 | E0/E2a/E2b | Extract `review-launch.ts` (~140), `review-prompt-builder.ts` (~190), `review-disprove-guards.ts` (~150) |
| `src/loop/runner.ts` | 475 | E1a/E3 | Keep merged-tree anchor, capsule injection & auto-reverted helpers in `src/loop/iteration.ts` (334 → ~410) |
| `src/cli/hooks.ts` | 418 | E1a | Extract `stop` hook into `src/cli/hook-stop.ts` (~130) |
| `src/core/ledger/store-review.ts` | 406 | E0 | Extract row mappers to `src/core/ledger/store-review-mappers.ts` (~140) |
| `src/kernel/finding-reducer.ts` | 403 | E2b | Extract `src/kernel/disprove-reducer.ts` (~220); keep `finding-reducer.ts` ~430 |
| `src/core/services/workspace-service.ts` | 397 | E0/E4 | Extract invariant/read helpers if > 430 lines |
| `src/core/ledger/store.ts` | 421 | E3 | Extract `src/core/ledger/store-decision.ts` (~130) |
| New pure/support modules | — | E2a/E3 | `src/domain/redact.ts` (~80), `src/host/support/read-bounded.ts` (~120), `src/domain/decision.ts` (~110), `src/kernel/decision.ts` (~90), `src/kernel/resume-capsule.ts` (~200), `src/core/format/resume-capsule-format.ts` (~150), `src/core/services/decision-service.ts` (~160) |

### 4.2 Downstream `euanguo-plugins/plugins/belay/` Hotspots (Split in Wave E0!)
| Existing File | Current Lines | Wave | Split Strategy |
| --- | ---: | --- | --- |
| `server/runtime.ts` | 483 | **E0** | Extract `server/runtime-review.ts` & `server/runtime-breaker.ts` (each `< 320`) |
| `server/action-handlers-high.ts` | 482 | **E0** | Extract `server/action-handlers-accept.ts` & `server/action-handlers-review.ts` (each `< 300`) |
| `server/agent-tools.ts` | 470 | **E0** | Extract `server/agent-tool-session.ts` (each `< 340`) |
| `server/action-router.ts` | 455 | **E0/E3** | Extract `server/action-serializers.ts` (E0) & `server/action-handlers-decision.ts` (E3) |
| `server/bb-sqlite-adapter.ts` | ~300 | **E1b** | Extract frozen v1 + append-only v2–v4 DDL into `server/bb-sqlite-migrations.ts` |
| `components/workbench/SessionCockpitView.tsx` | 414 | **E3** | Extract `components/cockpit/ResumeAndDecisions.tsx` (~150) |
| `server/policy-guards.ts` | 182 | **E1b** | Extract `server/review-seat-policy.ts` (~130) |

---

## 5. Mandatory Verification & Adversarial Test Matrix

### 5.1 Automated Test Additions (65+ Targeted + Property Tests)
1. **Wave E0 (Regression)**: Full upstream + downstream test suites pass with zero behavior diff; `check-structure` max file `< 440` lines; new BB `belay-core/kernel` boundary check rejects synthetic `kernel -> core` import.
2. **Wave E1a (14+ tests)**: `CanonicalTreeContentAnchor` ignores `branch`/`localConfig`/`ignoredDigest`; Loop Mode B slice worktree accept → merge → `finish(completed)` succeeds without false `STALE_SCENARIO_RECEIPT`; ignored gate artifact does not false-trigger `stale_gate`; `finish(completed)` catches live tree mutation internally (no TOCTOU / fail-open); `protected_violation` event persisted by `pre-edit`/`pre-commit`/`commit`/`audit` and cleared only after clean `audit` on updated tree; `stale_head_closure` blocks BOTH dirty-tree-same-HEAD AND empty-commit-same-tree on BOTH P0 and P1; `minBlockingSeverity="P2"` blocks across `commit-guard`, `session-service`, `review-settle-service`, `loop`, `debt`, and disputed P2; old v1 local `belay.db` fails closed with `BELAY_DB_SCHEMA_OUTDATED`; `belay hook stop` returns `allow|deny` covering all active sessions, 0 scenarios, open debts, running rounds/gates, stale scenarios, `protected_violation`, and corrupted DB fail-closed.
3. **Wave E1b (12+ tests)**: BB migration 3-way matrix (legacy v1 upgrade + fresh install + repeated restart / `options.db` reuse); `session-detail` revokes waivers before `inspectLiveStatus` and never clobbers `protected_violation`; `TRIPPED` breaker blocks direct `workspace.commit`/`worktree_merge`/`worktree_create`/`submitSeatFromTool` and fires on async `jobProgress` terminal failure; `policy.producers` RPC passes zero-intrusion accept on remote Host; `profile.upsert` rejects non-UI callers; `seats[]` & `profileIds[]` both enforce `minSeatCount=1` + `reasoningLevel` backfill + unknown-level rejection; fake-clock timeout watchdog clears timers, revokes `spawnNonces`, and ignores seat threads on `thread.idle`.
4. **Wave E2a (14+ tests)**: `readBoundedTextFile` blocks `../`, `\`, NUL, drive letters, case-insensitive `.env`/`.npmrc`/`.aws`/`.git`, non-allowlist extensions, symlinks (`O_NOFOLLOW`), FIFOs, and truncates UTF-8 safely within 16 KB from snapshot; `guidanceTrust: "untrusted_agent"` strips P0/P1 closure authority while preserving findings; MCP `belay_review(start)` runs via multi-template `SubprocessVerifier` with server-resolved `vendorFamily`; `corroboratedCount` deduplicates by independent `vendorFamily` (not raw `seatKey`); Rule ③ allows same-lens P2/P3 closure and **rejects** single-seat same-lens P1 closure; >16 KB diff spills full patch; XML escape & redaction neutralizes `</seat_guidance>` injection.
5. **Wave E2b (16+ adversarial tests + `fast-check`)**: `mode="disprove"` rejects any free `instructions`/`instructionsFile`/`skillNames` (`DISPROVE_FREE_GUIDANCE_FORBIDDEN`); concurrent disprove starts hit atomic `disprove_attempts` cap (`DISPROVE_LIMIT_REACHED`); pre-`submitSeat` live tree mutation hits `DISPROVE_HEAD_DRIFT`; forged `disproofEvidence.quote` or missing snapshot file hits `DISPROVE_UNVERIFIED_QUOTE`; P0 unanimous 2x hetero disproof lands `disproved_candidate` (still blocks commit/finish/hook-stop); P1 default `allowAutoCloseDisprovedP1=false` stays blocking; same-round `confirmed` veto; `closures[]` smuggling rejected; BB `disproofs[]` E2E submit + `handleReviewWaive` sets `resolution_kind="ui_waiver"` + re-raise auto-revokes waiver on `disproved_candidate`.
6. **Wave E3 (18+ tests + `fast-check`)**: `UPDATE`/`DELETE` AND `INSERT OR REPLACE` (under `recursive_triggers=ON`) all blocked by triggers; `ON DELETE RESTRICT` blocks parent session delete when decisions exist; Agent cannot supersede `system`/`ui_human`/`reviewer`/`reverted`/`blocked`/`one_way` decisions; self/cross-session/forked supersede & `fast-check` DAG acyclicity; structured `evidenceRef` validation & `[UNANCHORED]` detection; `kind` restricted to `decision | experiment`; zero `belay_events` dual-write; `kernel/resume-capsule.ts` passes depcruise `kernel-domain-only`; UTF-8 byte budget provably `<= 1,500 B` under worst-case CJK + 20 findings without starving Dead-End Guard; `belay://resume` hidden from review seats; blind-review `<decision_audit_digest>` escapes `</` & strips `rationale`; `belay-loop` injects capsule & auto-records `reverted` iteration.
7. **Wave E4 (8+ tests)**: `seam`/`catches`/`misses`/`benchmarkRequirement` persisted in `store.ts` & locked by `SCENARIO_CONTRACT_LOCKED`; `reversibility` persisted in `belay_commits` & `BelaySignoffSchema`; `verifyTreeInvariant` rejects dirty working tree even when `HEAD^{tree}` matches; `AcceptReport.benchmark` rejects `inconclusive`/`slower`/under-sampled runs in both upstream & BB `accept-helpers.ts`; BB `requiredSkills` launch gate; malformed `sdlcStage` degrades cleanly in `SkillsAuditView`.

### 5.2 Gate Pipeline Required Per Wave

```sh
# 1. Upstream @euanguo/belay (run in repo root)
npm run check
# typecheck + biome + depcruise + knip + check-structure (<=500 lines) + build + node --test

# 2. Downstream BB Plugin (run in euanguo-plugins/plugins/belay)
npm run sync:core
npm run check
# check:core (0 drift) + typecheck + biome + check-boundaries (incl. kernel wall) + check-structure + test + build

# 3. Monorepo Governance (run in euanguo-plugins root)
npm run check
# check:sanitize + check:ui + check:repo + check:licenses
```
