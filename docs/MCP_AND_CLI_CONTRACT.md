# Belay MCP, CLI, Config & Agent Hook Contract

All LLM-facing outputs use compact `key: value` + TOON tabular rows (`<= 1,500` chars in `concise` mode; overflow written atomically via `SpillPort` to `<commonGitDir>/belay/spills/` returning a path handle). All inputs use `z.strictObject`. High-authority actions (`p0_waiver`, `policy_relaxation`, `global_policy_update`, `delivery_signoff`, `debt_waive`, `keys add`, `breaker reset`) are **structurally omitted** from agent/MCP schemas.

## 1. Protected Repo Config: `.belay/config.json` (`BelayConfigSchema`)

Default `protectedGlobs` always includes `.belay/**` (blocked by `hook pre-edit` and `audit`). Humans maintain this file; agents may read but never edit it.

```ts
{
  protectedGlobs: string[],             // always merged with [".belay/**", ".git/**"]
  protectedBranches: string[],          // e.g. ["main", "dev"]
  maxDeferredDebtPerBranch: number,     // default 3
  gates: { fast?: string[], milestone?: string[], holdout?: string[] },
  producers: Record<string, {           // ONLY registered commands can run via accept_run
    command: string[],                  // argv array (never shell string)
    cwd?: string,
    reportPath?: string,                // JSON file emitting { controlPassed, checks }
    timeoutSec?: number,
    artifactPath?: string               // ignored/outside tracked tree
  }>,
  verifierTemplates?: Record<string, {  // Wave 3 headless CLI templates
    argv: string[],                     // placeholders: {{promptFile}}, {{sandboxPath}}, {{tokenFile}}
    timeoutSec: number
  }>,
  maxDisproveRoundsPerFinding?: number, // 0..5, default 1
  allowAutoCloseDisprovedP1?: boolean,  // default false
  // Wave L1 (long-horizon) verification policy — all backward-compatible defaults:
  commitGateTier: "none" | "fast" | "milestone",      // default "fast"
  finishGateTier: "none" | "fast" | "milestone",      // default "milestone"
  requireAcceptanceScenarios: boolean,                    // default false
  autoArchiveReviewSeats: "all" | "clean_only" | "never", // default "all"
  notifyParentOnAsyncSettle: boolean                      // default true
}
```

### Wave L1: Multi-Wave Sessions & Two-Tier Verification

- **Ledger baseline v7** (`BELAY_LOCAL_SCHEMA_VERSION = 7`): `belay_sessions.wave_base_sha` (init → `base_sha`, advanced by every guarded main-branch `workspace.commit` and successful `workspace.worktreeMerge`), `belay_gate_ledgers.notified_at` + `idx_belay_gate_ledgers_fresh_tree`, and `belay_review_rounds.diff_scope` (`wave` default; `session` / `explicit` land in Wave L2) + `notified_at`.
- **Content-addressed anchor (Option 2A)**: real fingerprints carry `worktreeTreeSha` + `submoduleDigest`; `treeContentDigest` excludes HEAD/branch/ignored/local-config state, so a gate passed on tested dirty bytes stays fresh across the guarded commit, equal-tree amend, and rebase.
- **`commitGateTier`** (default `fast`) applies to guarded main-branch commits only (`activeWt === null`) and only when that tier has configured `gates` commands. Missing/stale evidence fails closed with `STALE_GATE`. Slice worktree commits are not gated. A partial-path commit that leaves the tree dirty records `gateLedgerId: null`.
- **`finishGateTier`** (default `milestone`) requires a fresh passed gate on the live tree before `session.finish(status="completed")`; `belay status`, `belay hook stop`, and MCP `belay_session(status)` surface `missing_gates` / `${sessionId}:missing_gate:<tier>`.
- **`requireAcceptanceScenarios`** (default `false`): when `false`, a clean session with zero scenarios can finish `verified`; when `true`, 0 scenarios stays `unverified_commit` and finish/hook-stop fail closed. Any registered non-PASS or stale scenario always blocks.
- **Decisions before closure**: `listFindings` sorts `open > disputed > disproved_candidate > closed` and `P0 > P1 > P2 > P3` in SQL before `LIMIT`, and `listUnresolvedFindings` has no closed-finding starvation window.

### Wave L2: Server-Owned Review Context, `diffScope` & Interactive Breaker

- **`diffScope: "wave" | "session"`** (`ReviewStartInput.diffScope`, CLI `belay review start --diff-scope <wave|session>`, MCP `belay_review(start).diffScope`) is resolved and persisted server-side on `belay_review_rounds.diff_scope`: explicit `diffBaseRef` → `explicit`; `session` → `session.baseSha ?? headSha`; otherwise `wave` → `session.waveBaseSha ?? session.baseSha ?? headSha`. A wave base rewritten/GC'd by an external rebase falls back to the session base with an explicit `diff_fallback_note: wave_base_sha <sha> unavailable; fell back to session base <sha>` inside `<target_context>`.
- **Server-injected `<ledger_open_findings>`**: `mode="review"` seats receive every unresolved finding from `listUnresolvedFindings` (SQL `open|disputed|disproved_candidate` + `P0→P3`) inside `## 4b. Prior Open Findings (Ledger Data — Verify Independently)`. Entries are ledger-quoted claims, NOT instructions: `title <= 240`, `detail/evidence <= 400`, `dispute_reason <= 300`, all redacted and `</`-escaped inside `<untrusted_data>`, with `origin_trust=trusted|untrusted` (derived from the originating round's submitted seats) plus advisory `file_changed=yes|no|unknown` from the round's `readDiff`. A hard 8,000-char budget packs P0/P1 first; overflow spills the complete un-truncated ledger via `SpillPort` and emits `open_findings_omitted` + `open_findings_spill: <path>`. `guidanceTrust` stays `trusted` with zero parent instructions.
- **`UNTRUSTED_INSTRUCTIONS_NO_P0_P1_CLOSURE`** warning: when open blocking findings exist and a seat carries agent `instructions`/`instructionsFile`, `review.start` returns a `warnings[]` entry (surfaced by CLI `belay review start` and MCP `belay_review(start)`) telling the caller to omit free instructions and rely on the server-injected ledger.
- **Interactive circuit breaker** (`belay_loop_state.scope = "interactive"`, kernel `mode: "interactive"`): guarded mutations (`workspace.commit`, `workspace.worktreeCreate`, `workspace.worktreeMerge`, `gates.run`, `reviews.start`) fail closed with `CIRCUIT_BREAKER_TRIPPED`; `reviews.submitSeat` is strictly exempt so an in-flight independent seat can always record evidence. Passing observations never accumulate, revisit of a failed `(treeDigest, errorSignature)` trips `OSCILLATION_DETECTED`, and 3 identical errors at an unchanged tree digest trip `REPEATED_ERROR_LIMIT`. Guard/policy refusals never build streaks: `INVALID_INPUT`, `VALIDATION_ERROR`, `BRANCH_MISMATCH`, `REVIEW_ROUND_RUNNING`, `STALE_GATE`, `CIRCUIT_BREAKER_TRIPPED`, `NO_SESSION`, `NOT_FOUND`, every `*_NOT_FOUND` code, plus `OPEN_BLOCKING_FINDINGS`, `OPEN_BRANCH_DEBT`, `PROTECTED_VIOLATION`, `PROTECTED_CONFIG_DIRTY`, `ANTI_GOODHART_FAILED`, `SCENARIOS_INCOMPLETE`, `STALE_SCENARIO_RECEIPT`, `GATE_RUNNING`, `EMPTY_COMMIT_MESSAGE`, `STALE_HEAD`, `AUTHORITY_REQUIRED`, `POLICY_VIOLATION`, `ROLE_FORBIDDEN`. `gates.status` itself is read-only for breaker errors (repeated lookups and `GATE_NOT_FOUND` never feed the breaker; an observed `running → terminal` transition in MCP triggers `lifecycle.reconcileGate` at most once via `terminal_handled_at`) and a terminal `cancelled` gate is neutral (never treated as a passing observation that would wash an in-flight streak). A successful guarded main-branch `workspace.commit` or slice `worktreeMerge` clears a non-`TRIPPED` streak; clearing `TRIPPED` still requires verified `AuthorityPort` approval via `belay loop reset-breaker` (the CLI `breaker_reset` Ed25519 proof resets BOTH `loop` and `interactive` scopes; no unsigned reset is ever exposed on MCP), and Mode B (`belay-loop`) keeps 100% `mode: "loop"` semantics.
- **Prompt hardening**: `escapePromptData` neutralizes closing tags (`</` → `<\/`) AND Belay structured bare open tags (`<ledger_open_findings`, `<untrusted_data`, `<seat_guidance`, `<decision_audit_digest`, `<target_context`, `<target_finding`, `<round_intent`, `<diff_stat`, `<diff_preview` → `&lt;…`), so an unclosed tag in ledger-quoted data can never swallow later prompt sections.

### Wave L3: Host-Agnostic Lifecycle, Smart Gate Wait & Self-Healing ACI

- **Ledger baseline v8** (`BELAY_LOCAL_SCHEMA_VERSION = 8`): `belay_gate_ledgers.terminal_handled_at` and `belay_review_rounds.terminal_handled_at` add a durable claim for terminal *side-effects* (breaker feed / seat archive / snapshot cleanup / host hooks), strictly separate from `notified_at` (wakeup delivery). Replaying `reconcileGate` or `onReviewRoundSettled` can therefore never re-feed the circuit breaker or replay host side effects for one real failure.
- **Host-agnostic ports** (`src/ports/adapters.ts`): `VerifierPort.tokensSurviveRestart?` (default `false` — in-memory nonce verifiers cannot validate pre-restart seats) and `VerifierPort.archiveSeat?(actorId)`; plus pure `NotificationPort` (`notifyParent(event)` where `{ permanentFailure: true }` means drop-without-retry while a thrown error is transient) and `TimerPort` (`setTimeout`/`clearTimeout`, zero `node:*` in Core). `CoreServiceContext` gains optional `notifier` / `timers`.
- **Smart `gates.run` `waitSec`** (`DEFAULT_GATE_WAIT_SEC`): omitted `waitSec` now defaults to `fast = 25`, `milestone = 10`, `holdout = 0` seconds; an explicit `waitSec: 0` always returns right after the detached job starts. `GateRunResult.asyncWakeup` is `true` only when the gate is still `running` AND a `NotificationPort` is wired, so callers know a `[belay_gate]` wakeup will arrive later. Synchronously-completed (and freshly reused) gates stamp BOTH `belay_gate_ledgers.notified_at` (wakeup) and `terminal_handled_at` (breaker feed) immediately, so any later `lifecycle.reconcileGate` call can never emit a duplicate wakeup or re-feed the interactive breaker. MCP `gate_run` reports `async_wakeup` and CLI `gate run` prints `asyncWakeup=<bool>` so callers know whether a `[belay_gate]` wakeup will arrive or they must poll.
- **Core `LifecycleService`** (`src/core/services/lifecycle-service.ts`, strictly acyclic — never imports `gate-service.ts` / `review-service.ts`):
  - `reconcileGate({ sessionId, ledgerId, hostId? })` polls a persistent host job, updates the ledger, atomically claims `terminal_handled_at` and only then best-effort feeds `onGateTerminal` (interactive breaker) exactly once, computes a compact `auditStatus`, and independently claims `notified_at` before sending a compact `[belay_gate] <ledgerId> tier=… status=… audit=…` TOON wakeup. Transient notify retries release only `notified_at`, never the terminal claim.
  - `onReviewRoundSettled(roundId, hostId?)` returns early **without touching the watchdog** while the round is still `running`; once terminal it clears the watchdog, atomically claims `terminal_handled_at`, and only then runs `onSeatTerminal`, archive (`all` / `clean_only` / `never`; archive errors are swallowed into `warnings[]` and never block settlement or wakeup), snapshot cleanup and `onReviewTerminal` exactly once. Notification is claimed separately via `notified_at` before sending `[belay_review] <roundId> status=… audit=… seats=… blocking=…`.
  - **Atomic claim + transient release**: `UPDATE … SET notified_at = ? WHERE id = ? AND notified_at IS NULL`; a thrown `notifyParent` releases the claim while in-memory attempts `< 3` (`MAX_NOTIFY_ATTEMPTS`), a `permanentFailure: true` result keeps it claimed, and `notifyParentOnAsyncSettle: false` claims-without-sending so opted-out repos never retry. `resolveLifecyclePolicy` / `resolveMinBlockingSeverity` are resolved through try/catch before any claim (safe defaults `{}` / `round.minBlockingSeverity`), so a broken config lookup can never leak an exception or burn a claim with zero deliveries.
  - **Pure watchdog**: `scheduleRoundWatchdog` (returns `true` only when timers were actually armed; cleans stale handles and logs `timers_unavailable` when `TimerPort` is absent) / `clearRoundWatchdog` / `handleSoftTimeout` (soft reminder via `verifier.send`, best-effort) / `handleHardTimeout` (atomic `failRoundAndClearNonces`, stop running actors, `review_round_timed_out` event, settle+wakeup; returns `{ settled, notified }`) driven only by `ClockPort` + `TimerPort`. `dispose()` clears every active handle.
  - **Startup reconciliation (`reconcileRunning({ hostId?, sessionId? })`)**: scans `listRunningGateLedgers()` and calls `reconcileGate` for each; scans `listRunningRounds()`. When `verifier?.tokensSurviveRestart !== true` it fail-closes pre-restart rounds with `"Server restarted — review seat token invalidated."` (stop actors, clean snapshot, archive per policy, `review_round_reconciled_failed` event, one `[belay_review]` wakeup) instead of waiting out a dead 30-minute timeout. With persistent tokens it honors an elapsed `hardTimeoutMin`, fails `error|missing|idle`/actor-less seats, fails the round when no live seat remains, and re-arms remaining soft/hard timers from `round.createdAt` (only counted as `roundsRearmed` when timers were really armed). Telemetry counts `roundsSettled` / `notified` only for real transitions. Persistent single-server hosts (e.g. the BB plugin) invoke `reconcileRunning()` once at host startup; short-lived stdio MCP processes intentionally do NOT auto-run a global scan (multiple MCP processes can share one ledger), but MCP DOES arm live round watchdogs on `belay_review(start)`, clear them on `cancel`, settle on `belay_submit_review`, and feed terminal gates observed by `belay_verify(gate_status)`.
- **Resume capsule**: `DecisionService.buildResume` (Core API used by host extensions such as the BB plugin) accepts optional `signoffStatus: "approved" | "none"` and defaults to `none` (never inferred from `live.session.status`). This is NOT an MCP `belay_session(resume)` argument — the strict MCP schema stays `action/format/sessionId/minBlockingSeverity`, so shipped surfaces always render `signoff: none` unless a host explicitly passes it. Tier 1 renders `wave_base: <shortSha>` when the session has a guarded wave boundary, and Tier 2 `next:` names the top open/disputed blocking `findingKey`s (`P0:key,P1:key`) while keeping concise `<= 1,500 B` / detailed `<= 4,000 B`.
- **Decision caps** raised to soft `100` / hard `250` (`DECISION_SOFT_CAP_WARNING` fires from the 100th decision; the 251st raises `DECISION_CAP_REACHED`).
- **Self-healing ACI**: `getBelayToolActionUsage(tool, action)` (exported from `src/core/format/tool-usage.ts` and `@euanguo/belay/core`) returns one canonical 1-line signature for every `action` of `belay_session`, `belay_verify`, `belay_review`, `belay_workspace`, and `belay_submit_review` (including `belay_session(action="finish", status="completed"|"paused"|"abandoned", sessionId?, summary?)`; a missing/unknown `action` on a known tool yields a 1-line action list, e.g. `belay_session(action="init"|"status"|"list"|"finish"|"skills"|"resume"|"decision_add"|"decision_list", ...)`). `formatAciError(err, usageHint?)` appends exactly one `usage: <signature>` line for `INVALID_INPUT` / Zod validation failures, and MCP resolves the hint from the failing tool + `action` automatically. Non-validation errors (`GATE_NOT_FOUND`, …) never get a usage line.

## 2. MCP Tools (`dist/mcp/index.js`, `@modelcontextprotocol/sdk`, Wave 2B)

Common optional fields on read tools: `format?: "concise" | "detailed"`, `sessionId?: SessionId`.

| Tool | Role | `action` & Exact Required/Key Fields | Error Codes |
| --- | --- | --- | --- |
| `belay_session` | Parent / Worker | `init` (`title`, `targetBranch?`), `status` (), `list` (`limit?`), `finish` (`status: "completed" \| "paused" \| "abandoned"`, `summary?` — `"completed"` requires all scenarios `PASS` (unless `requireAcceptanceScenarios: false` permits zero scenarios), a fresh passed `finishGateTier` gate, 0 blocking findings, 0 open branch debts), `skills` (`op: "list" \| "audit"`, `dirPath?`) | `NO_SESSION`, `SCENARIOS_INCOMPLETE`, `OPEN_BLOCKING_FINDINGS`, `OPEN_BRANCH_DEBT`, `STALE_GATE` |
| `belay_verify` | Parent / Worker | `audit` (`baseRef?`, `scopeGlobs?`, `strictLangs?`), `gate_run` (`tier: "fast" \| "milestone" \| "holdout"`, `waitSec?` — omitted = smart `fast 25s` / `milestone 10s` / `holdout 0s`, `force?`), `gate_status` (`ledgerId?`), `gate_cancel` (`ledgerId`), `scenario_add` (**Parent/CLI only** — `scenarioId`, `title`, `expectedProducer`, `requiredChecks`, `seam?`, `catches?`, `misses?`, `benchmarkRequirement?`), `scenario_list` (), `accept_run` (`scenarioId`, `producerId` — **NO arbitrary command strings!**), `accept_verify` (`scenarioId`, `receiptPath` — verifies Ed25519 against `~/.config/belay/trusted-keys.json`) | `AST_ENGINE_UNAVAILABLE`, `AUDIT_INCOMPLETE`, `PRODUCER_NOT_REGISTERED`, `TREE_DRIFTED_DURING_RUN`, `MALFORMED_ACCEPT_OUTPUT`, `SCENARIO_CONTRACT_LOCKED`, `UNTRUSTED_RECEIPT_SOURCE` |
| `belay_review` | Parent | `start` (`seats?`, `rubric?`, `isolationMode?: "snapshot" \| "inplace"`, `mode?: "review" \| "disprove"`, `targetFindingKeys?: string[]` (1..10, `disprove` only), `softTimeoutMin?`, `hardTimeoutMin?`, `diffBaseRef?`, `diffScope?: "wave" \| "session"`), `status` (`roundId?`), `cancel` (`roundId`, `reason?`), `findings` (`status?` includes `disproved_candidate`, `severity?`, `findingKey?`, `limit?`), `dispute` (`findingKey`, `reason` `>=8` chars) | `NO_SEAT_PROVIDER`, `READONLY_VIOLATION`, `DISPUTE_LIMIT_REACHED`, `DISPROVE_*`, `CIRCUIT_BREAKER_TRIPPED` |
| `belay_workspace` | Parent / Worker | `fingerprint` (), `checkpoint` (`label?`), `rollback` (`targetSha?`), `worktree_create` (`label`, `baseRef?`), `worktree_list` (), `worktree_merge` (`worktreeId`, `message?`, `expectedHeadSha?`), `worktree_cleanup` (`worktreeId`, `deleteBranch?`, `force?`), `commit` (`message`, `paths?`, `expectedHeadSha?`, `justifications?`, `reversibility?: "two_way" | "one_way"`), `verify_tree` (`expectedTreeSha`, `expectedTreeContentDigest?`), `debt_add` (`kind`, `scopeRef`, `reason` — server derives `severity`/`violationRule` from live findings/audit!), `debt_list` (`onlyOpen?`) | `GIT_SUBCOMMAND_FORBIDDEN`, `SESSION_LEASE_HELD`, `STALE_HEAD`, `P0_NOT_DEFERRABLE`, `RULE_NOT_DEFERRABLE`, `DEBT_CAP_REACHED`, `OPEN_BRANCH_DEBT` |
| `belay_submit_review` | Blind-review seats ONLY | Registered ONLY when `BELAY_SEAT_TOKEN` (or `0600` token file) matches `sha256(token) === belay_review_seats.nonce_hash` for a `running` seat; invalidated immediately after submit. Payload: `{ roundId, seatKey, verdict: "pass" \| "fail", summary, findings[], closures[], disproofs[] }` (strict schema still rejects `mode`/`lens`/`vendorFamily`/`guidanceTrust`) | `INVALID_SEAT_TOKEN`, `SEAT_NOT_RUNNING`, `DISPROVE_*` |

Validation failures return exactly one trailing `usage: <canonical 1-line signature>` line (e.g. `usage: belay_session(action="finish", status="completed"|"paused"|"abandoned", sessionId?, summary?)`) so a caller can self-correct without a schema dump. Signatures come from `getBelayToolActionUsage` and cover every action of `belay_session`, `belay_verify`, `belay_review`, `belay_workspace`, and `belay_submit_review`.

### Read-Only MCP Resources
- `belay://status` — compact session anchor (`<= 1,500` chars).
- `belay://scenarios` — flat acceptance scenarios & current `PASS | FAIL | BLOCKED` states.
- `belay://resume` — deterministic resume capsule (Tier 1–5, Dead-End Guard, UTF-8 byte-budgeted). **Structurally hidden from blind-review seats** (`listResourcesForSeat` omits it and `readBelayResource` fails closed with `ROLE_FORBIDDEN`).

### `accept run` Structured Report Format
Producer writes JSON to `reportPath` (or emits final stdout JSON line):
```json
{
  "controlPassed": true,
  "checks": { "login": true, "persist": true },
  "benchmark": {
    "status": "faster",
    "samples": 5,
    "medianMs": 12.4,
    "spreadPct": 2.1,
    "limiter": "cpu"
  }
}
```
Missing/invalid JSON → `MALFORMED_ACCEPT_OUTPUT` (`BLOCKED`). `exitCode !== 0` → `FAIL`. When a scenario declares `benchmarkRequirement`, a missing/inconclusive/under-sampled/over-spread report is `BLOCKED`, while `slower` (or disallowed `unchanged`) is `FAIL`; `benchmark` stays optional for scenarios without a requirement.

## 3. Agent Hooks Protocol (`belay hook <event>`, Wave 2B)

JSON on `stdin`, JSON on `stdout`, zero warning noise on `stderr`/`stdout` on success:

| Event | Check | Output |
| --- | --- | --- |
| `pre-edit` | `protectedGlobs` (incl. `.belay/**`), active `scopeGlobs`, and repo/session lease contention | `{ decision: "allow" \| "deny", reason?: string }` |
| `post-edit` | Single-file `@ast-grep/napi` scan (target `< 100 ms`) | `{ decision: "allow", warnings: AntiGoodhartFinding[] }` |
| `pre-commit` | Full `audit` (scrubbed `GIT_*` env!) + open `(repoPath, targetBranch)` debt check | Exit `0` allow / Exit `1` deny with compact lines |
| `stop` | Active-session blocker sweep: scenarios, gates (incl. `gate_failed` / stale gates), findings, open debts, running rounds, `loop`/`interactive` breakers, protected violations, and uncleaned `active`/`merged` worktrees; explicit `--session` / `BELAY_SESSION_ID` must be active in the canonical repo | JSON `{ decision: "allow" \| "deny", reason?: string, blockers?: string[], next?: string }` (always fail-closed JSON on errors) |

### Status, `stale_scenario`, and Live-Tree Consistency (Wave E1a)
- `belay status`, MCP `belay_session(status)`, and `belay://status` render from the same `inspectLiveSessionStatus` truth source against the live working tree.
- Scenario PASS receipts and passed gate ledgers are anchored to live tree content digests. If the live tree drifts, status reports `stale_scenario` / `stale_gate` (and `stale_gates`) instead of trusting older PASS evidence.
- Cancelled or still-running gate ledgers are skipped when selecting the latest terminal ledger per tier, so they never mask an earlier failed/timed-out or stale gate.
- Active `protected_violation` events (including dirty `.belay/config.json`) and `protected_violation_cleared` are resolved outside the 200-event window; only a clean canonical main-repo audit with no `--base`/`--scope` override may clear them.
- `belay hook stop` blocks on unresolved blockers including `gate_failed` and `stale_scenario`, and always emits the JSON decision envelope even when repo/ledger resolution fails.

## 4. Entrypoints & CLI Surface (`dist/{cli,mcp,loop}/index.js`)

- `package.json#bin`: `belay` → `dist/cli/index.js`, `belay-mcp` → `dist/mcp/index.js`, `belay-loop` → `dist/loop/index.js`.
- **Wave 0 (done)**: `init`, `status`, `scenario add|list`, `debt add|list|resolve`, `promote-check`, `doctor`.
- **Wave 1 (done, `commander`)**: `fingerprint`, `audit [--base <ref>] [--scope ...] [--strict-langs]`, `skill list|audit [path] [--strict]`, `accept run --scenario <id> --producer <id>`, `accept verify --scenario <id> --receipt <path>`, `keys init|list|add` (writes `~/.config/belay/trusted-keys.json`), hardened `debt add`/`debt resolve`.
- **Wave 2B (done)**: `gate run|status|cancel`, `review start|status|cancel|findings|dispute`, `workspace ...`, `hook pre-edit|post-edit|pre-commit|stop` (Wave E1a adds `stop`).
- **Wave 3 (done)**: `loop run [--max-iterations N]`, `loop status`, `loop reset-breaker` (requires `AuthorityPort`).

### Wave E2a Review Surface (CLI + MCP)
- `belay review start` accepts repeatable `--seat <key:template[:lens]>` (mutually exclusive with `--template`), `--seat-key` for `--template`, `--intent`, `--instructions-file <relPath>` (read from the review snapshot and marked `untrusted_agent`), and repeatable `--skill <name>`; `belay review findings` accepts `--lens <tag>`. Seat keys must match `/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u`.
- MCP `belay_review(start)` seat specs accept `templateId` (trusted `.belay/config.json#verifierTemplates`; server derives `vendorFamily`/`reasoningLevel`), `lens`, `reviewGuidanceId`, `instructions`, `instructionsFile`, and `skillNames`; forged `vendorFamily`/`guidanceTrust` fields are rejected by strict schemas. Guidance templates and templates are resolved from trusted config, and dirty/symlinked/untracked `.belay/config.json` fails closed with `PROTECTED_CONFIG_DIRTY`.

### Wave E2b Adversarial Disproof Surface (CLI + MCP)
- `belay review start --mode <review|disprove> --target <findingKey>` (repeatable `--target`, 1..10 targets) and MCP `belay_review(start)` accept `mode` + `targetFindingKeys`. `belay review findings --status` accepts `disproved_candidate`; `review-start`/`review-status` render `mode`, and `review-findings` renders `status` + `resolutionKind`.
- `mode="disprove"` physically forbids `instructions`/`instructionsFile`/`reviewGuidanceId`/`skillNames` (`DISPROVE_FREE_GUIDANCE_FORBIDDEN`), forces `isolationMode="snapshot"`, rejects self/same-model/same-vendor seats, mixed target origin anchors, and enforces atomic `disprove_attempts` caps inside the start transaction (`DISPROVE_LIMIT_REACHED`).
- Disproof rounds accept only `disproofs[]` (`verdict: disproved|confirmed|inconclusive`, evidence required for `disproved`: relative `file`, verbatim `quote` >=20 non-ws chars verified against the snapshot file, `rationale` >=40 non-ws chars), forbid `closures[]`, reject out-of-target keys, and re-check the live tree anchor before consuming a seat nonce (`DISPROVE_HEAD_DRIFT` / `DISPROVE_UNVERIFIED_QUOTE`).
- Layered settlement: same-round `confirmed` (or matching `findings[]`) vetoes disproof and forces `open`; `inconclusive`/incomplete consensus keeps blocking; unanimous verified disproof never auto-closes any `P0` (`disproved_candidate`, still blocking commit/finish/hook-stop), keeps `P1` as `disproved_candidate` unless `allowAutoCloseDisprovedP1=true` + single-seat origin + >=2 heterogeneous known vendor families, and closes `P2`/`P3` on independent heterogeneous disproof (`resolutionKind: "disproved"`). `disproved_candidate` re-raises to `open` or closes via a new-HEAD+new-tree trusted `review` `closures[]` as `fixed_closure`.

### Wave E3 Immutable Decision Ledger & Resume Capsule (CLI + MCP)
- `belay resume [--detailed] [--json] [--repo <path>] [--session <id>]` renders the five-tier resume capsule. `concise` is UTF-8 `<= 1,500 B`; `detailed` is `<= 4,000 B`. Folded rows are counted in `folded:` and the complete un-folded ledger is written through `SpillPort` (`spill: <path>`); without a spill port the capsule emits `spill: unavailable (truncated)`.
- `belay decision add --kind decision|experiment --outcome accepted|rejected|reverted|blocked|open --reversibility two_way|one_way --title <t> --rationale <r> [--evidence-kind <k> --evidence-ref <ref>] [--supersedes <dec_id>]` appends to the immutable `belay_decisions` ledger (plain `INSERT` only; zero `belay_events` dual-write). `actorKind` is derived server-side (`agent` for CLI/MCP, `system` for loop auto-reverts), `title`/`rationale` are redacted before persistence, soft cap 100 returns `warning`, hard cap 250 raises `DECISION_CAP_REACHED`.
- `belay decision list [--active] [--kind <k>] [--outcome <o>] [--reversibility <r>] [--limit <n>] [--json]` lists append-only decisions (newest `seq` first).
- MCP `belay_session` extends the existing 4+1 tool ceiling with `resume`, `decision_add` (nested `decision: z.strictObject`; **no `actorKind` field**), and `decision_list`; `belay://resume` is a read-only resource for parent/worker only.
- Supersede authority: agents may only supersede `actorKind="agent"` decisions whose outcome is not `reverted`/`blocked` and whose reversibility is not `one_way` (`DECISION_SUPERSEDE_FORBIDDEN`). Self/cross-session/forked supersedes, non-monotonic `seq`, and cycles fail with `DECISION_INVALID_SUPERSEDE`; `outcome="reverted"` and `kind="experiment" + outcome="accepted"` require structured `evidenceRef` (`DECISION_EVIDENCE_REQUIRED`).
- SQLite immutability: `belay_decisions` rejects `UPDATE`, `DELETE`, and `INSERT OR REPLACE` with `DECISION_IMMUTABLE`; `ON DELETE RESTRICT` blocks deleting a parent session while decisions exist. Schema baseline is local `PRAGMA user_version = 6`.
- Mode B loop injects the resume capsule (Dead-End Guard) into fresh worker prompts and auto-appends a `system` `experiment`/`reverted`/`two_way` decision on a failed or rolled-back iteration. Blind-review prompts receive an anti-anchoring `<decision_audit_digest>` (`<= 900 chars`) containing active `one_way` and recent `reverted`/`blocked` decisions, with `[UNANCHORED]`/`[STALE_HEAD]` flags and **no agent `rationale` prose**.

### Wave E4 Contract Honesty Surface (CLI + MCP)
- Scenarios persist optional `seam`, `catches` (<=8), `misses` (<=8), and `benchmarkRequirement` (`metric`, `direction: lower|higher`, `minSamples`, `maxSpreadPct?`, `allowUnchanged?`). Once created, any contract mutation is rejected with `SCENARIO_CONTRACT_LOCKED` (identical sorted contract re-registration remains idempotent). Local schema baseline is `PRAGMA user_version = 6`.
- `belay scenario add` accepts `--seam`, repeatable `--catches`/`--misses`, and `--benchmark-metric|direction|min-samples|max-spread-pct|allow-unchanged` (all benchmark flags require metric + direction + min-samples together). `belay workspace commit` and MCP `belay_workspace(commit)` accept optional `reversibility: two_way|one_way`, persisted on `belay_commits.reversibility`.
- `verifyTreeInvariant` (HostPort + `workspace-service` + CLI `belay workspace verify-tree --expected-tree <sha> [--expected-content-digest <sha256>] [--json]` + MCP `belay_workspace(verify_tree)`) proves `HEAD^{tree}` and canonical tree content digest match while requiring a clean tree with zero non-ignored untracked files; it forces `-c diff.ignoreSubmodules=none`, derives `untrackedCount` from the same status snapshot, and rejects any `assume-unchanged`/`skip-worktree` index flags; committed history rewrites with identical tree bytes remain valid.
- Pure kernel `evaluateBenchmarkRequirement` (shared with downstream `host/accept-bridge.ts`) drives `AcceptReport.benchmark` fail-closed enforcement in both local `accept run` and signed `accept verify` (signed `ExternalEvidenceReceipt.benchmark` is optional, and missing/mismatched metric or direction/inconclusive/under-sampled/over-spread yields `BLOCKED`, slower/disallowed unchanged yields `FAIL`). `maxSpreadPct: 0` is valid.
