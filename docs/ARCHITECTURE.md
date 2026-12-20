# Belay Architecture

Belay starts greenfield around **5 minimal physical primitives** that remain necessary even as models improve:

1. **Acceptance Contract** — flat, denominator-locked scenarios (`PASS | FAIL | BLOCKED`, zero silent `SKIP`, zero static DAG `dependsOn`), requiring positive controls (`controlPassed === true`) and exact artifact bindings.
2. **Durable Ledger** — pure `SqlDatabaseLike` SQLite schema (`sessions`, `acceptance_scenarios`, `evidence_receipts`, `debt_ledger`, `events`). Zero `better-sqlite3` or `node:sqlite` imports inside `src/core/`.
3. **Isolation** — isolated worktrees, read-only review snapshots, or host-native sandboxes via `HostRouter` / `NativeEnvPort`.
4. **Independent Evidence** — deterministic sensors, language-aware Anti-Goodhart checks, verified external receipts, and cross-vendor blind review using a built-in 5-class defect rubric.
5. **Authority & Debt** — high-authority actions structurally omitted from agent/MCP tool schemas; temporary deferrals become `DebtRecord` entries indexed by `(repoPath, targetBranch)` to block cross-session merge/finish wash-laundering.

## Dependency Wall (`scripts/check-boundaries.mjs`)

```text
src/domain/    pure types, Zod schemas, branding SSOT (zero node:*, zero SQLite drivers)
src/kernel/    pure deterministic guards (domain only)
src/ports/     HostRouter + optional Adapter Ports + SqlDatabaseLike (domain only)
src/core/      SQLite ledger + services (domain + kernel + ports; zero host/, zero node:*)
src/host/      machine physics (domain + node:*; zero core/, zero kernel/, zero adapters/)
src/adapters/  host bindings (local node:sqlite lives ONLY in src/adapters/local/)
src/cli/       compiled dist/cli/index.js CLI entrypoint (Node >= 22.16)
```

`src/core/` never imports `src/host/` or reads the target repo disk directly, preserving full multi-host Server↔Host RPC separation when embedded inside remote orchestrators.

## Selective Hard-Physics Roadmap (Next Waves)

Only proven, zero-host-SDK physical modules should be ported on demand (with their test suites and rebranded via `BELAY_BRANDING`):

1. Dual-stream multi-language code lexer (`code-lexer`)
2. Hunk-aware Anti-Goodhart diff scanner (`anti-goodhart`)
3. Detached gate worker with PID-identity verification, `.cancel` sentinel, and `O_EXCL` `.done.json` (`detached-*`)
4. Hardened Git helpers (physical `git push` block, tree fingerprint, checkpoint/rollback, `readTreeDiff`, symbol anchor)
5. Symlink-safe read-only review snapshot & finding reducer (`review-snapshot`, `finding-reducer`)

Wave 1 adds `src/host/` (powered by `execa`, `picomatch`, `parse-diff`, `yaml`, and locked **`@ast-grep/napi`** in `optionalDependencies`) + `agentskills.io` L1–L3 scanner (`SKILL.md` + `references/`/`scripts/`/`assets/` listing, heuristic `warn` vs known-orchestrator/supply-chain `error`, full tree SHA-256) + `commander` CLI upgrade. See [docs/WAVE1_PLAN.md](WAVE1_PLAN.md).
Wave 2 adds the MCP stdio server and hooks (`pre-edit` / `post-edit` / `pre-commit`).
Wave 3 optionally adds a minimal stateless fresh-context loop runner with normalized `CircuitBreaker` and session write lease.
