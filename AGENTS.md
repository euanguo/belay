# AGENTS.md — Belay Engineering Rules

Belay is a minimal, host-agnostic deterministic verification & anti-drift harness for long-running AI coding agents.

## Core Invariants (Non-Negotiable)

1. **Five minimal primitives only**: Acceptance Contract (flat, zero DAG `dependsOn`), Durable Ledger (`SqlDatabaseLike`, zero driver imports), Isolation (sandbox/snapshot), Independent Evidence (deterministic sensors + verified external receipts + blind review rubric), and Authority & Debt (`deferred_debt` vs verified authority). Before adding any concept to `src/core/` or `src/domain/`, ask: *"Would this constraint still be needed if models were 10x smarter?"*
2. **One-way boundary wall** (enforced by `.dependency-cruiser.cjs` + `knip.json`):
   - `src/domain/`, `src/kernel/`, `src/ports/`, `src/core/` MUST stay pure: zero `node:*`, zero `better-sqlite3` / `node:sqlite`, zero host SDKs.
   - `src/core/` MUST NOT import `src/host/` directly (preserves remote multi-host Server↔Host separation).
   - `node:sqlite` (`DatabaseSync`) lives exclusively inside `src/adapters/local/`.
   - Strict Biome rules (`noNonNullAssertion`, `noExplicitAny`, `noEmptyBlockStatements`, `noNestedTernary`) stay `error` from line 1.
   - `knip` stays `error` from line 1 (zero dead files, dead exports, or phantom dependencies).
3. **Soft file-size guideline**: `scripts/check-structure.mjs` applies a non-blocking **soft** guideline (default `1000` lines; dynamically adjustable via `--soft-limit`, `BELAY_SOFT_FILE_LINES`, or `.belay/structure.json` `softLimit` / `overrides`). Split modules by genuine cohesion and responsibility — never split artificially just to satisfy an arbitrary line cap.
4. **Anti-forgery defaults**:
   - External evidence receipts require explicit `(scenarioId, candidateSha, treeFingerprintDigest, artifactDigest)` matching, `controlPassed === true`, and a trusted producer or verified signature.
   - `P0`, `protected_path`, `test_skipped`, `test_only`, and `frozen_sibling_*` can NEVER be deferred as `deferred_debt`.
   - Debt is indexed by `(repoPath, targetBranch)` (never session-only) to prevent cross-session wash-laundering.
   - High-authority actions are structurally omitted from agent/MCP tool schemas (never trust `isatty(0)` or unsigned proofs).
5. **Pre-release clean-break**: While unpublished with zero external users, keep a single clean baseline DDL and delete dead code immediately. Do NOT accumulate compatibility shims.
6. **Public-repo hygiene**: Never commit private paths, credentials, internal repo names, or live machine IDs.

## Checks

```sh
npm run check   # typecheck + biome lint + boundary/structure gates + build + node --test
```
