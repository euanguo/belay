# Belay Architecture

Belay starts greenfield around **5 minimal physical primitives** that remain necessary even as models improve:

1. **Acceptance Contract** — flat, denominator-locked scenarios (`PASS | FAIL | BLOCKED`, zero silent `SKIP`, zero static DAG `dependsOn`), composite PK **`(session_id, scenario_id)`** so new sessions cannot overwrite older contracts, requiring positive controls (`controlPassed === true`) and exact artifact bindings (incl. `ignoredDigest` + `canonicalJson`).
2. **Durable Ledger** — pure `SqlDatabaseLike` SQLite schema (`belay_sessions` with `base_sha`/`checkpoint_sha`, `belay_acceptance_scenarios`, `belay_evidence_receipts` with `session_id`, `belay_debt_ledger`, `belay_events`). Zero `better-sqlite3` or `node:sqlite` imports inside `src/core/`. Local SQLite sets `PRAGMA busy_timeout = 5000;` and moves in Wave 1 to `<commonGitDir>/belay/belay.db` via `resolveMainRepositoryRoot` so Git worktrees share one ledger without dirtying `git status`.
3. **Isolation** — isolated worktrees, symlink-safe read-only review snapshots, or host-native sandboxes via `HostRouter` / `NativeEnvPort`.
4. **Independent Evidence** — deterministic sensors, `@ast-grep/napi` + `parseDiffNormalized` Anti-Goodhart checks, out-of-repo Ed25519 receipt verification (`~/.config/belay/trusted-keys.json`, registered `.belay/config.json#producers` only), and cross-vendor blind review (`nonce_hash`-gated `belay_submit_review`) using a built-in 5-class defect rubric.
5. **Authority & Debt** — high-authority actions structurally omitted from agent/MCP tool schemas; temporary deferrals become `DebtRecord` entries indexed by `(repoPath, targetBranch)` to block cross-session merge/finish wash-laundering.

## Dependency Wall (`.dependency-cruiser.cjs` + `knip.json` + `scripts/check-structure.mjs`)

```text
src/domain/    pure types, Zod schemas, branding SSOT (zero node:*, zero SQLite drivers)
src/kernel/    pure deterministic guards + canonicalJson (domain only)
src/ports/     HostRouter + optional Adapter Ports + SqlDatabaseLike (domain only)
src/core/      SQLite ledger + services (domain + kernel + ports; zero host/, zero node:*)
src/host/      machine physics (domain + node:*; zero core/, zero kernel/, zero adapters/)
               @ast-grep/napi lives strictly inside src/host/ast/ (optionalDependencies)
src/adapters/  host bindings (local node:sqlite lives ONLY in src/adapters/local/)
src/cli/       compiled dist/cli/index.js CLI entrypoint (Node >= 22.16)
src/mcp/       compiled dist/mcp/index.js MCP stdio server (Wave 2B)
src/loop/      compiled dist/loop/index.js minimal Mode B loop runner (Wave 3)
```

`src/core/` never imports `src/host/` or reads the target repo disk directly, preserving full multi-host Server↔Host RPC separation when embedded inside remote orchestrators. `scripts/check-structure.mjs` tracks production file size with a non-blocking soft guideline (default `1000` lines, dynamically configurable via CLI, env, or `.belay/structure.json`).

## Execution Roadmap (0→1)

The complete spec, exact Wave 1–4 file lists, security invariants, and mandatory test matrix live in [docs/PLAN_0_TO_1.md](PLAN_0_TO_1.md). Wire schemas, `BelayConfigSchema`, MCP tools, CLI commands, and Agent Hook protocols live in [docs/MCP_AND_CLI_CONTRACT.md](MCP_AND_CLI_CONTRACT.md). Dependency choices live in [docs/BUILD_VS_BUY.md](BUILD_VS_BUY.md).

- **Wave 0 (Done)** — Greenfield scaffold, Day 1 chassis, composite PK `(session_id, scenario_id)`, `ignoredDigest`, `baseSha`/`checkpointSha`, `PRAGMA busy_timeout = 5000;`, `canonicalJson`, strict static gates (Biome, `dependency-cruiser`, `knip`, TS strict, `fast-check`).
- **Wave 1 (Done)** — Shared `src/host/` foundations (`fs-safe`, `hash`, `scope`), `BelayConfigSchema`, scrubbed `run-git.ts` + `resolveMainRepositoryRoot` (`<commonGitDir>/belay/belay.db`), `@ast-grep/napi` AST scanner (`0→1` line span overlap, single `registerDynamicLanguage`), `parseDiffNormalized` Anti-Goodhart, `agentskills.io` L1–L3 scanner, Ed25519 receipt signing (`~/.config/belay/trusted-keys.json`), and modular `commander` CLI with lazy `node:sqlite` import and verified `debt resolve`.
- **Wave 2A (Done)** — `SpillPort`, expanded `HostPort`, cherry-picked physical modules (`detached-*`, `review-snapshot`, `commit-checkpoint`, `read-diff`, `finding-reducer`, `commit-guard`), split ledger (`belay_review_seats` storing `nonce_hash` only), and `gate`/`review`/`workspace` services. Legacy `code-lexer.ts`, `scope-glob.ts`, `anti-goodhart-diff.ts`, `symbol-anchor.ts`, `server/*`, `migrations.ts`, `hooks/`, and `components/` are permanently banned.
- **Wave 2B (Done)** — `@modelcontextprotocol/sdk` stdio MCP server (`dist/mcp/index.js`, `0600`/stdin seat token), Agent Hooks (`pre-edit` / `post-edit` / `pre-commit`), local `AuthorityPort`, and `gate`/`review`/`workspace` CLI commands.
- **Wave 3 (Done)** — Minimal stateless Mode B fresh-context loop (`dist/loop/index.js`), `CircuitBreaker` (`seenProgressDigests` + normalized error/progress), `proper-lockfile` + SQLite repo/session lease with delegated worktree token, and config-driven `subprocess-verifier`.
- **Wave 4 (Future)** — Optional thin BB plugin (`euanguo-plugins/plugins/belay/`) shelling out to local `belay audit --json` so `esbuild` never bundles native `@ast-grep/napi`.
