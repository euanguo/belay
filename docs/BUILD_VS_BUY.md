# Belay Build-vs-Buy Research & Day 1 Chassis

Recorded before Wave 1 so Belay adopts mature permissive-licensed OSS libraries instead of hand-rolling fragile wheels.

## 1. Nearest Open-Source Neighbors (Verified 2026-12)

| Project | License | Focus | Relationship to Belay |
| --- | --- | --- | --- |
| `reticlehq/reticle` | Apache-2.0 | In-app runtime verification for Web/Desktop (`pass` / `fail` / `cannot-tell` + model-free journey replay over MCP) | **Complementary upstream producer**: emits `ExternalEvidenceReceipt` into Belay |
| `google-research/veriharness` | Apache-2.0 | Multi-rollout agentic verification research without test-time rubrics | Reference for multi-trajectory disagreement review |
| `cisco-ai-defense/skill-scanner` | Apache-2.0 | Static & LLM security scanning for `SKILL.md` bundles | Reference/optional external scanner (do not re-invent 500 regexes) |
| `NVIDIA/SkillSpector` | Apache-2.0 | Security auditing for third-party agent skills | Reference/optional external scanner |
| `invariantlabs-ai/mcp-scan` | Proprietary / Terms | MCP poisoning scanner | Do **not** vendor or copy |

**Belay's unclaimed niche**: combining (1) 3-state acceptance receipts with positive controls, (2) cross-session `deferred_debt` blocking promotion/merge, (3) AST-backed Anti-Goodhart checks, (4) independent blind review with 5-class rubric, and (5) `agentskills.io` L1–L3 hygiene inside one minimal, zero-daemon TS/SQLite harness.

## 2. Build vs. Buy Matrix (All Versions & Licenses Verified via `npm view`)

| Need | Choice | Version | License | Last Publish | Why |
| --- | --- | --- | --- | --- | --- |
| MCP stdio server | `@modelcontextprotocol/sdk` | 1.32.3 | MIT | 2026-12-17 | Official SDK; never hand-roll stdio JSON-RPC framing |
| CLI parser | `commander` | 15.1.0 | MIT | 2026-12-15 | Mature subcommands, help, option parsing (beats hand-rolled `parseArgs` & `citty` 0.2.2) |
| `SKILL.md` YAML frontmatter | `yaml` | 2.9.1 | ISC | 2026-09-11 | Handles multiline blocks, colons, edge cases (`@codemcp/agentskills` is 0.0.7 / stale) |
| Scope & protected globs | `picomatch` | 4.0.7 | MIT | 2026-08-24 | Replaces hand-rolled `scope-glob.ts` |
| Unified diff hunk parser | `parse-diff` (or `diff`) | 0.14.0 / 9.0.0 | MIT / BSD-3-Clause | 2026-11-21 | Replaces hand-rolled `@@ -old,+new @@` state machine |
| Multi-language code parsing | **`@ast-grep/napi`（已锁定）** | 0.51.4 | MIT | 2026-12-13 | Locked in `src/host/` as `optionalDependencies` (prebuilt N-API binaries, zero `node-gyp`, built-in JS/TS/TSX/HTML/CSS; Rust/Go/Python lang packs loaded on demand). Replaces 488L hand-rolled `code-lexer.ts` with declarative AST rules and fast short-lived CLI/Hook cold start. |
| Subprocess / timeout / kill | `execa` | 10.2.1 | MIT | 2026-10-23 | Modern cross-platform timeout, abort signal & process cleanup (`tree-kill` 1.2.2 stopped in 2023-07) |
| Cross-process lease lock | `proper-lockfile` + `@types/proper-lockfile` | 4.1.2 / 4.1.4 | MIT | 2025-12-06 | Pairs cleanly with SQLite `BEGIN IMMEDIATE` for Mode B exclusive lease |
| Git operations | Thin `run-git` wrapper over `execa` | — | — | — | **Build intentionally** (~100L): enforces physical `git push` block, `--no-verify`, empty `core.hooksPath`, and temp `GIT_INDEX_FILE` better than `simple-git` |
| Architecture boundaries | `dependency-cruiser` | 18.9.1 | MIT | 2026-12-08 | Real TS import graph + cycle detection (replaced hand-rolled line-regex scanner) |
| Dead files/exports/deps | `knip` | 6.57.0 | ISC | 2026-12-19 | Zero dead-code accumulation from Day 1 |
| Property-based testing | `fast-check` | 5.0.1 | MIT | 2026-12-17 | Exhaustively tests receipt/debt/glob/path invariants from Day 1 |
| Lint & format | `@biomejs/biome` | 2.6.11 | MIT / Apache-2.0 | 2026 | Enforces `noNonNullAssertion`, `noExplicitAny`, `noEmptyBlockStatements`, `noNestedTernary` as errors from Day 1 |

## 3. Day 1 Chassis Lessons Applied (Avoiding Late-Stage Mega-Refactors)

1. Strict TypeScript from line 1 (`strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`, `noImplicitReturns`, `noImplicitOverride`, `noFallthroughCasesInSwitch`, `verbatimModuleSyntax`, `erasableSyntaxOnly`).
2. Strict Biome rules as **errors** from line 1 (zero `!`, zero `any`, zero empty catches, zero nested ternaries) instead of ratcheting thousands of legacy hits later.
3. Real AST dependency graph (`dependency-cruiser`) instead of line-based regex import scanners.
4. `knip` at `error` severity from line 1 (zero dead files, dead exports, or phantom deps).
5. `fast-check` property-based tests on core security/state-machine contracts from Day 1.
6. Single source of truth for schemas (Zod derives validation, MCP tool schema, and CLI input — never duplicate handwritten interfaces).
7. `scripts/check-structure.mjs` enforces `<= 500` lines per production file with zero exemptions.
8. Dual SQLite driver contract test (`node:sqlite` + `bigint` `changes` mock) keeping `src/core/` 100% driver-agnostic.
9. Selective hard-physics porting narrowed strictly to unique domain logic: **`@ast-grep/napi` + `parse-diff` (wrapped by `parseDiffNormalized` to handle CRLF, `rename from`/`to`, and `\ No newline`) + `picomatch` + `execa`** replace `code-lexer.ts` / `scope-glob.ts` / `anti-goodhart-diff.ts` / `symbol-anchor.ts`; only port `detached-runner` (`O_EXCL`/PID identity), `review-snapshot` (symlink-safe stash), `finding-reducer`, and `commit-checkpoint`/`read-diff`.
