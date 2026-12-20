# Belay Wave 1 Plan: Host Physics, AST Anti-Goodhart & `agentskills.io` Scanner

- **Status**: Draft — pending independent Spec Review (or explicit user sign-off to proceed)
- **Prerequisite**: Wave 0 greenfield chassis (`@euanguo/belay@0.1.0`, `npm run check` passing)
- **Locked Decision**: `@ast-grep/napi` (`0.51.4`, MIT) inside `src/host/` only (`optionalDependencies`, fail-closed `AST_ENGINE_UNAVAILABLE` if missing)

## 1. Goals & Non-Goals

**In Scope (Wave 1, ~12–16 production files + tests):**
1. **Hardened Git & Fingerprint** (`src/host/git/{run-git,fingerprint}.ts`): thin `execa` wrapper physically blocking `git push`, isolating hooks (`core.hooksPath` empty + `--no-verify`) and `fsmonitor`, and computing deterministic `ArtifactFingerprint`.
2. **AST Anti-Goodhart Scanner** (`src/host/ast/scanner.ts`): declarative `@ast-grep/napi` rules (built-in JS/TS/TSX/HTML/CSS; optional `@ast-grep/lang-{rust,go,python}` loaded lazily only when needed) detecting skipped/focused tests, `@ts-ignore`/`@ts-nocheck`, `as any`, empty/silent `catch` & `.catch(() => undefined)`, disguised fallback ternaries (`$X === undefined ? {} : $X`), and `symbolAnchor` lookup.
3. **Diff Guard** (`src/host/diff/anti-goodhart.ts`): uses `parse-diff` + `picomatch` + AST scanner to enforce `protectedGlobs`, `scopeGlobs`, `-M` rename-aware `test_deleted`, `assertions_reduced`, and clean `P0` (hard block) vs `P1` (warning) separation.
4. **`agentskills.io` L1–L3 Skill Discovery & Security Audit** (`src/host/skills/{frontmatter,scanner}.ts`): uses `yaml` + `SkillFrontmatterSchema` (`|` multiline blocks, quoted colons, `name === dirName`, `allowed-tools` advisory metadata as string or array), recursive `lstatSync` + realpath symlink confinement across `references/`/`scripts/`/`assets/`, full directory-tree SHA-256, `error` for known orchestrator IDs / supply-chain high-risk patterns / Unicode Tag-Bidi-Base64-eval / symlink escapes, `warn` for body-text heuristics (`subagent`, `worktree`, `git push`, etc.).
5. **CLI Upgrade & Wiring** (`src/cli/index.ts`): migrate hand-rolled `parseArgs` to `commander`, add `belay fingerprint`, `belay audit [--base <ref>] [--scope <glob,...>] [--protected <glob,...>]`, `belay skill list|audit [path]`, and `belay accept verify --scenario <id> --receipt <path>`.
6. **Negative & Property Tests** (`test/`): real temp Git repos (block `git push`, rename vs delete test file, dirty tree fingerprint drift), adversarial AST fixtures (strings/comments containing `it.skip` must NOT false-positive, real code MUST hit!), malicious skill fixtures (symlink to outside secret, L3 `references/` prompt injection, Unicode Tag chars, benign skill mentioning `git push` only gets `warn`), and `fast-check` glob/path confinement properties.

**Non-Goals (Explicitly Deferred):**
- No MCP server yet (Wave 2 — `@modelcontextprotocol/sdk`).
- No detached background gate runner or read-only review snapshot port yet (Wave 2).
- No Mode B `loop/` / `CircuitBreaker` / `proper-lockfile` yet (Wave 3).
- No BB plugin adapter yet (only after CLI/MCP dogfooding proves out).
- Do NOT port legacy `code-lexer.ts`, `scope-glob.ts`, or `anti-goodhart-diff.ts` (replaced by `@ast-grep/napi`, `picomatch`, and `parse-diff`).

## 2. Layer & Dependency Guarantees

- `dependencies` adds only: `commander`, `execa`, `parse-diff`, `picomatch`, `yaml` (all MIT/ISC; verify via `knip` and SPDX license check).
- `optionalDependencies` adds: `@ast-grep/napi` (plus optional lazy language packs `@ast-grep/lang-rust`, `@ast-grep/lang-go`, `@ast-grep/lang-python` if added in Wave 1 or Wave 1.1).
- `src/domain/`, `src/kernel/`, `src/ports/`, `src/core/` remain **100% pure** (zero `node:*`, zero `@ast-grep/napi`, zero `src/host/` imports — enforced by `.dependency-cruiser.cjs`).
- Every file stays `<= 500` lines (`scripts/check-structure.mjs`).
- Strict Biome (`noNonNullAssertion`, `noExplicitAny`, `noEmptyBlockStatements`, `noNestedTernary`) stays `error`.

## 3. Open Design Questions for Spec Review

1. Should `belay accept verify` trust a local JSON receipt file without signature by default (CLI human-run), or default to `trustVerified: false` (`BLOCKED`) unless invoked through a trusted `belay accept run` producer handle or verified Ed25519 signature?
2. Should `@ast-grep/napi` AST scanning fail closed (`BLOCKED`/`error`) on unsupported languages (`.rs`/`.go`/`.py`) when optional lang packs are not installed, or emit an explicit `warn: language_parser_unavailable`?
3. Should `run-git.ts` reject `git push` purely by argv check, or also reject git aliases/flags like `git -c alias.x=push x` and `git --git-dir=... push`?
4. Exact `SkillAuditFinding` rule set for Base64/Unicode/exfiltration checks to avoid false positives on benign docs/SVG data URIs inside `assets/`.

## 4. Verification Gate

```sh
npm run check   # typecheck + biome + depcruise + knip + check-structure + build + node --test
node dist/cli/index.js doctor
```
Plus live CLI verification inside a throwaway `git init` repo testing `push` rejection, `audit`, `fingerprint`, `skill audit`, and `accept verify`.
