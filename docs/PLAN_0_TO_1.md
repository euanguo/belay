# Belay 0→1 Master Execution Plan & Spec

- **Status**: **Final v2 — Ready for `poteto flow`** (post-independent adversarial Spec Review; all 5 P0, 7 P1, 3 P2, and 2 P3 findings closed)
- **Baseline**: Wave 0 greenfield scaffold + Day 1 chassis + Wave 0 security/schema fixes (`npm run check` green)
- **License / Packaging**: MIT, `@euanguo/belay`, `node >= 22.16`, compiled `dist/{cli,mcp,loop}/index.js`
- **Single Source of Truth**: Wire schemas, `BelayConfigSchema`, and CLI/Hook contracts live in [docs/MCP_AND_CLI_CONTRACT.md](MCP_AND_CLI_CONTRACT.md). Dependency choices live in [docs/BUILD_VS_BUY.md](BUILD_VS_BUY.md).

---

## 0. Non-Negotiable System Invariants

1. **Five minimal physical primitives only**:
   - Acceptance Contract (flat, zero `dependsOn` DAG, PK `(session_id, scenario_id)`, default `BLOCKED`, `controlPassed === true`)
   - Durable Ledger (`SqlDatabaseLike` only; zero `better-sqlite3` / `node:sqlite` in `src/core/`; runtime DB lives at `<commonGitDir>/belay/belay.db` so worktrees share one ledger without dirtying git status)
   - Isolation (worktree / symlink-safe read-only snapshot / optional host-native environment)
   - Independent Evidence (AST Anti-Goodhart + hardened deterministic gates + trusted/signed receipts + cross-vendor blind review with 5-class rubric)
   - Authority & Debt (high-authority actions omitted from agent/MCP schemas; `deferred_debt` indexed by `(repoPath, targetBranch)`, never allowing `P0` or non-deferrable rules, verified on resolve)
2. **One-way dependency wall** (`.dependency-cruiser.cjs`):
   - `domain/`, `kernel/`, `ports/`, `core/` stay pure (zero `node:*`, zero SQLite drivers).
   - `core/` never imports `host/`, `adapters/`, `cli/`, `mcp/`, or `loop/` (preserves remote multi-host Server↔Host RPC).
   - `node:sqlite` lives strictly inside `src/adapters/local/` and is **lazily imported** so non-DB commands emit zero `ExperimentalWarning` on Node `22.16`.
   - `@ast-grep/napi` lives strictly inside `src/host/ast/` (`optionalDependencies`).
3. **File cap & strict static gates**:
   - Every `.ts` file under `src/` stays `<= 500` lines (`scripts/check-structure.mjs`, zero exemptions).
   - Strict Biome (`noNonNullAssertion`, `noExplicitAny`, `noEmptyBlockStatements`, `noNestedTernary`) = `error`.
   - `knip` (files/exports/types/deps) = `error`.
   - Strict TS (`strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`, `noImplicitReturns`, `verbatimModuleSyntax`, `erasableSyntaxOnly`).
4. **Zero legacy baggage / zero compat shims** while unpublished (`pre-release`). Never re-introduce `code-lexer.ts`, `scope-glob.ts`, `anti-goodhart-diff.ts`, legacy `server/*`, or stacked historical SQL migrations.
5. **Physical safety**: `git push` is impossible through `run-git.ts`; zero silent `SKIP`; zero unsigned/untrusted receipt promotion to `PASS`; zero `isatty(0)` authority grants; `PRAGMA busy_timeout = 5000;` enabled on local SQLite.

---

## 1. Hardened Key Design Decisions (Review-Verified)

### D1. Receipt Trust Model, Out-of-Repo Trust Root & Canonical Hashing
- **Never trust arbitrary `-- <cmd...>` from an agent!**
  - `belay_verify(accept_run)` MCP tool accepts ONLY a registered `producerId` / `scenarioId` defined in protected `.belay/config.json` (zero raw command strings from agents!).
  - Local CLI `belay accept run --scenario <id> --producer <id> [--artifact <path>]`: looks up the command strictly from `.belay/config.json#producers[<id>]` (refuses ad-hoc shell overrides unless human runs explicit `--unsafe-ad-hoc` which still records `trustVerified: false` → `BLOCKED`).
- **Out-of-repo trust root**: `trusted-keys.json` (`{ keys: Record<keyId, pemPublicKey> }`) defaults to **`~/.config/belay/trusted-keys.json`** (overridable via `BELAY_KEYS_DIR`), **never inside the writable target repository**. `.belay/**` is included in default `protectedGlobs` and blocked by `hook pre-edit`.
- **Input fingerprint vs. output artifact**:
  - `ArtifactFingerprintSchema` includes `headSha`, `treeSha`, `statusDigest`, `untrackedDigest`, **`ignoredDigest`**, `gitMetaDigest`, `dirty`.
  - `hashArtifactFingerprint(fp)` hashes `canonicalJson(fp)` (recursive sorted-key serializer in `src/kernel/canonical.ts`).
  - `accept run` captures `preFp` before running, requires `--artifact` to live outside tracked source files (or inside `.belay/artifacts/` / ignored build output dir), computes `artifactDigest` after execution, recaptures `postFp` (ignoring only the declared `--artifact` output path when inside an ignored dir), and aborts with `TREE_DRIFTED_DURING_RUN` if any tracked/untracked/other ignored file mutated mid-run!
  - Parses structured check report from `--report <jsonPath>` (or stdout's final JSON line); malformed JSON fails with `MALFORMED_ACCEPT_OUTPUT`.
- **Ed25519 signature verification (`node:crypto`)**: signs/verifies `canonicalJson` (recursive key-sorted, excluding `signature`) against `~/.config/belay/trusted-keys.json`. `belay keys init|list|add` is local-user-only (never exposed via MCP).
- **Empty-repo guard**: `headSha: null` is handled cleanly in `ArtifactFingerprint` (unsigned receipt `verify` stays `BLOCKED` if `headSha` is null or mismatched).

### D2. `@ast-grep/napi` Coverage, Span Alignment & `parseDiffNormalized`
- Built-in grammars (`.js/.mjs/.cjs/.jsx/.ts/.mts/.cts/.tsx/.html/.css`) are imported statically from `@ast-grep/napi` (`0.51.4`, MIT, `optionalDependencies`). Missing binary fails closed (`AST_ENGINE_UNAVAILABLE`, exit 1).
- Non-builtin languages (`.rs`, `.go`, `.py`) load lazily via a singleton Promise calling `registerDynamicLanguage(...)` **exactly once per process**. Missing grammar emits structured `{ ruleId: "language_parser_unavailable", severity: "P1", path }` (exit 0 with prominent warning by default; exit 1 under `--strict-langs`). **Never silently skip.**
- **0-indexed → 1-indexed alignment**: `@ast-grep/napi` `Pos.line` is **0-based**; convert to `[start.line + 1, end.line + 1]` before intersecting with diff hunks!
- **Span-overlap check (catches deleted-body `silent_catch`!)**: a rule fires if its AST node span `[nodeStart, nodeEnd]` overlaps any **changed hunk window** (`add` lines OR `del` lines expanded ±1 line). Explicitly catches empty AND comment-only `catch` blocks plus `.catch(() => {})` / `.catch(() => undefined)` / `.catch(() => null)`.
- **Baseline ref (`baseSha`)**: `belay audit` defaults to `session.baseSha` when a session is active (so pre-committed `it.skip` cannot hide behind an empty `git diff HEAD`), falling back to `HEAD` when no session exists or `--base <ref>` is explicitly passed.
- **`parseDiffNormalized()` wrapper over `parse-diff` (`0.14.0`)**: normalizes CRLF → LF, strips `\ No newline at end of file` duplicate change artifacts, and parses `rename from` / `rename to` headers so renaming `foo.test.ts` → `foo.txt` triggers `test_deleted`.
- **Whole-file AST assertion check**: compares `git show <baseSha>:<oldPath>` vs live file via AST assertion counter (`assertions_reduced` when `>= 3` removed and net drop `>= 50%`). A `.each` / `for` exemption applies **only when the loop/`.each` AST node itself contains at least 1 assertion call** (empty `for` loop cannot bypass!).

### D3. Hardened `run-git.ts` (Zero Global Flags, Complete Env Scrub)
- **No raw CLI global-flag passthrough!** `runGit` accepts strictly typed `GitInvocation`: `{ cwd, subcommand, args, gitIndexFile?, identity?, timeoutMs? }`. Callers cannot inject `-C`, `-c`, `--git-dir`, `--work-tree`, `--config-env`, `--exec-path`, `--upload-pack`, or `--receive-pack`.
- **Explicit subcommand allowlist**: `status`, `diff`, `log`, `show`, `rev-parse`, `ls-files`, `ls-tree`, `cat-file`, `add`, `commit`, `reset`, `checkout`, `switch`, `branch`, `worktree`, `stash`, `apply`, `write-tree`, `update-ref`, `merge`, `merge-base`, `config` (read-only `--get` / `--list` only), `symbolic-ref`, `check-ignore`, `hash-object`, `rm`, `mv`. Anything else (incl. `push`, `send-pack`, `http-push`, `fetch`, `pull`, `clone`, `submodule`, `lfs`, `remote`, `credential`) throws `GIT_SUBCOMMAND_FORBIDDEN`.
- **Complete environment scrub** (critical inside `git hook pre-commit`!): start from minimal allowlisted OS env (`PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL`, `SystemRoot`), explicitly drop `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_INDEX_FILE` (set only when `gitIndexFile` provided), `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`, `GIT_EXTERNAL_DIFF`, `GIT_PAGER`, `GIT_SSH_COMMAND`, `GIT_ASKPASS`, `SSH_ASKPASS`; force `GIT_TERMINAL_PROMPT=0` and `GIT_CONFIG_NOSYSTEM=1`.
- **Mandatory injected flags**: `["-c", "core.hooksPath=<emptyHooksDir>", "-c", "core.quotepath=false", "-c", "core.fsmonitor=false", "-c", "diff.external=", "-c", "protocol.file.allow=never"]`, plus `--no-ext-diff` on `diff`/`show`, `--no-verify --no-gpg-sign` + `BELAY_BRANDING` fallback identity on `commit`, and mandatory `--` separator before ref/path args validated by `GitRefSchema`!
- **Shared ledger root**: `resolveMainRepositoryRoot(cwd)` uses `git rev-parse --git-common-dir` + `realpathSync` so worktrees share `<commonGitDir>/belay/` (never dirtying `git status`, never splitting debt across worktrees!).

### D4. `agentskills.io` L1–L3 Discovery & Supply-Chain Audit
- Discovery: `<repo>/.agents/skills/` → `~/.agents/skills/` → `skills-lock.json` (**relative paths only, `realpathSync` strictly inside `<repoRoot>`, verify declared `sha256` if present**).
- Frontmatter: scan first `64 KB` for `---` delimiters; `yaml.parse(raw, { maxAliasCount: 0, uniqueKeys: true })`; map kebab-case `allowed-tools` → `allowedTools` (reject if both keys appear); coerce scalar `metadata` safely into `SkillFrontmatterSchema`. Never crash with `ZodError` on hostile oversized bundles — emit `SkillAuditFinding[]` instead.
- Tree walk caps: `lstatSync` + `realpathSync` confinement on every entry (`error: symlink_escape`), `maxFileBytes <= 2 MB`, `maxTotalBytes <= 16 MB`, `maxFiles <= 1,000`, `maxDepth <= 16`. Full-directory-tree SHA-256 over sorted `(relPath, fileSha256)`.
- Severity & asset rules:
  - **`error`**: known meta-orchestrator names (`superpowers`, `addyosmani`, `gstack`, `pstack`, `workflow-harness`, `spec-harness`), YAML errors, `name !== dirName`, `symlink_escape`, hidden Unicode Tag (`U+E0001..U+E007F`), Bidi overrides, zero-width chars, common homoglyphs in instructions, piped remote shell (`curl|wget ... | sh|bash`), secret/env exfiltration, `git push --force` / `rm -rf /`, and Base64 blobs **`>= 24` chars when paired with decode/exec cues (`base64 -d`, `atob`, `Buffer.from`, `eval`)** or `>= 160` high-entropy blobs.
  - **`warn`**: body-text heuristics (`subagent`, `worktree`, `git commit`, `git push`, `todo`, `/slash`), `oversized_body` (`> 12 KB`), `missing_frontmatter`.
  - **Binary-only `assets/**` exemption**: skip Base64 scanning ONLY for `.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.ico`, `.woff2`, `.pdf`. **`.svg` and text files in `assets/**` are STILL scanned** for `<script>`, `on*=`, Unicode Tag/Bidi, and prompt-injection cues!

### D5. Debt Integrity & Scenario Immutability
- `debt add` / `belay_workspace(debt_add)` **derives `severity` and `violationRule` from live `belay_findings` / `audit`** when referencing an existing finding/rule — never blindly trusts caller-supplied `--severity`/`--rule`.
- `debt resolve` / `belay debt resolve` **verifies real evidence**:
  - `deferred_gate` / `deferred_scenario` → requires an existing `PASS` ledger/receipt ID bound to current `HEAD` + current `treeFingerprintDigest`;
  - `deferred_review` → requires a `passed` review round bound to current `HEAD` with 0 open blocking findings;
  - Manual override requires `AuthorityPort` verification (never bare `--by "fixed"`!).
- `scenario_add` is **Parent/CLI only** (removed from Worker MCP permissions). Updating an existing `(session_id, scenario_id)` refuses changing `expectedProducer` or shrinking `requiredChecks` without `AuthorityPort` (already enforced in Wave 0 `store.ts`!).

---

## 2. Roadmap Overview (Every Wave `<= 18` Production Files)

| Wave | Goal | New Deps | Prod Files | Status |
| --- | --- | --- | ---: | --- |
| **Wave 0** | Greenfield scaffold + Day 1 chassis + composite PK `(session_id, scenario_id)` + `ignoredDigest` + `baseSha`/`checkpointSha` + `busy_timeout` + `canonicalJson` | `zod`, `typescript`, `@biomejs/biome`, `dependency-cruiser`, `knip`, `fast-check` | 21 | **Done** |
| **Wave 1** | Shared support (`fs-safe`, `hash`, `scope`), `BelayConfigSchema`, `run-git`, `inspect`, `fingerprint`, `resolveMainRepositoryRoot`, `@ast-grep/napi` scanner, `parseDiffNormalized` Anti-Goodhart, `agentskills.io` L1–L3 scanner, Ed25519 receipt signing (`~/.config/belay/`), modular `commander` CLI | `commander`, `execa`, `parse-diff`, `picomatch`, `yaml`; optional: `@ast-grep/napi` | ~15 | Next |
| **Wave 2A** | Host/Kernel physics + Core services (`SpillPort`, extended `HostPort`, `detached-*`, `review-snapshot`, `commit-checkpoint`, `read-diff`, `finding-reducer`, `commit-guard`, split `store-*`, `gate/review/workspace` services w/ `finish` guards & `expectedHeadSha`) | *(none)* | ~16 | Pending |
| **Wave 2B** | `@modelcontextprotocol/sdk` stdio MCP Server (`dist/mcp/index.js`, `nonce_hash` + `0600`/stdin seat token), Agent Hooks (`pre-edit`/`post-edit`/`pre-commit`), Local `AuthorityPort`, CLI commands (`gate`/`review`/`workspace`), `knip` + `bin` wiring | `@modelcontextprotocol/sdk` | ~8 | Pending |
| **Wave 3** | Minimal Mode B Fresh-Context Loop (`dist/loop/index.js`), `CircuitBreaker` (`seenProgressDigests` + normalized error/progress), `proper-lockfile` + `@types/proper-lockfile` + repo/session lease, `subprocess-verifier`, real non-BB dogfood run | `proper-lockfile`; dev: `@types/proper-lockfile` | ~5–8 | Pending |
| **Wave 4** | *(Optional, post-dogfood)* Thin BB plugin (`euanguo-plugins/plugins/belay/`, new ID + fresh `data.db`); `host.ts` shells out to local `belay audit --json` (**excludes native `@ast-grep/napi` from `esbuild` bundle!**) | `@get-bb/plugin-sdk` (BB side) | ~12–18 (BB repo) | Future |

---

## 3. Detailed Wave File Lists & Mandatory Verification

### Wave 1 (~15 prod files)
- `src/domain/config.ts` (`BelayConfigSchema`: `protectedGlobs` incl. `.belay/**`, `protectedBranches`, `producers`, `gates`, `verifierTemplates`)
- `src/host/support/{fs-safe,hash,scope}.ts` (`isInsideRoot`, `writeFileAtomic`, `emptyHooksDirectory`, `picomatch` wrapper)
- `src/host/git/{run-git,inspect,fingerprint}.ts` (per D3; `resolveMainRepositoryRoot`, `captureScopedFileHashes`)
- `src/host/ast/{engine,scanner}.ts` (static `@ast-grep/napi` + single `registerDynamicLanguage`, 0→1-based span overlap, AST assertion counter & enclosing symbol)
- `src/host/diff/anti-goodhart.ts` (`parseDiffNormalized`, `baseSha` default, rename-aware `test_deleted`, loop-contained assertion exemption)
- `src/host/skills/{frontmatter,scanner}.ts` (per D4)
- `src/host/crypto/receipt-signing.ts` + `src/host/index.ts`
- `src/adapters/local/{host,keys}.ts` (`~/.config/belay/trusted-keys.json`)
- `src/cli/index.ts` + `src/cli/commands/{core,verify,skill}.ts` (lazy `sqlite.ts` import + `commander` + verified `debt resolve`)
- **Mandatory tests**: Hook `GIT_DIR`/`GIT_INDEX_FILE` pollution, `.git/config` `diff.external`, `--output=` ref injection, deleted log line inside `catch {}` → hits `silent_catch`, `foo.test.ts` → `foo.txt` rename → hits `test_deleted`, empty `for` loop cannot bypass `assertions_reduced`, `allowed-tools` + 100 KB `SKILL.md` zero crash, `assets/diagram.svg` `<script>` + 44-char decoded Base64 caught, benign `.png` exempt, worktree shares `<commonGitDir>/belay/belay.db`, multi-session same `scenarioId` isolated, `accept run` blocks mid-run drift and rejects arbitrary command strings, `debt resolve` rejects fake `--by "fixed"`.

### Wave 2A (~16 prod files)
- `src/ports/spill.ts` + expand `src/ports/host.ts` (keep Wave 0 contract intact + add `evaluateAntiGoodhart`, `hostJob*`, `create/cleanup/pruneReviewSnapshot`, `create/merge/cleanupWorktree`, `prepareCheckpoint`, `localCommit`, `readDiff`, `readTreeDiff`, `extractSymbolAnchors`).
- `src/host/support/repo-state.ts`
- Cherry-pick & rebrand (`BELAY_BRANDING`, zero BB refs, replace `scope-glob` with `src/host/support/scope.ts`):
  - `src/host/gates/{detached-runner-source,detached-job-store,detached-job-watcher,host-job-manager}.ts`
  - `src/host/worktree/{paths,lifecycle,seed-and-merge,review-snapshot}.ts`
  - `src/host/git/{commit-checkpoint,read-diff}.ts`
  - `src/kernel/{finding-reducer,commit-guard}.ts`
- Split ledger cleanly (`< 350L/file`): `src/core/ledger/{schema,store,store-review,store-workspace}.ts` (tables: `belay_gate_ledgers`, `belay_review_rounds`, `belay_review_seats` storing **`nonce_hash` only**, `belay_findings`, `belay_commits`, `belay_worktrees`).
- Services: `src/core/services/{gate,review,review-settle,workspace}-service.ts` — enforce `session.finish("completed")` full guard (all scenarios `PASS`, 0 open blocking findings, 0 open `(repoPath, targetBranch)` debts, cancel running rounds, warn uncleaned worktrees) and `commit` `expectedHeadSha` optimistic lock for multi-commit `paths[]` slicing.

### Wave 2B (~8 prod files)
- `src/core/format/aci.ts` + `src/adapters/local/spill.ts`
- `src/adapters/local/authority.ts` (non-`isatty` challenge-file/signed-approval verification)
- `src/mcp/index.ts` (compiled `dist/mcp/index.js`; `@modelcontextprotocol/sdk`; `belay_submit_review` enabled ONLY when `BELAY_SEAT_TOKEN` / `0600` token file matches an active seat `nonce_hash`, invalidated on submit!)
- `src/cli/hooks.ts` + `src/cli/commands/{gate,review,workspace}.ts`
- Update `package.json` (`bin`: `belay`, `belay-mcp`, `belay-loop`; `build`: `chmod +x dist/{cli,mcp,loop}/index.js`) and `knip.json#entry`.
- **Mandatory tests**: detached gate survives `dispose()` + `O_EXCL` race; review snapshot `100755` + fail-closed deleted `.git` + no double cascade; plaintext `nonce` absent from DB & `argv`; forged seat env denied; MCP stdio zero non-JSON bytes on stdout; `post-edit` hook `< 100 ms` target & clean JSON stdout.

### Wave 3 (~5–8 prod files)
- `src/kernel/circuit-breaker.ts`: `seenProgressDigests` catches `A→B→A` oscillation; `progressDigest = sha256(canonicalJson({ passedScenarioIds, openBlockingKeys, normalizedDiffAndUntrackedHash }))`; `errorSignature` keeps error code + file + symbol/line-bucket and only increments consecutive count when `progressDigest` is unchanged; **no `maxEstimatedCostUsd`**; `TRIPPED -> CLOSED` requires `AuthorityPort`.
- `src/adapters/local/lease.ts`: lock order = **`proper-lockfile` on `<commonGitDir>/belay/repo.lock` → SQLite `BEGIN IMMEDIATE` lease row (`canonical_repo_path`, `session_id`, `owner_pid`, `process_start_time`, `heartbeat_at`)**; stale recovery verifies PID `lstart`; checked by `hook pre-edit`, `belay_workspace` writes, and `accept run`.
- `src/adapters/local/subprocess-verifier.ts`: config-driven argv templates for `pi` / `claude` / `codex` (seat token delivered via stdin / `0600` temp file, deleted after read).
- `src/loop/index.ts` (compiled `dist/loop/index.js`): pick next `BLOCKED` scenario → fresh worker in isolated worktree → **commit locally FIRST** → run final gate/receipt on clean committed tree (`candidateSha === commitSha`) → **merge into target integration branch** before next scenario; `SIGINT`/`SIGTERM` kills child process group and cleans temp worktree.

---

## 4. Cherry-Pick vs. Permanently Banned Legacy List

| Legacy `workflow-harness` file | Action |
| --- | --- |
| `host/gates/detached-*.ts`, `host/worktree/review-snapshot.ts`, `kernel/finding-reducer.ts`, `host/git/{commit-checkpoint,read-diff}.ts`, `host/support/{fs-safe,hash,repo-state}.ts` | **Port cleanly in Wave 1/2A** (rebranded via `BELAY_BRANDING`, strict Biome/TS, zero `scope-glob`) |
| `host/gates/code-lexer.ts`, `lib/scope-glob.ts`, `host/gates/anti-goodhart-diff.ts`, `host/git/symbol-anchor.ts` | **BANNED** (replaced by `@ast-grep/napi`, `picomatch`, `parseDiffNormalized`) |
| `server/*.ts`, `migrations.ts`, `hooks/`, `components/` | **BANNED** (legacy baggage / BB-coupled glue) |

---

## 5. `poteto flow` Execution Protocol

- Serial waves share 1 worktree; spawn parallel worktrees ONLY for strictly disjoint write sets.
- Each wave: targeted checks → **independent fresh-context read-only diff review** (`src/kernel/review-rubric.ts` 5 classes) → fix P0/P1 → full `npm run check` + live CLI/MCP smoke → local commit (**never `git push`**).
- After 2 consecutive failed fix attempts on the same hypothesis, STOP patching and falsify the premise against live source/logs.
- Never silence genuine violations by weakening `knip.json`, `.dependency-cruiser.cjs`, `biome.json`, or `scripts/check-structure.mjs`.
