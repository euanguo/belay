# Belay

> *Keep long-running AI coding agents anchored to real evidence.*

Belay is a minimal, host-agnostic deterministic verification and anti-drift harness for AI coding agents — usable via CLI (`belay`), Agent Hooks (`belay hook`), MCP stdio server (`belay-mcp`), minimal Mode B loop (`belay-loop`), or thin host adapters.

## Status: 0→1 Complete (Waves 0–3)

- **5 minimal primitives**: flat denominator-locked Acceptance Contract (`PASS | FAIL | BLOCKED`), driver-agnostic SQLite Durable Ledger (`<commonGitDir>/belay/belay.db`, lazy `node:sqlite`), Worktree & symlink-safe read-only Review Snapshot Isolation, Independent Evidence (`@ast-grep/napi` Anti-Goodhart, detached gates, out-of-repo Ed25519 receipts, `agentskills.io` L1–L3 scanner, `nonce_hash`-gated blind review), and Authority & cross-session Branch Debt.
- **3 compiled entrypoints** (`node >= 22.16`): `dist/cli/index.js` (`belay`), `dist/mcp/index.js` (`belay-mcp`), `dist/loop/index.js` (`belay-loop`).
- **Enforced static walls**: `.dependency-cruiser.cjs`, `knip.json`, strict `biome.json`, strict `tsconfig.json`, and a soft `1000`-line file-size guideline (`scripts/check-structure.mjs`, dynamically configurable).

## Quick Start

```sh
npm install
npm run check
node dist/cli/index.js --help
node dist/mcp/index.js --role parent
node dist/loop/index.js --help
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 5 primitives, dependency walls, and layer map.
- [docs/PLAN_0_TO_1.md](docs/PLAN_0_TO_1.md) — 0→1 execution spec and invariants.
- [docs/MCP_AND_CLI_CONTRACT.md](docs/MCP_AND_CLI_CONTRACT.md) — `.belay/config.json`, MCP tools/resources, CLI, and Hook contracts.
- [docs/BUILD_VS_BUY.md](docs/BUILD_VS_BUY.md) — dependency decisions.
- [AGENTS.md](AGENTS.md) — non-negotiable engineering invariants.
