# Belay

> *Keep long-running AI coding agents anchored to real evidence.*

Belay is a minimal, host-agnostic deterministic verification and anti-drift harness for AI coding agents — usable via CLI, Hooks, MCP Server, or thin IDE/host adapters.

## Status: Wave 0 Greenfield Scaffold

- Clean-break TypeScript core with **5 minimal primitives** (zero legacy shims, zero host SDK lock-in).
- Driver-agnostic SQLite ledger (`SqlDatabaseLike`; local CLI uses `node:sqlite` exclusively inside `src/adapters/local/`).
- Enforced layer walls (`scripts/check-boundaries.mjs`) and `<= 500`-line file cap (`scripts/check-structure.mjs`).

## Quick Start

```sh
npm install
npm run check
node dist/cli/index.js --help
node dist/cli/index.js init
node dist/cli/index.js status
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — layers, 5 primitives, port contracts, and selective physics roadmap.
- [AGENTS.md](AGENTS.md) — engineering invariants.
