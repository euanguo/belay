/** @type {import('dependency-cruiser').IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: "no-circular",
      severity: "error",
      comment: "Zero circular dependencies across the entire repository.",
      from: {},
      to: { circular: true },
    },
    {
      name: "pure-layers-no-node-or-sqlite",
      severity: "error",
      comment:
        "domain/, kernel/, ports/, and core/ stay pure: zero node:* builtins and zero SQLite drivers.",
      from: { path: "^src/(domain|kernel|ports|core)/" },
      to: {
        path: "^(?:node:|better-sqlite3|node:sqlite)",
        dependencyTypes: ["core", "npm", "npm-dev", "npm-optional", "npm-peer", "unknown"],
      },
    },
    {
      name: "domain-isolation",
      severity: "error",
      from: { path: "^src/domain/" },
      to: { path: "^src/(kernel|ports|core|host|adapters|cli|mcp|loop)/" },
    },
    {
      name: "kernel-domain-only",
      severity: "error",
      from: { path: "^src/kernel/" },
      to: { path: "^src/(ports|core|host|adapters|cli|mcp|loop)/" },
    },
    {
      name: "ports-domain-only",
      severity: "error",
      from: { path: "^src/ports/" },
      to: { path: "^src/(kernel|core|host|adapters|cli|mcp|loop)/" },
    },
    {
      name: "core-no-host-or-adapters",
      severity: "error",
      comment:
        "core/ never imports host/, adapters/, or cli/ so multi-host Server<->Host RPC stays intact.",
      from: { path: "^src/core/" },
      to: { path: "^src/(host|adapters|cli|mcp|loop)/" },
    },
    {
      name: "host-no-upper-layers",
      severity: "error",
      from: { path: "^src/host/" },
      to: { path: "^src/(kernel|core|adapters|cli|mcp|loop)/" },
    },
    {
      name: "sqlite-driver-local-adapter-only",
      severity: "error",
      comment: "node:sqlite and better-sqlite3 live strictly inside src/adapters/local/.",
      from: { pathNot: "^src/adapters/local/" },
      to: { path: "^(?:node:sqlite|better-sqlite3)" },
    },
    {
      name: "ast-grep-host-ast-only",
      severity: "error",
      comment: "@ast-grep/napi lives strictly inside src/host/ast/.",
      from: { pathNot: "^src/host/ast/" },
      to: { path: "^(?:node_modules/)?@ast-grep/" },
    },
    {
      name: "no-src-importing-test",
      severity: "error",
      from: { path: "^src/" },
      to: { path: "^test/" },
    },
  ],
  options: {
    doNotFollow: { path: "node_modules" },
    tsPreCompilationDeps: true,
    tsConfig: { fileName: "tsconfig.check.json" },
    enhancedResolveOptions: {
      extensions: [".ts", ".js", ".mjs", ".cjs", ".json"],
    },
  },
};
