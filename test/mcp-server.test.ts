import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { createLocalHash } from "../src/adapters/local/runtime.ts";
import { openLocalSqlite } from "../src/adapters/local/sqlite.ts";
import { createBelayStores } from "../src/core/index.ts";
import { resolveMainRepositoryRoot } from "../src/host/index.ts";

const MCP_BIN = path.resolve("dist/mcp/index.js");

function makeTempDir(prefix: string): string {
  return mkdtempSync(path.join(tmpdir(), prefix));
}

function initRepo(dir: string): string {
  execFileSync("git", ["init", "-b", "main"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.name", "Test User"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.email", "test@example.invalid"], {
    cwd: dir,
    stdio: "ignore",
  });
  writeFileSync(path.join(dir, "README.md"), "# mcp test\n", "utf8");
  execFileSync("git", ["add", "--", "README.md"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["commit", "--no-verify", "-m", "init"], { cwd: dir, stdio: "ignore" });
  return execFileSync("git", ["rev-parse", "HEAD"], { cwd: dir, encoding: "utf8" }).trim();
}

async function withMcpClient<T>(
  options: {
    readonly repo: string;
    readonly role?: "parent" | "worker";
    readonly env?: Readonly<Record<string, string>>;
  },
  fn: (client: Client) => Promise<T>,
): Promise<T> {
  const args = [MCP_BIN, "--repo", options.repo];
  if (options.role !== undefined) {
    args.push("--role", options.role);
  }
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined) env[k] = v;
  }
  delete env.BELAY_SEAT_TOKEN;
  delete env.BELAY_SEAT_TOKEN_FILE;
  delete env.BELAY_MCP_ROLE;
  if (options.env !== undefined) {
    Object.assign(env, options.env);
  }

  const transport = new StdioClientTransport({
    command: process.execPath,
    args,
    env,
    stderr: "pipe",
  });
  const client = new Client({ name: "belay-test-client", version: "0.1.0" });
  try {
    await client.connect(transport);
    return await fn(client);
  } finally {
    await client.close();
  }
}

function getText(result: Record<string, unknown>): string {
  const content = Array.isArray(result.content) ? result.content : [];
  const first = content[0] as { type?: string; text?: string } | undefined;
  return first?.text ?? "";
}

async function seedRunningSeat(repo: string, headSha: string) {
  const main = await resolveMainRepositoryRoot(repo);
  const hash = createLocalHash();
  const handle = openLocalSqlite(main.dbPath);
  try {
    const stores = createBelayStores(handle.db);
    stores.init();
    const now = Date.now();
    const sessionId = "ses_mcptest01";
    const roundId = "rvr_mcptest01";
    const seatKey = "critic-a";
    const token = "seat-secret-token-for-testing-123456";
    const nonceHash = hash.sha256Hex(token).toLowerCase();
    stores.ledger.putSession({
      sessionId,
      repoPath: path.dirname(main.commonGitDir),
      targetBranch: "main",
      title: "MCP seat test",
      status: "active",
      baseSha: headSha,
      checkpointSha: null,
      createdAt: now,
      updatedAt: now,
    });
    stores.review.createRoundWithSeats(
      {
        roundId,
        sessionId,
        repoPath: path.dirname(main.commonGitDir),
        status: "running",
        isolationMode: "snapshot",
        snapshotPath: null,
        snapshotTreeSha: null,
        headSha,
        treeFingerprintDigest: hash.sha256Hex("fp"),
        requiredSeats: [seatKey],
        rubricVersion: "v1-5class",
        softTimeoutMin: 10,
        hardTimeoutMin: 30,
        summary: null,
        createdAt: now,
        finishedAt: null,
        updatedAt: now,
      },
      [
        {
          roundId,
          seatKey,
          providerId: "test",
          model: "test-model",
          status: "running",
          actorId: null,
          nonceHash,
          verdict: null,
          summary: null,
          findings: [],
          closures: [],
          submittedAt: null,
          updatedAt: now,
        },
      ],
    );
    return { sessionId, roundId, seatKey, token, dbPath: main.dbPath };
  } finally {
    handle.close();
  }
}

describe("Wave 2B: compiled MCP stdio server E2E", () => {
  it("emits strictly JSON-RPC bytes on stdout during initialize + tools/list", async () => {
    const repo = makeTempDir("belay-mcp-raw-");
    try {
      initRepo(repo);
      const child = spawn(process.execPath, [MCP_BIN, "--repo", repo, "--role", "parent"], {
        stdio: ["pipe", "pipe", "pipe"],
      });
      const stdoutChunks: Buffer[] = [];
      child.stdout.on("data", (chunk: Buffer) => stdoutChunks.push(chunk));

      try {
        const initMsg = {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2024-11-05",
            capabilities: {},
            clientInfo: { name: "raw-probe", version: "0.0.1" },
          },
        };
        const listMsg = { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} };
        child.stdin.write(`${JSON.stringify(initMsg)}\n`);
        child.stdin.write(`${JSON.stringify(listMsg)}\n`);
        await new Promise<void>((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error("MCP raw probe timed out")), 10_000);
          child.stdout.on("data", () => {
            const text = Buffer.concat(stdoutChunks).toString("utf8");
            if (text.split("\n").filter(Boolean).length >= 2) {
              clearTimeout(timer);
              resolve();
            }
          });
          child.once("error", (err) => {
            clearTimeout(timer);
            reject(err);
          });
        });
      } finally {
        child.stdin.end();
        child.kill("SIGTERM");
        await new Promise<void>((resolve) => {
          const fallback = setTimeout(() => {
            child.kill("SIGKILL");
            resolve();
          }, 2_000);
          child.once("exit", () => {
            clearTimeout(fallback);
            resolve();
          });
        });
      }

      const rawLines = Buffer.concat(stdoutChunks)
        .toString("utf8")
        .split(/\r?\n/u)
        .filter((line) => line.length > 0);
      assert.ok(rawLines.length >= 2);
      for (const line of rawLines) {
        const parsed = JSON.parse(line) as { jsonrpc?: string };
        assert.equal(parsed.jsonrpc, "2.0");
      }
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("enforces parent vs worker tool omission, ROLE_FORBIDDEN on scenario_add, z.strictObject, and resources", async () => {
    const repo = makeTempDir("belay-mcp-roles-");
    try {
      initRepo(repo);

      await withMcpClient({ repo, role: "parent" }, async (client) => {
        const tools = await client.listTools();
        const names = tools.tools.map((t) => t.name).sort();
        assert.deepEqual(names, [
          "belay_review",
          "belay_session",
          "belay_verify",
          "belay_workspace",
        ]);
        const serialized = JSON.stringify(tools.tools);
        for (const forbidden of [
          "belay_submit_review",
          "p0_waiver",
          "policy_relaxation",
          "global_policy_update",
          "delivery_signoff",
          "debt_waive",
        ]) {
          assert.equal(serialized.includes(forbidden), false, `must omit ${forbidden}`);
        }

        const initRes = await client.callTool({
          name: "belay_session",
          arguments: { action: "init", title: "MCP test session" },
        });
        assert.equal(initRes.isError ?? false, false);
        assert.match(getText(initRes), /session: ses_/);

        const addRes = await client.callTool({
          name: "belay_verify",
          arguments: {
            action: "scenario_add",
            scenarioId: "scn-login",
            title: "Login works",
            expectedProducer: "playwright",
            requiredChecks: ["login"],
          },
        });
        assert.equal(addRes.isError ?? false, false);
        assert.match(getText(addRes), /scenario: scn-login/);

        // z.strictObject rejects arbitrary command strings and unknown keys
        const badAccept = await client.callTool({
          name: "belay_verify",
          arguments: {
            action: "accept_run",
            scenarioId: "scn-login",
            producerId: "playwright",
            command: ["rm", "-rf", "/"],
          },
        });
        assert.equal(badAccept.isError, true);
        assert.match(getText(badAccept), /error: INVALID_INPUT/);

        // Resources read
        const statusRes = await client.readResource({ uri: "belay://status" });
        const statusText = (statusRes.contents[0] as { text?: string }).text ?? "";
        assert.ok(statusText.length <= 1500);
        assert.match(statusText, /session: ses_/);

        const scenariosRes = await client.readResource({ uri: "belay://scenarios" });
        const scenariosText = (scenariosRes.contents[0] as { text?: string }).text ?? "";
        assert.match(scenariosText, /scn-login,BLOCKED,playwright/);
      });

      // Worker role structurally omits belay_review, belay_submit_review, and scenario_add
      await withMcpClient({ repo, role: "worker" }, async (client) => {
        const tools = await client.listTools();
        const names = tools.tools.map((t) => t.name).sort();
        assert.deepEqual(names, ["belay_session", "belay_verify", "belay_workspace"]);

        const verifyTool = tools.tools.find((t) => t.name === "belay_verify");
        const props = (verifyTool?.inputSchema as { properties?: Record<string, unknown> })
          ?.properties;
        const actionEnum = (props?.action as { enum?: string[] } | undefined)?.enum ?? [];
        assert.equal(actionEnum.includes("scenario_add"), false);

        const forbiddenCall = await client.callTool({
          name: "belay_verify",
          arguments: {
            action: "scenario_add",
            scenarioId: "scn-evil",
            title: "Evil",
            expectedProducer: "none",
            requiredChecks: ["x"],
          },
        });
        assert.equal(forbiddenCall.isError, true);
        assert.match(getText(forbiddenCall), /error: ROLE_FORBIDDEN/);
      });
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("isolates belay_submit_review strictly to valid running seat token (and 0600 file) with single-use invalidation", async () => {
    const repo = makeTempDir("belay-mcp-seat-");
    const tokenDir = makeTempDir("belay-mcp-tok-");
    try {
      const headSha = initRepo(repo);
      const seeded = await seedRunningSeat(repo, headSha);

      // Forged BELAY_SEAT_TOKEN fails closed (exposes zero tools)
      await withMcpClient(
        { repo, role: "parent", env: { BELAY_SEAT_TOKEN: "forged-token" } },
        async (client) => {
          const tools = await client.listTools();
          assert.deepEqual(tools.tools, []);
        },
      );

      // Insecure 0644 token file is rejected
      const insecureFile = path.join(tokenDir, "seat-bad.tok");
      writeFileSync(insecureFile, `${seeded.token}\n`, { encoding: "utf8", mode: 0o644 });
      chmodSync(insecureFile, 0o644);
      if (process.platform !== "win32") {
        await withMcpClient(
          { repo, role: "parent", env: { BELAY_SEAT_TOKEN_FILE: insecureFile } },
          async (client) => {
            const tools = await client.listTools();
            assert.deepEqual(tools.tools, []);
          },
        );
      }

      // Valid 0600 token file exposes ONLY belay_submit_review and belay://status
      const secureFile = path.join(tokenDir, "seat-ok.tok");
      writeFileSync(secureFile, `${seeded.token}\n`, { encoding: "utf8", mode: 0o600 });
      chmodSync(secureFile, 0o600);
      await withMcpClient(
        { repo, role: "parent", env: { BELAY_SEAT_TOKEN_FILE: secureFile } },
        async (client) => {
          const tools = await client.listTools();
          assert.deepEqual(
            tools.tools.map((t) => t.name),
            ["belay_submit_review"],
          );
          const resources = await client.listResources();
          assert.deepEqual(
            resources.resources.map((r) => r.uri),
            ["belay://status"],
          );

          const submitRes = await client.callTool({
            name: "belay_submit_review",
            arguments: {
              roundId: seeded.roundId,
              seatKey: seeded.seatKey,
              verdict: "pass",
              summary: "Clean diff verified.",
              findings: [],
              closures: [],
            },
          });
          assert.equal(submitRes.isError ?? false, false);
          assert.match(getText(submitRes), /seat_status: submitted/);
          assert.match(getText(submitRes), /round_status: passed/);

          // Replay in same connection is rejected
          const replayRes = await client.callTool({
            name: "belay_submit_review",
            arguments: {
              roundId: seeded.roundId,
              seatKey: seeded.seatKey,
              verdict: "pass",
              summary: "Replay attempt.",
              findings: [],
              closures: [],
            },
          });
          assert.equal(replayRes.isError, true);
          assert.match(getText(replayRes), /error: INVALID_SEAT_TOKEN/);
        },
      );

      // Token is invalidated for new connections too
      await withMcpClient(
        { repo, role: "parent", env: { BELAY_SEAT_TOKEN: seeded.token } },
        async (client) => {
          const tools = await client.listTools();
          assert.deepEqual(tools.tools, []);
        },
      );

      // P2-5: symlinked BELAY_SEAT_TOKEN_FILE is rejected via O_NOFOLLOW
      const symTokenFile = path.join(tokenDir, "seat-sym.tok");
      symlinkSync(secureFile, symTokenFile);
      await withMcpClient(
        { repo, role: "parent", env: { BELAY_SEAT_TOKEN_FILE: symTokenFile } },
        async (client) => {
          const tools = await client.listTools();
          assert.deepEqual(tools.tools, []);
        },
      );
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(tokenDir, { recursive: true, force: true });
    }
  });

  it("enforces removed sessionId fields, rubric validation, audit session check, and role conflict fail-closed", async () => {
    const repo = makeTempDir("belay-mcp-harden-");
    try {
      initRepo(repo);

      await withMcpClient({ repo, role: "parent" }, async (client) => {
        const initOk = await client.callTool({
          name: "belay_session",
          arguments: { action: "init", title: "Valid session" },
        });
        assert.equal(initOk.isError ?? false, false);

        // P2-1: sessionId rejected on actions that do not scope by session
        for (const call of [
          {
            name: "belay_session",
            arguments: { action: "init", title: "Bad", sessionId: "ses_ignored" },
          },
          {
            name: "belay_session",
            arguments: { action: "list", sessionId: "ses_ignored" },
          },
          {
            name: "belay_session",
            arguments: { action: "skills", op: "list", sessionId: "ses_ignored" },
          },
          {
            name: "belay_workspace",
            arguments: { action: "fingerprint", sessionId: "ses_ignored" },
          },
        ]) {
          const res = await client.callTool(call);
          assert.equal(res.isError, true, `expected INVALID_INPUT for ${JSON.stringify(call)}`);
          assert.match(getText(res), /error: INVALID_INPUT/);
        }

        // P2-1: unsupported rubric rejected with UNSUPPORTED_RUBRIC
        const badRubric = await client.callTool({
          name: "belay_review",
          arguments: { action: "start", rubric: "bogus-rubric" },
        });
        assert.equal(badRubric.isError, true);
        assert.match(getText(badRubric), /error: UNSUPPORTED_RUBRIC/);

        // P2-2: belay_verify(audit) fails closed on unknown/foreign sessionId
        const badAudit = await client.callTool({
          name: "belay_verify",
          arguments: { action: "audit", sessionId: "ses_000000000000" },
        });
        assert.equal(badAudit.isError, true);
        assert.match(getText(badAudit), /error: NO_SESSION/);
      });

      // P3-3: conflicting --role parent vs BELAY_MCP_ROLE=worker exits 1 with ROLE_CONFLICT
      const conflictExit = await new Promise<{ code: number | null; stderr: string }>(
        (resolve, reject) => {
          const child = spawn(process.execPath, [MCP_BIN, "--repo", repo, "--role", "parent"], {
            env: { ...process.env, BELAY_MCP_ROLE: "worker" },
            stdio: ["ignore", "pipe", "pipe"],
          });
          let stderr = "";
          const timer = setTimeout(() => {
            child.kill("SIGKILL");
            reject(new Error("role conflict probe timed out"));
          }, 10_000);
          child.stderr.on("data", (chunk: Buffer) => {
            stderr += chunk.toString("utf8");
          });
          child.once("error", (err) => {
            clearTimeout(timer);
            reject(err);
          });
          child.once("close", (code) => {
            clearTimeout(timer);
            resolve({ code, stderr });
          });
        },
      );
      assert.equal(conflictExit.code, 1);
      assert.match(conflictExit.stderr, /ROLE_CONFLICT/);

      // P1-5: resolveSeatAuth is async and does not statically import sqlite.ts
      const { resolveSeatAuth } = await import("../src/mcp/seat-auth.ts");
      const noneRes = await resolveSeatAuth(path.join(repo, ".git", "belay", "missing.db"), {});
      assert.deepEqual(noneRes, { kind: "none" });
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });
});
