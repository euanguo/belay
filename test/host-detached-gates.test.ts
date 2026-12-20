import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { createLocalHostPort } from "../src/adapters/local/host.ts";
import {
  GateLedgerRecordSchema,
  GateTierSchema,
  HostJobProgressSchema,
} from "../src/domain/index.ts";
import { createDoneExclusive, createHostJobManager, jobPaths } from "../src/host/index.ts";

function makeTempDir(prefix: string): string {
  return mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("detached gate runner & host job manager", () => {
  it("runs argv gate to completion, writes meta/progress/log/done, and survives dispose()", async () => {
    const base = makeTempDir("belay-gate-survive-");
    const repoDir = path.join(base, "repo");
    const dataDir = path.join(base, "data");
    const manager1 = createHostJobManager({ hostDataDir: dataDir });
    const manager2 = createHostJobManager({ hostDataDir: dataDir });
    const events: unknown[] = [];

    try {
      const { mkdirSync } = await import("node:fs");
      mkdirSync(repoDir, { recursive: true });
      const markerFile = path.join(base, "completed.txt");
      const ledgerId = "gtl_abcdef123456";

      const { jobId } = manager1.start({
        repoPath: repoDir,
        ledgerId,
        commands: [
          [
            process.execPath,
            "-e",
            `const fs = require("node:fs"); setTimeout(() => { fs.writeFileSync(${JSON.stringify(markerFile)}, "ok"); console.log("detached-done"); }, 450);`,
          ],
        ],
        timeoutSec: 30,
        onProgress: (ev) => events.push(HostJobProgressSchema.parse(ev)),
      });

      const paths = jobPaths(dataDir, jobId);
      assert.equal(existsSync(paths.metaPath), true);
      assert.equal(existsSync(paths.progressPath), true);

      // Immediately detach all timers/watchers — child process must keep running.
      manager1.dispose();

      // A brand-new manager instance observes completion via `.done.json`.
      const finished = await manager2.waitForCompletion({ jobId, timeoutMs: 10_000 });
      assert.equal(finished.status, "passed");
      assert.equal(finished.exitCode, 0);
      assert.equal(finished.timedOut, false);
      assert.equal(finished.progressPct, 100);
      assert.match(finished.outputTail, /detached-done/u);
      assert.equal(existsSync(markerFile), true);
      assert.equal(readFileSync(markerFile, "utf8"), "ok");
      assert.equal(existsSync(paths.donePath), true);
      assert.equal(existsSync(paths.logPath), true);
      assert.ok(events.length >= 1);

      const parsedLedger = GateLedgerRecordSchema.parse({
        ledgerId,
        sessionId: "ses_abcdef123456",
        tier: GateTierSchema.parse("fast"),
        status: finished.status,
        jobId,
        headSha: null,
        treeFingerprintDigest: null,
        commandResults: finished.commandResults,
        logPath: finished.logPath ?? null,
        createdAt: finished.startedAt,
        finishedAt: finished.finishedAt ?? null,
      });
      assert.equal(parsedLedger.status, "passed");
    } finally {
      manager1.dispose();
      manager2.dispose();
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("terminates a long-running gate cleanly via .cancel sentinel", async () => {
    const base = makeTempDir("belay-gate-cancel-");
    const repoDir = path.join(base, "repo");
    const dataDir = path.join(base, "data");
    const manager = createHostJobManager({ hostDataDir: dataDir });

    try {
      const { mkdirSync } = await import("node:fs");
      mkdirSync(repoDir, { recursive: true });
      const { jobId } = manager.start({
        repoPath: repoDir,
        ledgerId: "gtl_cancel123456",
        commands: [[process.execPath, "-e", "setInterval(() => {}, 1000);"]],
        timeoutSec: 60,
      });

      const running = manager.status({ jobId });
      assert.equal(running.status, "running");

      const cancelRes = await manager.cancel({ jobId });
      assert.equal(cancelRes.cancelled, true);

      const done = manager.status({ jobId });
      assert.equal(done.status, "cancelled");
      assert.equal(existsSync(jobPaths(dataDir, jobId).cancelPath), true);
      assert.equal(existsSync(jobPaths(dataDir, jobId).donePath), true);

      // Second cancel cannot overwrite or re-report cancellation.
      const cancelAgain = await manager.cancel({ jobId });
      assert.equal(cancelAgain.cancelled, false);
    } finally {
      manager.dispose();
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("enforces atomic O_EXCL .done.json so concurrent writers cannot overwrite terminal state", async () => {
    const dataDir = makeTempDir("belay-gate-oexcl-");
    try {
      const jobId = "job_0123456789abcdef01234567";
      const writers = Array.from({ length: 8 }, (_, idx) =>
        Promise.resolve().then(() =>
          createDoneExclusive(dataDir, jobId, {
            version: 1,
            jobId,
            ledgerId: "gtl_race123456",
            status: idx === 0 ? "passed" : "cancelled",
            exitCode: idx === 0 ? 0 : null,
            outputTail: `writer-${idx}`,
          }),
        ),
      );
      const results = await Promise.all(writers);
      const wins = results.filter(Boolean).length;
      assert.equal(wins, 1);

      const secondAttempt = createDoneExclusive(dataDir, jobId, {
        version: 1,
        jobId,
        ledgerId: "gtl_race123456",
        status: "failed",
        exitCode: 99,
        outputTail: "overwrite-attempt",
      });
      assert.equal(secondAttempt, false);

      const raw = JSON.parse(readFileSync(jobPaths(dataDir, jobId).donePath, "utf8")) as {
        status: string;
        outputTail: string;
      };
      assert.notEqual(raw.status, "failed");
      assert.notEqual(raw.outputTail, "overwrite-attempt");
    } finally {
      rmSync(dataDir, { recursive: true, force: true });
    }
  });

  it("executes configured string command via controlled shell through LocalHostPort", async () => {
    const base = makeTempDir("belay-gate-hostport-");
    const repoDir = path.join(base, "repo");
    const dataDir = path.join(base, "data");

    try {
      const { mkdirSync } = await import("node:fs");
      mkdirSync(repoDir, { recursive: true });
      const host = createLocalHostPort({ hostDataDir: dataDir });
      const { jobId } = await host.hostJobStart({
        repoPath: repoDir,
        ledgerId: "gtl_shell123456",
        commands: ["echo shell-ok"],
        timeoutSec: 30,
      });

      let status = await host.hostJobStatus({ jobId });
      const deadline = Date.now() + 10_000;
      while (status.status === "running" && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 40));
        status = await host.hostJobStatus({ jobId });
      }
      assert.equal(status.status, "passed");
      assert.match(status.outputTail, /shell-ok/u);
      const cancelLate = await host.hostJobCancel({ jobId });
      assert.equal(cancelLate.cancelled, false);
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });
});
