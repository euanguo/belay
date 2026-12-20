import { spawnSync } from "node:child_process";
import {
  closeSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import type { GateCommandResult, GateStatus } from "../../domain/index.ts";
import type { HostJobCommand } from "../../ports/index.ts";
import { writeFileAtomic } from "../support/fs-safe.ts";

/**
 * Disk protocol for Belay detached gate jobs:
 * `<jobId>.meta.json`, `<jobId>.progress.json`, `<jobId>.log`,
 * `<jobId>.cancel`, and atomic `O_EXCL` `<jobId>.done.json`.
 */

export const MAX_JOBS = 64;
export const MAX_JOB_LOGS = 64;
const HEARTBEAT_FRESH_MS = 15_000;
const TERMINATE_GRACE_MS = 2_500;

export interface JobMeta {
  version: 1;
  jobId: string;
  ledgerId: string;
  repoPath: string;
  pid: number | null;
  pgid: number | null;
  startToken: string;
  startedAt: number;
  processStartTime: string | null;
  commands: readonly HostJobCommand[];
  logPath: string | null;
  timeoutSec: number;
  finishedAt: number | null;
  timedOut: boolean;
}

export interface JobProgressFile {
  version: 1;
  jobId: string;
  ledgerId: string;
  heartbeatAt: number;
  currentIndex: number;
  progressPct: number;
  outputTail: string;
  commandResults: GateCommandResult[];
}

export interface JobDone {
  version?: number;
  jobId?: string;
  ledgerId?: string;
  status: GateStatus;
  exitCode: number | null;
  timedOut?: boolean;
  startedAt?: number | null;
  finishedAt?: number;
  outputTail?: string;
  logPath?: string | null;
  commandResults?: GateCommandResult[];
}

export interface JobPaths {
  readonly jobsDir: string;
  readonly metaPath: string;
  readonly progressPath: string;
  readonly donePath: string;
  readonly cancelPath: string;
  readonly logPath: string;
}

export function defaultJobsDataDir(): string {
  return path.join(os.tmpdir(), "belay-jobs-ephemeral");
}

export function jobPaths(hostDataDir: string, jobId: string): JobPaths {
  const jobsDir = path.join(hostDataDir, "jobs");
  return {
    jobsDir,
    metaPath: path.join(jobsDir, `${jobId}.meta.json`),
    progressPath: path.join(jobsDir, `${jobId}.progress.json`),
    donePath: path.join(jobsDir, `${jobId}.done.json`),
    cancelPath: path.join(jobsDir, `${jobId}.cancel`),
    logPath: path.join(hostDataDir, "job-logs", `${jobId}.log`),
  };
}

function readJson<T>(filePath: string): T | null {
  try {
    return JSON.parse(readFileSync(filePath, "utf8")) as T;
  } catch {
    return null;
  }
}

export function readJobMeta(hostDataDir: string, jobId: string): JobMeta | null {
  const value = readJson<JobMeta>(jobPaths(hostDataDir, jobId).metaPath);
  return value !== null && typeof value === "object" && typeof value.jobId === "string"
    ? value
    : null;
}

export function readJobProgress(hostDataDir: string, jobId: string): JobProgressFile | null {
  const value = readJson<JobProgressFile>(jobPaths(hostDataDir, jobId).progressPath);
  return value !== null && typeof value === "object" && typeof value.jobId === "string"
    ? value
    : null;
}

export function readJobDone(hostDataDir: string, jobId: string): JobDone | null {
  const value = readJson<JobDone>(jobPaths(hostDataDir, jobId).donePath);
  return value !== null && typeof value === "object" && typeof value.status === "string"
    ? value
    : null;
}

export function writeJobMeta(hostDataDir: string, meta: JobMeta): void {
  const paths = jobPaths(hostDataDir, meta.jobId);
  mkdirSync(paths.jobsDir, { recursive: true });
  writeFileAtomic(paths.metaPath, JSON.stringify(meta));
}

export function writeJobProgress(hostDataDir: string, progress: JobProgressFile): void {
  const paths = jobPaths(hostDataDir, progress.jobId);
  mkdirSync(paths.jobsDir, { recursive: true });
  writeFileAtomic(paths.progressPath, JSON.stringify(progress));
}

/**
 * Atomic `O_EXCL` (`wx`) terminal marker: the first writer wins permanently.
 * Concurrent finish/cancel writers can never overwrite an already-finalized `.done.json`.
 */
export function createDoneExclusive(hostDataDir: string, jobId: string, done: JobDone): boolean {
  const paths = jobPaths(hostDataDir, jobId);
  mkdirSync(paths.jobsDir, { recursive: true });
  let fd: number | null = null;
  try {
    fd = openSync(paths.donePath, "wx");
    writeSync(fd, JSON.stringify(done));
    return true;
  } catch {
    return false;
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        /* best effort */
      }
    }
  }
}

export function writeCancelSentinel(
  hostDataDir: string,
  jobId: string,
  payload: Readonly<Record<string, unknown>>,
): void {
  const paths = jobPaths(hostDataDir, jobId);
  mkdirSync(paths.jobsDir, { recursive: true });
  writeFileAtomic(paths.cancelPath, JSON.stringify(payload));
}

export function captureProcessStartTime(pid: number): string | null {
  if (process.platform === "win32" || !Number.isInteger(pid) || pid <= 0) {
    return null;
  }
  try {
    const result = spawnSync("ps", ["-o", "lstart=", "-p", String(pid)], {
      encoding: "utf8",
      timeout: 2_000,
    });
    const text =
      result.status === 0 && typeof result.stdout === "string" ? result.stdout.trim() : "";
    return text.length > 0 ? text : null;
  } catch {
    return null;
  }
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/**
 * Verifies OS PID identity using recorded `ps -o lstart=` start time so recycled
 * PIDs are never mistaken for the original gate runner or wrongly killed.
 */
export function isJobIdentityTrusted(
  meta: JobMeta,
  progress: JobProgressFile | null,
  now: number,
): boolean {
  const pid = meta.pid;
  if (pid === null || !Number.isInteger(pid) || pid <= 0) return false;
  if (meta.processStartTime !== null) {
    return captureProcessStartTime(pid) === meta.processStartTime;
  }
  const heartbeatAt = progress?.heartbeatAt ?? meta.startedAt;
  return now - heartbeatAt <= HEARTBEAT_FRESH_MS;
}

export function isJobProcessAlive(
  meta: JobMeta,
  progress: JobProgressFile | null,
  now: number,
): boolean {
  if (!isJobIdentityTrusted(meta, progress, now)) return false;
  return meta.pid !== null && isPidAlive(meta.pid);
}

function signalTarget(target: number, signal: NodeJS.Signals): void {
  if (target <= 0) return;
  if (process.platform === "win32") {
    try {
      spawnSync("taskkill", ["/PID", String(target), "/T", "/F"], { stdio: "ignore" });
    } catch {
      /* best effort */
    }
    return;
  }
  try {
    process.kill(-target, signal);
    return;
  } catch {
    /* fall through to direct pid */
  }
  try {
    process.kill(target, signal);
  } catch {
    /* already exited */
  }
}

/** Signals the active child process group and detached runner; escalates to SIGKILL. */
export function terminateJobProcesses(meta: JobMeta): void {
  const targets = [
    ...new Set(
      [meta.pgid, meta.pid].filter((pid): pid is number => typeof pid === "number" && pid > 0),
    ),
  ];
  if (targets.length === 0) return;
  for (const target of targets) signalTarget(target, "SIGTERM");
  if (process.platform === "win32") return;
  const timer = setTimeout(() => {
    for (const target of targets) signalTarget(target, "SIGKILL");
  }, TERMINATE_GRACE_MS);
  timer.unref();
}

function mtimeOf(filePath: string): number {
  try {
    return statSync(filePath).mtimeMs;
  } catch {
    return 0;
  }
}

const JOB_SUFFIXES = [".meta.json", ".progress.json", ".done.json", ".cancel"] as const;

function stripJobSuffix(name: string): string | null {
  for (const suffix of JOB_SUFFIXES) {
    if (name.endsWith(suffix)) {
      return name.slice(0, -suffix.length);
    }
  }
  return null;
}

export function pruneJobFiles(hostDataDir: string, keep = MAX_JOBS): void {
  const jobsDir = path.join(hostDataDir, "jobs");
  let names: string[];
  try {
    names = readdirSync(jobsDir);
  } catch {
    return;
  }
  const byJob = new Map<string, { mtime: number; files: string[] }>();
  for (const name of names) {
    if (name.startsWith(".")) continue;
    const jobId = stripJobSuffix(name);
    if (jobId === null) continue;
    const full = path.join(jobsDir, name);
    const entry = byJob.get(jobId) ?? { mtime: 0, files: [] };
    entry.mtime = Math.max(entry.mtime, mtimeOf(full));
    entry.files.push(full);
    byJob.set(jobId, entry);
  }
  if (byJob.size <= keep) return;
  const ordered = [...byJob.entries()].sort((a, b) => b[1].mtime - a[1].mtime);
  for (const [, entry] of ordered.slice(keep)) {
    for (const file of entry.files) {
      try {
        unlinkSync(file);
      } catch {
        /* best effort */
      }
    }
  }
}

export function pruneJobLogs(hostDataDir: string, keep = MAX_JOB_LOGS): void {
  const dir = path.join(hostDataDir, "job-logs");
  let names: string[];
  try {
    names = readdirSync(dir).filter((name) => name.endsWith(".log"));
  } catch {
    return;
  }
  if (names.length <= keep) return;
  const rows = names
    .map((name) => {
      const full = path.join(dir, name);
      return { full, mtime: mtimeOf(full) };
    })
    .sort((a, b) => b.mtime - a.mtime || a.full.localeCompare(b.full));
  for (const row of rows.slice(keep)) {
    try {
      unlinkSync(row.full);
    } catch {
      /* best effort */
    }
  }
}
