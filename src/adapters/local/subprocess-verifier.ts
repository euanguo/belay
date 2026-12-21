import { spawn } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { BelayVerifierTemplate } from "../../domain/index.ts";
import { captureProcessStartTime } from "../../host/gates/detached-job-store.ts";
import type { VerifierPort, VerifierSpawnRequest } from "../../ports/index.ts";

const MAX_OUTPUT_TAIL_CHARS = 16_384;
const STOP_GRACE_MS = 500;
const MAX_TRACKED_ACTORS = 64;
const PLACEHOLDER_RE = /\{\{(promptFile|sandboxPath|tokenFile)\}\}/gu;

interface TemplatePlaceholderVars {
  readonly promptFile: string;
  readonly sandboxPath: string;
  readonly tokenFile: string;
}

interface SpawnedTemplateResult {
  readonly exitCode: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly timedOut: boolean;
  readonly stopped: boolean;
  readonly output: string;
}

export interface SpawnedTemplateProcess {
  readonly pid: number | null;
  readonly tempDir: string;
  readonly tokenFile: string | null;
  readonly promptFile: string;
  readonly getStatus: () => "running" | "idle" | "error";
  readonly getOutput: () => string;
  readonly sendStdin: (text: string) => void;
  readonly wait: () => Promise<SpawnedTemplateResult>;
  readonly stop: () => Promise<void>;
}

export function resolveTemplateArgv(
  argv: readonly string[],
  vars: TemplatePlaceholderVars,
): string[] {
  return argv.map((arg) =>
    arg.replace(PLACEHOLDER_RE, (_match, key: keyof TemplatePlaceholderVars) => vars[key]),
  );
}

function appendBounded(current: string, chunk: string): string {
  const combined = current + chunk;
  return combined.length <= MAX_OUTPUT_TAIL_CHARS
    ? combined
    : combined.slice(combined.length - MAX_OUTPUT_TAIL_CHARS);
}

function getErrnoCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return getErrnoCode(err) !== "ESRCH";
  }
}

function isProcessGroupAlive(pid: number): boolean {
  if (process.platform === "win32") return false;
  try {
    process.kill(-pid, 0);
    return true;
  } catch (err) {
    return getErrnoCode(err) !== "ESRCH";
  }
}

function isLeaderIdentityVerified(pid: number, startTime: string | null): boolean {
  if (process.platform === "win32") return true;
  return startTime !== null && captureProcessStartTime(pid) === startTime;
}

function signalVerifiedProcessGroup(
  pid: number,
  startTime: string | null,
  signal: NodeJS.Signals,
): boolean {
  if (!isLeaderIdentityVerified(pid, startTime)) {
    return false;
  }
  if (process.platform !== "win32") {
    try {
      process.kill(-pid, signal);
      return true;
    } catch {
      /* fallback to direct PID below */
    }
  }
  try {
    process.kill(pid, signal);
    return true;
  } catch {
    return false;
  }
}

function forceKillGroupIfAlive(pid: number): void {
  if (process.platform === "win32") return;
  if (!isProcessGroupAlive(pid)) return;
  try {
    process.kill(-pid, "SIGKILL");
  } catch {
    /* already exited */
  }
}

/**
 * Spawns a trusted `.belay/config.json#verifierTemplates` entry with:
 * - `shell: false`
 * - `detached: true` (POSIX process group for clean tree termination)
 * - prompt & optional token written strictly to `0o600` temp files (never in `argv`)
 * - inherited `BELAY_SEAT_TOKEN`, `BELAY_SEAT_TOKEN_FILE`, and `BELAY_LEASE_TOKEN_FILE` scrubbed
 * - fail-closed POSIX `lstart` verification before signaling `-pid` or `pid`
 * - guaranteed temp-dir cleanup on error, process exit, child close, or `stop()`
 */
export function spawnDetachedTemplateProcess(input: {
  readonly template: BelayVerifierTemplate;
  readonly sandboxPath: string;
  readonly prompt: string;
  readonly token?: string;
  readonly includeSeatTokenEnv: boolean;
  readonly extraEnv?: Readonly<Record<string, string>>;
}): SpawnedTemplateProcess {
  const binTemplate = input.template.argv[0];
  if (!binTemplate || binTemplate.trim().length === 0) {
    throw new Error("INVALID_TEMPLATE: verifierTemplate.argv must contain a non-empty binary");
  }

  const tempDir = mkdtempSync(path.join(os.tmpdir(), "belay-subproc-"));
  const promptFile = path.join(tempDir, "prompt.txt");
  const shouldWriteToken =
    input.includeSeatTokenEnv || (input.token !== undefined && input.token.length > 0);
  const tokenFile = shouldWriteToken ? path.join(tempDir, "token.txt") : null;

  let tempCleaned = false;
  const onProcessExit = (): void => {
    cleanupTempDir();
  };
  const cleanupTempDir = (): void => {
    if (tempCleaned) return;
    tempCleaned = true;
    process.off("exit", onProcessExit);
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      /* best effort */
    }
  };

  let child: ReturnType<typeof spawn>;
  try {
    chmodSync(tempDir, 0o700);
    writeFileSync(promptFile, input.prompt, { encoding: "utf8", flag: "wx", mode: 0o600 });
    chmodSync(promptFile, 0o600);
    if (tokenFile !== null) {
      writeFileSync(tokenFile, input.token ?? "", { encoding: "utf8", flag: "wx", mode: 0o600 });
      chmodSync(tokenFile, 0o600);
    }

    const resolvedArgv = resolveTemplateArgv(input.template.argv, {
      promptFile,
      sandboxPath: input.sandboxPath,
      tokenFile: tokenFile ?? "",
    });
    const command = resolvedArgv[0];
    if (!command) {
      throw new Error("INVALID_TEMPLATE: resolved argv[0] is empty");
    }

    const childEnv: NodeJS.ProcessEnv = { ...process.env };
    delete childEnv.BELAY_SEAT_TOKEN;
    delete childEnv.BELAY_SEAT_TOKEN_FILE;
    delete childEnv.BELAY_LEASE_TOKEN_FILE;
    if (input.extraEnv !== undefined) {
      Object.assign(childEnv, input.extraEnv);
    }
    if (input.includeSeatTokenEnv && tokenFile !== null) {
      childEnv.BELAY_SEAT_TOKEN_FILE = tokenFile;
    }

    process.once("exit", onProcessExit);
    child = spawn(command, resolvedArgv.slice(1), {
      cwd: input.sandboxPath,
      env: childEnv,
      shell: false,
      detached: process.platform !== "win32",
      stdio: ["pipe", "pipe", "pipe"],
    });
  } catch (err) {
    cleanupTempDir();
    throw err;
  }

  const pid = typeof child.pid === "number" && child.pid > 0 ? child.pid : null;
  const startTime = pid !== null ? captureProcessStartTime(pid) : null;
  let output = "";
  let exited = false;
  let timedOut = false;
  let stopped = false;
  let exitResult: SpawnedTemplateResult | null = null;
  let stopPromise: Promise<void> | null = null;
  let killGraceTimer: ReturnType<typeof setTimeout> | null = null;

  child.stdout?.setEncoding("utf8");
  child.stdout?.on("data", (chunk: string) => {
    output = appendBounded(output, chunk);
  });
  child.stderr?.setEncoding("utf8");
  child.stderr?.on("data", (chunk: string) => {
    output = appendBounded(output, chunk);
  });
  child.stdin?.on("error", () => {
    /* ignore EPIPE if child closes stdin early */
  });

  let resolveWait: ((result: SpawnedTemplateResult) => void) | null = null;
  const waitPromise = new Promise<SpawnedTemplateResult>((resolve) => {
    resolveWait = resolve;
  });

  const clearTimers = (): void => {
    clearTimeout(timeoutTimer);
    if (killGraceTimer !== null) {
      clearTimeout(killGraceTimer);
      killGraceTimer = null;
    }
  };

  const finish = (code: number | null, signal: NodeJS.Signals | null, errText?: string): void => {
    if (exited) return;
    exited = true;
    clearTimers();
    if (errText !== undefined && errText.length > 0) {
      output = appendBounded(output, errText);
    }
    cleanupTempDir();
    exitResult = { exitCode: code, signal, timedOut, stopped, output };
    resolveWait?.(exitResult);
  };

  const stop = (): Promise<void> => {
    if (stopPromise !== null) return stopPromise;
    stopped = true;
    stopPromise = (async () => {
      if (exited || pid === null) {
        cleanupTempDir();
        return;
      }
      const verifiedBeforeSignal = isLeaderIdentityVerified(pid, startTime);
      if (!verifiedBeforeSignal) {
        cleanupTempDir();
        return;
      }
      signalVerifiedProcessGroup(pid, startTime, "SIGTERM");
      const exitedInGrace = await Promise.race([
        waitPromise.then(() => true),
        new Promise<boolean>((resolve) => {
          killGraceTimer = setTimeout(() => resolve(false), STOP_GRACE_MS);
          killGraceTimer.unref();
        }),
      ]);
      if (!exitedInGrace && !exited) {
        if (isPidAlive(pid)) {
          signalVerifiedProcessGroup(pid, startTime, "SIGKILL");
        } else {
          // Leader exited on SIGTERM while a grandchild may still hold stdio open.
          forceKillGroupIfAlive(pid);
        }
        await Promise.race([
          waitPromise.then(() => undefined),
          new Promise<void>((resolve) => {
            const t = setTimeout(resolve, STOP_GRACE_MS);
            t.unref();
          }),
        ]);
      }
      cleanupTempDir();
    })();
    return stopPromise;
  };

  const timeoutTimer = setTimeout(() => {
    timedOut = true;
    void stop();
  }, input.template.timeoutSec * 1000);
  timeoutTimer.unref();

  child.once("error", (err: Error) => {
    finish(null, null, `\n${err.message}\n`);
  });
  child.once("close", (code, signal) => {
    finish(code, signal);
  });

  return {
    pid,
    tempDir,
    tokenFile,
    promptFile,
    getStatus: () => {
      if (!exited) return "running";
      if (exitResult !== null && exitResult.exitCode === 0 && !timedOut) return "idle";
      return "error";
    },
    getOutput: () => output,
    sendStdin: (text: string) => {
      if (exited || !child.stdin || child.stdin.destroyed || !child.stdin.writable) {
        throw new Error("SEAT_NOT_RUNNING: subprocess stdin is no longer writable");
      }
      child.stdin.write(text);
    },
    wait: () => waitPromise,
    stop,
  };
}

export type SubprocessVerifierOptions =
  | {
      readonly templateName: string;
      readonly template: BelayVerifierTemplate;
    }
  | {
      readonly templates: Readonly<Record<string, BelayVerifierTemplate>>;
    }
  | {
      readonly resolveTemplate: (
        name: string,
        req: VerifierSpawnRequest,
      ) => BelayVerifierTemplate | undefined | Promise<BelayVerifierTemplate | undefined>;
    };

export interface SubprocessVerifier extends VerifierPort {
  stopAll(): Promise<void>;
  waitAll(): Promise<void>;
}

/**
 * Config-driven `VerifierPort` executing a trusted `.belay/config.json#verifierTemplates`
 * command with `shell: false`, detached process group cleanup, and `0o600` token file delivery.
 */
async function resolveVerifierTemplate(
  options: SubprocessVerifierOptions,
  model: string,
  req: VerifierSpawnRequest,
): Promise<{ readonly templateName: string; readonly template: BelayVerifierTemplate }> {
  if ("template" in options) {
    return { templateName: options.templateName, template: options.template };
  }
  if ("templates" in options) {
    const template = Object.hasOwn(options.templates, model) ? options.templates[model] : undefined;
    if (template === undefined) {
      throw new Error(`TEMPLATE_NOT_FOUND: verifier template "${model}" is not configured`);
    }
    return { templateName: model, template };
  }
  const template = await options.resolveTemplate(model, req);
  if (template === undefined) {
    throw new Error(`TEMPLATE_NOT_FOUND: verifier template "${model}" is not configured`);
  }
  return { templateName: model, template };
}

export function createSubprocessVerifier(options: SubprocessVerifierOptions): SubprocessVerifier {
  const actors = new Map<string, SpawnedTemplateProcess>();
  let seq = 0;

  const pruneFinishedActors = (): void => {
    if (actors.size <= MAX_TRACKED_ACTORS) return;
    for (const [id, proc] of actors) {
      if (actors.size <= MAX_TRACKED_ACTORS) break;
      if (proc.getStatus() !== "running") {
        actors.delete(id);
      }
    }
  };

  return {
    // Seat tokens/nonces live only in this in-process actor map: a restart invalidates them.
    tokensSurviveRestart: false,
    async spawnSeat(req: VerifierSpawnRequest) {
      seq += 1;
      const actorId = `sub_${req.roundId}_${req.seatKey}_${seq}`;
      const resolved = await resolveVerifierTemplate(options, req.model, req);
      const proc = spawnDetachedTemplateProcess({
        template: resolved.template,
        sandboxPath: req.repoPath,
        prompt: req.prompt,
        token: req.nonce,
        includeSeatTokenEnv: true,
      });
      actors.set(actorId, proc);
      pruneFinishedActors();
      return {
        actorId,
        providerId: "subprocess",
        model: resolved.templateName,
      };
    },
    async send(actorId: string, prompt: string): Promise<void> {
      const proc = actors.get(actorId);
      if (proc === undefined) {
        throw new Error(`SEAT_NOT_FOUND: unknown actor "${actorId}"`);
      }
      proc.sendStdin(`${prompt}\n`);
    },
    async get(actorId: string) {
      const proc = actors.get(actorId);
      if (proc === undefined) {
        return { actorId, status: "missing" as const, output: null };
      }
      return {
        actorId,
        status: proc.getStatus(),
        output: proc.getOutput(),
      };
    },
    async stop(actorId: string): Promise<void> {
      const proc = actors.get(actorId);
      if (proc === undefined) return;
      await proc.stop();
      pruneFinishedActors();
    },
    /** Archiving a subprocess seat terminates its process group (best-effort by caller). */
    async archiveSeat(actorId: string): Promise<void> {
      const proc = actors.get(actorId);
      if (proc === undefined) return;
      await proc.stop();
      actors.delete(actorId);
      pruneFinishedActors();
    },
    async stopAll(): Promise<void> {
      await Promise.all([...actors.values()].map((proc) => proc.stop()));
      pruneFinishedActors();
    },
    async waitAll(): Promise<void> {
      await Promise.all([...actors.values()].map((proc) => proc.wait()));
      pruneFinishedActors();
    },
  };
}
