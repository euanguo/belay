import {
  closeSync,
  existsSync,
  constants as fsConstants,
  fstatSync,
  openSync,
  readSync,
} from "node:fs";
import { createLocalHash } from "../adapters/local/runtime.ts";
import { createBelayStores } from "../core/index.ts";

const MAX_SEAT_TOKEN_BYTES = 4096;
const O_NOFOLLOW = fsConstants.O_NOFOLLOW ?? 0;
const O_NONBLOCK = fsConstants.O_NONBLOCK ?? 0;

export type SeatAuthState =
  | { readonly kind: "none" }
  | {
      readonly kind: "seat";
      readonly token: string;
      readonly roundId: string;
      readonly seatKey: string;
    }
  | { readonly kind: "invalid"; readonly reason: string };

function getErrnoCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function readTokenFromEnv(
  env: NodeJS.ProcessEnv,
):
  | { readonly provided: false }
  | { readonly provided: true; readonly token: string }
  | { readonly provided: true; readonly error: string } {
  const rawToken = env.BELAY_SEAT_TOKEN;
  const rawFile = env.BELAY_SEAT_TOKEN_FILE;
  const hasToken = rawToken !== undefined;
  const hasFile = rawFile !== undefined;

  if (!hasToken && !hasFile) {
    return { provided: false };
  }
  if (hasToken && hasFile) {
    return { provided: true, error: "AMBIGUOUS_SEAT_TOKEN_ENV" };
  }
  if (hasToken) {
    const trimmed = rawToken.trim();
    if (trimmed.length === 0 || Buffer.byteLength(trimmed, "utf8") > MAX_SEAT_TOKEN_BYTES) {
      return { provided: true, error: "INVALID_SEAT_TOKEN" };
    }
    return { provided: true, token: trimmed };
  }

  const filePath = rawFile?.trim() ?? "";
  if (filePath.length === 0) {
    return { provided: true, error: "INVALID_SEAT_TOKEN_FILE" };
  }
  let fd: number;
  try {
    fd = openSync(filePath, fsConstants.O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  } catch (err) {
    if (getErrnoCode(err) === "ELOOP") {
      return { provided: true, error: "SEAT_TOKEN_FILE_MUST_BE_REGULAR" };
    }
    return { provided: true, error: "SEAT_TOKEN_FILE_UNREADABLE" };
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      return { provided: true, error: "SEAT_TOKEN_FILE_MUST_BE_REGULAR" };
    }
    if (process.platform !== "win32") {
      if (typeof process.getuid === "function" && stat.uid !== process.getuid()) {
        return { provided: true, error: "SEAT_TOKEN_FILE_WRONG_OWNER" };
      }
      if ((stat.mode & 0o077) !== 0) {
        return { provided: true, error: "INSECURE_SEAT_TOKEN_FILE_MODE" };
      }
    }
    if (stat.size <= 0 || stat.size > MAX_SEAT_TOKEN_BYTES) {
      return { provided: true, error: "INVALID_SEAT_TOKEN_FILE_SIZE" };
    }
    const buf = Buffer.allocUnsafe(MAX_SEAT_TOKEN_BYTES + 1);
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, null);
      if (n === 0) break;
      total += n;
    }
    if (total <= 0 || total > MAX_SEAT_TOKEN_BYTES) {
      return { provided: true, error: "INVALID_SEAT_TOKEN_FILE_SIZE" };
    }
    const content = buf.subarray(0, total).toString("utf8").trim();
    if (content.length === 0) {
      return { provided: true, error: "INVALID_SEAT_TOKEN" };
    }
    return { provided: true, token: content };
  } catch {
    return { provided: true, error: "SEAT_TOKEN_FILE_UNREADABLE" };
  } finally {
    closeSync(fd);
  }
}

/**
 * Resolves blind-review seat isolation from `BELAY_SEAT_TOKEN` or owner-only `0600`
 * `BELAY_SEAT_TOKEN_FILE`, matching `sha256(token)` strictly against running seats.
 * Lazily imports `node:sqlite` only when a token is provided and the DB exists.
 * Never falls back to parent/worker privileges when a token env var is supplied.
 */
export async function resolveSeatAuth(
  dbPath: string,
  env: NodeJS.ProcessEnv = process.env,
): Promise<SeatAuthState> {
  const tokenRes = readTokenFromEnv(env);
  if (!tokenRes.provided) {
    return { kind: "none" };
  }
  if ("error" in tokenRes) {
    return { kind: "invalid", reason: tokenRes.error };
  }
  if (!existsSync(dbPath)) {
    return { kind: "invalid", reason: "LEDGER_NOT_FOUND" };
  }
  const nonceHash = createLocalHash().sha256Hex(tokenRes.token).toLowerCase();
  const { openLocalSqlite } = await import("../adapters/local/sqlite.ts");
  const handle = openLocalSqlite(dbPath);
  try {
    const stores = createBelayStores(handle.db);
    stores.init();
    const seat = stores.review.findRunningSeatByNonceHash(nonceHash);
    if (seat === null) {
      return { kind: "invalid", reason: "INVALID_SEAT_TOKEN" };
    }
    return {
      kind: "seat",
      token: tokenRes.token,
      roundId: seat.roundId,
      seatKey: seat.seatKey,
    };
  } catch {
    return { kind: "invalid", reason: "SEAT_AUTH_LOOKUP_FAILED" };
  } finally {
    handle.close();
  }
}
