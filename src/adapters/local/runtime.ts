import { createHash, randomBytes } from "node:crypto";
import type { ClockPort, HashPort } from "../../ports/index.ts";

export function createLocalClock(): ClockPort {
  return {
    nowMs: () => Date.now(),
    nowIso: () => new Date().toISOString(),
  };
}

export function createLocalHash(): HashPort {
  return {
    sha256Hex: (value: string) => createHash("sha256").update(value).digest("hex"),
    randomId: (prefix: string) => `${prefix}_${randomBytes(6).toString("hex")}`,
    randomTokenHex: (bytes = 32) => randomBytes(bytes).toString("hex"),
  };
}
