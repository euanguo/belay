import path from "node:path";
import picomatch from "picomatch";

/**
 * Normalizes a repository-relative path to POSIX separators without leading `./`
 * or redundant segments. Preserves leading `../` so callers can detect escapes.
 */
export function normalizeRepoRelPath(rawPath: string): string {
  if (rawPath.includes("\0")) {
    throw new Error("Path contains forbidden NUL byte");
  }
  const slashed = rawPath.replaceAll("\\", "/").trim();
  if (slashed.length === 0) {
    return "";
  }
  let normalized = path.posix.normalize(slashed);
  if (normalized === ".") {
    return "";
  }
  if (normalized.startsWith("./")) {
    normalized = normalized.slice(2);
  }
  while (normalized.length > 1 && normalized.endsWith("/")) {
    normalized = normalized.slice(0, -1);
  }
  return normalized;
}

/** Matches a repo-relative path against glob patterns via `picomatch` (`dot: true`). */
export function matchesAnyGlob(relPath: string, globs: readonly string[]): boolean {
  const normalized = normalizeRepoRelPath(relPath);
  if (normalized.length === 0 || globs.length === 0) {
    return false;
  }
  for (const glob of globs) {
    const trimmed = glob.trim();
    if (trimmed.length === 0) continue;
    const normGlob = trimmed.replaceAll("\\", "/");
    const matcher = picomatch(normGlob, { dot: true });
    if (matcher(normalized)) {
      return true;
    }
    if (normGlob.endsWith("/**")) {
      const dirPrefix = normGlob.slice(0, -3);
      if (normalized === dirPrefix) {
        return true;
      }
    }
  }
  return false;
}

/** Returns true if `relPath` falls under any effective protected glob. */
export function isProtectedPath(relPath: string, protectedGlobs: readonly string[]): boolean {
  return matchesAnyGlob(relPath, protectedGlobs);
}
