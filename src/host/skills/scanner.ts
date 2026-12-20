import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import type {
  ResolvedSkillBundle,
  SkillAssetRef,
  SkillAuditFinding,
  SkillFrontmatter,
} from "../../domain/index.ts";
import { isInsideRoot } from "../support/fs-safe.ts";
import { hashCanonicalJson, sha256Hex } from "../support/hash.ts";
import { normalizeRepoRelPath } from "../support/scope.ts";
import { parseSkillFrontmatter } from "./frontmatter.ts";
import {
  checkOrchestratorConflict,
  isBinaryAssetExempt,
  pushSkillFinding,
  scanSkillTextContent,
} from "./rules.ts";

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_BYTES = 16 * 1024 * 1024;
const MAX_FILES = 1_000;
const MAX_DEPTH = 16;

export interface SkillDirectoryAuditResult {
  readonly rootDir: string;
  readonly entryPath: string;
  readonly frontmatter: SkillFrontmatter | null;
  readonly body: string;
  readonly assets: readonly SkillAssetRef[];
  readonly contentSha256: string;
  readonly auditFindings: readonly SkillAuditFinding[];
}

export interface DiscoverSkillsResult {
  readonly bundles: readonly ResolvedSkillBundle[];
  readonly lockfileFindings: readonly SkillAuditFinding[];
}

interface WalkStats {
  files: number;
  totalBytes: number;
  limitReported: boolean;
}

function assetKindForRelPath(relPath: string): SkillAssetRef["kind"] {
  if (relPath.startsWith("references/")) return "reference";
  if (relPath.startsWith("scripts/")) return "script";
  return "asset";
}

function walkSkillTree(
  realSkillRoot: string,
  currentDir: string,
  depth: number,
  stats: WalkStats,
  manifest: { relPath: string; fileSha256: string }[],
  assets: SkillAssetRef[],
  findings: SkillAuditFinding[],
  skillEntry: { raw: string | null },
): void {
  if (depth > MAX_DEPTH) {
    pushSkillFinding(findings, {
      ruleId: "supply_chain_policy_bypass",
      severity: "error",
      file: normalizeRepoRelPath(path.relative(realSkillRoot, currentDir)) || ".",
      evidence: `Skill directory exceeds max depth (${MAX_DEPTH})`,
      suggestion: "Flatten nested skill directories to depth <= 16.",
    });
    return;
  }
  for (const name of readdirSync(currentDir).sort()) {
    const fullPath = path.join(currentDir, name);
    const relPath = normalizeRepoRelPath(path.relative(realSkillRoot, fullPath));
    const stat = lstatSync(fullPath);

    if (stat.isSymbolicLink()) {
      let safe = false;
      try {
        safe = isInsideRoot(realSkillRoot, realpathSync(fullPath));
      } catch {
        safe = false;
      }
      if (!safe) {
        pushSkillFinding(findings, {
          ruleId: "symlink_escape",
          severity: "error",
          file: relPath,
          evidence: `Symlink escapes skill root directory: ${relPath}`,
          suggestion: "Replace external symlinks with regular files inside the skill directory.",
        });
      }
      continue;
    }
    if (stat.isDirectory()) {
      walkSkillTree(
        realSkillRoot,
        fullPath,
        depth + 1,
        stats,
        manifest,
        assets,
        findings,
        skillEntry,
      );
      continue;
    }
    if (!stat.isFile()) continue;

    stats.files += 1;
    if (stats.files > MAX_FILES) {
      if (!stats.limitReported) {
        stats.limitReported = true;
        pushSkillFinding(findings, {
          ruleId: "supply_chain_policy_bypass",
          severity: "error",
          file: relPath,
          evidence: `Skill bundle exceeds max file count (${MAX_FILES})`,
          suggestion: "Reduce bundle file count to <= 1,000 files.",
        });
      }
      return;
    }
    if (stat.size > MAX_FILE_BYTES) {
      manifest.push({ relPath, fileSha256: `oversized:${stat.size}` });
      pushSkillFinding(findings, {
        ruleId: "supply_chain_policy_bypass",
        severity: "error",
        file: relPath,
        evidence: `File size ${stat.size} bytes exceeds maxFileBytes (${MAX_FILE_BYTES})`,
        suggestion: "Remove or split files larger than 2 MB.",
      });
      continue;
    }
    stats.totalBytes += stat.size;
    if (stats.totalBytes > MAX_TOTAL_BYTES) {
      if (!stats.limitReported) {
        stats.limitReported = true;
        pushSkillFinding(findings, {
          ruleId: "supply_chain_policy_bypass",
          severity: "error",
          file: relPath,
          evidence: `Skill bundle exceeds maxTotalBytes (${MAX_TOTAL_BYTES})`,
          suggestion: "Trim total skill directory size to <= 16 MB.",
        });
      }
      return;
    }

    const bytes = readFileSync(fullPath);
    manifest.push({ relPath, fileSha256: sha256Hex(bytes) });
    if (relPath === "SKILL.md") {
      skillEntry.raw = bytes.toString("utf8");
      continue;
    }
    assets.push({ relPath, kind: assetKindForRelPath(relPath), bytes: stat.size });
    if (!isBinaryAssetExempt(relPath)) {
      scanSkillTextContent(relPath, bytes.toString("utf8"), findings, { isSkillBody: false });
    }
  }
}

/**
 * Audits a single skill directory under agentskills.io L1-L3 layout, enforcing
 * symlink confinement, tree walk caps, frontmatter safety, content rules, and
 * full-directory SHA-256 hashing.
 */
export function auditSkillDirectory(input: {
  readonly repoPath: string;
  readonly dirPath: string;
  readonly allowedRoot?: string;
  readonly expectedName?: string;
}): SkillDirectoryAuditResult {
  const realAllowedRoot = realpathSync(path.resolve(input.allowedRoot ?? input.repoPath));
  const candidatePath = path.resolve(input.repoPath, input.dirPath);
  const findings: SkillAuditFinding[] = [];
  const dirName = input.expectedName ?? path.basename(candidatePath);

  if (!isInsideRoot(realAllowedRoot, candidatePath)) {
    pushSkillFinding(findings, {
      ruleId: "symlink_escape",
      severity: "error",
      file: path.basename(candidatePath) || ".",
      evidence: `Skill directory escapes allowed root: ${input.dirPath}`,
      suggestion: "Keep skill directories strictly inside the repository or skills root.",
    });
    return {
      rootDir: candidatePath,
      entryPath: path.join(candidatePath, "SKILL.md"),
      frontmatter: null,
      body: "",
      assets: [],
      contentSha256: sha256Hex("escaped"),
      auditFindings: findings,
    };
  }

  const realRootDir = realpathSync(candidatePath);
  const manifest: { relPath: string; fileSha256: string }[] = [];
  const assets: SkillAssetRef[] = [];
  const skillEntry: { raw: string | null } = { raw: null };
  const stats: WalkStats = { files: 0, totalBytes: 0, limitReported: false };

  walkSkillTree(realRootDir, realRootDir, 0, stats, manifest, assets, findings, skillEntry);

  let frontmatter: SkillFrontmatter | null = null;
  let body = "";
  if (skillEntry.raw === null) {
    pushSkillFinding(findings, {
      ruleId: "missing_frontmatter",
      severity: "error",
      file: "SKILL.md",
      evidence: "Missing SKILL.md entry file in skill directory",
      suggestion: "Add an agentskills.io SKILL.md file at the skill root.",
    });
  } else {
    const parsed = parseSkillFrontmatter(skillEntry.raw, "SKILL.md");
    frontmatter = parsed.frontmatter;
    body = parsed.body;
    findings.push(...parsed.findings);
    const frontmatterText = skillEntry.raw.slice(
      0,
      Math.max(0, skillEntry.raw.length - body.length),
    );
    if (frontmatterText.length > 0) {
      scanSkillTextContent("SKILL.md", frontmatterText, findings, { isSkillBody: false });
    }
    scanSkillTextContent("SKILL.md", body, findings, { isSkillBody: true });
  }

  if (frontmatter !== null && frontmatter.name !== dirName) {
    pushSkillFinding(findings, {
      ruleId: "name_dir_mismatch",
      severity: "error",
      file: "SKILL.md",
      evidence: `Frontmatter name '${frontmatter.name}' does not match directory '${dirName}'`,
      suggestion: "Rename the skill directory or frontmatter name so both match exactly.",
    });
  }

  checkOrchestratorConflict(dirName, frontmatter, findings);
  manifest.sort((a, b) => a.relPath.localeCompare(b.relPath));

  return {
    rootDir: realRootDir,
    entryPath: path.join(realRootDir, "SKILL.md"),
    frontmatter,
    body,
    assets,
    contentSha256: hashCanonicalJson(manifest),
    auditFindings: findings,
  };
}

function fallbackFrontmatter(dirName: string): SkillFrontmatter {
  const safeName = /^[a-z0-9][a-z0-9-]{0,63}$/u.test(dirName) ? dirName : "invalid-skill";
  return { name: safeName, description: "Invalid or missing SKILL.md frontmatter" };
}

interface LockEntry {
  readonly name: string;
  readonly relPath: string;
  readonly sha256?: string;
}

function collectLockEntries(raw: unknown): LockEntry[] {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return [];
  }
  const obj = raw as Record<string, unknown>;
  const container = Object.hasOwn(obj, "skills") ? obj.skills : obj;
  const entries: LockEntry[] = [];
  if (Array.isArray(container)) {
    for (const item of container) {
      if (typeof item === "object" && item !== null) {
        const rec = item as Record<string, unknown>;
        if (typeof rec.path === "string") {
          entries.push({
            name: typeof rec.name === "string" ? rec.name : path.basename(rec.path),
            relPath: rec.path,
            ...(typeof rec.sha256 === "string" ? { sha256: rec.sha256 } : {}),
          });
        }
      }
    }
    return entries;
  }
  if (typeof container === "object" && container !== null) {
    for (const [name, item] of Object.entries(container as Record<string, unknown>)) {
      if (typeof item === "object" && item !== null) {
        const rec = item as Record<string, unknown>;
        if (typeof rec.path === "string") {
          entries.push({
            name,
            relPath: rec.path,
            ...(typeof rec.sha256 === "string" ? { sha256: rec.sha256 } : {}),
          });
        }
      }
    }
  }
  return entries;
}

function scanSkillsRoot(
  repoRoot: string,
  skillsRoot: string,
  source: "repo_agents" | "global_agents",
  seenNames: Set<string>,
  bundles: ResolvedSkillBundle[],
): void {
  if (!existsSync(skillsRoot)) return;
  const realSkillsRoot = realpathSync(skillsRoot);
  for (const name of readdirSync(realSkillsRoot).sort()) {
    const dirPath = path.join(realSkillsRoot, name);
    const stat = lstatSync(dirPath);
    if ((!stat.isDirectory() && !stat.isSymbolicLink()) || seenNames.has(name)) {
      continue;
    }
    seenNames.add(name);
    const audited = auditSkillDirectory({
      repoPath: repoRoot,
      dirPath,
      allowedRoot: realSkillsRoot,
      expectedName: name,
    });
    const fallback = fallbackFrontmatter(name);
    bundles.push({
      name: audited.frontmatter?.name ?? fallback.name,
      rootDir: audited.rootDir,
      entryPath: audited.entryPath,
      frontmatter: audited.frontmatter ?? fallback,
      body: audited.body.slice(0, 2_000_000),
      assets: audited.assets.slice(0, MAX_FILES),
      contentSha256: audited.contentSha256,
      source,
      auditFindings: audited.auditFindings.slice(0, MAX_FILES),
    });
  }
}

/**
 * Discovers skills in order: `<repo>/.agents/skills/` -> optional global
 * `~/.agents/skills/` -> `<repo>/skills-lock.json` (relative paths strictly
 * inside `repoRoot`, verifying declared `sha256` digests).
 */
export function discoverAndAuditSkills(input: {
  readonly repoPath: string;
  readonly includeGlobal?: boolean;
  readonly globalSkillsDir?: string;
}): DiscoverSkillsResult {
  const realRepoRoot = realpathSync(path.resolve(input.repoPath));
  const bundles: ResolvedSkillBundle[] = [];
  const lockfileFindings: SkillAuditFinding[] = [];
  const seenNames = new Set<string>();

  scanSkillsRoot(
    realRepoRoot,
    path.join(realRepoRoot, ".agents", "skills"),
    "repo_agents",
    seenNames,
    bundles,
  );
  if (input.includeGlobal === true) {
    const globalDir = input.globalSkillsDir ?? path.join(homedir(), ".agents", "skills");
    scanSkillsRoot(realRepoRoot, globalDir, "global_agents", seenNames, bundles);
  }

  const lockPath = path.join(realRepoRoot, "skills-lock.json");
  if (!existsSync(lockPath)) {
    return { bundles, lockfileFindings };
  }

  let rawLock: unknown;
  try {
    rawLock = JSON.parse(readFileSync(lockPath, "utf8"));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    pushSkillFinding(lockfileFindings, {
      ruleId: "supply_chain_policy_bypass",
      severity: "error",
      file: "skills-lock.json",
      evidence: `Malformed skills-lock.json: ${msg}`,
      suggestion: "Fix JSON syntax in skills-lock.json.",
    });
    return { bundles, lockfileFindings };
  }

  for (const entry of collectLockEntries(rawLock)) {
    if (path.isAbsolute(entry.relPath) || entry.relPath.includes("\0")) {
      pushSkillFinding(lockfileFindings, {
        ruleId: "supply_chain_policy_bypass",
        severity: "error",
        file: "skills-lock.json",
        evidence: `Lockfile entry '${entry.name}' uses an absolute or invalid path: ${entry.relPath}`,
        suggestion: "Use relative paths strictly inside the repository root.",
      });
      continue;
    }
    const absTarget = path.resolve(realRepoRoot, entry.relPath);
    if (
      !isInsideRoot(realRepoRoot, absTarget) ||
      !existsSync(absTarget) ||
      !lstatSync(realpathSync(absTarget)).isDirectory()
    ) {
      pushSkillFinding(lockfileFindings, {
        ruleId: "symlink_escape",
        severity: "error",
        file: "skills-lock.json",
        evidence: `Lockfile entry '${entry.name}' escapes repository root or is not a directory: ${entry.relPath}`,
        suggestion: "Pin relative paths that resolve to existing directories inside the repo.",
      });
      continue;
    }
    const audited = auditSkillDirectory({
      repoPath: realRepoRoot,
      dirPath: absTarget,
      allowedRoot: realRepoRoot,
      expectedName: entry.name,
    });
    const entryFindings = [...audited.auditFindings];
    if (
      entry.sha256 !== undefined &&
      entry.sha256.trim().toLowerCase() !== audited.contentSha256.toLowerCase()
    ) {
      const mismatch: SkillAuditFinding = {
        ruleId: "supply_chain_policy_bypass",
        severity: "error",
        file: "skills-lock.json",
        evidence: `Lockfile sha256 mismatch for '${entry.name}': expected ${entry.sha256.slice(0, 16)}..., got ${audited.contentSha256.slice(0, 16)}...`,
        suggestion: "Update skills-lock.json only after reviewing changed skill files.",
      };
      entryFindings.push(mismatch);
      lockfileFindings.push(mismatch);
    }
    const fallback = fallbackFrontmatter(entry.name);
    bundles.push({
      name: audited.frontmatter?.name ?? fallback.name,
      rootDir: audited.rootDir,
      entryPath: audited.entryPath,
      frontmatter: audited.frontmatter ?? fallback,
      body: audited.body.slice(0, 2_000_000),
      assets: audited.assets.slice(0, MAX_FILES),
      contentSha256: audited.contentSha256,
      source: "lockfile",
      auditFindings: entryFindings.slice(0, MAX_FILES),
    });
  }

  return { bundles, lockfileFindings };
}
