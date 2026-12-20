import type {
  ArtifactFingerprint,
  ResolvedSkillBundle,
  SkillAuditFinding,
} from "../domain/index.ts";

/**
 * Single machine-physics boundary routed explicitly by `hostId`.
 * Preserves multi-host separation (e.g. remote IDE/cloud workers never read repo disk on server).
 */
export interface HostPort {
  captureFingerprint(input: { readonly repoPath: string }): Promise<ArtifactFingerprint>;
  listSkills(input: {
    readonly repoPath: string;
    readonly presetDirs?: readonly string[];
    readonly includeGlobal?: boolean;
  }): Promise<
    readonly Pick<
      ResolvedSkillBundle,
      "name" | "rootDir" | "entryPath" | "frontmatter" | "source"
    >[]
  >;
  resolveSkillBundles(input: {
    readonly repoPath: string;
    readonly names: readonly string[];
    readonly presetDirs?: readonly string[];
  }): Promise<readonly ResolvedSkillBundle[]>;
  auditSkillDirectory(input: {
    readonly repoPath: string;
    readonly dirPath: string;
  }): Promise<readonly SkillAuditFinding[]>;
}

export interface HostRouter {
  forHost(hostId: string): HostPort;
  /** Explicit host wins; fail-closed if multiple active hosts exist with no anchor. */
  resolveDefaultHostId(preferredHostId?: string | null): Promise<string>;
}
