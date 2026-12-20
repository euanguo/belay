import { createRequire } from "node:module";
import path from "node:path";
import type { DynamicLangRegistrations, Lang, SgRoot } from "@ast-grep/napi";

export type AstEngineErrorCode = "AST_ENGINE_UNAVAILABLE";

export class AstEngineError extends Error {
  readonly code: AstEngineErrorCode;

  constructor(code: AstEngineErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "AstEngineError";
    this.code = code;
  }
}

export interface AstGrepModule {
  readonly Lang: typeof Lang;
  parse(lang: string, src: string): SgRoot;
  registerDynamicLanguage(langs: DynamicLangRegistrations): void;
}

type DynamicAstLanguage = "rust" | "go" | "python";

export type LanguageResolution =
  | {
      readonly available: true;
      readonly language: string;
      readonly isBuiltin: boolean;
      readonly isScriptLike: boolean;
    }
  | { readonly available: false; readonly language: DynamicAstLanguage }
  | { readonly available: false; readonly language: null };

interface DynamicLangSpec {
  readonly name: DynamicAstLanguage;
  readonly packageName: string;
  readonly extensions: readonly string[];
}

const DYNAMIC_LANG_SPECS: readonly DynamicLangSpec[] = [
  { name: "rust", packageName: "@ast-grep/lang-rust", extensions: [".rs"] },
  { name: "go", packageName: "@ast-grep/lang-go", extensions: [".go"] },
  { name: "python", packageName: "@ast-grep/lang-python", extensions: [".py"] },
];

const JS_TS_EXTENSIONS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"]);
const TSX_EXTENSIONS = new Set([".jsx", ".tsx"]);
const TS_EXTENSIONS = new Set([".ts", ".mts", ".cts"]);
const DYNAMIC_BY_EXT = new Map<string, DynamicAstLanguage>([
  [".rs", "rust"],
  [".go", "go"],
  [".py", "python"],
]);

const nodeRequire = createRequire(import.meta.url);

let cachedModulePromise: Promise<AstGrepModule> | null = null;
let cachedDynamicPromise: Promise<ReadonlySet<DynamicAstLanguage>> | null = null;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Lazily loads `@ast-grep/napi` strictly within `src/host/ast/`.
 * Fails closed with `AstEngineError("AST_ENGINE_UNAVAILABLE", ...)` when missing or unusable.
 */
export function loadAstGrep(): Promise<AstGrepModule> {
  if (cachedModulePromise === null) {
    cachedModulePromise = (async () => {
      try {
        const mod: unknown = await import("@ast-grep/napi");
        if (
          !isRecord(mod) ||
          !isRecord(mod.Lang) ||
          typeof mod.parse !== "function" ||
          typeof mod.registerDynamicLanguage !== "function"
        ) {
          throw new AstEngineError(
            "AST_ENGINE_UNAVAILABLE",
            "@ast-grep/napi loaded without expected Lang/parse/registerDynamicLanguage exports",
          );
        }
        return mod as unknown as AstGrepModule;
      } catch (error) {
        if (error instanceof AstEngineError) {
          throw error;
        }
        const detail = error instanceof Error ? error.message : String(error);
        throw new AstEngineError(
          "AST_ENGINE_UNAVAILABLE",
          `@ast-grep/napi is unavailable; install optional dependency to enable AST auditing (${detail})`,
          { cause: error },
        );
      }
    })();
  }
  return cachedModulePromise;
}

function tryLoadDynamicRegistration(spec: DynamicLangSpec): Record<string, unknown> | null {
  try {
    const loaded: unknown = nodeRequire(spec.packageName);
    if (!isRecord(loaded)) {
      return null;
    }
    const candidate = isRecord(loaded.default) ? loaded.default : loaded;
    if (typeof candidate.libraryPath === "string" && Array.isArray(candidate.extensions)) {
      return candidate;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Registers optional non-builtin tree-sitter grammars (rust, go, python)
 * via a singleton Promise calling `registerDynamicLanguage(...)` at most once per process.
 */
function ensureDynamicLanguages(sg: AstGrepModule): Promise<ReadonlySet<DynamicAstLanguage>> {
  if (cachedDynamicPromise === null) {
    cachedDynamicPromise = (async () => {
      const registrations: DynamicLangRegistrations = {};
      const registered = new Set<DynamicAstLanguage>();
      for (const spec of DYNAMIC_LANG_SPECS) {
        const reg = tryLoadDynamicRegistration(spec);
        if (reg !== null) {
          registrations[spec.name] = reg as unknown as DynamicLangRegistrations[string];
          registered.add(spec.name);
        }
      }
      if (registered.size > 0) {
        try {
          sg.registerDynamicLanguage(registrations);
        } catch {
          return new Set<DynamicAstLanguage>();
        }
      }
      return registered;
    })();
  }
  return cachedDynamicPromise;
}

/** Resolves the `@ast-grep/napi` grammar for a repo-relative or absolute file path. */
export async function resolveLanguageForPath(filePath: string): Promise<LanguageResolution> {
  const sg = await loadAstGrep();
  const ext = path.extname(filePath).toLowerCase();

  if (TSX_EXTENSIONS.has(ext)) {
    return { available: true, language: sg.Lang.Tsx, isBuiltin: true, isScriptLike: true };
  }
  if (TS_EXTENSIONS.has(ext)) {
    return { available: true, language: sg.Lang.TypeScript, isBuiltin: true, isScriptLike: true };
  }
  if (JS_TS_EXTENSIONS.has(ext)) {
    return { available: true, language: sg.Lang.JavaScript, isBuiltin: true, isScriptLike: true };
  }
  if (ext === ".html") {
    return { available: true, language: sg.Lang.Html, isBuiltin: true, isScriptLike: false };
  }
  if (ext === ".css") {
    return { available: true, language: sg.Lang.Css, isBuiltin: true, isScriptLike: false };
  }

  const dynamicLang = DYNAMIC_BY_EXT.get(ext);
  if (dynamicLang !== undefined) {
    const loaded = await ensureDynamicLanguages(sg);
    if (loaded.has(dynamicLang)) {
      return { available: true, language: dynamicLang, isBuiltin: false, isScriptLike: false };
    }
    return { available: false, language: dynamicLang };
  }

  return { available: false, language: null };
}
