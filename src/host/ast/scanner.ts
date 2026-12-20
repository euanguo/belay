import type { AntiGoodhartFinding } from "../../domain/index.ts";
import { loadAstGrep, resolveLanguageForPath } from "./engine.ts";
import { inspectLoopAssertion, isAssertionCall } from "./loop-assertions.ts";
import {
  checkSilentCatch,
  checkSilentPromiseCatch,
  checkTestModifierCall,
  type LineWindow,
} from "./rules.ts";

export type { LineWindow };

export interface AssertionCountResult {
  readonly count: number;
  readonly unloopedCount: number;
  readonly effectiveCount: number;
  readonly hasLoopContainedAssertion: boolean;
  readonly hasDynamicLoopAssertion: boolean;
  readonly available: boolean;
}

/**
 * Counts AST assertion calls (`expect(...)`, `assert(...)`, `assert.<fn>(...)`,
 * `t.assert.<fn>(...)`) and checks whether any non-empty loop or `.each(...)`
 * callback contains an assertion referencing a loop parameter.
 */
export async function countAssertions(
  code: string,
  filePath: string,
): Promise<AssertionCountResult> {
  const resolved = await resolveLanguageForPath(filePath);
  if (!resolved.available || !resolved.isScriptLike) {
    return {
      count: 0,
      unloopedCount: 0,
      effectiveCount: 0,
      hasLoopContainedAssertion: false,
      hasDynamicLoopAssertion: false,
      available: false,
    };
  }
  const sg = await loadAstGrep();
  const root = sg.parse(resolved.language, code).root();
  let count = 0;
  let unloopedCount = 0;
  let effectiveCount = 0;
  let hasLoopContainedAssertion = false;
  let hasDynamicLoopAssertion = false;
  for (const callNode of root.findAll({ rule: { kind: "call_expression" } })) {
    if (!isAssertionCall(callNode)) continue;
    count += 1;
    const loopInfo = inspectLoopAssertion(callNode);
    if (!loopInfo.inLoop) {
      unloopedCount += 1;
      effectiveCount += 1;
      continue;
    }
    if (loopInfo.isEmptyLoop) {
      continue;
    }
    if (loopInfo.validLoopAssertion) {
      hasLoopContainedAssertion = true;
      if (loopInfo.knownCount === null) {
        hasDynamicLoopAssertion = true;
        effectiveCount += 1;
      } else {
        effectiveCount += loopInfo.knownCount;
      }
    } else {
      effectiveCount += 1;
    }
  }
  return {
    count,
    unloopedCount,
    effectiveCount,
    hasLoopContainedAssertion,
    hasDynamicLoopAssertion,
    available: true,
  };
}

/** Returns the enclosing function, method, or class name covering a 1-based line, if any. */
export async function findEnclosingSymbol(
  code: string,
  filePath: string,
  line1Based: number,
): Promise<string | undefined> {
  const resolved = await resolveLanguageForPath(filePath);
  if (!resolved.available || !resolved.isScriptLike || line1Based < 1) {
    return undefined;
  }
  const sg = await loadAstGrep();
  const root = sg.parse(resolved.language, code).root();
  const targetLine = line1Based - 1;
  const candidates = [
    ...root.findAll({ rule: { kind: "function_declaration" } }),
    ...root.findAll({ rule: { kind: "method_definition" } }),
    ...root.findAll({ rule: { kind: "class_declaration" } }),
    ...root.findAll({ rule: { kind: "variable_declarator" } }),
  ];

  let bestName: string | undefined;
  let bestSpan = Number.POSITIVE_INFINITY;
  for (const node of candidates) {
    if (node.kind() === "variable_declarator") {
      const value = node.field("value");
      if (
        value === null ||
        (value.kind() !== "arrow_function" && value.kind() !== "function_expression")
      ) {
        continue;
      }
    }
    const range = node.range();
    if (targetLine < range.start.line || targetLine > range.end.line) continue;
    const span = range.end.index - range.start.index;
    const nameNode = node.field("name");
    if (nameNode !== null && span < bestSpan) {
      bestSpan = span;
      bestName = nameNode.text();
    }
  }
  return bestName;
}

/**
 * Scans a single file with `@ast-grep/napi` for Anti-Goodhart violations.
 * When `changedWindows` is provided (1-based inclusive), only AST nodes overlapping
 * those windows are emitted. Missing optional grammars emit `language_parser_unavailable`.
 */
export async function scanSingleFileAntiGoodhart(
  filePath: string,
  content: string,
  changedWindows?: readonly LineWindow[],
): Promise<AntiGoodhartFinding[]> {
  const resolved = await resolveLanguageForPath(filePath);
  if (!resolved.available) {
    if (resolved.language === null) {
      return [];
    }
    return [
      {
        ruleId: "language_parser_unavailable",
        severity: "P1",
        path: filePath,
        evidence: `Optional tree-sitter grammar for '${resolved.language}' is not installed`,
        suggestion: `Install @ast-grep/lang-${resolved.language} or review this file manually (use --strict-langs to fail hard).`,
      },
    ];
  }
  if (!resolved.isScriptLike) {
    return [];
  }

  const sg = await loadAstGrep();
  const root = sg.parse(resolved.language, content).root();
  const findings: AntiGoodhartFinding[] = [];

  for (const callNode of root.findAll({ rule: { kind: "call_expression" } })) {
    checkTestModifierCall(callNode, filePath, changedWindows, findings);
    checkSilentPromiseCatch(callNode, filePath, changedWindows, findings);
  }
  checkSilentCatch(root, filePath, changedWindows, findings);
  findings.sort((a, b) => (a.line ?? 0) - (b.line ?? 0) || a.ruleId.localeCompare(b.ruleId));

  return findings;
}
