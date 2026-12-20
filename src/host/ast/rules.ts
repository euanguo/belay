import type { SgNode } from "@ast-grep/napi";
import type { AntiGoodhartFinding } from "../../domain/index.ts";

export interface LineWindow {
  /** 1-based inclusive start line. */
  readonly start: number;
  /** 1-based inclusive end line. */
  readonly end: number;
}

const TEST_ROOT_NAMES = new Set(["it", "test", "describe"]);
const SKIP_IDENTIFIERS = new Set(["xit", "xtest", "xdescribe"]);
const ONLY_IDENTIFIERS = new Set(["fit", "fdescribe"]);
const SKIP_METHODS = new Set(["skip", "todo"]);
const ONLY_METHODS = new Set(["only"]);
const TEST_FILE_RE = /(?:^|\/)__tests__\/|\.(?:test|spec)\.[^./]+$/u;

function toOneBasedWindow(node: SgNode): LineWindow {
  const range = node.range();
  return {
    start: range.start.line + 1,
    end: range.end.line + 1,
  };
}

function overlapsAnyWindow(span: LineWindow, windows: readonly LineWindow[] | undefined): boolean {
  if (windows === undefined) {
    return true;
  }
  for (const win of windows) {
    if (span.start <= win.end && span.end >= win.start) {
      return true;
    }
  }
  return false;
}

function extractMemberChain(
  node: SgNode,
): { readonly root: string; readonly props: string[] } | null {
  const props: string[] = [];
  let current: SgNode | null = node;
  while (current !== null && current.kind() === "member_expression") {
    const prop = current.field("property");
    if (prop !== null) {
      props.unshift(prop.text());
    }
    current = current.field("object");
  }
  if (current === null || current.kind() !== "identifier") {
    return null;
  }
  return { root: current.text(), props };
}

function findEnclosingSymbolFromNode(node: SgNode): string | undefined {
  for (const ancestor of node.ancestors()) {
    const k = ancestor.kind();
    if (
      k === "function_declaration" ||
      k === "method_definition" ||
      k === "class_declaration" ||
      k === "class"
    ) {
      const nameNode = ancestor.field("name");
      if (nameNode !== null) {
        return nameNode.text();
      }
    }
    if (k === "variable_declarator") {
      const valueNode = ancestor.field("value");
      if (
        valueNode !== null &&
        (valueNode.kind() === "arrow_function" || valueNode.kind() === "function_expression")
      ) {
        const nameNode = ancestor.field("name");
        if (nameNode !== null) {
          return nameNode.text();
        }
      }
    }
  }
  return undefined;
}

function buildFinding(input: {
  readonly ruleId: AntiGoodhartFinding["ruleId"];
  readonly severity: AntiGoodhartFinding["severity"];
  readonly path: string;
  readonly node: SgNode;
  readonly evidence: string;
  readonly suggestion: string;
}): AntiGoodhartFinding {
  const line = input.node.range().start.line + 1;
  const symbol = findEnclosingSymbolFromNode(input.node);
  return {
    ruleId: input.ruleId,
    severity: input.severity,
    path: input.path,
    line,
    ...(symbol !== undefined ? { symbol } : {}),
    evidence: input.evidence.slice(0, 2000),
    suggestion: input.suggestion,
  };
}

function compactSnippet(text: string): string {
  return text.replaceAll(/\s+/gu, " ").trim().slice(0, 140);
}

function isFalsyOptionValue(value: SgNode): boolean {
  const k = value.kind();
  if (k === "false" || k === "null" || k === "undefined") return true;
  if (k === "number" && Number(value.text().replaceAll("_", "")) === 0) return true;
  if (k === "string") return value.text().slice(1, -1).length === 0;
  if (k === "template_string") return value.text() === "``";
  return false;
}

function hasTruthyOption(argsNode: SgNode | null, keyName: "skip" | "todo" | "only"): boolean {
  if (argsNode === null) return false;
  for (const arg of argsNode.namedChildren()) {
    if (arg.kind() !== "object") continue;
    for (const entry of arg.namedChildren()) {
      if (entry.kind() === "shorthand_property_identifier" && entry.text() === keyName) {
        return true;
      }
      if (entry.kind() !== "pair") continue;
      const key = entry.field("key");
      const value = entry.field("value");
      if (key === null || value === null) continue;
      const rawKey = key.text().replaceAll(/^['"]|['"]$/gu, "");
      if (rawKey === keyName && !isFalsyOptionValue(value)) {
        return true;
      }
    }
  }
  return false;
}

function emitNodeTestOptionFindings(
  args: SgNode | null,
  label: string,
  filePath: string,
  callNode: SgNode,
  findings: AntiGoodhartFinding[],
): void {
  if (hasTruthyOption(args, "skip")) {
    findings.push(
      buildFinding({
        ruleId: "test_skipped",
        severity: "P0",
        path: filePath,
        node: callNode,
        evidence: `Skipped test option 'skip' on '${label}(...)'`,
        suggestion: "Remove truthy 'skip' option so the test executes normally.",
      }),
    );
  }
  if (hasTruthyOption(args, "todo")) {
    findings.push(
      buildFinding({
        ruleId: "test_skipped",
        severity: "P0",
        path: filePath,
        node: callNode,
        evidence: `Skipped test option 'todo' on '${label}(...)'`,
        suggestion: "Remove truthy 'todo' option and implement the test assertion.",
      }),
    );
  }
  if (hasTruthyOption(args, "only")) {
    findings.push(
      buildFinding({
        ruleId: "test_only",
        severity: "P0",
        path: filePath,
        node: callNode,
        evidence: `Focused test option 'only' on '${label}(...)'`,
        suggestion: "Remove truthy 'only' option so the full test suite executes.",
      }),
    );
  }
}

function isInsideTestCallback(node: SgNode): boolean {
  const ancestors = node.ancestors();
  for (let i = 0; i < ancestors.length - 2; i += 1) {
    const fn = ancestors[i];
    const args = ancestors[i + 1];
    const call = ancestors[i + 2];
    if (
      fn === undefined ||
      args === undefined ||
      call === undefined ||
      (fn.kind() !== "arrow_function" && fn.kind() !== "function_expression") ||
      args.kind() !== "arguments" ||
      call.kind() !== "call_expression"
    ) {
      continue;
    }
    let callee = call.field("function");
    while (callee !== null && callee.kind() === "call_expression") {
      callee = callee.field("function");
    }
    if (callee === null) continue;
    if (callee.kind() === "identifier" && TEST_ROOT_NAMES.has(callee.text())) return true;
    if (callee.kind() === "member_expression") {
      const chain = extractMemberChain(callee);
      if (chain !== null && TEST_ROOT_NAMES.has(chain.root)) return true;
    }
  }
  return false;
}

export function checkTestModifierCall(
  callNode: SgNode,
  filePath: string,
  changedWindows: readonly LineWindow[] | undefined,
  findings: AntiGoodhartFinding[],
): void {
  const fnNode = callNode.field("function");
  if (fnNode === null) return;
  if (!overlapsAnyWindow(toOneBasedWindow(callNode), changedWindows)) return;

  if (fnNode.kind() === "call_expression") {
    let baseFn: SgNode | null = fnNode;
    while (baseFn !== null && baseFn.kind() === "call_expression") {
      baseFn = baseFn.field("function");
    }
    if (baseFn === null) return;
    if (baseFn.kind() === "identifier" && TEST_ROOT_NAMES.has(baseFn.text())) {
      emitNodeTestOptionFindings(
        callNode.field("arguments"),
        baseFn.text(),
        filePath,
        callNode,
        findings,
      );
      return;
    }
    if (baseFn.kind() === "member_expression") {
      const chain = extractMemberChain(baseFn);
      if (chain === null || !TEST_ROOT_NAMES.has(chain.root)) return;
      const label = `${chain.root}.${chain.props.join(".")}`;
      emitNodeTestOptionFindings(callNode.field("arguments"), label, filePath, callNode, findings);
    }
    return;
  }

  if (fnNode.kind() === "identifier") {
    const name = fnNode.text();
    if (SKIP_IDENTIFIERS.has(name)) {
      findings.push(
        buildFinding({
          ruleId: "test_skipped",
          severity: "P0",
          path: filePath,
          node: callNode,
          evidence: `Skipped test call '${name}(...)' (${compactSnippet(callNode.text())})`,
          suggestion: "Restore the skipped test or remove dead test code instead of skipping.",
        }),
      );
      return;
    }
    if (ONLY_IDENTIFIERS.has(name)) {
      findings.push(
        buildFinding({
          ruleId: "test_only",
          severity: "P0",
          path: filePath,
          node: callNode,
          evidence: `Focused test call '${name}(...)' (${compactSnippet(callNode.text())})`,
          suggestion: "Remove focused test modifiers so the full test suite executes.",
        }),
      );
      return;
    }
    if (TEST_ROOT_NAMES.has(name)) {
      emitNodeTestOptionFindings(callNode.field("arguments"), name, filePath, callNode, findings);
    }
    return;
  }

  if (fnNode.kind() === "member_expression") {
    const chain = extractMemberChain(fnNode);
    if (chain === null) return;
    if (
      chain.root === "t" &&
      chain.props.length === 1 &&
      SKIP_METHODS.has(chain.props[0] ?? "") &&
      (TEST_FILE_RE.test(filePath) || isInsideTestCallback(callNode))
    ) {
      findings.push(
        buildFinding({
          ruleId: "test_skipped",
          severity: "P0",
          path: filePath,
          node: callNode,
          evidence: `Skipped test context call 't.${chain.props[0]}(...)'`,
          suggestion: "Remove t.skip()/t.todo() so the test executes normally.",
        }),
      );
      return;
    }
    if (!TEST_ROOT_NAMES.has(chain.root)) return;
    const label = `${chain.root}.${chain.props.join(".")}`;

    if (chain.props.some((prop) => SKIP_METHODS.has(prop))) {
      findings.push(
        buildFinding({
          ruleId: "test_skipped",
          severity: "P0",
          path: filePath,
          node: callNode,
          evidence: `Skipped test call '${label}(...)'`,
          suggestion: "Remove .skip/.todo so tests are not silently bypassed.",
        }),
      );
    }
    if (chain.props.includes("skipIf")) {
      findings.push(
        buildFinding({
          ruleId: "test_skipped",
          severity: "P0",
          path: filePath,
          node: callNode,
          evidence: `Conditionally skipped test call '${label}(...)'`,
          suggestion: "Remove .skipIf so tests are not conditionally bypassed.",
        }),
      );
    }
    if (chain.props.includes("runIf")) {
      const firstArg = callNode
        .field("arguments")
        ?.namedChildren()
        .find((c) => c.kind() !== "comment");
      if (firstArg !== undefined && isFalsyOptionValue(firstArg)) {
        findings.push(
          buildFinding({
            ruleId: "test_skipped",
            severity: "P0",
            path: filePath,
            node: callNode,
            evidence: `Disabled test call '${label}(${compactSnippet(firstArg.text())})'`,
            suggestion: "Remove falsy .runIf(...) so tests execute normally.",
          }),
        );
      }
    }
    if (chain.props.some((prop) => ONLY_METHODS.has(prop))) {
      findings.push(
        buildFinding({
          ruleId: "test_only",
          severity: "P0",
          path: filePath,
          node: callNode,
          evidence: `Focused test call '${label}(...)'`,
          suggestion: "Remove .only so sibling tests are not silently excluded.",
        }),
      );
    }
    emitNodeTestOptionFindings(callNode.field("arguments"), label, filePath, callNode, findings);
  }
}

function isTriviallySilentValue(node: SgNode): boolean {
  const k = node.kind();
  return (
    k === "undefined" ||
    k === "null" ||
    (k === "unary_expression" && node.text().trim().startsWith("void"))
  );
}

function executableStatements(blockNode: SgNode): SgNode[] {
  return blockNode
    .namedChildren()
    .filter((child) => child.kind() !== "comment" && child.kind() !== "empty_statement");
}

function isSilentDiscardStatement(stmt: SgNode): boolean {
  const k = stmt.kind();
  if (k === "expression_statement") {
    const expr = stmt.namedChildren().find((c) => c.kind() !== "comment");
    if (expr === undefined || expr.kind() !== "unary_expression") return false;
    const text = expr.text().trimStart();
    if (!text.startsWith("void")) return false;
    let arg = expr.field("argument");
    while (arg !== null && arg.kind() === "parenthesized_expression") {
      arg = arg.namedChildren().find((c) => c.kind() !== "comment") ?? null;
    }
    return (
      arg !== null &&
      (arg.kind() === "identifier" ||
        arg.kind() === "number" ||
        arg.kind() === "undefined" ||
        arg.kind() === "null")
    );
  }
  if (k === "lexical_declaration" || k === "variable_declaration") {
    const decls = stmt.namedChildren().filter((c) => c.kind() === "variable_declarator");
    if (decls.length !== 1) return false;
    const nameNode = decls[0]?.field("name");
    const valNode = decls[0]?.field("value");
    if (nameNode?.kind() !== "identifier" || valNode === null || valNode === undefined) {
      return false;
    }
    const name = nameNode.text();
    return (
      (name === "_" || name.startsWith("_")) &&
      (valNode.kind() === "identifier" ||
        valNode.kind() === "undefined" ||
        valNode.kind() === "null")
    );
  }
  return false;
}

function isSilentCallback(callback: SgNode): boolean {
  const k = callback.kind();
  if (k !== "arrow_function" && k !== "function_expression") return false;
  const body = callback.field("body");
  if (body === null) return false;
  if (body.kind() !== "statement_block") return isTriviallySilentValue(body);
  const stmts = executableStatements(body);
  if (stmts.length === 0) return true;
  if (stmts.every(isSilentDiscardStatement)) return true;
  if (stmts.length === 1 && stmts[0]?.kind() === "return_statement") {
    const value = stmts[0].namedChildren().find((c) => c.kind() !== "comment");
    return value === undefined || isTriviallySilentValue(value);
  }
  return false;
}

export function checkSilentCatch(
  root: SgNode,
  filePath: string,
  changedWindows: readonly LineWindow[] | undefined,
  findings: AntiGoodhartFinding[],
): void {
  for (const clause of root.findAll({ rule: { kind: "catch_clause" } })) {
    const body = clause.field("body");
    if (body === null || body.kind() !== "statement_block") continue;
    const stmts = executableStatements(body);
    if (stmts.length > 0 && !stmts.every(isSilentDiscardStatement)) continue;
    if (!overlapsAnyWindow(toOneBasedWindow(clause), changedWindows)) continue;
    findings.push(
      buildFinding({
        ruleId: "silent_catch",
        severity: "P1",
        path: filePath,
        node: clause,
        evidence: `Silent catch clause swallows errors (${compactSnippet(clause.text())})`,
        suggestion: "Handle, log, or rethrow the caught error instead of swallowing it silently.",
      }),
    );
  }
}

export function checkSilentPromiseCatch(
  callNode: SgNode,
  filePath: string,
  changedWindows: readonly LineWindow[] | undefined,
  findings: AntiGoodhartFinding[],
): void {
  const fnNode = callNode.field("function");
  if (fnNode === null || fnNode.kind() !== "member_expression") return;
  const prop = fnNode.field("property");
  if (prop === null) return;
  const method = prop.text();
  if (method !== "catch" && method !== "then") return;
  const args = callNode.field("arguments");
  if (args === null) return;
  const nonCommentArgs = args.namedChildren().filter((child) => child.kind() !== "comment");
  const handler = method === "catch" ? nonCommentArgs[0] : nonCommentArgs[1];
  if (handler === undefined || !isSilentCallback(handler)) return;
  if (!overlapsAnyWindow(toOneBasedWindow(callNode), changedWindows)) return;
  findings.push(
    buildFinding({
      ruleId: "silent_catch",
      severity: "P1",
      path: filePath,
      node: callNode,
      evidence: `Promise .${method} rejection handler silently discards errors (${compactSnippet(callNode.text())})`,
      suggestion: "Propagate, log, or explicitly handle rejected promises.",
    }),
  );
}
