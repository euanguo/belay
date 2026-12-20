import type { SgNode } from "@ast-grep/napi";

const LOOP_KINDS = new Set([
  "for_statement",
  "for_in_statement",
  "while_statement",
  "do_statement",
]);

function extractMemberChainRootAndProps(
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

export function isAssertionCall(callNode: SgNode): boolean {
  const fnNode = callNode.field("function");
  if (fnNode === null) return false;
  if (fnNode.kind() === "identifier") {
    const name = fnNode.text();
    return name === "expect" || name === "assert";
  }
  if (fnNode.kind() === "member_expression") {
    const chain = extractMemberChainRootAndProps(fnNode);
    if (chain === null) return false;
    if (chain.root === "assert" && chain.props.length >= 1) return true;
    if (chain.root === "t" && chain.props[0] === "assert" && chain.props.length >= 2) return true;
  }
  return false;
}

function unwrapExpression(node: SgNode): SgNode {
  let current = node;
  while (true) {
    const k = current.kind();
    if (
      k === "parenthesized_expression" ||
      k === "as_expression" ||
      k === "satisfies_expression" ||
      k === "non_null_expression" ||
      k === "expression_statement"
    ) {
      const child = current.namedChildren().find((c) => c.kind() !== "comment");
      if (child !== undefined) {
        current = child;
        continue;
      }
    }
    return current;
  }
}

function parseNumericLiteral(node: SgNode): number | null {
  const unwrapped = unwrapExpression(node);
  const k = unwrapped.kind();
  if (k === "number") {
    const val = Number(unwrapped.text().replaceAll("_", ""));
    return Number.isFinite(val) ? val : null;
  }
  if (k === "unary_expression") {
    const text = unwrapped.text().trim();
    if (text.startsWith("-") || text.startsWith("+")) {
      const val = Number(text.replaceAll("_", ""));
      return Number.isFinite(val) ? val : null;
    }
  }
  return null;
}

interface IterableAnalysis {
  readonly empty: boolean;
  /** Exact iteration count when statically known; `null` for dynamic non-empty iterables. */
  readonly knownCount: number | null;
}

function analyzeIterableExpression(rawNode: SgNode | null): IterableAnalysis {
  if (rawNode === null) {
    return { empty: false, knownCount: null };
  }
  const node = unwrapExpression(rawNode);
  const k = node.kind();
  if (k === "array") {
    const items = node.namedChildren().filter((c) => c.kind() !== "comment");
    if (items.length === 0) return { empty: true, knownCount: 0 };
    const hasSpread = items.some((c) => c.kind() === "spread_element");
    return hasSpread
      ? { empty: false, knownCount: null }
      : { empty: false, knownCount: items.length };
  }
  if (k === "string") {
    const inner = node.text().slice(1, -1);
    return inner.length === 0
      ? { empty: true, knownCount: 0 }
      : { empty: false, knownCount: inner.length };
  }
  if (k === "template_string") {
    return node.text() === "``"
      ? { empty: true, knownCount: 0 }
      : { empty: false, knownCount: null };
  }
  if (k === "object") {
    const props = node.namedChildren().filter((c) => c.kind() !== "comment");
    return props.length === 0
      ? { empty: true, knownCount: 0 }
      : { empty: false, knownCount: props.length };
  }
  if (k === "new_expression" || k === "call_expression") {
    const callee = k === "new_expression" ? node.field("constructor") : node.field("function");
    const calleeName = callee?.text();
    if (calleeName === "Array" || calleeName === "Set" || calleeName === "Map") {
      const argsNode = node.field("arguments");
      const args = argsNode?.namedChildren().filter((c) => c.kind() !== "comment") ?? [];
      if (args.length === 0) {
        return { empty: true, knownCount: 0 };
      }
      if (calleeName === "Array" && args.length === 1 && args[0] !== undefined) {
        const len = parseNumericLiteral(args[0]);
        if (len !== null) {
          return len <= 0
            ? { empty: true, knownCount: 0 }
            : { empty: false, knownCount: Math.floor(len) };
        }
      }
    }
  }
  return { empty: false, knownCount: null };
}

function isFalsyCondition(rawCond: SgNode | null): boolean {
  if (rawCond === null) return false;
  const cond = unwrapExpression(rawCond);
  const k = cond.kind();
  if (k === "false" || k === "null" || k === "undefined") return true;
  if (k === "number" && Number(cond.text().replaceAll("_", "")) === 0) return true;
  if (k === "string" && cond.text().slice(1, -1).length === 0) return true;
  if (k === "template_string" && cond.text() === "``") return true;
  return false;
}

function extractForInitNumeric(
  initializer: SgNode | null,
): { readonly name: string; readonly value: number } | null {
  if (initializer === null) return null;
  const unwrapped = unwrapExpression(initializer);
  if (unwrapped.kind() === "assignment_expression") {
    const left = unwrapped.field("left");
    const right = unwrapped.field("right");
    if (left?.kind() === "identifier" && right !== null) {
      const value = parseNumericLiteral(right);
      if (value !== null) return { name: left.text(), value };
    }
    return null;
  }
  if (unwrapped.kind() === "lexical_declaration" || unwrapped.kind() === "variable_declaration") {
    const decl = unwrapped.namedChildren().find((c) => c.kind() === "variable_declarator");
    if (decl === undefined) return null;
    const nameNode = decl.field("name");
    const valNode = decl.field("value");
    if (nameNode?.kind() === "identifier" && valNode !== null) {
      const value = parseNumericLiteral(valNode);
      if (value !== null) return { name: nameNode.text(), value };
    }
  }
  return null;
}

function analyzeForLoop(loopNode: SgNode): IterableAnalysis {
  const rawCond = loopNode.field("condition");
  if (rawCond === null) return { empty: false, knownCount: null };
  if (isFalsyCondition(rawCond)) return { empty: true, knownCount: 0 };
  const cond = unwrapExpression(rawCond);
  if (cond.kind() !== "binary_expression") return { empty: false, knownCount: null };
  const left = cond.field("left");
  const op = cond.field("operator")?.text();
  const right = cond.field("right");
  if (left === null || op === undefined || right === null) {
    return { empty: false, knownCount: null };
  }
  const rightNum = parseNumericLiteral(right);
  if (rightNum === null) return { empty: false, knownCount: null };
  const init = extractForInitNumeric(loopNode.field("initializer"));
  if (op === "<" && rightNum === 0 && (init === null || init.value >= 0)) {
    return { empty: true, knownCount: 0 };
  }
  if (init !== null && left.kind() === "identifier" && left.text() === init.name) {
    let count: number | null = null;
    if (op === "<") count = rightNum - init.value;
    else if (op === "<=") count = rightNum - init.value + 1;
    else if (op === ">") count = init.value - rightNum;
    else if (op === ">=") count = init.value - rightNum + 1;
    if (count !== null) {
      return count <= 0
        ? { empty: true, knownCount: 0 }
        : { empty: false, knownCount: Math.floor(count) };
    }
  }
  return { empty: false, knownCount: null };
}

function collectBoundNames(target: SgNode | null): Set<string> {
  const names = new Set<string>();
  if (target === null) return names;
  if (target.kind() === "identifier") {
    names.add(target.text());
    return names;
  }
  for (const id of target.findAll({ rule: { kind: "identifier" } })) {
    names.add(id.text());
  }
  for (const id of target.findAll({ rule: { kind: "shorthand_property_identifier_pattern" } })) {
    names.add(id.text());
  }
  return names;
}

function assertionReferencesAnyName(assertionNode: SgNode, names: ReadonlySet<string>): boolean {
  if (names.size === 0) return true;
  for (const id of assertionNode.findAll({ rule: { kind: "identifier" } })) {
    if (names.has(id.text())) return true;
  }
  return false;
}

function extractCallbackParamNames(callbackNode: SgNode): Set<string> {
  const names = new Set<string>();
  const singleParam = callbackNode.field("parameter");
  if (singleParam !== null) {
    for (const n of collectBoundNames(singleParam)) names.add(n);
  }
  const params = callbackNode.field("parameters");
  if (params !== null) {
    for (const param of params.namedChildren()) {
      const pattern = param.field("pattern") ?? param;
      for (const n of collectBoundNames(pattern)) names.add(n);
    }
  }
  return names;
}

export interface LoopAssertionInfo {
  readonly inLoop: boolean;
  readonly isEmptyLoop: boolean;
  readonly validLoopAssertion: boolean;
  readonly knownCount: number | null;
}

function findEnclosingEachAnalysis(assertionNode: SgNode): LoopAssertionInfo | null {
  const ancestors = assertionNode.ancestors();
  for (let i = 0; i < ancestors.length - 2; i += 1) {
    const candidateFn = ancestors[i];
    const argsNode = ancestors[i + 1];
    const outerCall = ancestors[i + 2];
    if (
      candidateFn === undefined ||
      argsNode === undefined ||
      outerCall === undefined ||
      (candidateFn.kind() !== "arrow_function" && candidateFn.kind() !== "function_expression") ||
      argsNode.kind() !== "arguments" ||
      outerCall.kind() !== "call_expression"
    ) {
      continue;
    }
    const outerFn = outerCall.field("function");
    if (outerFn === null) continue;
    const isCurried = outerFn.kind() === "call_expression";
    const calleeToCheck = isCurried ? outerFn.field("function") : outerFn;
    if (calleeToCheck !== null && calleeToCheck.kind() === "member_expression") {
      const prop = calleeToCheck.field("property");
      if (prop !== null && prop.text() === "each") {
        const eachArgs = isCurried ? outerFn.field("arguments") : null;
        const firstArg = eachArgs?.namedChildren().find((c) => c.kind() !== "comment") ?? null;
        const analysis = analyzeIterableExpression(firstArg);
        if (analysis.empty) {
          return { inLoop: true, isEmptyLoop: true, validLoopAssertion: false, knownCount: 0 };
        }
        const params = extractCallbackParamNames(candidateFn);
        const refsParam = assertionReferencesAnyName(assertionNode, params);
        return {
          inLoop: true,
          isEmptyLoop: false,
          validLoopAssertion: refsParam,
          knownCount: analysis.knownCount,
        };
      }
    }
  }
  return null;
}

export function inspectLoopAssertion(assertionNode: SgNode): LoopAssertionInfo {
  for (const ancestor of assertionNode.ancestors()) {
    const kind = String(ancestor.kind());
    if (!LOOP_KINDS.has(kind)) continue;
    if (kind === "for_in_statement") {
      const analysis = analyzeIterableExpression(ancestor.field("right"));
      if (analysis.empty) {
        return { inLoop: true, isEmptyLoop: true, validLoopAssertion: false, knownCount: 0 };
      }
      const bound = collectBoundNames(ancestor.field("left"));
      const refsBound = assertionReferencesAnyName(assertionNode, bound);
      return {
        inLoop: true,
        isEmptyLoop: false,
        validLoopAssertion: refsBound,
        knownCount: analysis.knownCount,
      };
    }
    if (kind === "for_statement") {
      const analysis = analyzeForLoop(ancestor);
      if (analysis.empty) {
        return { inLoop: true, isEmptyLoop: true, validLoopAssertion: false, knownCount: 0 };
      }
      const init = extractForInitNumeric(ancestor.field("initializer"));
      const bound = init !== null ? new Set([init.name]) : new Set<string>();
      const refsBound = assertionReferencesAnyName(assertionNode, bound);
      return {
        inLoop: true,
        isEmptyLoop: false,
        validLoopAssertion: refsBound,
        knownCount: analysis.knownCount,
      };
    }
    if (kind === "while_statement") {
      if (isFalsyCondition(ancestor.field("condition"))) {
        return { inLoop: true, isEmptyLoop: true, validLoopAssertion: false, knownCount: 0 };
      }
      return { inLoop: true, isEmptyLoop: false, validLoopAssertion: true, knownCount: null };
    }
    return { inLoop: true, isEmptyLoop: false, validLoopAssertion: true, knownCount: null };
  }
  const eachInfo = findEnclosingEachAnalysis(assertionNode);
  if (eachInfo !== null) return eachInfo;
  return { inLoop: false, isEmptyLoop: false, validLoopAssertion: false, knownCount: null };
}
