// What a call calls (slice 53a). `registerProcessor("p", P)` is also written `globalThis.registerProcessor("p", P)`,
// `(0, registerProcessor)("p", P)` and `registerProcessor.call(null, "p", P)`, and `eval("x")` in TypeScript also
// `(eval as any)("x")`, of which the compiler leaves `eval("x")`.
import * as t from "@babel/types";

type Maybe = t.Node | null | undefined;

/** The expression without what only TypeScript reads: `(eval as any)`, `eval!`, `<any>eval`, `eval satisfies Reader`. */
export function withoutTypes(node: t.Node): t.Node {
  let at = node;
  while (
    t.isTSAsExpression(at) ||
    t.isTSSatisfiesExpression(at) ||
    t.isTSNonNullExpression(at) ||
    t.isTSTypeAssertion(at)
  )
    at = at.expression;
  return at;
}

/** The text of a string or of a template without expressions. */
export const literal = (node: Maybe): string | undefined => {
  if (t.isStringLiteral(node)) return node.value;
  if (!t.isTemplateLiteral(node) || node.expressions.length > 0) return undefined;
  return node.quasis[0]?.value.cooked ?? undefined;
};

type Member = t.MemberExpression | t.OptionalMemberExpression;

export const isMember = (node: t.Node): node is Member =>
  t.isMemberExpression(node) || t.isOptionalMemberExpression(node);

/** The name of a member: `b` in `a.b`, `a?.b` and `a["b"]`. */
export const memberOf = (node: Member): string | undefined =>
  node.computed ? literal(node.property) : t.isIdentifier(node.property) ? node.property.name : undefined;

/** The global object by the names that a worker and a worklet have for it, too. */
const GLOBALS = ["self", "globalThis"];

/**
 * The global that an expression stands for: `name`, `self.name`, `globalThis["name"]`, `(0, name)`. Not `this.name`:
 * in a class that is a method of the app's own (the review of slice 53a, Jev this_never_counts, 0.62).
 */
export function globalNamed(node: t.Node, objects: readonly string[] = GLOBALS): string | undefined {
  const at = withoutTypes(node);
  if (t.isIdentifier(at)) return at.name;
  if (t.isSequenceExpression(at)) return globalNamed(at.expressions.at(-1) as t.Node, objects);
  if (!isMember(at)) return undefined;
  const of = withoutTypes(at.object);
  return t.isIdentifier(of) && objects.includes(of.name) ? memberOf(at) : undefined;
}

/** The same in a page, which has one more name for it. */
export const globalOfPage = (node: t.Node): string | undefined => globalNamed(node, [...GLOBALS, "window"]);

/** The global that is called by an expression in front of `(`: as above, and through its `call` or `apply`. */
export function globalCalled(callee: t.Node): string | undefined {
  const at = withoutTypes(callee);
  if (isMember(at)) {
    const by = memberOf(at);
    if (by === "call" || by === "apply") return globalNamed(at.object);
  }
  return globalNamed(at);
}

/** Every string that is written somewhere in the node, and every piece of text of a template. */
export function stringsIn(node: t.Node): string[] {
  const all: string[] = [];
  t.traverseFast(node, (inner) => {
    if (t.isStringLiteral(inner)) all.push(inner.value);
    if (t.isTemplateElement(inner) && inner.value.cooked) all.push(inner.value.cooked);
  });
  return all;
}
