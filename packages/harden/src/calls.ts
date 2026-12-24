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

/** The name of a member: `b` in `a.b`, `a?.b` and `a["b"]`. */
const memberOf = (node: t.MemberExpression | t.OptionalMemberExpression): string | undefined =>
  node.computed ? literal(node.property) : t.isIdentifier(node.property) ? node.property.name : undefined;

const isMember = (node: t.Node): node is t.MemberExpression | t.OptionalMemberExpression =>
  t.isMemberExpression(node) || t.isOptionalMemberExpression(node);

const GLOBALS = new Set(["self", "globalThis"]);

/** The global that an expression stands for: `name`, `self.name`, `globalThis["name"]`, `this.name`, `(0, name)`. */
export function globalNamed(node: t.Node): string | undefined {
  const at = withoutTypes(node);
  if (t.isIdentifier(at)) return at.name;
  if (t.isSequenceExpression(at)) return globalNamed(at.expressions.at(-1) as t.Node);
  if (!isMember(at)) return undefined;
  const of = withoutTypes(at.object);
  return t.isThisExpression(of) || (t.isIdentifier(of) && GLOBALS.has(of.name)) ? memberOf(at) : undefined;
}

/** The global that is called by an expression in front of `(`: as above, and through its `call` or `apply`. */
export function globalCalled(callee: t.Node): string | undefined {
  const at = withoutTypes(callee);
  if (isMember(at)) {
    const by = memberOf(at);
    if (by === "call" || by === "apply") return globalNamed(at.object);
  }
  return globalNamed(at);
}

/** Every string that is written somewhere in the node. */
export function stringsIn(node: t.Node): string[] {
  const all: string[] = [];
  t.traverseFast(node, (inner) => {
    const text = literal(inner);
    if (text !== undefined) all.push(text);
  });
  return all;
}
