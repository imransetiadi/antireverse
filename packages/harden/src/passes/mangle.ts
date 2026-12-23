// Pass 1 — identifier mangling. Renames LOCAL bindings only: the identifier that declares a binding, every reference
// that Babel's crawl has tied to it, and every place that writes it. It never touches:
//   - import bindings (`binding.kind === "module"`),
//   - exported names (the public API: Babel re-emits `export { renamed as Name }`, so the name survives),
//   - global references (Math, console — they are not bindings),
//   - object/class property keys (keys are not identifier bindings).
//
// Two correctness guards (review findings F1, F4):
//   - A class name is a binding in TWO scopes (the enclosing scope and the class's own scope), sharing one
//     identifier node. We assign one new name per identifier node and rename every scope that owns that binding
//     to the SAME name, so the declaration and all inner/outer references stay in sync.
//   - If the file calls `eval` directly, `eval("localName")` can read a local by name, so renaming locals would
//     break it. We detect a direct eval and skip mangling the whole file (reported by the engine). The same for
//     `with`, in which a name is a property of an object or a local, and only the running program knows which.
//
// The top-level names of a classic script are shared with every other script of the page and stay (slice 47). A name
// that JSX uses as a component keeps a capital letter: `<ab/>` is an element of HTML, `<Ab/>` a component.
//
// A name that stands for two things at once stays, wherever the file has it (`namesOfTwo`): Babel would rename one.
//
// A name of one or two letters stays (slice 48a, D-313): a minifier gave it, it says nothing, and a longer one in its
// place made a minified file a third larger.
//
// All names are set in one pass (slice 48a, D-336). Until 0.3.0 each name went through `scope.rename` of Babel, which
// walks the whole scope of the name again (20,000 names: six minutes) and is wrong where the head of a for-of writes a
// name through a pattern, where one pattern writes a name twice, and where a closure of a parameter reads an outer
// name that the body declares too. The crawl is right in all three, so its lists are what is used here.
//
// TypeScript (slice 48a, D-343 to D-345). The crawl does not look into a type annotation, so the names in one are read
// here and follow what they stand for: `basket: Basket`, `value is string`, `typeof defaults`. A declared variable
// (`declare const buildVersion: string`) and what stands in a declared block is the name of something outside the
// file and stays, as does `this` where it is written as the first parameter: the compiler takes that one away. The
// name of a method in a signature (`interface Calc { add(): number }`) is no use of a local `add`.

import type { Binding, NodePath, Scope } from "@babel/traverse";
import _traverse from "@babel/traverse";
import type { File, Identifier, JSXIdentifier, Node } from "@babel/types";
import * as t from "@babel/types";
import { makeNamer } from "../rng.ts";
import type { Pass, PassContext } from "../types.ts";

// In Babel 8 the default export of @babel/traverse IS the traverse function (no `.default`).
const traverse = _traverse as unknown as typeof import("@babel/traverse").default;

/**
 * True when this binding must keep its name: an import, or a binding that is part of an export. A variable that is
 * exported where it is declared, `export const SKUS = …`, is one as an exported function is (slice 48a, Jev
 * exported_variable_keeps_its_name, 0.49 at a confidence of 0.39): until 0.3.0 Babel gave it a new name and split
 * the statement into two, with the public name beside the new one.
 */
function isProtectedBinding(path: NodePath): boolean {
  if (path.isExportSpecifier() || path.isExportDefaultSpecifier() || path.isExportNamespaceSpecifier()) return true;
  const parent = path.parentPath;
  if (parent?.isExportNamedDeclaration() || parent?.isExportDefaultDeclaration() || parent?.isExportAllDeclaration()) {
    return true;
  }
  return path.isVariableDeclarator() && parent?.parentPath?.isExportNamedDeclaration() === true;
}

const isDeclared = (node: Node): boolean => (node as { declare?: boolean | null }).declare === true;

/**
 * True when the binding is the name of something outside the file: it is declared with `declare`, or it stands in a
 * block that is, such as `declare global { … }` (slice 48a, Jev ambient_keeps_its_name_now, 1.00). Until 0.3.0 such a
 * variable got a new name, and the code then read a global that nobody sets.
 */
function isAmbient(path: NodePath): boolean {
  if (isDeclared(path.node) || (path.isVariableDeclarator() && isDeclared(path.parent))) return true;
  return path.findParent((up) => up.isTSModuleDeclaration() && isDeclared(up.node)) !== null;
}

/**
 * True for the name of a method in a signature: of an interface or a type, of an abstract method, of an overload.
 * Babel counts it as a use of a local of that name; it names a member (slice 48a, Jev fix_both_now, 1.00).
 */
function isSignatureKey(node: Node, parent: Node | null | undefined): boolean {
  if (parent?.type !== "TSMethodSignature" && parent?.type !== "TSDeclareMethod") return false;
  return parent.key === node && !parent.computed;
}

/** What in the file reaches a local by its name: a direct call to the global `eval`, or `with`. */
function reachesByName(ast: File): "eval" | "with" | undefined {
  let found: "eval" | "with" | undefined;
  traverse(ast, {
    WithStatement(path) {
      found = "with";
      path.stop();
    },
    CallExpression(path) {
      // A direct call written as `eval(...)`. We do not use scope.hasBinding("eval") — Babel counts `eval` as a
      // global binding, so that check is always true. Over-skipping a file that shadows eval is harmless.
      const callee = path.node.callee;
      if (callee.type === "Identifier" && callee.name === "eval") {
        found = "eval";
        path.stop();
      }
    },
  });
  return found;
}

/**
 * The identifiers named `name` that a node writes: the left of an assignment, the head of a for-in or for-of, the
 * operand of `++` or `delete`, a second declaration. All of them: `[a, a] = b` writes `a` twice. What is read on the
 * way (a default, a computed key) is a reference, and the crawl has it.
 */
function written(node: Node | null | undefined, name: string, into: Identifier[]): void {
  switch (node?.type) {
    case "Identifier":
      if (node.name === name) into.push(node);
      break;
    case "AssignmentExpression":
    case "AssignmentPattern":
    case "ForInStatement":
    case "ForOfStatement":
      written(node.left, name, into);
      break;
    case "ArrayPattern":
      for (const element of node.elements) written(element, name, into);
      break;
    case "ObjectPattern":
      for (const property of node.properties) written(property, name, into);
      break;
    case "ObjectProperty":
      written(node.value, name, into);
      break;
    case "RestElement":
    case "UpdateExpression":
    case "UnaryExpression":
      written(node.argument, name, into);
      break;
    case "VariableDeclaration":
      for (const declarator of node.declarations) written(declarator.id, name, into);
      break;
    case "VariableDeclarator":
    case "FunctionDeclaration":
    case "FunctionExpression":
    case "ClassDeclaration":
    case "ClassExpression":
      written(node.id, name, into);
      break;
    case "CatchClause":
      written(node.param, name, into);
      break;
    default:
  }
}

/** Every identifier that stands for this binding, by what Babel's crawl knows of it. */
function identifiersOf(binding: Binding): (Identifier | JSXIdentifier)[] {
  const name = binding.identifier.name;
  const all: (Identifier | JSXIdentifier)[] = [binding.identifier];
  // A reference of an export declaration is the declaration itself, no identifier.
  for (const { node, parent } of binding.referencePaths) {
    if (node.type !== "Identifier" && node.type !== "JSXIdentifier") continue;
    if (node.name === name && !isSignatureKey(node, parent)) all.push(node);
  }
  for (const { node } of binding.constantViolations) written(node, name, all as Identifier[]);
  return all;
}

/**
 * The names that stand for two things: the `var` of a catch block with the name of what is caught, `__proto__`, which
 * is a property in `{ __proto__ }` and the prototype in `{ __proto__: ab }`, and, where the file need not be strict, a
 * parameter that is there twice and a function declared in a block, which is a `var` of the function around it too.
 * `var arguments` is what was passed to the function until it is given a value, and `eval` by that name reaches locals.
 * And the names of a catch clause whose parameter is a pattern: a use inside the pattern, as in
 * `catch ({ a, b = a })`, is tied by Babel to another `a` or to none (Jev names_of_a_catch_pattern_stay, 0.83).
 */
function namesOfTwo(ast: File): Set<string> {
  const names = new Set(["__proto__", "arguments", "eval"]);
  const isStrict = ast.program.sourceType === "module";
  traverse(ast, {
    CatchClause(path) {
      const caught = path.node.param;
      if (caught && caught.type !== "Identifier") {
        for (const name of Object.keys(t.getBindingIdentifiers(caught))) names.add(name);
      }
      if (caught?.type !== "Identifier") return;
      path.get("body").traverse({
        Function: (inner) => inner.skip(),
        VariableDeclaration({ node }) {
          if (node.kind === "var" && caught.name in t.getBindingIdentifiers(node)) names.add(caught.name);
        },
      });
    },
    Function({ node }) {
      const params = node.params.flatMap((param) => (param.type === "Identifier" ? [param.name] : []));
      for (const [at, name] of params.entries()) if (params.indexOf(name) !== at) names.add(name);
    },
    FunctionDeclaration({ node, parentPath }) {
      if (isStrict || !node.id || parentPath.isProgram()) return;
      if (parentPath.isBlockStatement() && parentPath.parentPath.isFunction()) return;
      names.add(node.id.name);
    },
  });
  return names;
}

/** A name of this length or less is what a minifier gives, and stays. */
const SHORT = 2;

export function createManglePass(reserved?: ReadonlySet<string>): Pass {
  return {
    name: "mangle",
    run(ast: File, ctx: PassContext): { count: number; note?: "eval" | "with" } {
      const note = reachesByName(ast);
      if (note !== undefined) return { count: 0, note };

      const kept = namesOfTwo(ast);
      const namer = makeNamer(ctx.rng, new Set([...(reserved ?? []), ...kept]));
      // The names at the top of a classic script, by node: that of a class is bound in the scope of the class too.
      const top = new Set<Node>();
      // One new name per binding identifier node. A class is bound in two scopes that share one id node, so both
      // must be renamed to the same name; without this they would get two names and desync (review finding F1).
      const assigned = new Map<Node, string>();
      const renamed: [Binding, string][] = [];
      // The names inside type annotations, each with the scope it is read in: the crawl has none of them.
      const annotated: [Identifier, Scope][] = [];
      // The block of a function has the scope of the function: each scope once.
      const seen = new Set<Scope>();
      traverse(ast, {
        Scopable(path) {
          const scope: Scope = path.scope;
          if (seen.has(scope)) return;
          seen.add(scope);
          const isShared = ctx.shared !== undefined && scope.path.isProgram();
          for (const name of Object.keys(scope.bindings)) {
            const binding = scope.bindings[name];
            if (!binding) continue;
            if (isShared) top.add(binding.identifier);
            if (top.has(binding.identifier) || kept.has(name) || name.length <= SHORT) continue;
            if (binding.kind === "module") continue; // import bindings
            if (isProtectedBinding(binding.path)) continue; // exported names stay public
            if (name === "this" || isAmbient(binding.path)) continue; // no name of the file's own
            const idNode: Node = binding.identifier;
            let next = assigned.get(idNode);
            if (next === undefined) {
              const isComponent = binding.referencePaths.some((reference) => reference.isJSXIdentifier());
              do next = namer(scope);
              while (isComponent && !/^[A-Z]/.test(next));
              assigned.set(idNode, next);
            }
            renamed.push([binding, next]);
          }
        },
        TSTypeAnnotation(path) {
          path.traverse({
            Identifier(inner) {
              const { node, parent } = inner;
              const grandparent = inner.parentPath?.parent;
              // What `scope.rename` took for a name until 0.3.0, less the two that are none.
              if (!t.isReferenced(node, parent, grandparent) && !t.isBinding(node, parent, grandparent)) return;
              if (parent.type === "TSQualifiedName" && parent.right === node) return;
              if (!isSignatureKey(node, parent)) annotated.push([node, inner.scope]);
            },
          });
          path.skip();
        },
      });
      // No name is set before every list is read: the lists are found by the old names. A new name is none that the
      // file has anywhere (the namer sees to it), so no scope needs to learn of it. A property written short,
      // `{ price }`, is printed as `{ price: xy }` once its two names differ.
      const plan = renamed.map(([binding, next]) => [identifiersOf(binding), next] as const);
      for (const [identifier, scope] of annotated) {
        const binding = scope.getBinding(identifier.name);
        const next = binding === undefined ? undefined : assigned.get(binding.identifier);
        if (next !== undefined) plan.push([[identifier], next]);
      }
      for (const [identifiers, next] of plan) for (const identifier of identifiers) identifier.name = next;
      return { count: assigned.size };
    },
  };
}
