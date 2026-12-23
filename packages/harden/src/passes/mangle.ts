// Pass 1 — identifier mangling. Renames LOCAL bindings only, via `path.scope.rename`, which rewrites every
// reference bound to that binding and nothing else. It never touches:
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

import type { NodePath, Scope } from "@babel/traverse";
import _traverse from "@babel/traverse";
import type { File, Node } from "@babel/types";
import * as t from "@babel/types";
import { makeNamer } from "../rng.ts";
import type { Pass, PassContext } from "../types.ts";

// In Babel 8 the default export of @babel/traverse IS the traverse function (no `.default`).
const traverse = _traverse as unknown as typeof import("@babel/traverse").default;

/** True when this binding must keep its name: an import, or a binding that is part of an export. */
function isProtectedBinding(path: NodePath): boolean {
  if (path.isExportSpecifier() || path.isExportDefaultSpecifier() || path.isExportNamespaceSpecifier()) return true;
  const parent = path.parentPath;
  if (parent?.isExportNamedDeclaration() || parent?.isExportDefaultDeclaration() || parent?.isExportAllDeclaration()) {
    return true;
  }
  return false;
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
 * The names that stand for two things: the `var` of a catch block with the name of what is caught, `__proto__`, which
 * is a property in `{ __proto__ }` and the prototype in `{ __proto__: ab }`, and, where the file need not be strict, a
 * parameter that is there twice and a function declared in a block, which is a `var` of the function around it too.
 * `var arguments` is what was passed to the function until it is given a value, and `eval` by that name reaches locals.
 */
function namesOfTwo(ast: File): Set<string> {
  const names = new Set(["__proto__", "arguments", "eval"]);
  const isStrict = ast.program.sourceType === "module";
  traverse(ast, {
    CatchClause(path) {
      const caught = path.node.param;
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
      let count = 0;
      traverse(ast, {
        Scopable(path) {
          const scope: Scope = path.scope;
          const isShared = ctx.shared !== undefined && scope.path.isProgram();
          for (const name of Object.keys(scope.bindings)) {
            const binding = scope.bindings[name];
            if (!binding) continue;
            if (isShared) top.add(binding.identifier);
            if (top.has(binding.identifier) || kept.has(name)) continue;
            if (binding.kind === "module") continue; // import bindings
            if (isProtectedBinding(binding.path)) continue; // exported names stay public
            const idNode: Node = binding.identifier;
            let next = assigned.get(idNode);
            if (next === undefined) {
              const isComponent = binding.referencePaths.some((reference) => reference.isJSXIdentifier());
              do next = namer(scope);
              while (isComponent && !/^[A-Z]/.test(next));
              assigned.set(idNode, next);
              count++;
            }
            if (name !== next) scope.rename(name, next);
          }
        },
      });
      return { count };
    },
  };
}
