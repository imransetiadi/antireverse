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
// A name that stands for two things at once stays, wherever the file has it (`survey`): Babel would rename one.
//
// A name of one or two letters stays (slice 48a, D-313): a minifier gave it, it says nothing, and a longer one in its
// place made a minified file a third larger.
//
// All names are set in one pass (slice 48a, D-336). Until 0.3.0 each name went through `scope.rename` of Babel, which
// walks the whole scope of the name again (20,000 names: six minutes) and is wrong where the head of a for-of writes a
// name through a pattern, where one pattern writes a name twice, and where a closure of a parameter reads an outer
// name that the body declares too. The crawl is right in all three, so its lists are what is used here.
//
// TypeScript (slice 48a, D-343 to D-350). The crawl does not look into a type annotation, so the names in one are read
// here and follow what they stand for: `basket: Basket`, `value is string`, `typeof defaults`. In the signature of a
// function they follow what the compiler sees from there, which is less than the scope that Babel reads them in
// (`seenFromSignature`). A declared variable (`declare const buildVersion: string`) and what stands in a declared
// block is the name of something outside the file and stays, as does `this` where it is written as the first
// parameter: the compiler takes that one away. The name of a member is no use of a local of that name (`namesAMember`):
// a method in a signature, the right of `Shop.Size`, `Config` in `import("x").Config`.
//
// Babel knows values only. Where TypeScript reads a name as a member or as a type, Babel ties it to the nearest value
// of that name, so such names stay wherever the file has them (D-347, D-348): a parameter that is a property
// (`constructor(public items)`), a member of an enum, what a namespace exports, and a name that is read as a type,
// unless all that the file declares under it is one class or one import.

import type { Binding, NodePath, Scope } from "@babel/traverse";
import _traverse from "@babel/traverse";
import type { File, Identifier, JSXIdentifier, Node } from "@babel/types";
import * as t from "@babel/types";
import { withoutTypes } from "../calls.ts";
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

/**
 * True for a name that names a member and that Babel takes for the use of a local: a method in a signature, the right
 * of `Shop.Size`, and the first name after `import("x")`, which is one of that module.
 */
function namesAMember(path: NodePath): boolean {
  const { node, parent } = path;
  if (isSignatureKey(node, parent)) return true;
  if (parent.type === "TSImportType") return parent.qualifier === node;
  if (parent.type !== "TSQualifiedName") return false;
  if (parent.right === node) return true;
  let name = path.parentPath as NodePath;
  while (name.parent.type === "TSQualifiedName" && name.key === "left") name = name.parentPath as NodePath;
  return name.parent.type === "TSImportType" && name.key === "qualifier";
}

/** True for a name that is read as a type: `Basket` in `: Basket`, `Shop` in `: Shop.Size`. */
function isTypeName(path: NodePath): boolean {
  let name = path;
  while (name.parent.type === "TSQualifiedName" && name.key === "left") name = name.parentPath as NodePath;
  return name.parent.type === "TSTypeReference" && name.key === "typeName";
}

/** The part of a function's signature that a type annotation stands in. */
type Part = "parameter" | "result" | "generic";

/** The functions in whose signature an annotation stands, by their scope: Babel reads it in that scope, body included. */
function signaturesAround(annotation: NodePath): Map<Scope, Part> {
  const around = new Map<Scope, Part>();
  for (let at = annotation; at.parentPath !== null; at = at.parentPath) {
    const up = at.parentPath;
    if (!up.isFunction() || at.key === "body") continue;
    around.set(up.scope, at.listKey === "params" ? "parameter" : at.key === "returnType" ? "result" : "generic");
  }
  return around;
}

/**
 * Whether TypeScript sees a binding of a function from that function's own signature. Measured with its compiler,
 * 7.0.2 (slice 48a, Jev visibility_table_from_compiler, 0.98): a type sees nothing that the body declares. `typeof`
 * sees a parameter, though not from a type parameter; the function's own name and a function declared in the body;
 * a `let` or `const` of the body, though not from a parameter; and never a `var` or a class of the body.
 */
function seenFromSignature(binding: Binding, part: Part, asType: boolean): boolean {
  if (asType) return false;
  switch (binding.kind) {
    case "param":
      return part !== "generic";
    case "local":
    case "hoisted":
      return true;
    case "let":
    case "const":
      return part !== "parameter" && !binding.path.isClassDeclaration();
    default:
      return false;
  }
}

/** A name in a type annotation, or one that the crawl passes over in the same way. */
interface Annotated {
  identifier: Identifier;
  scope: Scope;
  around: ReadonlyMap<Scope, Part>;
  asType: boolean;
}

const IN_NO_SIGNATURE: ReadonlyMap<Scope, Part> = new Map();

/** The binding that such a name stands for: by Babel's scopes, less what TypeScript does not see from a signature. */
function seenFrom({ identifier, scope, around, asType }: Annotated): Binding | undefined {
  for (let at: Scope | undefined = scope; at !== undefined; at = at.parent) {
    const own = at.getOwnBinding(identifier.name);
    if (own === undefined) continue;
    const part = around.get(at);
    if (part === undefined || seenFromSignature(own, part, asType)) return own;
  }
  return undefined;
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
      // A direct call written as `eval(...)`, in TypeScript also `(eval as any)(...)` and `eval!(...)`, of which the
      // compiler leaves that (slice 53a). We do not use scope.hasBinding("eval") — Babel counts `eval` as a global
      // binding, so that check is always true. Over-skipping a file that shadows eval is harmless.
      const callee = withoutTypes(path.node.callee);
      if (callee.type === "Identifier" && callee.name === "eval") {
        found = "eval";
        path.stop();
      }
    },
  });
  return found;
}

/**
 * The identifiers named `name` that a node writes: the left of an assignment, the head of a for-in or for-of, a second
 * declaration. All of them: `[a, a] = b` writes `a` twice. What is read on the way (a default, a computed key) is a
 * reference, and the crawl has it, as it has the operand of `++` and of `delete`.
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
  for (const reference of binding.referencePaths) {
    const { node } = reference;
    if (node.type !== "Identifier" && node.type !== "JSXIdentifier") continue;
    if (node.name === name && !namesAMember(reference)) all.push(node);
  }
  for (const { node } of binding.constantViolations) written(node, name, all as Identifier[]);
  return all;
}

/** The name at the left end of `Shop.Parts.Size`, written as a type or as an expression. */
function leftmost(node: Node): Identifier | undefined {
  let at: Node = node;
  while (at.type === "TSQualifiedName" || at.type === "MemberExpression") {
    at = at.type === "TSQualifiedName" ? at.left : at.object;
  }
  return at.type === "Identifier" ? at : undefined;
}

/** What a file says of its names before any of them is set. */
interface Survey {
  /** The names that stay wherever the file has them. */
  kept: Set<string>;
  /** The names that are read as a type: in `: Basket`, in `: Shop.Size`, in what a class implements. */
  asType: Set<string>;
  /** The scopes in which a name is declared as a type that is no binding of Babel's: an interface, a type, a namespace. */
  typesAt: Map<string, Scope[]>;
}

/**
 * The names that stay are those that stand for two things: the `var` of a catch block with the name of what is caught,
 * `__proto__`, which is a property in `{ __proto__ }` and the prototype in `{ __proto__: ab }`, and, where the file
 * need not be strict, a parameter that is there twice and a function declared in a block, which is a `var` of the
 * function around it too. `var arguments` is what was passed to the function until it is given a value, and `eval` by
 * that name reaches locals. And the names of a catch clause whose parameter is a pattern: a use inside the pattern, as
 * in `catch ({ a, b = a })`, is tied by Babel to another `a` or to none (Jev names_of_a_catch_pattern_stay, 0.83). The
 * same holds for a rest parameter that is a pattern, `(...[first = outer])`: Babel ties what it reads to the names of
 * the body (Jev fix_both_now, 1.00). And for the value of a `switch`: it stands outside the cases, and Babel ties a
 * closure in it to what a case declares (slice 53a, Jev names_in_the_value_stay, 0.50).
 *
 * In TypeScript (Jev such_names_stay, 0.99): a parameter that is a property, `constructor(public items)`, is the name
 * of that property; a member of an enum, `Small` as well as `"Small"`, and what a namespace exports are read by their
 * bare name inside the enum or the namespace, in every block of it, and Babel ties that name to a local outside.
 *
 * Slice 53a: what is declared in a declared block adds to a type outside the file, as `interface Window` in
 * `declare global` does, and Babel gave it the new name of a class of that name here (Jev name_stays_in_the_file,
 * 0.76). And a parameter of a type, `({ size }: Box) => typeof size`: Babel knows no scope there, and where the
 * parameter is a pattern or a rest it ties the `size` behind `typeof` to a local outside.
 */
function survey(ast: File): Survey {
  /** `name` in `a.name`, `{ name: 1 }` and `{ name() {} }`: it stands for no variable. */
  const isPropertyName = (parent: Node, key: string): boolean =>
    (key === "property" || key === "key") && (parent as { computed?: boolean }).computed !== true;
  const names = new Set(["__proto__", "arguments", "eval"]);
  const asType = new Set<string>();
  const typesAt = new Map<string, Scope[]>();
  const isType = (name: string | undefined, scope: Scope): void => {
    if (name !== undefined) typesAt.set(name, [...(typesAt.get(name) ?? []), scope]);
  };
  const isStrict = ast.program.sourceType === "module";
  const readAsType = (node: Node): void => {
    const name = leftmost(node)?.name;
    if (name !== undefined) asType.add(name);
  };
  const inSignature = (params: readonly Node[]): void => {
    for (const param of params) {
      if (param.type === "Identifier") continue;
      for (const name of Object.keys(t.getBindingIdentifiers(param))) names.add(name);
    }
  };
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
      for (const param of node.params) {
        if (param.type !== "RestElement" || param.argument.type === "Identifier") continue;
        t.traverseFast(param, (inner) => {
          if (inner.type === "Identifier") names.add(inner.name);
        });
      }
    },
    FunctionDeclaration({ node, parentPath }) {
      if (isStrict || !node.id || parentPath.isProgram()) return;
      if (parentPath.isBlockStatement() && parentPath.parentPath.isFunction()) return;
      names.add(node.id.name);
    },
    TSParameterProperty({ node }) {
      const parameter = node.parameter.type === "AssignmentPattern" ? node.parameter.left : node.parameter;
      if (parameter.type === "Identifier") names.add(parameter.name);
    },
    SwitchStatement({ node, scope }) {
      t.traverse(node.discriminant, (inner, above) => {
        if (inner.type !== "Identifier" && inner.type !== "JSXIdentifier") return;
        const parent = above.at(-1);
        if (scope.hasOwnBinding(inner.name) && !(parent && isPropertyName(parent.node, parent.key)))
          names.add(inner.name);
      });
    },
    TSEnumMember({ node }) {
      names.add(node.id.type === "Identifier" ? node.id.name : node.id.value);
    },
    TSFunctionType: ({ node }) => inSignature(node.params),
    TSConstructorType: ({ node }) => inSignature(node.params),
    TSMethodSignature: ({ node }) => inSignature(node.params),
    TSCallSignatureDeclaration: ({ node }) => inSignature(node.params),
    TSConstructSignatureDeclaration: ({ node }) => inSignature(node.params),
    TSDeclareFunction: ({ node }) => inSignature(node.params),
    TSDeclareMethod: ({ node }) => inSignature(node.params),
    TSModuleDeclaration({ node, scope }) {
      if (isDeclared(node)) {
        t.traverseFast(node.body, (inner) => {
          const { id } = inner as { id?: Node | null };
          const name = id ? leftmost(id)?.name : undefined;
          if (name !== undefined) names.add(name);
        });
      }
      // `namespace Shop.Parts {}` is a namespace `Parts` that `Shop` exports.
      for (let id: Node = node.id; id.type === "TSQualifiedName"; id = id.left) names.add(id.right.name);
      isType(leftmost(node.id)?.name, scope);
    },
    TSModuleBlock({ node }) {
      for (const statement of node.body) {
        if (statement.type !== "ExportNamedDeclaration" || !statement.declaration) continue;
        const { declaration } = statement;
        if (declaration.type === "VariableDeclaration") {
          for (const name of Object.keys(t.getBindingIdentifiers(declaration))) names.add(name);
          continue;
        }
        // A function, a class, an interface, a type, an enum, a namespace, `import tool = helper`.
        const id = (declaration as { id?: Node | null }).id;
        const name = id ? leftmost(id)?.name : undefined;
        if (name !== undefined) names.add(name);
      }
    },
    TSTypeReference({ node }) {
      readAsType(node.typeName);
    },
    TSClassImplements({ node }) {
      readAsType(node.expression);
    },
    TSInterfaceHeritage({ node }) {
      readAsType(node.expression);
    },
    TSInterfaceDeclaration({ node, scope }) {
      isType(node.id.name, scope);
    },
    TSTypeAliasDeclaration({ node, scope }) {
      isType(node.id.name, scope);
    },
  });
  return { kept: names, asType, typesAt };
}

/**
 * The names read as a type that stay (slice 48a, Jev two_small_rules_now, 0.97). TypeScript looks a type up among
 * classes, interfaces, types, enums and imports; Babel ties its name to the nearest value of that name, whatever that
 * is, and the name of an interface to the value around it. The two come to the same where every value of that name
 * is a type as well, as a class and an import are, or has a type of that name beside it, in its own scope
 * (`const Tier = …; type Tier = …`): there the name changes with its value. Anywhere else it stays.
 */
function typeNamesThatStay(scopes: readonly Scope[], { asType, typesAt }: Survey): Set<string> {
  const stay = new Set<string>();
  if (asType.size === 0) return stay;
  for (const scope of scopes) {
    for (const name of asType) {
      const path = scope.getOwnBinding(name)?.path;
      if (path === undefined) continue;
      if (path.isClass() || path.parentPath?.isImportDeclaration() || path.isTSImportEqualsDeclaration()) continue;
      if (typesAt.get(name)?.includes(scope) !== true) stay.add(name);
    }
  }
  return stay;
}

/** A name of this length or less is what a minifier gives, and stays. */
const SHORT = 2;

export function createManglePass(reserved?: ReadonlySet<string>): Pass {
  return {
    name: "mangle",
    run(ast: File, ctx: PassContext): { count: number; note?: "eval" | "with" } {
      const note = reachesByName(ast);
      if (note !== undefined) return { count: 0, note };

      const found = survey(ast);
      const { kept } = found;
      // The names inside type annotations, each with the scope it is read in: the crawl has none of them.
      const annotated: Annotated[] = [];
      // The block of a function has the scope of the function: each scope once, in the order of the file.
      const scopes: Scope[] = [];
      const seen = new Set<Scope>();
      traverse(ast, {
        Scopable({ scope }) {
          if (seen.has(scope)) return;
          seen.add(scope);
          scopes.push(scope);
        },
        TSTypeAnnotation(path) {
          let around: Map<Scope, Part> | undefined;
          path.traverse({
            Identifier(inner) {
              // A use as the crawl knows one, were it to look here.
              if (!t.isReferenced(inner.node, inner.parent, inner.parentPath?.parent) || namesAMember(inner)) return;
              around ??= signaturesAround(path);
              annotated.push({ identifier: inner.node, scope: inner.scope, around, asType: isTypeName(inner) });
            },
          });
          path.skip();
        },
        TSImportEqualsDeclaration({ node, scope }) {
          // `import alias = helper`: the crawl passes over `helper`.
          const { moduleReference: identifier } = node;
          if (identifier.type !== "Identifier") return;
          annotated.push({ identifier, scope, around: IN_NO_SIGNATURE, asType: false });
        },
      });
      for (const name of typeNamesThatStay(scopes, found)) kept.add(name);

      // A new name is none that the file has anywhere, as a property or as a global that a loop makes by writing it
      // in its head too: the crawl lists neither (Jev fix_both_now, 1.00).
      const taken = new Set([...(reserved ?? []), ...kept]);
      t.traverseFast(ast, (node) => {
        if (node.type === "Identifier") taken.add(node.name);
      });
      const namer = makeNamer(ctx.rng, taken);
      // The names at the top of a classic script, by node: that of a class is bound in the scope of the class too.
      const top = new Set<Node>();
      // One new name per binding identifier node. A class is bound in two scopes that share one id node, so both
      // must be renamed to the same name; without this they would get two names and desync (review finding F1).
      const assigned = new Map<Node, string>();
      const renamed: [Binding, string][] = [];
      for (const scope of scopes) {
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
      }
      // No name is set before every list is read: the lists are found by the old names. A new name is none that the
      // file has anywhere, so no scope needs to learn of it. A property written short, `{ price }`, is printed as
      // `{ price: xy }` once its two names differ.
      const plan = renamed.map(([binding, next]) => [identifiersOf(binding), next] as const);
      for (const entry of annotated) {
        const binding = seenFrom(entry);
        const next = binding === undefined ? undefined : assigned.get(binding.identifier);
        if (next !== undefined) plan.push([[entry.identifier], next]);
      }
      for (const [identifiers, next] of plan) for (const identifier of identifiers) identifier.name = next;
      return { count: assigned.size };
    },
  };
}
