// The Babel 8 bridge: parse source to an AST and generate code back. Babel lives only in this package, and
// only these two functions touch the parser and generator; the passes work on the AST. Import forms are the
// ones the spike verified for Babel 8.1.0.
import { generate } from "@babel/generator";
import type { ParserPlugin } from "@babel/parser";
import { parse } from "@babel/parser";
import type { File } from "@babel/types";
import * as t from "@babel/types";
import { isStackOverflow } from "./stack.ts";

/** Babel parser plugins to enable for a path, chosen by its extension. */
function pluginsFor(path: string): ParserPlugin[] {
  const lower = path.toLowerCase();
  if (lower.endsWith(".tsx")) return ["typescript", "jsx"];
  if (lower.endsWith(".ts") || lower.endsWith(".mts") || lower.endsWith(".cts")) return ["typescript"];
  if (lower.endsWith(".jsx")) return ["jsx"];
  return [];
}

/**
 * Parses `code` as an ES module. The extension of `path` selects the TypeScript/JSX plugins. Throws a
 * `SyntaxError` on invalid input; the engine catches it and reports the file rather than failing the run.
 */
export function parseSource(code: string, path: string): File {
  return parse(code, { sourceType: "module", plugins: pluginsFor(path) });
}

/** What was read as a classic script because a page loads it so. */
const LOADED_BY_A_PAGE = new WeakSet<File>();

/** A file whose name says that Node loads it as CommonJS: in a function of its own. */
const isCommonJs = (path: string) => path.toLowerCase().endsWith(".cjs");

/**
 * Parses `code` as it is loaded: as a module when it has module syntax or is known to be one, else as a classic
 * script, which may be written in ways that a module may not (`with`, `010`). `program.sourceType` says which.
 * TypeScript and JSX are not loaded as they are, and stay modules, unless a page of the bundle says otherwise
 * (`isClassic`).
 */
export function parseAsLoaded(code: string, path: string, isModule: boolean, isClassic = false): File {
  if (isClassic) {
    // A page of the bundle loads the file as a classic script. That wins, whatever the file is called (the second
    // review of slice 47; Jev classic_sign_wins_for_every_name, 0.98): its names at the top are the page's. A file
    // that cannot be read as a script (a `return` at the top of a `.cjs`, an `import`) is none, and is read as before.
    try {
      const ast = parse(code, { sourceType: "script", plugins: pluginsFor(path) });
      LOADED_BY_A_PAGE.add(ast);
      return ast;
    } catch (error) {
      // A script too deep for the stack of this thread is still a script: no other reading answers for it (48c).
      if (isStackOverflow(error)) throw error;
      // Not a script.
    }
  }
  if (isCommonJs(path)) return parse(code, { sourceType: "commonjs" });
  const plugins = pluginsFor(path);
  if (isModule || plugins.length > 0) return parseSource(code, path);
  // As a script first: a script may hold what a module may not (`<!--` as a comment, `with`, `010`), and a file with
  // `import`, `export` or an `await` at its top is no script, so it fails here and is read as the module that it is.
  try {
    return parse(code, { sourceType: "script" });
  } catch (asScript) {
    // As above (slice 48c): the stack was full, which says nothing about what the file is. Read as a module, a
    // script too deep ended as "'with' in strict mode", or at the edge of the stack as the module that it is not.
    if (isStackOverflow(asScript)) throw asScript;
    try {
      return parse(code, { sourceType: "module" });
    } catch (asModule) {
      // Nor is a module too deep a script with a syntax error: `await` at its top failed the first reading at once.
      if (isStackOverflow(asModule)) throw asModule;
      throw /\b(?:import|export)\b/.test(code) ? asModule : asScript;
    }
  }
}

/** True when the names at the top of this file may be shared with the other scripts of a page. */
export function sharesItsNames(ast: File, path: string): boolean {
  return LOADED_BY_A_PAGE.has(ast) || (ast.program.sourceType !== "module" && !isCommonJs(path));
}

/** `[b] = [3]` or `{ b } = box`. */
const isPatternAssignment = (node: t.Node): node is t.AssignmentExpression =>
  t.isAssignmentExpression(node) && t.isPattern(node.left);

/** Puts the chain of `(a?.b)!` in parentheses. */
function endChain(node: t.Node): void {
  if (!t.isTSNonNullExpression(node)) return;
  const inner = node.expression;
  if (t.isOptionalMemberExpression(inner) || t.isOptionalCallExpression(inner))
    node.expression = t.parenthesizedExpression(inner);
  else endChain(inner);
}

/**
 * What the printer leaves out and the reader needs (slice 53a). A tree may be printed more than once.
 *   - Parentheses around a destructuring assignment that is an argument, but not the first: the parser of Node 22
 *     refuses the legal `f(a &&= 2, [b] = [3])`. It wants an argument before it that holds a compound assignment, at
 *     any depth; they are always written (Jev always_from_the_second_argument, 0.61): two characters, and rare. In
 *     `import(…)` that parser counts the first argument too.
 *   - `override` of a parameter that is a property: the printer writes `accessibility` as it is, and only that and
 *     `readonly` (Jev print_through_accessibility, 0.92).
 *   - The end of a chain in TypeScript: `(a?.b)!.c` reads `c` of nothing and throws, `a?.b!.c` does not.
 */
function setRight(ast: File): void {
  t.traverseFast(ast, (node) => {
    if (t.isTSParameterProperty(node)) {
      if (node.override !== true || node.accessibility?.endsWith("override")) return;
      const words = [node.accessibility, "override"].filter((word) => word).join(" ");
      node.accessibility = words as NonNullable<typeof node.accessibility>;
    } else if (t.isImportExpression(node)) {
      if (isPatternAssignment(node.source)) node.source = t.parenthesizedExpression(node.source);
      if (node.options && isPatternAssignment(node.options)) node.options = t.parenthesizedExpression(node.options);
    } else if (t.isCallExpression(node) || t.isNewExpression(node) || t.isOptionalCallExpression(node)) {
      node.arguments.forEach((argument, at) => {
        // (Behind `...` the printer writes them itself.)
        if (at > 0 && isPatternAssignment(argument)) node.arguments[at] = t.parenthesizedExpression(argument);
      });
    }
    if (t.isMemberExpression(node)) endChain(node.object);
    else if (t.isCallExpression(node)) endChain(node.callee);
  });
}

/**
 * Generates code from an AST. Comments are dropped so the output carries no original identifiers or notes, except one
 * that holds `@license` or `@preserve`, which Babel's printer keeps whatever it is told; and so is all white space
 * that the script does not need (slice 48a, Jev compact_always, 0.72): indentation and new lines made
 * a minified file 17 % larger before anything was protected.
 */
export function generateCode(ast: File): string {
  setRight(ast);
  return generate(ast, { comments: false, compact: true }).code;
}
