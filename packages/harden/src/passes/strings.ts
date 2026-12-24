// Pass 2 — scoped string encryption. Plain `StringLiteral`s are replaced by a reference to a module-local
// that holds the DECODED value, decoded exactly ONCE at module load. There is deliberately NO per-access
// decode call (`__ar_d(i)` at every use): the spike measured that pattern at ~+92% runtime on hot paths.
//
// The decoder prelude binds each unique string to a `const` right after the imports:
//     const __ar_k = <key bytes>;
//     const __ar_d = (s) => <xor-decode base64 with __ar_k>;
//     const __ar_s0 = __ar_d("<b64>"), __ar_s1 = __ar_d("<b64>");
// and each `"foo"` becomes the bare identifier `__ar_s0`. The decoder names are 6+ characters, which the
// mangler (max 5) can never produce, so running mangle first keeps them collision-free.
//
// NOT transformed: import/export source strings, and non-computed object/class property keys. Computed keys and
// string *values* ARE encrypted (a decoded string is byte-identical, so access and comparison behave the same). A
// string with half of a surrogate pair stays too: UTF-8 has no bytes for it.
//
// A string in backticks is a string like any other when no expression stands in it and no tag reads it (slice 48a:
// the minifier of Vite writes every string so, and none of them was encrypted). Where expressions stand in it, each
// piece of text of three characters or more becomes one more expression of the same template (slice 48b):
//     `Hello ${name}, you have ${count} items`   is written   `${__ar_s0}${name}${__ar_s1}${count}${__ar_s2}`
// It stays a template, because `+` is not the same: a template asks `toString` of what stands in it, `+` asks
// `valueOf` first. A template that a tag reads stays as it is: the tag gets one array of its pieces, the same at every
// call, and no page with a real tag library has tried another way yet.
//
// A string inside the body of `with` stays: there every name is asked of the object first, the decoder's too. The
// decoder needs `atob`, `Uint8Array` and `TextDecoder`. A file that declares one of them at its top (a polyfill, a
// class of its own) would hand its own to the decoder, so the decoder then asks `globalThis` for them (Jev
// globalthis_when_shadowed, 0.76). Where that cannot help, the file keeps its strings, with the note: it declares
// `globalThis` as well, or it is a classic script with a function of such a name, which is the page's from then on.
//
// In a file that may be a classic script (slice 47) the names above would be seen by every script of the page, and a
// second script with the same ones would not run at all. When the file declares nothing at the top but `var`, which a
// block lets out, the prelude and the file are put in one block. Otherwise the names are `var`s with an ending of the
// file's own; not `const`, because a page may run the same script twice.

import type { NodePath } from "@babel/traverse";
import _traverse from "@babel/traverse";
import type { File, Identifier, StringLiteral, TemplateLiteral } from "@babel/types";
import * as t from "@babel/types";
import { parseSource } from "../babel.ts";
import type { Pass, PassContext } from "../types.ts";

const traverse = _traverse as unknown as typeof import("@babel/traverse").default;

const PREFIX = "__ar_s"; // per-string locals: __ar_s0, __ar_s1, ...
const KEY_ID = "__ar_k";
const DEC_ID = "__ar_d";

/** The 4-byte XOR key derived from the seed (never the seed itself leaves the build). */
function keyFromSeed(seed: number): Buffer {
  const n = (seed ^ 0x9e3779b9) >>> 0;
  return Buffer.from([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
}

function xorBase64(value: string, key: Buffer): string {
  const buf = Buffer.from(value, "utf8");
  const out = Buffer.alloc(buf.length);
  for (let i = 0; i < buf.length; i++) out[i] = (buf[i] as number) ^ (key[i % key.length] as number);
  return out.toString("base64");
}

/** A piece of a template with expressions that is shorter stays text (Jev pieces_of_three_or_more, 0.74): `": "`. */
const SHORTEST_PIECE = 3;

/**
 * The names of the constants that a member of an enum reads, `enum Route { Home = base }`, also through others
 * (`const base = root + "/more"`): the compiler works out the value of the member from their strings (the review of
 * slice 53a, Jev keep_strings_of_constants_an_enum_reads, 0.86). By name: one too many costs a string or two.
 */
function readByEnums(ast: File): Set<string> {
  const names = new Set<string>();
  const constants = new Map<string, t.Node[]>();
  const readIn = (node: t.Node): void => {
    t.traverseFast(node, (inner) => {
      if (inner.type !== "Identifier" || names.has(inner.name)) return;
      names.add(inner.name);
      for (const init of constants.get(inner.name) ?? []) readIn(init);
    });
  };
  const members: t.Node[] = [];
  t.traverseFast(ast, (node) => {
    if (t.isTSEnumMember(node) && node.initializer) members.push(node.initializer);
    if (!t.isVariableDeclaration(node, { kind: "const" })) return;
    for (const { id, init } of node.declarations)
      if (id.type === "Identifier" && init) constants.set(id.name, [...(constants.get(id.name) ?? []), init]);
  });
  for (const member of members) readIn(member);
  return new Set([...names].filter((name) => constants.has(name)));
}

/** True when this string must keep its plaintext form (keys, import/export sources, type positions). */
function mustKeep(
  path: NodePath<StringLiteral | TemplateLiteral>,
  value: string,
  constants: ReadonlySet<string>,
): boolean {
  const parent = path.parent;
  if (t.isImportDeclaration(parent) || t.isExportNamedDeclaration(parent) || t.isExportAllDeclaration(parent)) {
    return true; // module source specifiers
  }
  // A key that is not computed, of whatever has one: an object, a class, and in TypeScript the signature of an
  // interface, a declared or an abstract method (slice 48b: such a key became the decoder's variable).
  const { key, computed } = parent as { key?: unknown; computed?: boolean };
  if (key === path.node && computed !== true) return true;
  if (!value.isWellFormed()) return true; // half of a surrogate pair
  // TypeScript wants a string and no expression in these: `declare module "name"`, `import x = require("name")`,
  // `typeof import("name")`. The first lost its string and the others stopped the file (slice 48b).
  if (t.isTSModuleDeclaration(parent) || t.isTSExternalModuleReference(parent) || t.isTSImportType(parent)) return true;
  if (t.isImportSpecifier(parent) || t.isExportSpecifier(parent) || t.isExportNamespaceSpecifier(parent)) {
    return true; // `import { "a name" as x }`, `export { x as "a name" }`
  }
  if (t.isImportAttribute(parent)) return true; // `with { type: "json" }`
  if (t.isTSLiteralType(parent)) return true; // a TS type-level string
  if (t.isJSXAttribute(parent)) return true; // a JSX attribute value needs to stay a literal
  // One walk up for three rules.
  // In the body of `with` a name may be a property of the object: `with (proxy) { __ar_s0 }` asks the proxy.
  // In an ambient declaration (`declare const mode = "production"`, and what stands in `declare module`, `declare
  // global`, a declared namespace or class) TypeScript takes a literal and no expression, and nothing of it runs
  // (the review of slice 48b: Harden could not read its own output again).
  // The value of a member of an enum, `Home = base + "/home"`: the compiler works it out, and where it cannot it
  // writes the way back from the value to the name too, or refuses a `const enum` (slice 53a).
  const kept = path.findParent(
    (above) =>
      above.isTSEnumMember() ||
      (above.isVariableDeclarator() && above.node.id.type === "Identifier" && constants.has(above.node.id.name)) ||
      (above.node as { declare?: boolean | null }).declare === true ||
      (above.key === "body" && above.parentPath?.isWithStatement() === true),
  );
  return kept !== null;
}

/**
 * Writes a template again with some of its pieces of text as expressions: `a ${x} b` with both pieces is
 * `${s0}${x}${s1}`. A piece that is not taken stays text, joined to the text beside it.
 */
function withPieces(node: TemplateLiteral, pieces: ReadonlyMap<number, Identifier>): void {
  const quasis: t.TemplateElement[] = [];
  const expressions: t.Expression[] = [];
  let text = { raw: "", cooked: "" };
  const next = (expression: t.Expression): void => {
    quasis.push(t.templateElement(text, false));
    expressions.push(expression);
    text = { raw: "", cooked: "" };
  };
  for (const [at, { value }] of node.quasis.entries()) {
    const piece = pieces.get(at);
    if (piece !== undefined) next(piece);
    else text = { raw: text.raw + value.raw, cooked: text.cooked + (value.cooked ?? "") };
    const expression = node.expressions[at];
    if (expression !== undefined) next(expression as t.Expression);
  }
  quasis.push(t.templateElement(text, true));
  node.quasis = quasis;
  node.expressions = expressions;
}

/** What the decoder asks the page for. */
const NEEDED = ["atob", "Uint8Array", "TextDecoder"] as const;

/** True when the statement declares a name at the top of a script that a block would keep to itself. */
const declaresShared = (node: t.Statement): boolean =>
  t.isFunctionDeclaration(node) ||
  t.isClassDeclaration(node) ||
  (t.isVariableDeclaration(node) && node.kind !== "var") ||
  (t.isLabeledStatement(node) && declaresShared(node.body));

/**
 * `atMost` (slice 48b): encrypt so many strings and no more, the longest first, and of two of one length the one that
 * the pass meets first: the order of the file, except that a string inside the `${…}` of a template comes after the
 * pieces of that template. The engine asks so where all the strings of a file are over its budget (Jev
 * longest_first, 0.98): a long string is the one worth the room, and the same file gives the same choice at every run.
 */
export function createStringsPass(options: { atMost?: number } = {}): Pass {
  return {
    name: "strings",
    run(ast: File, ctx: PassContext): { count: number; note?: "globalThis"; lengths?: readonly number[] } {
      const key = keyFromSeed(ctx.seed);
      const { body } = ast.program;
      // Whether the file has a name of its own, at its top, for something that the decoder needs.
      let own = false;
      let ownGlobal = false;
      traverse(ast, {
        Program(path) {
          path.scope.crawl();
          own = NEEDED.some((name) => path.scope.hasOwnBinding(name));
          // `globalThis` does not help when the file declares it too, nor when a classic script declares a function
          // of the name: that replaces the page's own before the first statement runs (Jev plain_with_reason, 0.95).
          // (Declared twice, `var atob; function atob() {}`, the name has the kind of the first: ask the statements.
          // Behind a label, `polyfill: function atob() {}`, it is such a function too: the third review.)
          const behindLabels = (statement: t.Statement): t.Statement =>
            t.isLabeledStatement(statement) ? behindLabels(statement.body) : statement;
          const asFunction = path.node.body.some((statement) => {
            const declared = behindLabels(statement);
            return t.isFunctionDeclaration(declared) && NEEDED.some((name) => name === declared.id?.name);
          });
          // A function in a block of a file that is not strict is a `var` of the whole file, and nothing until its
          // block has run (the fourth review: the decoder of a `.cjs` file found `undefined` under the name). The
          // browser's own is asked of `globalThis` then; asking there is right whenever the name may be the file's.
          let inBlock = false;
          path.traverse({
            Function(inner) {
              const { node, parentPath } = inner;
              if (
                t.isFunctionDeclaration(node) &&
                !parentPath.isProgram() &&
                NEEDED.some((name) => name === node.id?.name)
              )
                inBlock = true;
              inner.skip();
            },
          });
          own ||= asFunction || inBlock;
          ownGlobal = path.scope.hasOwnBinding("globalThis") || (ctx.shared !== undefined && asFunction);
          path.stop();
        },
      });
      if (own && ownGlobal) return { count: 0, note: "globalThis" };
      const constants = readByEnums(ast);
      const from = own ? "globalThis." : "";
      const inBlock = ctx.shared !== undefined && !body.some(declaresShared);
      const ending = ctx.shared === undefined || inBlock ? "" : `_${ctx.shared}`;
      const [KEY, DEC] = [`${KEY_ID}${ending}`, `${DEC_ID}${ending}`];
      const table: string[] = [];
      const index = new Map<string, number>();

      const intern = (value: string): number => {
        const existing = index.get(value);
        if (existing !== undefined) return existing;
        const i = table.length;
        index.set(value, i);
        table.push(xorBase64(value, key));
        return i;
      };

      // What can be encrypted, in the order of the file: the value, and how its variable is put in its place.
      const found: { value: string; put: (name: Identifier) => void }[] = [];
      // The templates with expressions, each with the variables of its pieces by their place.
      const templates = new Map<TemplateLiteral, Map<number, Identifier>>();
      const whole = (path: NodePath<StringLiteral | TemplateLiteral>, value: string): void => {
        if (!mustKeep(path, value, constants)) found.push({ value, put: (name) => void path.replaceWith(name) });
      };
      traverse(ast, {
        StringLiteral(path) {
          whole(path, path.node.value);
        },
        TemplateLiteral(path) {
          const { node } = path;
          if (path.parentPath.isTaggedTemplateExpression()) return;
          // What the script gets: `\n` is a new line here. Only a tag may hold an escape that gives no string.
          if (node.expressions.length === 0) {
            const value = node.quasis[0]?.value.cooked;
            if (typeof value === "string") whole(path, value);
            return;
          }
          for (const [at, { value }] of node.quasis.entries()) {
            const piece = value.cooked;
            if (typeof piece !== "string" || piece.length < SHORTEST_PIECE || mustKeep(path, piece, constants))
              continue;
            const pieces = templates.get(node) ?? new Map<number, Identifier>();
            templates.set(node, pieces);
            found.push({ value: piece, put: (name) => void pieces.set(at, name) });
          }
        },
      });
      // Each value once, the longest first. A value has its number in the table by its first place in the file, as
      // it had before a limit was known here.
      const byLength = [...new Set(found.map(({ value }) => value))]
        .map((value, at) => ({ value, at }))
        .sort((a, b) => b.value.length - a.value.length || a.at - b.at);
      const lengths = byLength.map(({ value }) => value.length);
      const taken =
        options.atMost === undefined
          ? undefined
          : new Set(byLength.slice(0, Math.max(0, options.atMost)).map(({ value }) => value));
      for (const { value, put } of found) {
        if (taken === undefined || taken.has(value)) put(t.identifier(`${PREFIX}${intern(value)}${ending}`));
      }
      for (const [node, pieces] of templates) if (pieces.size > 0) withPieces(node, pieces);

      if (table.length === 0) return { count: 0, lengths };

      // Build the decoder prelude as source and splice it in after the last import declaration.
      const keyB64 = key.toString("base64");
      const decls = table.map((b64, i) => `${PREFIX}${i}${ending} = ${DEC}(${JSON.stringify(b64)})`).join(", ");
      const declare = ending === "" ? "const" : "var";
      // `ignoreBOM`: without it a mark at the start of a string would be taken for the mark of a file, and left out.
      const prelude = `${declare} ${KEY} = ${from}Uint8Array.from(${from}atob(${JSON.stringify(keyB64)}), (c) => c.charCodeAt(0));
${declare} ${DEC} = (s) => { const b = ${from}Uint8Array.from(${from}atob(s), (c) => c.charCodeAt(0)); const o = new ${from}Uint8Array(b.length); for (let j = 0; j < b.length; j++) o[j] = b[j] ^ ${KEY}[j % ${KEY}.length]; return new ${from}TextDecoder("utf-8", { ignoreBOM: true }).decode(o); };
${declare} ${decls};`;

      const preludeBody = parseSource(prelude, "prelude.mjs").program.body;
      if (inBlock) {
        ast.program.body = [t.blockStatement([...preludeBody, ...body])];
        return { count: table.length, lengths };
      }
      let at = 0;
      while (at < body.length && t.isImportDeclaration(body[at])) at++;
      body.splice(at, 0, ...preludeBody);

      return { count: table.length, lengths };
    },
  };
}
