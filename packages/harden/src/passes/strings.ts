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
// the minifier of Vite writes every string so, and none of them was encrypted). With an expression or a tag it stays.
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
import type { File, StringLiteral, TemplateLiteral } from "@babel/types";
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

/** True when this string must keep its plaintext form (keys, import/export sources, type positions). */
function mustKeep(path: NodePath<StringLiteral | TemplateLiteral>, value: string): boolean {
  const parent = path.parent;
  if (t.isImportDeclaration(parent) || t.isExportNamedDeclaration(parent) || t.isExportAllDeclaration(parent)) {
    return true; // module source specifiers
  }
  if ((t.isObjectProperty(parent) || t.isObjectMethod(parent)) && parent.key === path.node && !parent.computed) {
    return true; // plain object key
  }
  if (!value.isWellFormed()) return true; // half of a surrogate pair
  if ((t.isClassProperty(parent) || t.isClassMethod(parent)) && parent.key === path.node && !parent.computed) {
    return true; // plain class member key
  }
  if (t.isImportSpecifier(parent) || t.isExportSpecifier(parent) || t.isExportNamespaceSpecifier(parent)) {
    return true; // `import { "a name" as x }`, `export { x as "a name" }`
  }
  if (t.isImportAttribute(parent)) return true; // `with { type: "json" }`
  if (t.isTSLiteralType(parent) || t.isTSEnumMember(parent)) return true; // a TS type-level string
  if (t.isJSXAttribute(parent)) return true; // a JSX attribute value needs to stay a literal
  // In the body of `with` a name may be a property of the object: `with (proxy) { __ar_s0 }` asks the proxy.
  if (path.findParent((above) => above.key === "body" && above.parentPath?.isWithStatement() === true)) return true;
  return false;
}

/** What the decoder asks the page for. */
const NEEDED = ["atob", "Uint8Array", "TextDecoder"] as const;

/** True when the statement declares a name at the top of a script that a block would keep to itself. */
const declaresShared = (node: t.Statement): boolean =>
  t.isFunctionDeclaration(node) ||
  t.isClassDeclaration(node) ||
  (t.isVariableDeclaration(node) && node.kind !== "var") ||
  (t.isLabeledStatement(node) && declaresShared(node.body));

export function createStringsPass(): Pass {
  return {
    name: "strings",
    run(ast: File, ctx: PassContext): { count: number; note?: "globalThis" } {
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

      const encrypt = (path: NodePath<StringLiteral | TemplateLiteral>, value: string): void => {
        if (mustKeep(path, value)) return;
        path.replaceWith(t.identifier(`${PREFIX}${intern(value)}${ending}`));
        path.skip();
      };
      traverse(ast, {
        StringLiteral(path) {
          encrypt(path, path.node.value);
        },
        TemplateLiteral(path) {
          const { expressions, quasis } = path.node;
          if (expressions.length > 0 || path.parentPath.isTaggedTemplateExpression()) return;
          // What the script gets: `\n` is a new line here. Only a tag may hold an escape that gives no string.
          const value = quasis[0]?.value.cooked;
          if (typeof value === "string") encrypt(path, value);
        },
      });

      if (table.length === 0) return { count: 0 };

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
        return { count: table.length };
      }
      let at = 0;
      while (at < body.length && t.isImportDeclaration(body[at])) at++;
      body.splice(at, 0, ...preludeBody);

      return { count: table.length };
    },
  };
}
