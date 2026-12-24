// Slice 48a: what Harden writes has no white space of its own (Jev compact_always, 0.72), and a file that a minifier
// made is accepted with the default budget. Before, the printer alone made such a file 17 % larger, the new names of
// two to five letters for names of one letter another 40 %, and the file went out unchanged.
import { createHash } from "node:crypto";
import vm from "node:vm";
import { gzipSync } from "node:zlib";
import { afterAll, describe, expect, it } from "vitest";
import { harden, hardenBundle } from "../src/index.ts";
import { cleanupModules, importModule } from "./helpers.ts";

afterAll(cleanupModules);

const gzip = (text: string): number => gzipSync(Buffer.from(text, "utf8")).length;

/** A module as a minifier leaves it: names of one letter, no white space, 300 small functions and some strings. */
function minified(): string {
  const ids = Array.from({ length: 40 }, (_, i) => createHash("sha256").update(`sku-${i}`).digest("hex").slice(0, 16));
  const parts = Array.from(
    { length: 300 },
    (_, i) =>
      `o.m${i}=function(a,b,c){var d=a+b*${i},e=c?d:b;for(var f=0;f<e;f++)d+=f%${(i % 7) + 2};return d+(c?"":"no tier ${i % 9}")};`,
  );
  return `const o={},s=${JSON.stringify(ids)};${parts.join("")}export function priceOf(a){const b=o["m"+a];if(void 0===b)throw new Error("unknown tier: "+a);return b(a,2,!0)}export const SKUS=s;export function label(a){return"the "+a+" plan costs "+priceOf(a)+" cents"}`;
}

/** A script with names only, as Harden prints it. */
const printed = (code: string): string => {
  const options = { profile: "light", seed: 7, budget: { sizePct: 1e6, runPct: 1e6 } } as const;
  return harden({ "a.js": code }, options).files[0]?.code ?? "";
};

describe("what is written has no white space of the printer's own", () => {
  it("a module of some lines comes out as one", () => {
    const code = `export function add(first, second) {\n  const sum = first + second;\n\n  return sum;\n}\n`;
    const out = harden({ "a.mjs": code }, { profile: "light", seed: 1 }).files[0]?.code;
    expect(out).toMatch(/^export function add\(([\w$]+),([\w$]+)\)\{const ([\w$]+)=\1\+\2;return \3;\}$/);
  });

  it("the white space that belongs to the script stays: in a string, in a template, in a regular expression", () => {
    const code = `export const text = "two  spaces\\n and a line";\nexport const lines = \`first\n  second \${1 + 1}\n\`;\nexport const spaces = / {2}\\t/.source;\n`;
    const out = harden({ "a.mjs": code }, { profile: "light", seed: 1 }).files[0]?.code as string;
    expect(out).toContain(["`first\n  second $", "{1+1}\n`"].join(""));
    expect(out).toContain('"two  spaces\\n and a line"');
    expect(out).toContain("/ {2}\\t/");
    expect(out.split("\n")).toHaveLength(3);
  });

  it("a space that keeps two marks apart stays, and the script says the same", () => {
    const scripts = [
      "var a = 3, b = 2; out = [a + +b, a - -b, a + ++b, a - --b, a++ + b, a-- - b, a++ + ++b, a-- - --b];",
      "var a = 3, b = 2; out = [a < !--b, a-- > b, - -a, + +a, - --a, typeof typeof a, !!a, ~-a, 1 - - -1, +new Date(5)];",
      "var a = 8, s = 'xrex'; out = [a / /re/.source.length, a / 2 / 2, /re/.test(s), a++ / 2, /[/]/.source];",
      "var o = { a: 1 }; out = []; for (var i = ('a' in o) ? 1 : 0; i < 3; i++) out.push(i); out.push('a' in o, o instanceof Object, typeof o, void 0, delete o.a);",
      "out = [1 .toString(), 1.5.toFixed(1), 5 .valueOf(), 1..toString(), 0x10.toString(), 010 + 1, 1_000 + 1, .5 + 0.5];",
      "function f() { return 'x' } function g() { return /x/.source } function h() { return `x` } function k() { return -1 } function n() { return { a: 1 } } out = [f(), g(), h(), k(), n()];",
      "var a = 1, b = 2\n;[a, b] = [b, a]\nvar c = a\n++b\nout = [a, b, c]",
      "out = []; var a = 2; if (a) out.push(1); else out.push(2); if (!a) ; else out.push(3); do a--; while (a > 0); lab: for (var i = 0; i < 2; i++) continue lab; out.push(a, i);",
      "var x = 1; out = [x --> 0, x, x++ < 5, x << 1, x >>> 0, x < - 1, x - - x, x+ +x];",
      "var a = 5; var q = 4 // a comment\n/ 2; out = [q, a\n<!-- a comment of HTML\n];",
      "function* g() { yield* [1, 2]; var x = yield 3; yield x } var it = g(); out = [it.next().value, it.next().value, it.next().value, it.next(7).value];",
      "var f = async () => 1, k = x => ({ a: x }); out = [typeof f, k(3), new (class { constructor() { this.z = 1 } })().z, (function () { return 5 })(), new (foo())().a]; function foo() { return function () { this.a = 2 } }",
      "var of = 4, get = 5, set = 6, async = 3; out = [async + of + get + set]; for (var v of [of]) out.push(v); var o = { get: 1, set: 2, get a() { return 4 } }; out.push(o.get, o.a, 'a'in o);",
    ];
    const run = (text: string): string => {
      const box: Record<string, unknown> = {};
      vm.runInContext(`var out;\n${text}`, vm.createContext(box));
      return JSON.stringify(box.out);
    };
    for (const code of scripts) {
      const file = harden({ "a.js": code }, { profile: "light", seed: 1, budget: { sizePct: 1e6, runPct: 1e6 } })
        .files[0];
      expect(file?.error, code).toBeUndefined();
      expect(file?.code, code).not.toMatch(/\n| {2}/);
      expect(run(file?.code as string), `${code}\n${file?.code}`).toBe(run(code));
    }
  });

  // Slice 53a: the parser of Node 22 refuses `f(a &&= 2, [b] = [3])`, which is legal. The source had parentheses, or
  // it would not run there; the printer left them out.
  it("a destructuring assignment that is an argument, but not the first, stays in parentheses", () => {
    const run = (code: string) => JSON.stringify(vm.runInNewContext(code));
    for (const code of [
      `var a = 1, b; var seen = []; seen.push((a &&= 2), ([b] = [3])); [seen, a, b]`,
      `var a, b; var seen = []; seen.push((a ??= 2), 5, ({ b } = { b: 3 })); [seen, a, b]`,
      `var a = 1, b; var seen = []; seen.push((a += 2), ...([b] = [3])); [seen, a, b]`,
      `var a = 1, b; function Box(...q) { this.all = q; } var box = new Box((a += 2), ([b] = [3])); [box.all, a, b]`,
      `var a = 1, b; var seen = []; seen?.push?.((a += 2), ([b] = [3])); [seen, a, b]`,
    ]) {
      const out = printed(code);
      expect(run(out), out).toBe(run(code));
      expect(printed(out)).toBe(out);
    }
    // `import()` is no call to the parser: there the first place counts too.
    for (const [code, want] of [
      [`import((a += "x"), ([b] = [3]));`, `import(a+="x",([b]=[3]));`],
      [`f((a += 2), import(([b] = [3])));`, `f(a+=2,import(([b]=[3])));`],
    ] as const) {
      expect(printed(code)).toBe(want);
      expect(() => new vm.Script(want)).not.toThrow();
    }
    // The first argument, and an assignment to a plain name, need none.
    expect(printed(`f(([b] = [3]), (a = 2));`)).toBe(`f([b]=[3],a=2);`);
  });

  it("the directive of a script stays its first statement", () => {
    const code = `"use strict";\nfunction strict() { "use strict"; return this === undefined; }\nvar said = strict();\n`;
    const out = harden({ "a.js": code }, { profile: "balanced", seed: 1, budget: { sizePct: 1e6, runPct: 1e6 } })
      .files[0]?.code;
    expect(out).toMatch(/^"use strict";/);
    expect(out).toMatch(/\{"use strict";return this===undefined;\}/);
  });
});

describe("a file that a minifier made", () => {
  const code = minified();

  it("grows by less than two percent with names only, and is not emitted unchanged", () => {
    const file = harden({ "a.mjs": code }, { profile: "light", seed: 7 }).files[0];
    expect(file?.mangleOnly).toBeUndefined();
    expect(file?.skipped).toBe(false);
    const out = file?.code ?? "";
    expect(gzip(out) / gzip(code)).toBeLessThan(1.02);
    expect(out.length / code.length).toBeLessThan(1.02);
  });

  it("has its strings encrypted within the default budget, and does what it did", async () => {
    const file = harden({ "a.mjs": code }, { profile: "balanced", seed: 7 }).files[0];
    expect(file?.mangleOnly).toBeUndefined();
    expect(file?.stringsEncrypted).toBeGreaterThan(50);
    expect(file?.code).not.toContain("unknown tier");
    const before = await importModule(code);
    const after = await importModule(file?.code as string);
    const label = (module: Record<string, unknown>) => (module.label as (tier: number) => string)(7);
    expect(label(after)).toBe(label(before));
    expect(after.SKUS).toEqual(before.SKUS);
    expect(() => (after.priceOf as (tier: number) => number)(999)).toThrow("unknown tier: 999");
  });

  it("carries the Canaries: the run that must plant them does not fail", () => {
    const result = hardenBundle({ sources: { "a.mjs": code } }, { profile: "balanced", seed: 7 });
    expect(result.plantError).toBeUndefined();
    expect(result.plantedIn).toBe("a.mjs");
    expect(result.canaries.length).toBeGreaterThan(0);
  });
});
