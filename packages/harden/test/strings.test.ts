import { afterAll, describe, expect, it } from "vitest";
import { generateCode, parseSource } from "../src/babel.ts";
import { harden } from "../src/index.ts";
import { createStringsPass } from "../src/passes/strings.ts";
import { mulberry32 } from "../src/rng.ts";
import { cleanupModules, importModule } from "./helpers.ts";

afterAll(cleanupModules);

/** Runs the strings pass alone over `code`. Names stay stable because mangle does not run. */
function strings(
  code: string,
  seed = 1,
  path = "s.mjs",
  atMost?: number,
): { code: string; count: number; lengths: readonly number[] } {
  const ast = parseSource(code, path);
  const pass = createStringsPass(atMost === undefined ? {} : { atMost });
  const { count, lengths } = pass.run(ast, { rng: mulberry32(seed), seed, types: undefined as never });
  return { code: generateCode(ast), count, lengths: lengths ?? [] };
}

// Slice 48b: the engine asks for so many strings and no more, where all of them are over the budget of the file.
describe("so many strings and no more", () => {
  // biome-ignore-start lint/suspicious/noTemplateCurlyInString: the text of a script
  const SRC = [
    'export const short = "bb";',
    'export const first = "four";',
    'export const second = "five";',
    'export const again = "five";',
    "export const piece = (n) => `seven77${n}six666`;",
    'export const third = "nine";',
    'export const one = "e";',
  ].join("\n");
  // biome-ignore-end lint/suspicious/noTemplateCurlyInString: the text of a script

  it("says how long each string is, the longest first", () => {
    expect(strings(SRC).lengths).toEqual([7, 6, 4, 4, 4, 2, 1]);
    expect(strings(SRC).count).toBe(7);
  });

  it("takes the longest, and of two of one length the one that stands first in the file", async () => {
    const { code, count, lengths } = strings(SRC, 1, "s.mjs", 4);
    expect(count).toBe(4);
    expect(lengths).toEqual([7, 6, 4, 4, 4, 2, 1]);
    for (const gone of ["seven77", "six666", '"four"', '"five"']) expect(code, gone).not.toContain(gone);
    for (const stays of ['"bb"', '"nine"', '"e"']) expect(code, stays).toContain(stays);
    // The string that is there twice is one string, and both places have its variable.
    expect(code).toMatch(/second=(__ar_s\d+);export const again=\1;/);
    const after = await importModule(code);
    const before = await importModule(SRC);
    expect((after.piece as (n: number) => string)(1)).toBe("seven771six666");
    expect({ ...after, piece: 0 }).toEqual({ ...before, piece: 0 });
  });

  it("with one piece of a template taken, the other stays text in it", () => {
    const { code, count } = strings(SRC, 1, "s.mjs", 1);
    expect(count).toBe(1);
    expect(code).toMatch(/`\$\{__ar_s0\}\$\{n\}six666`/);
  });

  it("with none asked for, the file is as it was and has no decoder", () => {
    const { code, count } = strings(SRC, 1, "s.mjs", 0);
    expect(count).toBe(0);
    expect(code).not.toContain("__ar_");
  });
});

// Slice 48a: the minifier of Vite 8 writes every string of a build in backticks, and none was encrypted (Jev
// plain_templates_into_48a, 0.97). A template with an expression in it came with slice 48b, below; a tagged one
// stays until a page with a real tag library tries it in a browser (Jev tags_in_their_own_slice_with_a_real_library,
// 0.97).
describe("a string in backticks", () => {
  it("is encrypted when it has no expression and no tag, and is the same string", async () => {
    const src = [
      "export const greeting = `hello world`;",
      "export const lines = `first line\n  second line`;",
      'export const same = `hello world` === "hello world";',
      "export const empty = ``;",
      // biome-ignore lint/suspicious/noTemplateCurlyInString: the text of a script
      "export const escaped = `a\\`b\\${c}\\n\\u0041 \\\\ end`;",
      "export const key = { [`computed key`]: `its value` };",
      "export const chosen = [`first`, `second`][1].length + `third`.length;",
    ].join("\n");
    const { code, count } = strings(src);
    expect(count).toBe(9);
    for (const plain of ["hello world", "first line", "second line", "computed key", "its value", "third", "end"]) {
      expect(code).not.toContain(plain);
    }
    expect(code).not.toContain("`");
    const before = await importModule(src);
    const after = await importModule(code);
    expect(after).toEqual(before);
    expect(after.lines).toBe("first line\n  second line");
    expect(after.escaped).toBe(["a`b$", "{c}\nA \\ end"].join(""));
    expect(after.same).toBe(true);
  });

  it("stays when a tag reads it, with expressions or without", async () => {
    const src = [
      "const tag = (parts, ...values) => [parts, parts.raw, values];",
      "const once = () => tag`the same parts`;",
      "export const raw = String.raw`a\\nb`;",
      "export const sameParts = once()[0] === once()[0];",
      // biome-ignore lint/suspicious/noTemplateCurlyInString: the text of a script
      "export const parts = tag`left side ${1 + 1} right side`;",
      // biome-ignore lint/suspicious/noTemplateCurlyInString: the text of a script
      "export const member = { tag }.tag`of a member ${2}`;",
    ].join("\n");
    const { code, count } = strings(src);
    expect(count).toBe(0);
    expect(code).toContain("String.raw`a\\nb`");
    expect(code).toContain("tag`the same parts`");
    expect(code).toContain("tag`left side ${");
    expect(code).toContain("right side`");
    expect(code).toContain("of a member ${");
    const after = await importModule(code);
    expect(after).toEqual(await importModule(src));
    expect(after.raw).toBe("a\\nb");
    expect(after.sameParts).toBe(true);
  });

  it("stays where a string stays: with half of a surrogate pair, and in the body of with", () => {
    expect(strings("export const half = `\\ud83d`, whole = `\\ud83d\\ude00`;").count).toBe(1);
    const script = "var box = { word: 1 }; with (box) { var inside = `stays plain`; } var outside = `is encrypted`;";
    const file = harden({ "s.js": script }, { profile: "balanced", seed: 1, budget: { sizePct: 1e6, runPct: 1e6 } })
      .files[0];
    expect(file?.stringsEncrypted).toBe(1);
    expect(file?.code).toContain("`stays plain`");
    expect(file?.code).not.toContain("is encrypted");
  });
});

// Slice 48b (Jev pieces_of_three_or_more, 0.74). The pieces go inside the template, as expressions: a template asks
// `toString` of what stands in it and `+` asks `valueOf` first, so `a + b` is not the same string for every value.
describe("a template with expressions", () => {
  // biome-ignore-start lint/suspicious/noTemplateCurlyInString: the text of a script
  const SRC = [
    'const name = "Ana", count = 3;',
    "export const greeting = `Hello ${name}, you have ${count} items`;",
    "export const short = `${name}: ${count}/${count}`;",
    "export const edges = `id-${count}-suffix`;",
    "export const nested = `outer text ${`inner text ${name} inner end`} outer end`;",
    "export const escaped = `tab\\there ${name} a \\`tick\\` and \\${no} ${count}\\n`;",
    'const price = { valueOf: () => 5, toString: () => "five" };',
    "export const viaToString = `Price: ${price}`;",
    "export const lines = `line one\n  ${name} line two`;",
    "export const bare = `${name}${count}`;",
    "export const lead = `${name} trails with text`;",
    "export const tail = `leads with text ${name}`;",
    "export const twice = `Hello ${count}, you have ${name} items`;",
    "export const called = ((who) => `called for ${who} now`)(name);",
    "export const keyed = { [`computed ${count} place`]: 1 };",
    // A short piece stays text beside one that is taken, with its escapes as they were written.
    "export const kept = `long piece here ${name}\\`${count}\\${`;",
  ].join("\n");
  // biome-ignore-end lint/suspicious/noTemplateCurlyInString: the text of a script

  it("every piece of three characters or more is encrypted, and the string is the same", async () => {
    const { code } = strings(SRC);
    for (const plain of [
      "Hello ",
      ", you have ",
      " items",
      "id-",
      "-suffix",
      "outer text",
      "inner text",
      "inner end",
      "outer end",
      "tick",
      "Price: ",
      "line one",
      "line two",
      "trails with text",
      "leads with text",
      "called for",
      "computed ",
      " place",
      "long piece here",
    ]) {
      expect(code, plain).not.toContain(plain);
    }
    const before = await importModule(SRC);
    const after = await importModule(code);
    expect(after).toEqual(before);
    expect(after.viaToString).toBe("Price: five");
    expect(after.escaped).toBe(["tab\there Ana a `tick` and $", "{no} 3\n"].join(""));
    expect(after.lines).toBe("line one\n  Ana line two");
    expect(after.kept).toBe(["long piece here Ana`3$", "{"].join(""));
  });

  it("the template stays a template, a short piece stays text, and a piece that is there twice is one string", () => {
    const { code, count } = strings(SRC);
    // No `+`: that would ask `valueOf` of the price.
    expect(code).toMatch(/viaToString=`\$\{__ar_s\d+\}\$\{price\}`/);
    expect(code).toMatch(/short=`\$\{name\}: \$\{count\}\/\$\{count\}`/);
    expect(code).toMatch(/bare=`\$\{name\}\$\{count\}`/);
    const greeting = /greeting=`\$\{(__ar_s\d+)\}\$\{name\}\$\{(__ar_s\d+)\}\$\{count\}\$\{(__ar_s\d+)\}`/.exec(code);
    const twice = /twice=`\$\{(__ar_s\d+)\}\$\{count\}\$\{(__ar_s\d+)\}\$\{name\}\$\{(__ar_s\d+)\}`/.exec(code);
    expect(greeting?.slice(1)).toEqual(twice?.slice(1));
    expect(new Set(greeting?.slice(1)).size).toBe(3);
    expect(code).toMatch(/kept=`\$\{__ar_s\d+\}\$\{name\}\\`\$\{count\}\\\$\{`/);
    // "Ana", "five", and 24 pieces of which three are there twice.
    expect(count).toBe(23);
  });

  it("stays where a string stays, piece by piece", async () => {
    // biome-ignore-start lint/suspicious/noTemplateCurlyInString: the text of a script
    const half = "export const half = (n) => `\\ud83d half ${n} whole text`;";
    // biome-ignore-end lint/suspicious/noTemplateCurlyInString: the text of a script
    const { code, count } = strings(half);
    expect(count).toBe(1);
    expect(code).toContain("\\ud83d half ${");
    expect(code).not.toContain("whole text");
    expect(((await importModule(code)).half as (n: number) => string)(2)).toBe("\ud83d half 2 whole text");

    // biome-ignore-start lint/suspicious/noTemplateCurlyInString: the text of a script
    const script =
      "var box = { word: 1 }; with (box) { var inside = `stays plain ${word} here`; } var outside = `is encrypted ${box.word} there`;";
    // biome-ignore-end lint/suspicious/noTemplateCurlyInString: the text of a script
    const file = harden({ "s.js": script }, { profile: "balanced", seed: 1, budget: { sizePct: 1e6, runPct: 1e6 } })
      .files[0];
    expect(file?.stringsEncrypted).toBe(2);
    expect(file?.code).toContain("`stays plain ${");
    expect(file?.code).not.toContain("is encrypted");
  });

  it("a template that is a type stays as it is, and one beside it is encrypted", () => {
    // biome-ignore-start lint/suspicious/noTemplateCurlyInString: the text of a script
    const typed =
      "type Route = `/api/${string}/items`; export const route = (id: string): Route => `/api/${id}/items`;";
    // biome-ignore-end lint/suspicious/noTemplateCurlyInString: the text of a script
    const { code, count } = strings(typed, 1, "s.ts");
    expect(count).toBe(2);
    // biome-ignore lint/suspicious/noTemplateCurlyInString: the text of a script
    expect(code).toContain("type Route=`/api/${string}/items`");
    expect(code).toMatch(/=>`\$\{__ar_s\d+\}\$\{id\}\$\{__ar_s\d+\}`/);
  });
});

describe("strings pass", () => {
  it("encrypts plain string literals and preserves behaviour", async () => {
    const src = `export const greeting = "hello world"; export const other = "second value";`;
    const { code, count } = strings(src);
    expect(count).toBe(2);
    expect(code).not.toContain('"hello world"');
    expect(code).not.toContain('"second value"');
    const mod = await importModule(code);
    expect(mod.greeting).toBe("hello world");
    expect(mod.other).toBe("second value");
  });

  it("binds the decoded value to a local — no per-access decode call", () => {
    const src = `
      export function hot(parts) {
        let acc = parts;
        for (let i = 0; i < 3; i++) acc = acc + "TOKEN";
        return acc;
      }
    `;
    const { code } = strings(src);
    // "TOKEN" is one unique string: it is decoded exactly once, not on every loop iteration.
    const decodeCalls = code.match(/__ar_d\(/g) ?? [];
    expect(decodeCalls.length).toBe(1);
    // The use site inside the loop is a bare identifier reference (declaration + use = 2+ occurrences).
    const refs = code.match(/__ar_s0/g) ?? [];
    expect(refs.length).toBeGreaterThanOrEqual(2);
    expect(code).toMatch(/acc\+__ar_s0/);
  });

  it("leaves import/export sources and plain keys untouched", async () => {
    const src = `
      import { readFileSync } from "node:fs";
      export const t = (name) => \`hi \${name}\`;
      export const obj = { plainKey: "encrypted value", "quoted-key": 1 };
      export const readIt = readFileSync;
    `;
    const { code } = strings(src);
    expect(code).toContain('"node:fs"'); // import source untouched
    expect(code).toContain("plainKey"); // identifier key untouched
    expect(code).toContain("quoted-key"); // quoted non-computed key untouched
    expect(code).not.toContain('"encrypted value"'); // the value IS encrypted
    const mod = await importModule(code);
    expect((mod.t as (n: string) => string)("x")).toBe("hi x");
    expect((mod.obj as Record<string, unknown>).plainKey).toBe("encrypted value");
    expect((mod.obj as Record<string, unknown>)["quoted-key"]).toBe(1);
  });

  it("preserves non-ASCII strings and escapes", async () => {
    const src = `export const euro = "€19.00"; export const tab = "a\\tb\\n\\"c\\""; export const emoji = "🚀 go";`;
    const { code } = strings(src);
    const mod = await importModule(code);
    expect(mod.euro).toBe("€19.00");
    expect(mod.tab).toBe('a\tb\n"c"');
    expect(mod.emoji).toBe("🚀 go");
  });

  it("encrypts computed member keys and string values but not the access pattern", async () => {
    const src = `export function get(o) { return o["enterprise-eu"]; }`;
    const { code } = strings(src);
    expect(code).not.toContain('"enterprise-eu"');
    const mod = await importModule(code);
    expect((mod.get as (o: Record<string, number>) => number)({ "enterprise-eu": 9900 })).toBe(9900);
  });

  it("is deterministic for one seed and differs between seeds (same behaviour)", async () => {
    const src = `export const a = "alpha"; export const b = "beta";`;
    expect(strings(src, 4).code).toBe(strings(src, 4).code);
    expect(strings(src, 4).code).not.toBe(strings(src, 5).code);
    const m4 = await importModule(strings(src, 4).code);
    const m5 = await importModule(strings(src, 5).code);
    expect(m4.a).toBe(m5.a);
    expect(m4.b).toBe(m5.b);
  });
});
