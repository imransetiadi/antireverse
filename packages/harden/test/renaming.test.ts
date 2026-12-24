// Slice 48a: every name of a file is set in one pass, from what Babel's crawl knows of each binding. The test of truth
// is what a script does before and after, not another renamer: `scope.rename` of Babel, which Harden called once per
// name until 0.3.0, is itself wrong in the shapes of the first group (Jev binding_lists_checked_by_behaviour, 0.89).
import vm from "node:vm";
import { afterAll, describe, expect, it } from "vitest";
import { harden } from "../src/index.ts";
import { mulberry32 } from "../src/rng.ts";
import { cleanupModules, importModule } from "./helpers.ts";

afterAll(cleanupModules);

const ROOMY = { sizePct: 100_000, runPct: 100_000 };

/** What a value says of itself: a function and `undefined` are no JSON. */
const shown = (value: unknown): string =>
  JSON.stringify(value, (_key, part: unknown) =>
    typeof part === "function" ? "a function" : part === undefined ? "nothing" : part,
  );

/** Runs a script that calls `say`, and gives what it has said, or the kind of error that it ended with. */
function run(code: string, strict: boolean): string[] {
  const said: string[] = [];
  const context = vm.createContext({ say: (value: unknown) => said.push(shown(value)), atob, TextDecoder });
  try {
    new vm.Script(`${strict ? '"use strict";' : ""}${code}`).runInContext(context);
  } catch (error) {
    said.push(`throws ${error instanceof Error ? error.constructor.name : String(error)}`);
  }
  return said;
}

function hardened(path: string, code: string, profile: "light" | "balanced" = "light", seed = 7): string {
  const file = harden({ [path]: code }, { profile, seed, budget: ROOMY }).files[0];
  if (file === undefined) throw new Error("no file");
  expect(file.error, code).toBeUndefined();
  return file.code;
}

/** The script says the same before and after, as a module and as a script; gives the output as a module. */
function same(code: string): string {
  const before = run(code, true);
  expect(before.join(), code).not.toContain("throws");
  for (const path of ["a.mjs", "a.cjs", "a.js"]) {
    for (const profile of ["light", "balanced"] as const) {
      const out = hardened(path, code, profile);
      expect(run(out, path === "a.mjs"), `${path} ${profile}\n${code}\n${out}`).toEqual(before);
    }
  }
  return hardened("a.mjs", code);
}

describe("shapes that the Harden of 0.3.0 renamed wrongly", () => {
  it("the head of a for-of or for-in that writes names declared before it, through a pattern", () => {
    for (const code of [
      `function firstOf(list) { let first; for ([first] of list) {} return first; } say(firstOf([[7]]));`,
      `function firstOf(list) { let first; for ({ first } of list) {} return first; } say(firstOf([{ first: 7 }]));`,
      `function split(list) { let head, tail; for ([head, ...tail] of list) {} return [head, tail]; } say(split([[1, 2, 3]]));`,
      `function keyOf(box) { let letter; for ([letter] in box) {} return letter; } say(keyOf({ xy: 1 }));`,
      `function lastOf(list) { let price, count; for ({ price, count = price } of list) {} return [price, count]; } say(lastOf([{ price: 3 }]));`,
    ]) {
      expect(same(code), code).not.toMatch(/\b(?:first|head|tail|letter|count)\b(?!:)/);
    }
  });

  it("a name that one pattern writes twice", () => {
    const out = same(`function lastOf(pair) { let value; [value, value] = pair; return value; } say(lastOf([1, 2]));`);
    expect(out).not.toContain("value");
    same(
      `function both(box) { let value = 0; ({ a: value, b: [value] } = box); return value; } say(both({ a: 1, b: [2] }));`,
    );
  });

  it("a closure of a parameter that reads an outer name, where the body of the function declares that name too", () => {
    const out = same(
      `var later = "the outer one"; function read(reader = () => later) { var later = "the inner one"; return [reader(), later]; } say(read());`,
    );
    expect(out).not.toContain("later");
  });

  it("a default in the pattern of a catch clause that names another name of the pattern: those names stay", () => {
    const out = same(
      `function caught(thrown) { try { throw thrown; } catch ({ alpha, beta = alpha }) { return [alpha, beta]; } } say(caught({ alpha: 4 }));`,
    );
    expect(out).toMatch(/catch\(\{alpha,beta=alpha\}\)/);
    expect(out).not.toContain("thrown");
    same(
      `function caught(thrown) { try { throw thrown; } catch ([alpha, beta = alpha + 1]) { return [alpha, beta]; } } say(caught([4]));`,
    );
    // The same names elsewhere in the file stay too: Babel ties the use in the pattern to the nearest of them.
    same(
      `function caught(alpha) { try { throw { alpha: alpha + 1 }; } catch ({ alpha, beta = alpha }) { return [alpha, beta]; } } say(caught(4));`,
    );
  });
});

describe("found by the review of slice 48a, wrong in 0.3.0 too", () => {
  it("a rest parameter that is a pattern: what it reads is tied by Babel to the body's names, so its names stay", () => {
    // `function take(...[first = outer]) { var outer }`: the default reads the outer name, the crawl says the body's.
    for (const code of [
      `var outer = 1; function take(...[first = outer]) { var outer = 2; return first + outer; } say(take());`,
      `var outer = "length"; function take(...{ [outer]: size }) { var outer = 2; return size + outer; } say(take(1, 2));`,
      `var outer = 1; function take(...[{ deep = outer } = {}]) { var outer = 2; return deep + outer; } say(take());`,
      `var outer = 1; var take = (...[first = outer]) => { var outer = 2; return first + outer; }; say(take());`,
      `var outer = 1; function take(...[read = () => outer]) { var outer = 2; return read() + outer; } say(take());`,
      `var outer = 1; var tools = { take(...[first = outer]) { var outer = 2; return first + outer; } }; say(tools.take());`,
      `var outer = 1; function take(...[first = outer]) { function outer() {} return first + typeof outer; } say(take());`,
    ]) {
      same(code);
    }
  });

  it("a new name is never that of a global which a loop makes by writing it in its head", () => {
    // Babel lists such a write neither as a global nor as a reference. Seed 7 gives `d8` first. The script may not
    // name `d8` in any other way: that would be a reference, which the namer has always known.
    for (const code of [
      `function take(ab) { var longName = 5; for ([d8] of ab) {} return longName; } say(take([[1]])); say(typeof globalThis["d8"]);`,
      `function take(ab) { var longName = 5; for ([d8] in ab) {} return longName; } say(take({ xy: 1 })); say(typeof globalThis["d8"]);`,
      `function take(ab) { var longName = 5; for ({ d8 } of ab) {} return longName; } say(take([{ d8: 1 }])); say(typeof globalThis["d8"]);`,
    ]) {
      const before = run(code, false);
      expect(before[0], code).toBe("5");
      expect(before[1], code).not.toBe('"undefined"');
      for (const path of ["a.cjs", "a.js"]) {
        const out = hardened(path, code);
        expect(run(out, false), `${path}\n${code}\n${out}`).toEqual(before);
      }
    }
  });
});

// Slice 53a: found by the two reviews before 0.3.1, wrong in 0.3.0 too.
describe("a name that the value of a switch reads and one of its cases declares", () => {
  it("stays: Babel ties a closure in the value to the name of the case, which has no value yet", () => {
    for (const code of [
      `function pick(kind, list) { switch (list.some((item) => item === kind)) { case true: return "found"; default: let kind = "none"; return kind; } } say([pick("a", ["a"]), pick("a", ["b"])]);`,
      `function pick(kind) { switch ((() => kind)()) { case 1: return "one"; default: { return "more"; } case 2: class kind {} return typeof kind; } } say([pick(1), pick(2), pick(3)]);`,
      `function pick(kind) { switch ({ get() { return kind; } }.get()) { case 1: const kind = 5; return kind; default: return "no"; } } say([pick(1), pick(2)]);`,
    ]) {
      const out = same(code);
      expect(out).toMatch(/\bkind\b/);
      expect(out).not.toContain("pick");
    }
  });

  it("stays as a component of JSX too", () => {
    const out = hardened(
      "a.jsx",
      `export function pick(Kind) { switch ((() => <Kind />)().type) { case 1: let Kind = "none"; return Kind; } return "one"; }`,
    );
    expect(out).toContain("=><Kind/>");
    expect(out).toContain("pick(Kind)");
  });

  it("changes where the value has the name as that of a property only", () => {
    for (const code of [
      `function next(action) { switch (action.kindOfIt) { case "a": return 1; default: const kindOfIt = "none"; return kindOfIt; } } say([next({ "kindOfIt": "a" }), next({ "kindOfIt": "b" })]);`,
      `function next(list) { switch (list.some((item) => ({ kindOfIt: item, kindOfIt() {} }).kindOfIt === item)) { case true: return 1; default: const kindOfIt = "none"; return kindOfIt; } } say([next([1]), next([])]);`,
    ]) {
      expect(same(code)).toMatch(/const (?!kindOfIt)[\w$]+="none"/);
    }
    // A name in brackets and one that stands for both are read.
    for (const code of [
      `function next(kindOfIt, box) { switch ((() => box[kindOfIt])()) { case 1: return 1; default: let kindOfIt = "none"; return kindOfIt; } } say([next("a", { a: 1 }), next("b", { a: 1 })]);`,
      `function next(kindOfIt) { switch ((() => ({ kindOfIt }))().kindOfIt) { case 1: return 1; default: let kindOfIt = "none"; return kindOfIt; } } say([next(1), next(2)]);`,
      `function next(kindOfIt) { switch ((() => ({ [kindOfIt]: 1 }))().a) { case 1: return 1; default: let kindOfIt = "none"; return kindOfIt; } } say([next("a"), next("b")]);`,
      `function next(kindOfIt) { switch ((() => (kindOfIt = 1))()) { case 1: return 1; default: let kindOfIt = "none"; return kindOfIt; } } say(next(2));`,
    ]) {
      expect(same(code)).toMatch(/let kindOfIt="none"/);
    }
  });

  it("changes where the value does not read it, and where no case declares it", () => {
    const out = same(
      `function pick(value, list) { switch (list.length) { case 1: let inner = value; return inner; default: return list.map((item) => item + value); } } say([pick(1, [2]), pick(1, [2, 3])]);`,
    );
    expect(out).not.toMatch(/value|inner|list|item|pick/);
    expect(same(`function pick(kind) { switch (kind) { case 1: return "one"; } } say(pick(1));`)).not.toContain("kind");
  });
});

describe("what a renaming must keep right", () => {
  it("a second declaration, a class in its two scopes, a function and its parameter of one name", () => {
    same(
      `function twice() { var total = 1; var total = total + 1; function total2() { return total; } return total2(); } say(twice());`,
    );
    same(
      `function made() { class Price { static make() { return new Price(); } same(other) { return other instanceof Price; } } const Alias = Price; return new Alias().same(Price.make()); } say(made());`,
    );
    same(`function outer() { function inner(inner) { return inner; } return inner(5); } say(outer());`);
    same(`const walk = function again(depth) { return depth > 0 ? again(depth - 1) + 1 : 0; }; say(walk(3));`);
    same(`function shadow(amount) { if (amount) { var amount = 5; } return amount; } say([shadow(1), shadow(0)]);`);
  });

  it("a property that is written short, in an object and in a pattern", () => {
    const out = same(
      `function keys() { const price = 1, count = 2; const row = { price, count }; const { price: again, count: other = price } = row; return [Object.keys(row), again, other]; } say(keys());`,
    );
    expect(out).toMatch(/\{price:[\w$]+,count:[\w$]+\}/);
    same(
      `function open(row) { const { price, count = price, ...rest } = row; return [price, count, Object.keys(rest)]; } say(open({ price: 1, tax: 2 }));`,
    );
    same(
      `function write() { let price, count; ({ price, count = 5 } = { price: 1 }); return [price, count]; } say(write());`,
    );
  });

  it("every way to write a name: updates, compound and logical assignment, typeof, a label of the same name", () => {
    same(
      `function count() { let total = 0; const add = () => { total++; total += 2; return total--; }; return [add(), total]; } say(count());`,
    );
    same(
      `function fill() { let first = null, second = 1; first ??= second; second ||= 5; first &&= first + 1; return [first, second]; } say(fill());`,
    );
    same(`function kind() { let known = 1; return [typeof known, typeof neverDeclaredAnywhere]; } say(kind());`);
    same(
      `function loop() { let total = 0; index: for (let index = 0; index < 3; index++) { for (;;) { total += index; continue index; } } return total; } say(loop());`,
    );
    same(
      `function early() { let seen; try { seen = late; } catch (problem) { seen = problem instanceof ReferenceError; } let late = 1; return [seen, late]; } say(early());`,
    );
  });

  it("a name of one or two letters stays as the minifier gave it (D-313), and is counted as not renamed", () => {
    const code = `export function total(list) { let n = 0; for (const it of list) n += it.price; const subtotal = n; return subtotal; }`;
    const file = harden({ "a.mjs": code }, { profile: "light", seed: 7, budget: ROOMY }).files[0];
    expect(file?.code).toMatch(/let n=0;for\(const it of [\w$]+\)n\+=it\.price/);
    expect(file?.code).not.toMatch(/subtotal|list/);
    expect(file?.renamed).toBe(2);
  });

  it("what is exported where it is declared keeps its name, a variable as a function always did", async () => {
    // Until 0.3.0 the variable got a new name and Babel split the statement: `const d8 = …; export { d8 as SKUS }`.
    // The public name stood beside the new one, so nothing was hidden (Jev exported_variable_keeps_its_name, 0.49).
    const code = `export const SKUS = ["first"]; export let count = 0;
      export function add(item) { SKUS.push(item); count++; return SKUS.length; }
      const hidden = "kept inside"; export { hidden as shown };
      export var [head, { tail }] = [1, { tail: 2 }];`;
    const out = hardened("a.mjs", code);
    expect(out).toMatch(/^export const SKUS=\["first"\];export let count=0;/);
    expect(out).not.toMatch(/hidden|item/);
    const module = await importModule(out);
    expect(Object.keys(module).sort()).toEqual(["SKUS", "add", "count", "head", "shown", "tail"]);
    expect((module.add as (item: string) => number)("second")).toBe(2);
    // The binding is live: the importer sees the new value.
    expect([module.count, module.SKUS, module.shown, module.head, module.tail]).toEqual([
      1,
      ["first", "second"],
      "kept inside",
      1,
      2,
    ]);
  });

  it("a new name is none that the file has anywhere, short ones included", () => {
    // Every name of two letters that the namer could give is taken by a name of the file that stays.
    const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const taken = [...letters]
      .flatMap((head) => [...letters.slice(0, 26)].map((tail) => head + tail))
      .filter((name) => !["do", "if", "in"].includes(name));
    const code = `function inner(${taken.join(", ")}) { return ${taken.slice(0, 40).join(" + ")}; }
      function outer(amount) { const doubled = amount * 2; return inner(doubled, 1, 2) + doubled; } say(typeof outer(2));`;
    for (let seed = 1; seed <= 40; seed++) {
      const out = hardened("a.mjs", code, "light", seed);
      expect(run(out, true)).toEqual(run(code, true));
      const names = [...(/function [\w$]+\(([\w$]+)\)\{const ([\w$]+)=/.exec(out) ?? [])].slice(1);
      expect(names).toHaveLength(2);
      for (const name of names) expect(taken).not.toContain(name);
    }
  });
});

// Scripts made of shapes that nest in each other. Every shape is the body of a function that gives an array; `$1` to
// `$5` are names of its own, drawn from a small pool so that shapes shadow each other; `$UP` is a name of the shape
// around it, which no name of its own hides; `$IN` is the next shape, called in place.
const POOL = ["alpha", "beta", "gamma", "delta", "omega", "sigma"];
const SHAPES: readonly { body: string; sloppy?: true }[] = [
  { body: "let $1 = 1, $2 = $UP; [$1, $2] = [$2, $1]; return [$1, $2, $IN];" },
  { body: "let $1, $2 = 0; for ([$1] of [[1], [2]]) $2 += $1; return [$1, $2, $UP, $IN];" },
  { body: "let $1, $2; for ({ k: $1, v: $2 = $UP } of [{ k: 1 }, { k: 2 }]) {} return [$1, $2, $IN];" },
  { body: "let $1; for ({ $1 } of [{ $1: 4 }, { $1: $UP }]) {} return [$1, $IN];" },
  { body: "let $1, $2; for ($1 in { p: 1, q: 2 }) {} for ([$2] in { xy: 1 }) {} return [$1, $2, $UP, $IN];" },
  { body: "let $1 = 0; [$1, $1] = [1, $UP]; return [$1, $IN];" },
  { body: "let $1, $2; for ([$1, ...$2] of [[1, 2, 3]]) {} return [$1, $2, $UP, $IN];" },
  {
    body: 'var $1 = "outer"; function $2($3 = () => $1) { var $1 = "inner"; return [$3(), $1]; } return [$2(), $UP, $IN];',
  },
  { body: "try { throw { $1: 1 }; } catch ({ $1, $2 = $1 }) { return [$1, $2, $UP, $IN]; }" },
  { body: "try { throw [3]; } catch ([$1, $2 = $1 + 1]) { return [$1, $2, $UP, $IN]; }" },
  {
    body: "class $1 { static make() { return new $1(); } same($2) { return $2 instanceof $1; } } const $3 = $1; return [new $3().same($1.make()), typeof $1, $UP, $IN];",
  },
  { body: "function $1($1) { return $1; } return [$1(5), $UP, $IN];" },
  { body: "var $1 = 1; var $1 = $UP; function $2() { return $1; } return [$2(), $IN];" },
  { body: "const { $1, $2 = $1, ...$3 } = { $1: 1, z: $UP }; return [$1, $2, Object.keys($3), $IN];" },
  {
    body: "const $1 = { $2: 1 }; const { $2 } = $1; const $3 = { $1, $2 }; return [Object.keys($3), $3.$2, $UP, $IN];",
  },
  { body: "let $1 = 0; const $2 = () => { $1++; $1 += 2; return $1--; }; return [$2(), $1, $UP, $IN];" },
  { body: "const $1 = function $2($3) { return $3 > 0 ? $2($3 - 1) + 1 : 0; }; return [$1(3), $UP, $IN];" },
  {
    body: "let $1 = 1; const $2 = []; { let $1 = 2; $2.push($1); { let $1 = 3; $2.push($1); } } return [$1, $2, $UP, $IN];",
  },
  { body: "const $1 = 2; switch ($1) { case 2: { const $1 = 5; return [$1, $UP, $IN]; } default: return [0]; }" },
  { body: "let $1 = 1; switch ($1) { case 1: let $2 = $1 + 1; $1 = $2; } return [$1, $UP, $IN];" },
  {
    body: "let $1 = 0; $2: for (let $2 = 0; $2 < 3; $2++) { for (;;) { $1 += $2; continue $2; } } return [$1, $UP, $IN];",
  },
  {
    body: "const $1 = [1, 2, 3]; let $2 = 0; for (const $3 of $1) $2 += $3; for (let $3 = 0; $3 < 2; $3++) $2 += $3; return [$2, $UP, $IN];",
  },
  {
    body: "function $1($2, $3 = $2 + 1, ...$4) { return [$2, $3, $4.length, arguments.length]; } return [$1(1), $1(1, 5, 6), $UP, $IN];",
  },
  { body: "const $1 = ($2) => ($3) => $2 + $3; return [$1(1)(2), $UP, $IN];" },
  {
    body: "class $1 { #$2 = 1; static $3 = 2; get $2() { return this.#$2; } static $4($1) { return $1 + 1; } } return [new $1().$2, $1.$3, $1.$4(1), $UP, $IN];",
  },
  {
    body: "let $1 = 1; const $2 = { $1: $1, [$1]: 2, $2() { return $1; } }; return [$2.$1, $2[1], $2.$2(), $UP, $IN];",
  },
  { body: "function* $1() { let $2 = 0; while ($2 < 2) yield $2++; } return [[...$1()], $UP, $IN];" },
  {
    body: "let $1; ({ $1 = 5 } = {}); let $2; [$2 = $1] = []; let $3; ({ k: [$3] } = { k: [$UP] }); return [$1, $2, $3, $IN];",
  },
  { body: "var $1 = 1; (function () { $1 = 2; var $2 = $1; $1 = $2 + 1; })(); return [$1, $UP, $IN];" },
  { body: "let $1 = 1; return [typeof $1, typeof neverDeclaredAnywhere, $UP, $IN];" },
  {
    body: "let $2; try { $2 = $1; } catch ($3) { $2 = $3 instanceof ReferenceError; } let $1 = 1; return [$2, $1, $UP, $IN];",
  },
  { body: "try { throw 1; } catch ($1) { var $1 = 2; } return [$1, $UP, $IN];" },
  {
    body: "const $1 = 1; function $2() { return $1; } function $3($1) { return $2() + $1; } return [$3(10), $UP, $IN];",
  },
  {
    body: "const $1 = []; for (let $2 = 0; $2 < 3; $2++) $1.push(() => $2); return [$1.map(($3) => $3()), $UP, $IN];",
  },
  {
    body: "function $1({ $2, k: [$3 = $2] = [] }, [$4] = [$2]) { return [$2, $3, $4]; } return [$1({ $2: 4 }), $UP, $IN];",
  },
  {
    body: "let $3 = 1; const $1 = { get $2() { return $3; }, set $2($1) { $3 = $1; } }; $1.$2 = 4; return [$1.$2, $UP, $IN];",
  },
  {
    // biome-ignore lint/suspicious/noTemplateCurlyInString: a template of the script, with `$4` for a name of it
    body: 'const $1 = ($2, ...$3) => $2.raw.join("|") + $3.join(","); const $4 = 2; return [$1`x${$4}y${$4 + 1}`, $UP, $IN];',
  },
  { body: "const $1 = { $2: null }; const $3 = $1?.$2 ?? $1; return [$3 === $1, $UP, $IN];" },
  {
    body: "do { var $1 = 1; } while (false); for (var $2 in { p: 1 }) { var $3 = $2; } return [$1, $2, $3, $UP, $IN];",
  },
  { body: "{ function $1() { return 1; } } return [typeof $1, $UP, $IN];", sloppy: true },
  {
    body: "function $1($2) { arguments[0] = 9; return [$2, arguments.length]; } return [$1(1), $UP, $IN];",
    sloppy: true,
  },
  { body: "let $1 = null, $2 = 1; $1 ??= $2; $2 ||= 5; $1 &&= $1 + 1; return [$1, $2, $UP, $IN];" },
  {
    body: "let [$1, $2] = [1, 2]; for (let $3 = 0; $3 < 2; $3++) [$1, $2] = [$2, $1 + $2]; return [$1, $2, $UP, $IN];",
  },
  {
    body: "let $1, $2, $3; ({ a: $1, b: { c: $2 = $1 } = {}, ...$3 } = { a: 1, z: 2 }); return [$1, $2, $3, $UP, $IN];",
  },
  { body: "const $1 = 3; const $2 = ($3 = $1, $4 = $3 * 2) => [$3, $4]; return [$2(), $2(1), $UP, $IN];" },
  {
    body: "const $1 = class $2 { static who() { return typeof $2; } }; class $3 extends $1 {} return [$1.who(), $3.who(), typeof $3, $UP, $IN];",
  },
  {
    body: 'let $1 = 0; try { throw new Error("x"); } catch ($2) { $1 = $2.message.length; } finally { $1 += 1; } return [$1, $UP, $IN];',
  },
  {
    body: "return [$1(4), $UP, $IN]; function $1($3) { return $3 === 0 ? true : $2($3 - 1); } function $2($3) { return $3 === 0 ? false : $1($3 - 1); }",
  },
  { body: "function $1($2) { if ($2) { var $2 = 5; } return $2; } return [$1(1), $1(0), $UP, $IN];" },
  { body: "const $1 = 1; return [(($1) => $1 * 2)(4), (function ($1) { return $1; })(6), $1, $UP, $IN];" },
  { body: "class $1 { static $2; static { const $3 = 4; $1.$2 = $3; } } return [$1.$2, $UP, $IN];" },
  {
    body: "const $1 = []; for (const [$2, $3] of [[1, 2], [3, 4]]) $1.push(() => $2 + $3); return [$1.map(($2) => $2()), $UP, $IN];",
  },
  { body: "function $1($2 = typeof $1) { var $3 = $2; return $3; } return [$1(), $UP, $IN];" },
  {
    body: "let $1 = 2; const $2 = { $1() { return $1; }, $3: () => $1 * 2 }; const { $3 } = $2; return [$2.$1(), $3(), $UP, $IN];",
  },
];

/** One script: three shapes at its top, each with shapes inside, to a depth of three. */
function script(seed: number, strict: boolean): string {
  const random = mulberry32(seed);
  const pick = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)] as T;
  const shapes = SHAPES.filter((shape) => !strict || !shape.sloppy);
  const shape = (up: string, depth: number): string => {
    const names = [...POOL.filter((name) => name !== up)].sort(() => random() - 0.5);
    const inner = () => (depth < 3 && random() < 0.7 ? shape(names[0] as string, depth + 1) : String(depth));
    const body = pick(shapes)
      .body.replace(/\$IN/g, inner)
      .replace(/\$UP/g, up)
      .replace(/\$([1-5])/g, (_all, n: string) => names[Number(n) - 1] as string);
    return random() < 0.5 ? `(function () { ${body} })()` : `(() => { ${body} })()`;
  };
  const tops = [...POOL].sort(() => random() - 0.5).slice(0, 3);
  return tops.map((name, at) => `const ${name} = ${shape(tops[at - 1] ?? "7", 1)};\nsay(${name});`).join("\n");
}

describe("generated scripts do the same before and after", () => {
  it("as a module, as a CommonJS file and as a script of a page, with names only and with strings", () => {
    const paths = ["a.mjs", "a.cjs", "a.js"];
    let renamed = 0;
    for (let seed = 1; seed <= 360; seed++) {
      const path = paths[seed % 3] as string;
      const strict = path === "a.mjs";
      const code = script(seed, strict);
      const before = run(code, strict);
      // The generator is honest: its scripts run.
      expect(before.join(), `seed ${seed}\n${code}`).not.toContain("throws");
      expect(before).toHaveLength(3);
      const out = hardened(path, code, seed % 2 ? "light" : "balanced", seed);
      expect(run(out, strict), `seed ${seed} ${path}\n${code}\n${out}`).toEqual(before);
      if (!POOL.some((name) => new RegExp(`\\b(?:let|const|var) ${name}\\b`).test(out))) renamed++;
    }
    // The test is no empty one: most outputs have none of the declared names left.
    expect(renamed).toBeGreaterThan(100);
  });
});
