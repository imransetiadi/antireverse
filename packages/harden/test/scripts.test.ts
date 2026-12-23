// Slice 47: what a bundler makes keeps working. A classic script shares its top-level names with the other scripts of
// the page; a module does not. The scripts of a page run one after the other in one context of node:vm, which shares
// `var`, functions and `const` as a browser does.
import vm from "node:vm";
import { afterAll, describe, expect, it } from "vitest";
import { harden, hardenBundle } from "../src/index.ts";
import { cleanupModules, importModule } from "./helpers.ts";

afterAll(cleanupModules);

const ROOMY = { sizePct: 100_000, runPct: 100_000 };

function hardened(files: Record<string, string>, html: Record<string, string> = {}): Record<string, string> {
  const result = hardenBundle(
    { sources: files, extraFiles: Object.entries(html).map(([path, text]) => ({ path, text })) },
    { profile: "balanced", seed: 7, budget: ROOMY },
  );
  for (const file of result.files) expect(file.error, file.path).toBeUndefined();
  return Object.fromEntries(result.files.map((file) => [file.path, file.code]));
}

/** Runs the scripts of a page in one context, and gives what they have written and which globals they have made. */
function page(scripts: string[]): { said: unknown[]; globals: string[] } {
  const said: unknown[] = [];
  const context = vm.createContext({ say: (value: unknown) => said.push(value), atob, TextDecoder });
  const before = new Set(Object.getOwnPropertyNames(context));
  for (const code of scripts) new vm.Script(code).runInContext(context);
  return { said, globals: Object.getOwnPropertyNames(context).filter((name) => !before.has(name)) };
}

const LIBRARY = `
var ShopLibrary = (function () {
  function formatPrice(cents, currency) { var amount = (cents / 100).toFixed(2); return amount + " " + currency; }
  return { formatPrice: formatPrice, version: "the first version" };
})();
function greetCustomer(customer) { return "Welcome, " + customer; }
`;
const PAGE = `
(function () {
  var heading = greetCustomer("Ada");
  say(heading + ": " + ShopLibrary.formatPrice(5997, "EUR") + " with " + ShopLibrary.version);
})();
`;

describe("classic scripts of one page", () => {
  it("keep the names that they share", () => {
    const files = { "a-library.js": LIBRARY, "b-page.js": PAGE };
    const { said, globals } = page(Object.values(files));
    expect(said).toEqual(["Welcome, Ada: 59.97 EUR with the first version"]);
    expect(globals.sort()).toEqual(["ShopLibrary", "greetCustomer"]);
    const out = hardened(files);
    expect(page(Object.values(out)).said).toEqual(said);
    // The names inside are nobody's, and the strings are not to be read.
    expect(out["a-library.js"]).not.toMatch(/formatPrice\(|currency|Welcome/);
  });

  it("run each beside the other, although both hold encrypted strings, and one of them twice", () => {
    const files = { "a.js": `var first = "one of the page"; say(first);`, "b.js": `say("two of the page");` };
    const out = hardened(files);
    expect(out["a.js"]).not.toContain("one of the page");
    expect(out["b.js"]).not.toContain("two of the page");
    expect(page([out["a.js"], out["b.js"], out["a.js"], out["b.js"]] as string[]).said).toEqual([
      "one of the page",
      "two of the page",
      "one of the page",
      "two of the page",
    ]);
  });

  it("leave nothing of Harden behind for the page, when they are wrapped in a function as bundlers do", () => {
    const { said, globals } = page([
      hardened({ "a.js": `(() => { const word = "of the page"; say(word); })();` })["a.js"] as string,
    ]);
    expect(said).toEqual(["of the page"]);
    expect(globals).toEqual([]);
  });

  it("may be written in the loose way that a module may not", () => {
    const loose = `
      var total = 010;
      function count() { return arguments.callee.name + this.constructor.name; }
      var basket = { amount: 3 };
      with (basket) { say(amount + total); }
      say(delete basket.amount && typeof count);
    `;
    const { said } = page([loose]);
    expect(page([hardened({ "a.js": loose })["a.js"] as string]).said).toEqual(said);
  });

  it("reach a function that is declared in a block, which is a `var` of the function around it as well", () => {
    const loose = `
      (function () {
        if (typeof say === "function") { function describeOrder(order) { return "the order " + order; } }
        say(describeOrder(1));
        var helper;
        { function helper() { return "of the block"; } }
        say(helper());
      })();
      { function atTheTop() { return "at the top"; } }
      say(atTheTop());
    `;
    const { said } = page([loose]);
    expect(said).toEqual(["the order 1", "of the block", "at the top"]);
    expect(page([hardened({ "a.js": loose })["a.js"] as string]).said).toEqual(said);
  });

  it("share a function that has a label, which only a script that is not strict may have", () => {
    const files = { "a.js": `first: function labelled() { return "with a label"; }`, "b.js": `say(labelled());` };
    expect(page(Object.values(files)).said).toEqual(["with a label"]);
    const out = hardened(files);
    expect(page(Object.values(out)).said).toEqual(["with a label"]);
    // It stays at the top of the script. V8 lets such a function out of a block as well; the language does not say so.
    expect(out["a.js"]).toMatch(/^var __ar_k_/);
  });

  it("share what they declare with let, const and class as well", () => {
    const files = {
      "a.js": `"use strict"; const rate = "the rate"; let count = 1; class Basket { name() { return "basket"; } } function say2(x) { say(x); }`,
      "b.js": `count += 1; say2(rate + count + new Basket().name());`,
    };
    expect(page(Object.values(hardened(files))).said).toEqual(["the rate2basket"]);
  });
});

describe("a file without module syntax", () => {
  const WORKER = `const readable = "for nobody"; self.onmessage = () => self.postMessage(readable);`;
  const topLevel = (code: string | undefined) => /\breadable\b/.test(code ?? "");

  it("is a module when its name, the HTML or an import of another file says so", () => {
    expect(topLevel(hardened({ "a.mjs": WORKER })["a.mjs"])).toBe(false);
    for (const html of [
      `<script type="module" src="/assets/a.js"></script>`,
      `<script crossorigin type=module src='assets/a.js?v=1'></script>`,
      `<link rel="modulepreload" href="./assets/a.js">`,
      `<script type="module">import "./assets/a.js"</script>`,
      `<SCRIPT title="a > b" TYPE='Module' SRC="assets/a.js"></SCRIPT>`,
      `<!-- <script src="assets/a.js"></script> --><script type="module">\n  const { x } = await import(\n "./assets/a.js");\n</script>`,
    ]) {
      expect(topLevel(hardened({ "assets/a.js": WORKER }, { "index.html": html })["assets/a.js"]), html).toBe(false);
    }
    const files = { "assets/a.js": WORKER, "assets/b.js": `import "./a.js"; export const b = 1;` };
    expect(topLevel(hardened(files)["assets/a.js"])).toBe(false);
    const lazy = { "assets/a.js": WORKER, "assets/b.js": `const load = () => import("./a.js"); say(load);` };
    expect(topLevel(hardened(lazy)["assets/a.js"])).toBe(false);
  });

  it("is treated so that it works both ways when nothing says so, or the HTML loads it as a classic script", () => {
    expect(topLevel(hardened({ "a.js": WORKER })["a.js"])).toBe(true);
    const html = {
      "index.html": `<script src="a.js"></script>`,
      "new.html": `<script type="module" src="a.js"></script>`,
    };
    expect(topLevel(hardened({ "a.js": WORKER }, html)["a.js"])).toBe(true);
    // What an attribute says about another one, and what a comment or a second attribute of the name says, is not read.
    for (const text of [
      `<script title=" type=module " src="a.js"></script>`,
      `<script src="a.js" type="text/javascript" type="module"></script>`,
      `<!-- <script type="module" src="a.js"></script> -->`,
      `<script type="importmap">{ "imports": { "a": "./a.js" } }</script>`,
      `<link rel="preload" as="script" href="a.js">`,
    ]) {
      expect(topLevel(hardened({ "a.js": WORKER }, { "index.html": text })["a.js"]), text).toBe(true);
    }
    // Another file of the same name in another folder is another file.
    const other = { "index.html": `<script type="module" src="/other/a.js"></script>` };
    expect(topLevel(hardened({ "assets/a.js": WORKER }, other)["assets/a.js"])).toBe(true);
  });
});

describe("a name that stands for two things in the source keeps standing for both", () => {
  it.each([
    [
      "the `var` of a catch block that has the name of what is caught",
      `(function () { try { throw 1; } catch (err) { var err = 2; say(err); } say(err); })();`,
      [2, undefined],
    ],
    [
      "the same in a loop and a pattern",
      `(function () { try { throw 1; } catch (err) { for (var [err] of [[3]]); say(err); } say(err); })();`,
      [3, undefined],
    ],
    ["a parameter that is there twice", `(function (_, _, value) { say(_ + value); })(1, 2, 3);`, [5]],
    [
      "`__proto__` as a name, which is a property in `{ __proto__ }`",
      `(function () { const __proto__ = 1; say(Object.keys({ __proto__ }).join()); })();`,
      ["__proto__"],
    ],
  ])("%s", (_name, code, said) => {
    expect(page([code]).said).toEqual(said);
    expect(page([hardened({ "a.js": code })["a.js"] as string]).said).toEqual(said);
  });
});

it("a file of CommonJS (.cjs) has its names to itself, and may return at the top", () => {
  const code = `const secretOfTheShop = "the word"; if (module.loaded) return; exports.word = secretOfTheShop; function local() {}`;
  const out = hardened({ "a.cjs": code })["a.cjs"] as string;
  expect(out).not.toMatch(/secretOfTheShop|local|the word/);
  const module = { exports: {} as Record<string, unknown>, loaded: false };
  vm.runInNewContext(`(function (module, exports) {${out}\n})`, { atob, TextDecoder })(module, module.exports);
  expect(module.exports.word).toBe("the word");
});

describe("strings", () => {
  it("are the same to the last code unit", async () => {
    const values = ["\ufeffname,price", "\ufeff", "a\ufeffb", "\ud83d", "x\udc00y", "\u{1f600}", "\0", "\u2028", "é"];
    const code = `export const values = [${values.map((value) => JSON.stringify(value)).join(", ")}];`;
    const module = await importModule(hardened({ "a.mjs": code })["a.mjs"] as string);
    expect(module.values).toEqual(values);
  });

  it("stay where the language wants a literal", async () => {
    const code = `
      const price = "a price"; export { price as "the price", price as default };
      export { join as "path join" } from "node:path";
      import { "path join" as same } from "./self.mjs";
    `;
    const out = hardened({
      "a.mjs": code,
      "b.mjs": `import data from "./data.json" with { type: "json" }; export const word = "a word" + data;`,
    });
    expect(out["a.mjs"]).toMatch(/as "the price"/);
    expect(out["a.mjs"]).toMatch(/as "path join"/);
    expect(out["a.mjs"]).toMatch(/import \{\s*"path join" as/);
    expect(out["b.mjs"]).toMatch(/with \{\s*type: "json"\s*\}/);
  });
});

describe("strings stay plain, and the report says why, in a file", () => {
  const plain = (files: Record<string, string>) => {
    const { files: out } = harden(files, { profile: "balanced", seed: 7, budget: ROOMY });
    return Object.fromEntries(
      out.map((file) => [file.path, file.stringsEncrypted === 0 ? file.mangleOnly : "encrypted"]),
    );
  };

  it("that is part of a circle of imports: a function of it can run before its own top", () => {
    const files = {
      "a.js": `import { b } from "./b.js"; export function a() { return "the word of a"; } export const both = a() + b;`,
      "b.js": `import { a } from "./a.js"; export const b = a() + "the word of b";`,
      "c.js": `import { both } from "./a.js"; export const c = both + "the word of c";`,
      "self/d.js": `export * from "../e.js"; export const d = "the word of d";`,
      "e.js": `export { d } from "./self/d.js"; export const e = "the word of e";`,
    };
    const circle = expect.stringMatching(/circle of imports/);
    expect(plain(files)).toEqual({
      "a.js": circle,
      "b.js": circle,
      "c.js": "encrypted",
      "self/d.js": circle,
      "e.js": circle,
    });
  });

  it("that makes a worker out of the text of its own functions", () => {
    const worker = `
      const work = function () { onmessage = () => postMessage("done with the work"); };
      export const start = () => new Worker(URL.createObjectURL(new Blob(["(" + work.toString() + ")()"])));
    `;
    expect(plain({ "a.js": worker })).toEqual({ "a.js": expect.stringMatching(/worker/) });
    expect(plain({ "a.js": `export const start = () => new Worker("the worker.js");` })).toEqual({
      "a.js": "encrypted",
    });
  });
});

it("a component of JSX keeps its capital letter: without it, it is an element of HTML", () => {
  const code = `const Heading = (props) => <h1>{props.title}</h1>; export const Page = () => <Heading title="of the page" />;`;
  const out = hardened({ "a.jsx": code })["a.jsx"] as string;
  const [, name] = /return <(\w+)|=> <(?!h1)(\w+)/.exec(out)?.filter(Boolean) ?? [];
  expect(name).toMatch(/^[A-Z]/);
});
