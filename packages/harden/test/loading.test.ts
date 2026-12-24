// Slice 47, after its independent review: what the bundle says about how its scripts are loaded. A file is a module
// only on evidence that a browser would act on; a classic script on any sign of it.
import { describe, expect, it } from "vitest";
import { loadingOf } from "../src/scripts.ts";

const PLAIN = `const readable = "for nobody"; self.onmessage = () => self.postMessage(readable);`;
const page = (text: string, path = "index.html") => ({ path, text });
const modules = (sources: Record<string, string>, ...texts: Array<{ path: string; text: string }>) =>
  [...loadingOf(sources, texts).modules].sort();

describe("a file is not taken for a module on a guess", () => {
  it.each([
    [
      "a script of another site whose name ends like a file here",
      `<script type="module" src="https://cdn.example/lib/1.2/utils.js"></script>`,
    ],
    ["the same without the scheme", `<link rel="modulepreload" href="//cdn.example/utils.js">`],
    ["a file of that name in another folder of the site", `<script type="module" src="/other/utils.js"></script>`],
    [
      "a page whose addresses start somewhere else",
      `<base href="/app/"><script type="module" src="utils.js"></script>`,
    ],
    ["a tag in a comment", `<!-- <script type="module" src="utils.js"></script> -->`],
    ["a tag in a text field", `<textarea><script type="module" src="utils.js"></script></textarea>`],
    ["a tag in a style sheet", `<style>/* <script type="module" src="utils.js"></script> */</style>`],
    [
      "a tag in the text of a script",
      `<script>var html = '<script type="module" src="utils.js"><\\/script>';</script>`,
    ],
    [
      "an import in a comment of a module in the page",
      `<script type="module">// import "./utils.js"\n/* from "./utils.js" */</script>`,
    ],
    [
      "an import in a string of a module in the page",
      `<script type="module">const text = 'import "./utils.js"';</script>`,
    ],
    ["a module in the page that imports a package of that name", `<script type="module">import "utils.js";</script>`],
    [
      "a block of data that is no script",
      `<script type="text/template" data-src="utils.js"><link rel="modulepreload" href="utils.js"></script>`,
    ],
  ])("%s", (_name, html) => {
    expect(modules({ "utils.js": PLAIN }, page(html))).toEqual([]);
  });

  it("nor because another file imports another site's file, or a package, of its name", () => {
    expect(
      modules({ "utils.js": PLAIN, "b.js": `import "https://cdn.example/x/utils.js"; export const b = 1;` }),
    ).toEqual([]);
    expect(modules({ "chart.js": PLAIN, "b.js": `import Chart from "chart.js"; export const b = Chart;` })).toEqual([]);
    expect(
      modules({ "utils.js": PLAIN, "b.js": `const load = () => import("//cdn.example/utils.js"); load();` }),
    ).toEqual([]);
  });

  it("but it is one when the page says so in the ways a browser reads", () => {
    for (const html of [
      `<script type="module" src="utils.js"></script>`,
      `<script type="MODULE" src="./utils.js?v=2#top"></script>`,
      `<script type="module" src="/utils.js"></script>`,
      `<script type="module" src="utils&#46;js"></script>`,
      `<link rel="preload modulepreload" href="utils.js">`,
      `<script type="module">import { x } from "./utils.js"; // a comment\n</script>`,
      `<script type="module">const text = "a string"; const load = () => import('./utils.js');</script>`,
      `<script>var s = "<!--";</script><script type="module" src="utils.js"></script><!-- a comment -->`,
      `<script>var s = "<!-- <script>";</script> --></script><script type="module" src="utils.js"></script>`,
      `<title>a title</title><script type="module" src="utils.js"></script>`,
    ]) {
      expect(modules({ "utils.js": PLAIN }, page(html)), html).toEqual(["utils.js"]);
    }
  });

  it("a folder of the site that the bundle is served from counts when two files are addressed through it", () => {
    const sources = { "assets/a.js": PLAIN, "assets/b.js": PLAIN };
    const one = `<script type="module" src="/shop/assets/a.js"></script>`;
    expect(modules(sources, page(one))).toEqual([]);
    expect(modules(sources, page(`${one}<script type="module" src="/shop/assets/b.js"></script>`))).toEqual([
      "assets/a.js",
      "assets/b.js",
    ]);
    // A style sheet is a file of the bundle as well.
    const sheet = { path: "assets/site.css", text: "body { margin: 0 }" };
    expect(modules(sources, page(`${one}<link rel="stylesheet" href="/shop/assets/site.css">`), sheet)).toEqual([
      "assets/a.js",
    ]);
    // The same for a page that says where its addresses start, and for another site that serves the files.
    const based = `<base href="/shop/"><script type="module" src="assets/a.js"></script><link rel="modulepreload" href="assets/b.js">`;
    expect(modules(sources, page(based))).toEqual(["assets/a.js", "assets/b.js"]);
    const cdn = `<script type="module" src="https://cdn.example/v1/assets/a.js"></script><link rel="modulepreload" href="https://cdn.example/v1/assets/b.js">`;
    expect(modules(sources, page(cdn))).toEqual(["assets/a.js", "assets/b.js"]);
    // Two folders that each have one address are two guesses.
    const two = `${one}<script type="module" src="/other/assets/b.js"></script>`;
    expect(modules(sources, page(two))).toEqual([]);
  });

  it("an address is read from where the page is, and from where the page says", () => {
    const sources = { "a.js": PLAIN, "docs/a.js": PLAIN, "assets/a.js": PLAIN };
    expect(modules(sources, page(`<script type="module" src="a.js"></script>`, "docs/index.html"))).toEqual([
      "docs/a.js",
    ]);
    expect(modules(sources, page(`<script type="module" src="../a.js"></script>`, "docs/index.html"))).toEqual([
      "a.js",
    ]);
    expect(modules(sources, page(`<base href="assets/"><script type="module" src="a.js"></script>`))).toEqual([
      "assets/a.js",
    ]);
    // Above the bundle there is nothing of the bundle.
    expect(modules(sources, page(`<script type="module" src="../a.js"></script>`))).toEqual([]);
    expect(modules({ "b.js": `import "../a.js";`, "a.js": PLAIN })).toEqual([]);
  });
});

describe("any sign of a classic script is enough", () => {
  const AS_MODULE = page(`<script type="module" src="a.js"></script>`, "new.html");

  it.each([
    ["a type that only an old browser knows", `<script type="text/javascript1.5" src="js/a.js"></script>`],
    ["the type of another old browser", `<script type="text/jscript" src="js/a.js"></script>`],
    ["an address with the separator of Windows", `<script src="js\\a.js"></script>`],
    [
      "a tag after a script that holds the start of a comment",
      `<script>var s = "<!--";</script><script src="js/a.js"></script><!-- later -->`,
    ],
    ["a tag for browsers without modules", `<script nomodule src="js/a.js"></script>`],
    ["a tag whose attributes are in capitals and without quotes", `<SCRIPT DEFER SRC=js/a.js></SCRIPT>`],
  ])("%s", (_name, html) => {
    const sources = { "js/a.js": PLAIN };
    const asModule = page(`<script type="module" src="js/a.js"></script>`, "new.html");
    expect(modules(sources, asModule)).toEqual(["js/a.js"]);
    expect(modules(sources, asModule, page(html))).toEqual([]);
  });

  it("a worker that is started without saying that it is a module, and what a worker loads with importScripts", () => {
    expect(modules({ "a.js": PLAIN }, AS_MODULE)).toEqual(["a.js"]);
    for (const starter of [
      `new Worker("a.js");`,
      `new Worker(new URL("./a.js", import.meta.url));`,
      `new SharedWorker("a.js", "a name");`,
      `navigator.serviceWorker.register("/a.js");`,
      `importScripts("b.js", "a.js");`,
    ]) {
      expect(modules({ "a.js": PLAIN, "start.js": starter }, AS_MODULE), starter).toEqual([]);
    }
    for (const starter of [
      `new Worker("a.js", { type: "module" });`,
      `new Worker(new URL("./a.js", import.meta.url), { name: "w", "type": \`module\` });`,
      `navigator.serviceWorker.register("a.js", { type: "module" });`,
      `context.audioWorklet.addModule("a.js");`,
    ]) {
      expect(modules({ "a.js": PLAIN, "start.js": starter }), starter).toEqual(["a.js"]);
    }
  });

  it("a script in the page that starts a worker counts as well", () => {
    expect(modules({ "a.js": PLAIN }, AS_MODULE, page(`<script>new Worker("a.js")</script>`))).toEqual([]);
  });
});

describe("a circle of imports is found", () => {
  const A = `import { b } from "shop/b.js"; export function a() { return "of a"; } export const both = a() + b;`;
  const B = `import { a } from "shop/a.js"; export const b = a() + "of b";`;
  const circles = (sources: Record<string, string>, ...texts: Array<{ path: string; text: string }>) =>
    [...loadingOf(sources, texts).circles].filter((file) => file in sources).sort();

  it("through the import map of a page", () => {
    const sources = { "a.js": A, "b.js": B };
    expect(circles(sources)).toEqual([]);
    for (const map of [
      `{ "imports": { "shop/": "./" } }`,
      `{ "imports": { "shop/a.js": "./a.js", "shop/b.js": "/b.js" } }`,
      `{ "scopes": { "/": { "shop/": "./" } } }`,
    ]) {
      expect(circles(sources, page(`<script type="importmap">${map}</script>`)), map).toEqual(["a.js", "b.js"]);
    }
    // One address that leads to another site says nothing; two files that the same folder of it serves are the bundle
    // there (the rule for a folder of the site, above).
    const elsewhere = (map: string) => circles(sources, page(`<script type="importmap">${map}</script>`));
    expect(elsewhere(`{ "imports": { "shop/b.js": "https://cdn.example/b.js" } }`)).toEqual([]);
    expect(elsewhere(`{ "imports": { "shop/": "https://cdn.example/v1/" } }`)).toEqual(["a.js", "b.js"]);
    expect(circles(sources, page(`<script type="importmap">not JSON</script>`))).toEqual([]);
  });

  it("through a script that Harden does not protect: a folder that is left out, a file that is not UTF-8", () => {
    const a = `import { b } from "./dist/b.js"; export function a() { return "of a"; } export const both = a() + b;`;
    const b = { path: "dist/b.js", text: `import { a } from "../a.js"; export const b = a() + "of b \u00e9";` };
    expect(circles({ "a.js": a }, b)).toEqual(["a.js"]);
    expect(circles({ "a.js": a })).toEqual([]);
  });
});

describe("a module that exports, and imports what cannot be seen, may be in a circle", () => {
  const unseen = (sources: Record<string, string>, ...texts: Array<{ path: string; text: string }>) =>
    [...loadingOf(sources, texts).unseen].sort();
  const exporting = (address: string) => `import ${address}; export function a() { return "of a"; }`;

  it("a file of the site that is not in the bundle, or one that cannot be read", () => {
    expect(unseen({ "a.js": exporting(`"./gone.js"`) })).toEqual(["a.js"]);
    expect(unseen({ "a.js": exporting(`"/api/config.js"`) })).toEqual(["a.js"]);
    expect(unseen({ "a.js": exporting(`"../above.js"`) })).toEqual(["a.js"]);
    expect(unseen({ "a.js": exporting(`"./broken.js"`) }, { path: "broken.js", text: "import {" })).toEqual(["a.js"]);
    expect(unseen({ "a.js": exporting(`"./broken.js"`), "broken.js": "import {" })).toEqual(["a.js"]);
    // Whoever imports such a file can be reached from the unseen one as well.
    const sources = {
      "a.js": exporting(`"./gone.js"`),
      "b.js": `import { a } from "./a.js"; export const b = a;`,
      "c.js": `import { a } from "./a.js"; a();`,
      "d.js": `export const d = "nothing imported";`,
    };
    expect(unseen(sources)).toEqual(["a.js", "b.js"]);
  });

  it("not what cannot lead back: another site, a package, data, a file that is here", () => {
    for (const address of [
      `"https://cdn.example/lib.js"`,
      `"//cdn.example/lib.js"`,
      `lodash from "lodash"`,
      `"@scope/name/file.js"`,
      `"node:fs"`,
      `"data:text/javascript,export default 1"`,
      `data from "./data.json" with { type: "json" }`,
      `"./style.css"`,
      `"./here.js"`,
    ]) {
      expect(unseen({ "a.js": exporting(address), "here.js": `export const here = 1;` }), address).toEqual([]);
    }
    // Nor a module that exports nothing: nobody can call into it.
    expect(unseen({ "a.js": `import "./gone.js"; console.log("nothing exported");` })).toEqual([]);
    // Nor what is asked for while the module runs: its own top has run by then.
    expect(unseen({ "a.js": `export const load = () => import("./gone.js");` })).toEqual([]);
  });
});

describe("a worklet", () => {
  const worklets = (sources: Record<string, string>) => [...loadingOf(sources).worklets].sort();

  it("is the file that registers what a worklet runs, the file that is added as one, and what they import", () => {
    const sources = {
      "processor.js": `import { gain } from "./gain.js"; class P extends AudioWorkletProcessor { process() { return gain > 0; } } registerProcessor("p", P);`,
      "gain.js": `export const gain = 1;`,
      "paint.js": `registerPaint("dots", class { paint() {} });`,
      "added.js": `class Q {}`,
      "page.js": `import "./other.js"; context.audioWorklet.addModule("added.js"); CSS.paintWorklet.addModule(new URL("./paint.js", import.meta.url));`,
      "other.js": `export const other = 1;`,
    };
    expect(worklets(sources)).toEqual(["added.js", "gain.js", "paint.js", "processor.js"]);
    expect(worklets({ "a.js": `const registerProcessor = "a word"; say(registerProcessor);` })).toEqual([]);
    // Added by an address that climbs above the top of the bundle, which is where a browser stays at the top.
    expect(worklets({ "added.js": `class Q {}`, "page.js": `context.audioWorklet.addModule("../added.js");` })).toEqual(
      ["added.js"],
    );
  });
});

// Slice 53a: what the review before 0.3.1 found, each shown in Chromium.
describe("a worklet that says so in another way", () => {
  const worklets = (sources: Record<string, string>) => [...loadingOf(sources).worklets].sort();
  const P = "class P extends AudioWorkletProcessor { process() { return true; } }";

  it.each([
    'globalThis.registerProcessor("p", P);',
    'globalThis["registerProcessor"]("p", P);',
    'self.registerProcessor("p", P);',
    '(0, registerProcessor)("p", P);',
    '(0, globalThis.registerProcessor)("p", P);',
    'registerProcessor?.("p", P);',
    'globalThis.registerProcessor?.("p", P);',
    'globalThis?.registerProcessor("p", P);',
    'registerProcessor.call(globalThis, "p", P);',
    'registerProcessor.apply(null, ["p", P]);',
  ])("%s", (call) => {
    expect(worklets({ "p.js": `${P} ${call}`, "other.js": "export const other = 1;" })).toEqual(["p.js"]);
  });

  it.each([
    '(globalThis as any).registerProcessor("p", P);',
    '(registerProcessor as any)("p", P);',
    'registerProcessor!("p", P);',
    '(self as any).registerProcessor!("p", P);',
    '(registerProcessor as any).call(globalThis, "p", P);',
    '(globalThis.registerProcessor.apply as any)(null, ["p", P]);',
  ])("behind a type of TypeScript: %s", (call) => {
    expect(worklets({ "p.ts": `${P} ${call}`, "other.ts": "export const other = 1;" })).toEqual(["p.ts"]);
  });

  // `this` in a class is the app's own: the review of this slice showed a whole app with plain strings for a method
  // named `registerLayout`.
  it("and not one that calls something of its own by such a name", () => {
    for (const call of [
      'tools.registerProcessor("p", P);',
      "registerProcessors(P);",
      "say(registerProcessor.name);",
      "class C { constructor() { this.registerLayout('grid', 1); } registerLayout() {} }",
      'this.registerProcessor("p", P);',
      `self[\`registerProcessor\${"s"}\`]("p", P);`,
    ]) {
      expect(worklets({ "p.js": `${P} ${call}` }), call).toEqual([]);
    }
  });

  // Outside a worklet that call throws while the file is loaded: whoever imports it runs in a worklet.
  it.each([
    'registerProcessor("p", P);',
    'globalThis.registerProcessor("p", P);',
    'start(), registerProcessor("p", P);',
    'registerProcessor.call(null, "p", P);',
    '(registerPaint("p", P));',
  ])("so does the file that imports one that registers when it is loaded, and what else it imports: %s", (call) => {
    const sources = {
      "entry.js": `import { P } from "./register.js"; import { gain } from "./gain.js"; use(P, gain);`,
      "outer.js": `import "./entry.js"; export * from "./more.js";`,
      "register.js": `const start = () => 1; export ${P} ${call}`,
      "gain.js": `export const gain = "of the gain";`,
      "more.js": `export const more = 1;`,
      "page.js": `export const start = (context, url) => context.audioWorklet.addModule(url);`,
      "lazy.js": `export const load = () => import("./register.js");`,
    };
    expect(worklets(sources)).toEqual(["entry.js", "gain.js", "more.js", "outer.js", "register.js"]);
  });

  it("so does one in TypeScript, and a file that is added behind a type", () => {
    const register = `export ${P} (registerProcessor.call as any)(null, "p", P);`;
    expect(worklets({ "entry.ts": `import "./register.js";`, "register.js": "", "register.ts": register })).toEqual([
      "register.ts",
    ]);
    expect(worklets({ "entry.ts": `import "./register.ts";`, "register.ts": register })).toEqual([
      "entry.ts",
      "register.ts",
    ]);
    const add = `(context.audioWorklet.addModule as any)("added.js");`;
    expect(worklets({ "added.js": "export class Q {}", "page.ts": add })).toEqual(["added.js"]);
  });

  // Any other file may be loaded by the page as well: its importers may be the whole app, whose strings are encrypted.
  it.each([
    'if (typeof registerProcessor === "function") registerProcessor("p", P);',
    'if (typeof AudioWorkletGlobalScope !== "undefined") { registerProcessor("p", P); }',
    'if ("AudioWorkletGlobalScope" in globalThis) registerProcessor("p", P);',
    'globalThis.registerProcessor && registerProcessor("p", P);',
    'inWorklet ? registerProcessor("p", P) : undefined;',
    'registerProcessor?.("p", P);',
    'globalThis.registerProcessor?.("p", P);',
    'registerProcessor?.call(globalThis, "p", P);',
    'try { registerProcessor("p", P); } catch {}',
    'for (const one of list) registerProcessor("p", one);',
    'export function add() { registerProcessor("p", P); }',
    'export const add = () => registerProcessor("p", P);',
    'class C { static add() { registerProcessor("p", P); } }',
  ])("but not where the page can load that file too: %s", (text) => {
    const sources = {
      "lib.js": `${P} ${text} export const lib = 1;`,
      "app.js": `import { lib } from "./lib.js"; export const app = lib;`,
    };
    expect(worklets(sources)).toEqual(["lib.js"]);
  });

  // Chart and audio libraries have functions of their own with these names. That file stays plain, as before.
  it.each([
    "function registerProcessor(priority, f) { all.push([priority, f]); } registerProcessor(900, P);",
    "const registerProcessor = (priority, f) => all.push([priority, f]); registerProcessor(900, P);",
    'import { registerProcessor } from "./core.js"; registerProcessor(900, P);',
    'import registerProcessor from "./core.js"; registerProcessor(900, P);',
    "export function registerProcessor(priority, f) { all.push([priority, f]); } registerProcessor(900, P);",
  ])("nor where the name is one of the file's own: %s", (text) => {
    const sources = {
      "lib.js": `const all = []; ${P} ${text} export const lib = 1;`,
      "app.js": `import { lib } from "./lib.js"; export const app = lib;`,
    };
    expect(worklets(sources)).toEqual(["lib.js"]);
  });

  it.each([
    'context.audioWorklet?.addModule("added.js");',
    'context?.audioWorklet.addModule("added.js");',
    'context.audioWorklet.addModule?.("added.js");',
    'context.audioWorklet["addModule"]("added.js");',
    'CSS.paintWorklet?.addModule(new URL("./added.js", import.meta.url));',
  ])("and so does the file that is added in any form of that call: %s", (call) => {
    expect(worklets({ "added.js": "export class Q {}", "page.js": call })).toEqual(["added.js"]);
  });
});

describe("reading a script that is hard to read", () => {
  it("of many calls in a row: it is read, or left unread, without an error", () => {
    const deep = `export const x = f${"()".repeat(3000)};`;
    expect(() => loadingOf({ "a.js": deep, "b.js": `import "./a.js";` })).not.toThrow();
  });
});

// ---- The second independent review (2026-12-23) -------------------------------------------------------------------

describe("an address is read from the page that it stands in", () => {
  const WORKER = `const prefix = "says: "; self.onmessage = (event) => self.postMessage(prefix + event.data);`;

  it("a worker that one page starts as a module does not make a module of the file of that name beside another page", () => {
    const sources = {
      "worker.js": WORKER,
      "legacy/app.js": `var file = document.title === "Old" ? "worker.js" : "other.js"; var worker = new Worker(file);`,
      "legacy/worker.js": `var CONFIG = { prefix: "legacy says: " };\nonmessage = function (event) { postMessage(CONFIG.prefix + event.data); };`,
    };
    const old = page(`<title>Old</title><script src="app.js"></script>`, "legacy/index.html");
    expect(modules(sources, page(`<script>new Worker("worker.js", { type: "module" });</script>`), old)).toEqual([
      "worker.js",
    ]);
    expect(modules(sources, page(`<script>CSS.paintWorklet.addModule("worker.js");</script>`), old)).toEqual([
      "worker.js",
    ]);
    // In a file of its own the script may run in either page: the address names two files, and neither is known.
    const started = { ...sources, "start.js": `new Worker("worker.js", { type: "module" });` };
    expect(modules(started, page(`<script src="start.js"></script>`), old)).toEqual([]);
    // With one page there is one file that it can mean.
    expect(modules(started, page(`<script src="start.js"></script>`))).toEqual(["worker.js"]);
  });

  it("a file that calls importScripts is a classic worker, whatever starts it", () => {
    const sources = { "w.js": `importScripts("h.js"); onmessage = function () {};`, "h.js": `function help() {}` };
    expect(modules(sources, page(`<script>new Worker("w.js", { type: "module" });</script>`))).toEqual([]);
    const own = { "w.js": `self.importScripts("h.js");`, "h.js": `function help() {}` };
    expect(modules(own, page(`<script type="module" src="w.js"></script>`))).toEqual([]);
  });

  it("<base> counts for what stands after it, not for what stands before", () => {
    const sources = { "cart.js": PLAIN, "legacy/cart.js": PLAIN };
    expect(modules(sources, page(`<script type="module" src="cart.js"></script><base href="/legacy/">`))).toEqual([
      "cart.js",
    ]);
    expect(modules(sources, page(`<base href="/legacy/"><script type="module" src="cart.js"></script>`))).toEqual([
      "legacy/cart.js",
    ]);
    // Only the first <base href> counts.
    expect(
      modules(
        sources,
        page(`<base target="_top"><base href="/legacy/"><base href="/"><script type="module" src="cart.js"></script>`),
      ),
    ).toEqual(["legacy/cart.js"]);
    // A classic script before the <base> is a sign for the file that it loads there.
    const asModule = page(`<script type="module">import "./cart.js";</script>`, "admin.html");
    expect(modules(sources, asModule)).toEqual(["cart.js"]);
    expect(modules(sources, asModule, page(`<script src="cart.js"></script><base href="/legacy/">`))).toEqual([]);
    // What a script in the page starts while it runs may be read from either place.
    const worker = `<script>setTimeout(function () { new Worker("cart.js", { type: "module" }); });</script>`;
    expect(modules(sources, page(`${worker}<base href="/legacy/">`))).toEqual([]);
  });
});

describe("a picture or a formula in the page hides nothing", () => {
  const AS_MODULE = page(`<script type="module">import "./cart.js";</script>`, "admin.html");
  const sources = { "cart.js": PLAIN };

  it.each([
    ["a title that closes itself", `<svg><title/><circle r="8"/></svg><script src="cart.js"></script>`],
    ["a style sheet that closes itself", `<svg><defs><style/></defs></svg><script src="cart.js"></script>`],
    ["a text field in a formula", `<math><textarea/></math><script src="cart.js"></script>`],
    ["a script of the picture with an address", `<svg><script href="cart.js"></script></svg>`],
    ["the same with the older attribute", `<svg><script xlink:href="cart.js"></script></svg>`],
    ["a script of the picture that closes itself", `<svg><script href="x.js"/></svg><script src="cart.js"></script>`],
    [
      "a text of the picture between marks",
      `<svg><text><![CDATA[ a > b <!-- ]]></text></svg><script src="cart.js"></script>`,
    ],
    ["a picture that is never closed", `<svg><path d="M0 0"><script src="cart.js"></script>`],
  ])("%s: the classic script after it is seen", (_name, html) => {
    expect(modules(sources, AS_MODULE)).toEqual(["cart.js"]);
    expect(modules(sources, AS_MODULE, page(html)), html).toEqual([]);
  });

  it("a module after it is seen too", () => {
    for (const html of [
      `<svg width="16"><title/><circle r="8"/></svg><script type="module" src="cart.js"></script>`,
      `<svg><style/><title>a</title></svg><link rel="modulepreload" href="cart.js">`,
      `<svg><text><![CDATA[ <!-- ]]></text></svg><script type="module" src="cart.js"></script>`,
      `<svg/><title>a <svg> in a title</title><script type="module" src="cart.js"></script>`,
      // A <base> of a picture is none.
      `<svg><base href="/other/"></svg><script type="module" src="cart.js"></script>`,
      // A <div> ends the picture, as it does in a browser.
      `<svg><path><div><title>a</title><script type="module" src="cart.js"></script></div>`,
    ]) {
      expect(modules(sources, page(html)), html).toEqual(["cart.js"]);
    }
  });

  it("what stands inside a picture, a formula or a template is no sign of a module", () => {
    for (const html of [
      `<svg><script type="module" href="cart.js"></script></svg>`,
      `<math><script type="module" src="cart.js"></script></math>`,
      `<template><script type="module" src="cart.js"></script></template>`,
      `<template><div><link rel="modulepreload" href="cart.js"></div></template>`,
      `<template><script type="module">import "./cart.js";</script></template>`,
      `<svg><script type="module">import "./cart.js";</script></svg>`,
    ]) {
      expect(modules(sources, page(html)), html).toEqual([]);
    }
  });
});

describe("a sign of a classic script is taken wherever it stands", () => {
  const AS_MODULE = page(`<script type="module">import "./cart.js";</script>`, "admin.html");
  const sources = { "cart.js": PLAIN };

  it.each([
    ["in a comment", `<!-- <script src="cart.js"></script> -->`],
    ["in a title", `<title><script src="cart.js"></script></title>`],
    ["in a text field", `<textarea><script src="cart.js"></script></textarea>`],
    ["in the text of a script", `<script>document.write('<script src="cart.js"><\\/script>');</script>`],
    ["after a quote that is never closed", `<a title="open><script src="cart.js"></script>`],
    ["with a name for a character that is seldom written", `<script src="cart.js&num;top"></script>`],
    ["with another such name", `<script src="cart&period;js&quest;v=2"></script>`],
    ["with a number for a character, written long", `<script src="cart&#00000046;js"></script>`],
    ["with a tab in its address, which a browser drops", `<script src="cart&Tab;.js"></script>`],
  ])("%s: that only keeps names", (_name, html) => {
    expect(modules(sources, AS_MODULE, page(html)), html).toEqual([]);
  });

  // Slice 53a: a frame's page is written in an attribute, its marks as references.
  it("also in the page of a frame that is written in an attribute, with references, frame in frame", () => {
    const attribute = (html: string) => html.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll('"', "&quot;");
    const frame = (html: string) => `<iframe srcdoc="${attribute(html)}"></iframe>`;
    const module = `<script type="module" src="utils.js"></script>`;
    const tag = `<script src="utils.js"></script>`;
    for (const html of [
      `${module}${frame(tag)}`,
      `${module}${frame(frame(tag))}`,
      `${module}<iframe srcdoc='${tag}'></iframe>`,
    ]) {
      const loading = loadingOf({ "utils.js": PLAIN }, [page(html)]);
      expect([...loading.classic], html).toEqual(["utils.js"]);
      expect([...loading.modules], html).toEqual([]);
    }
    // A frame that loads it as a module leaves it one.
    expect(modules({ "utils.js": PLAIN }, page(`${module}${frame(module)}`))).toEqual(["utils.js"]);
  });

  it("but a module does not become a classic script by a tag that says module", () => {
    for (const html of [
      `<!-- <script type="module" src="cart.js"></script> -->`,
      `<title><script type=module src=cart.js></script></title>`,
    ]) {
      expect(modules(sources, AS_MODULE, page(html)), html).toEqual(["cart.js"]);
    }
  });
});

describe("a module in the page is one only as a browser runs it", () => {
  it.each([
    [
      "a type with white space around it, which Chromium does not run",
      `<script type=" module " src="utils.js"></script>`,
    ],
    ["a type with a space that is no ASCII", `<script type="\u00a0module" src="utils.js"></script>`],
    [
      "an address that is empty: the text is not run then",
      `<script type="module" src="">import "./utils.js";</script>`,
    ],
    ["a script that is never closed: it is not run", `<script type="module">import "./utils.js";`],
    ["a classic script with an import, which is a syntax error", `<script>import "./utils.js";</script>`],
    [
      "an import map whose type has white space around it, which Chromium does not take",
      `<script type=" importmap ">{"imports":{"lib":"./utils.js"}}</script><script type="module">import "lib";</script>`,
    ],
    [
      "an import map whose address is no address",
      `<script type="importmap">{"imports":{"lib":"utils.js"}}</script><script type="module">import "lib";</script>`,
    ],
    [
      "an import map whose folder is left by the name",
      `<script type="importmap">{"imports":{"lib/":"./sub/"}}</script><script type="module">import "lib/../utils.js";</script>`,
    ],
  ])("%s", (_name, html) => {
    expect(modules({ "utils.js": PLAIN, "sub/x.js": PLAIN }, page(html)), html).toEqual([]);
  });

  it("and what such a script would start still counts as a sign of a classic script", () => {
    const asModule = page(`<script type="module" src="utils.js"></script>`, "new.html");
    expect(modules({ "utils.js": PLAIN }, asModule, page(`<script>new Worker("utils.js");`))).toEqual([]);
  });
});

describe("an import map adds ways, it takes none away", () => {
  const A = `import { greeting } from "./b.js";\nexport function label() { return "label of a"; }\nexport const shown = greeting;\n`;
  const B = `import { label } from "./a.js";\nexport const greeting = "b says: " + label();\n`;
  const sources = {
    "a.js": A,
    "b.js": B,
    "vendor/b.js": `export const greeting = "the vendor's own";`,
    "b-next.js": B,
  };
  const circles = (...texts: Array<{ path: string; text: string }>) =>
    [...loadingOf(sources, texts).circles].filter((file) => file === "a.js" || file === "b.js").sort();

  it("an entry for other importers, or of another page, does not hide the import that a browser follows", () => {
    const module = `<script type="module" src="a.js"></script>`;
    expect(circles(page(module))).toEqual(["a.js", "b.js"]);
    const scoped = `<script type="importmap">{"scopes":{"./vendor/":{"./b.js":"./vendor/b.js"}}}</script>`;
    expect(circles(page(`${scoped}${module}`))).toEqual(["a.js", "b.js"]);
    const beta = page(`<script type="importmap">{"imports":{"./b.js":"./b-next.js"}}</script>${module}`, "beta.html");
    expect(circles(page(module), beta)).toEqual(["a.js", "b.js"]);
  });
});

// The third independent review of slice 47: each of these was shown in Chromium.
describe("an address is read from every place that a browser may read it from", () => {
  const classicOf = (sources: Record<string, string>, ...texts: Array<{ path: string; text: string }>) =>
    [...loadingOf(sources, texts).classic].sort();

  it("a script of a picture is named by href, whatever its src says", () => {
    const sources = { "shop.cjs": PLAIN, "one.js": PLAIN, "two.js": PLAIN };
    const html = `<svg width="0" height="0"><script src="" href="shop.cjs"></script><script src="one.js" xlink:href="two.js"></script></svg>`;
    expect(classicOf(sources, page(html))).toEqual(["one.js", "shop.cjs", "two.js"]);
    // The text of a script in a picture runs when only `src` is there: what it starts is a sign too.
    const inline = `<svg><script src="nothing.js">new Worker("one.js");</script></svg>`;
    expect(classicOf(sources, page(inline))).toEqual(["one.js"]);
  });

  it("an address that climbs above the top of the bundle stays at the top where the bundle is the top of its site", () => {
    const sources = { "js/shop.cjs": PLAIN, "js/page.js": PLAIN };
    const html = `<script src="../js/shop.cjs"></script><script src="js/page.js"></script>`;
    expect(classicOf(sources, page(html))).toEqual(["js/page.js", "js/shop.cjs"]);
    expect(classicOf(sources, page(`<script src="../../js/shop.cjs"></script>`, "sub/index.html"))).toEqual([
      "js/shop.cjs",
    ]);
    // That is no evidence of a module: served from a folder, the address names a file that is not in the bundle.
    const asModule = page(`<script type="module" src="../js/page.js"></script>`);
    expect(modules(sources, asModule)).toEqual([]);
  });

  it("a circle through an import that climbs above the top is seen", () => {
    const sources = {
      "a.js": `import { b } from "../b.js"; export const a = () => b;`,
      "b.js": `import { a } from "./a.js"; export const b = a;`,
    };
    expect([...loadingOf(sources, [page(`<script type="module" src="a.js"></script>`)]).circles].sort()).toEqual([
      "a.js",
      "b.js",
    ]);
  });

  it("a worker that a worker starts is read from the worker's own folder as well", () => {
    const sources = {
      "main.js": `new Worker("workers/a.js");`,
      "b.js": PLAIN,
      "workers/a.js": `new Worker("b.js", { type: "module" });`,
      "workers/b.js": PLAIN,
    };
    const html = page(`<script src="main.js"></script>`);
    // `b.js` is two files, seen from a page and seen from the worker: neither is a module on that.
    expect(modules(sources, html)).toEqual([]);
    // With one file of that name, the address is evidence as before.
    const { "workers/b.js": _gone, ...one } = sources;
    expect(modules(one, html)).toEqual(["b.js"]);
  });

  it("an import map in a picture or in a template counts: a browser reads it there", () => {
    const sources = {
      "a.js": `import { b } from "lib"; export const a = () => b;`,
      "b.js": `import { a } from "./a.js"; export const b = a;`,
      "main.js": `import "./a.js";`,
    };
    const map = `<script type="importmap">{"imports":{"lib":"./b.js"}}</script>`;
    for (const html of [
      `<svg width="0" height="0">${map}</svg><script type="module" src="main.js"></script>`,
      `<div><template shadowrootmode="open">${map}</template></div><script type="module" src="main.js"></script>`,
    ]) {
      expect([...loadingOf(sources, [page(html)]).circles].sort(), html).toEqual(["a.js", "b.js"]);
    }
  });

  // Slice 53a: in a picture `src` is no address of a script, so its text counts; Chromium takes the map.
  it("an import map in a picture counts with a src attribute too; one in the page does not", () => {
    const sources = {
      "a.js": `import { b } from "lib"; export const a = () => b;`,
      "b.js": `import { a } from "./a.js"; export const b = a;`,
    };
    const map = `<script type="importmap" src="x.json">{"imports":{"lib":"./b.js"}}</script>`;
    const module = `<script type="module" src="a.js"></script>`;
    const circles = (html: string) => [...loadingOf(sources, [page(html)]).circles].sort();
    expect(circles(`<svg>${map}</svg>${module}`)).toEqual(["a.js", "b.js"]);
    expect(circles(`${map}${module}`)).toEqual([]);
    // Nor one that is never closed: no browser reads its text.
    const closed = `<script type="importmap">{"imports":{"lib":"./b.js"}}</script>`;
    expect(circles(`${module}${closed}`)).toEqual(["a.js", "b.js"]);
    expect(circles(`${module}${closed.replace("</script>", "")}`)).toEqual([]);
  });

  // Slice 53a: the title of a picture holds HTML again, and a <base> there counts for the whole page.
  it("after a <base> inside a picture an address is evidence only where both places are one file", () => {
    const based = `<svg><title><base href="/x/"></title></svg><script type="module" src="lib.js"></script>`;
    expect(modules({ "lib.js": PLAIN, "x/lib.js": PLAIN }, page(based))).toEqual([]);
    expect(modules({ "lib.js": PLAIN }, page(based))).toEqual(["lib.js"]);
    // Before it, and in the text of the script itself.
    const before = `<script type="module" src="lib.js"></script><svg><title><base href="/x/"></title></svg>`;
    expect(modules({ "lib.js": PLAIN, "x/lib.js": PLAIN }, page(before))).toEqual(["lib.js"]);
    for (const script of [
      `<script type="module">import "./lib.js";</script>`,
      `<script>new Worker("lib.js", { type: "module" });</script>`,
      `<script type="importmap">{"imports":{"lib":"./lib.js"}}</script><script type="module">import "lib";</script>`,
    ]) {
      const picture = `<svg><title><base href="/x/"></title></svg>`;
      expect(modules({ "lib.js": PLAIN, "x/lib.js": PLAIN }, page(`${picture}${script}`)), script).toEqual([]);
      expect(modules({ "lib.js": PLAIN, "x/lib.js": PLAIN }, page(script)), script).toEqual(["lib.js"]);
    }
  });

  it("many places to start from do not cost their square, and lose no sign", () => {
    // More `<base>` than a page has: a script is then a classic one wherever a file of its name lies.
    const bases = Array.from({ length: 12 }, (_, index) => `<base href="/f${index}/">`).join("");
    const sources = { "deep/er/app.js": PLAIN, "app.js": PLAIN, "other.js": PLAIN };
    expect(classicOf(sources, page(`${bases}<script src="app.js?v=2#top"></script>`))).toEqual([
      "app.js",
      "deep/er/app.js",
    ]);
  });
});

describe("only what says module, and nothing else, is a sign of a module", () => {
  it.each([
    ["a type that is written twice", `new Worker("w.js", { type: "module", type: "classic" });`],
    ["a type beside what is spread into the options", `new Worker("w.js", { type: "module", ...options });`],
    ["a type beside a key that is computed", `new Worker("w.js", { type: "module", [key]: "classic" });`],
  ])("%s", (_name, code) => {
    const sources = { "main.js": code, "w.js": PLAIN };
    const loading = loadingOf(sources, [page(`<script src="main.js"></script>`)]);
    expect([...loading.modules]).toEqual([]);
    expect([...loading.classic].sort()).toEqual(["main.js", "w.js"]);
  });

  it("a script in the page that a browser with modules does not run says nothing of a module", () => {
    const sources = { "a.js": PLAIN };
    expect(modules(sources, page(`<script nomodule>import("./a.js");</script>`))).toEqual([]);
    expect(modules(sources, page(`<script>import("./a.js");</script>`))).toEqual(["a.js"]);
  });

  it("importScripts counts when it is asked for by its name in brackets", () => {
    const sources = { "w.js": `self["importScripts"]("lib.js");`, "lib.js": PLAIN };
    const loading = loadingOf(sources, [
      page(`<script type="module">new Worker("./w.js", { type: "module" });</script>`),
    ]);
    expect([...loading.classic].sort()).toEqual(["lib.js", "w.js"]);
    expect([...loading.modules]).toEqual([]);
  });

  // Slice 53a.
  it.each([
    `importScripts(new URL("lib.js", self.location.href));`,
    `importScripts(new URL("./lib.js", import_meta_url), other);`,
    "importScripts(`lib.js`);",
    `importScripts(\`\${self.location.origin}/lib.js\`);`,
    `importScripts(\`\${base}lib.js?v=\${version}\`);`,
    'importScripts(origin + "/lib.js");',
    `self.importScripts.call(self, "lib.js");`,
    `importScripts.apply(null, ["one.js", "lib.js"]);`,
    `globalThis.importScripts("lib.js");`,
    `(0, importScripts)("lib.js");`,
    `(0, self.importScripts)("lib.js");`,
    `importScripts?.("lib.js");`,
    `importScripts(...["lib.js"]);`,
    `importScripts(fast ? "lib.js" : "slow.js");`,
  ])("importScripts counts in every form of the call: %s", (call) => {
    const sources = { "w.js": call, "lib.js": PLAIN, "other.js": PLAIN };
    const loading = loadingOf(sources, [page(`<script type="module" src="lib.js"></script>`)]);
    expect([...loading.classic].sort()).toEqual(["lib.js", "w.js"]);
    expect([...loading.modules]).toEqual([]);
  });

  it("but not a method of that name of something else", () => {
    for (const call of [
      `tools.importScripts("lib.js");`,
      `class Loader { constructor() { this.importScripts("lib.js"); } importScripts() {} }`,
    ]) {
      expect([...loadingOf({ "w.js": call, "lib.js": PLAIN }).classic], call).toEqual([]);
    }
  });

  // Slice 53a, the review of it.
  it.each([
    `new self.Worker("w.js");`,
    `new window.Worker("w.js");`,
    `new globalThis["SharedWorker"]("w.js");`,
    `new (0, window.Worker)("w.js");`,
    `navigator?.serviceWorker.register("w.js");`,
    `(navigator.serviceWorker as any).register("w.js");`,
    `navigator.serviceWorker?.register("w.js");`,
    `navigator["serviceWorker"].register("w.js");`,
    `navigator.serviceWorker.register?.("w.js");`,
  ])("a worker is started in another form: %s", (starter) => {
    const start = page(`<script type="module" src="w.js"></script>`);
    const loading = loadingOf({ "start.ts": starter, "w.js": PLAIN }, [start]);
    expect([...loading.classic]).toEqual(["w.js"]);
    expect([...loading.modules]).toEqual([]);
    expect(modules({ "w.js": PLAIN }, start)).toEqual(["w.js"]);
  });

  it("a class of the app that is named like a worker is none", () => {
    const start = page(`<script type="module" src="w.js"></script>`);
    for (const code of [`new tools.Worker("w.js");`, `new Workers("w.js");`, `desk.register("w.js");`])
      expect(modules({ "start.js": code, "w.js": PLAIN }, start), code).toEqual(["w.js"]);
  });

  it("a page with a frame and very many script tags is read", () => {
    const html = `<iframe srcdoc=""></iframe>${"&lt;script>".repeat(200_000)}`;
    expect(() => loadingOf({ "a.js": PLAIN }, [page(html)])).not.toThrow();
  });

  it("a file whose name is no text that can be written is read without an error", () => {
    expect(() => loadingOf({ "a\ud800.js": PLAIN }, [page(`<script src="a.js"></script>`)])).not.toThrow();
  });
});
