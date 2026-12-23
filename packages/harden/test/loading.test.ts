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
      `<script type=" MODULE " src="./utils.js?v=2#top"></script>`,
      `<script type="module" src="/utils.js"></script>`,
      `<script type="module" src="utils&#46;js"></script>`,
      `<link rel="preload modulepreload" href="utils.js">`,
      `<script type="module">import { x } from "./utils.js"; // a comment\n</script>`,
      `<script type="module">const text = "a string"; const load = () => import('./utils.js');</script>`,
      `<script>var s = "<!--";</script><script type="module" src="utils.js"></script><!-- a comment -->`,
      `<script>var s = "<!-- <script>";</script> --></script><script type="module" src="utils.js"></script>`,
      `<title><script src="utils.js"></script></title><script type="module" src="utils.js"></script>`,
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
  });
});

describe("reading a script that is hard to read", () => {
  it("of many calls in a row: it is read, or left unread, without an error", () => {
    const deep = `export const x = f${"()".repeat(3000)};`;
    expect(() => loadingOf({ "a.js": deep, "b.js": `import "./a.js";` })).not.toThrow();
  });
});
