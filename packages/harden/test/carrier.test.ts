// Slice 49: which file of a bundle carries the Canaries, the Clone Beacon and the integrity marker. Until then the first
// by path: often a chunk of messages that few visitors load, so that the beacon did not run on a copied site and Guard
// did not see the marker.
import { describe, expect, it } from "vitest";
import { harden, hardenBundle } from "../src/engine.ts";
import { loadingOf } from "../src/scripts.ts";

const BUILD = "bld_0123456789abcdef01234567";
const options = { profile: "light", seed: 7, integrityMarker: { buildId: BUILD } } as const;

/** `count` small functions, some 60 bytes each: logic of a size that is known. */
const logic = (count: number, from = 0): string =>
  Array.from(
    { length: count },
    (_, at) => `globalThis.f${from + at}=(a,b)=>{let c=a*${at * 7 + 3}+b;return c>${at * 31}?c-${at}:c+${at * 2}};`,
  ).join("");
const page = (path: string, ...tags: string[]) => ({ path, text: `<!doctype html>${tags.join("")}<p>Shop</p>` });
const tag = (src: string, more = `type="module"`) => `<script ${more} src="${src}"></script>`;

const carrierOf = (sources: Record<string, string>, extraFiles: Array<{ path: string; text: string }> = []) => {
  const result = hardenBundle({ sources, extraFiles }, options);
  // The order in which the files are given does not count.
  const turned = Object.fromEntries(Object.entries(sources).reverse());
  expect(hardenBundle({ sources: turned, extraFiles }, options).plantedIn).toBe(result.plantedIn);
  expect(result.plantError).toBeUndefined();
  // Nor whether a marker is asked for.
  const { integrityMarker: _none, ...bare } = options;
  expect(hardenBundle({ sources, extraFiles }, bare).plantedIn).toBe(result.plantedIn);
  return result.plantedIn;
};

describe("the file that carries what is planted", () => {
  // As Vite writes a site: the page names the entry, the entry imports the vendor chunk and asks for the rest later.
  const site = {
    "assets/admin-C3.js": logic(160),
    "assets/de-B1.js": logic(70),
    "assets/index-A9.js": `import"./vendor-D4.js";${logic(60)}globalThis.go=[()=>import("./de-B1.js"),()=>import("./admin-C3.js")];`,
    "assets/vendor-D4.js": `export{};${logic(90)}`,
  };

  it("is the largest file that loads with the page, imports included", () => {
    expect(carrierOf(site, [page("index.html", tag("/assets/index-A9.js"))])).toBe("assets/vendor-D4.js");
  });

  it("without a page: is the largest of what the imports show to load at once", () => {
    expect(carrierOf(site)).toBe("assets/vendor-D4.js");
    // A page that names no script of the bundle says nothing.
    expect(carrierOf(site, [page("404.html"), page("a.html", tag("https://cdn.example/lib.js"))])).toBe(
      "assets/vendor-D4.js",
    );
  });

  it("is the first by path of two that are the same size", () => {
    expect(carrierOf({ "b.js": logic(80), "a.js": logic(80), "c.js": logic(80) })).toBe("a.js");
  });

  it("is one that the page names in any way that runs", () => {
    // `c.js` is the largest and says itself that no other file loads it.
    const three = { "a.js": logic(40), "b.js": logic(80), "c.js": logic(120) };
    for (const [text, carrier] of [
      [tag("a.js", ""), "a.js"],
      [tag("b.js", "defer"), "b.js"],
      [`<script type="module">import "./a.js";</script>`, "a.js"],
      // SvelteKit starts the app so.
      [`${tag("a.js", "")}<script>Promise.all([import("./b.js")]).then((app) => app)</script>`, "b.js"],
      // One address in a folder of the site that nothing else tells of, as Vite writes it with a `base`.
      [tag("/shop/a.js"), "a.js"],
      // None of these runs when the page loads, in a browser that knows modules.
      [`${tag("a.js", "")}${tag("b.js", "nomodule")}`, "a.js"],
      [`${tag("a.js", "")}${tag("b.js", `type="text/template"`)}`, "a.js"],
      [`${tag("a.js", "")}<link rel="prefetch" href="b.js">`, "a.js"],
      [`${tag("a.js", "")}<template>${tag("b.js", "")}</template>`, "a.js"],
    ] as const)
      expect(carrierOf(three, [page("index.html", text)]), text).toBe(carrier);
  });

  it("is not chosen by a page in another place than the top", () => {
    const more = { ...site, "offline.js": logic(50), "report/prettify.js": logic(300), "docs/main.js": logic(300) };
    const pages = [
      page("offline.html", tag("offline.js", "")),
      page("report/index.html", tag("prettify.js", "")),
      page("report/a.html", tag("prettify.js", "")),
      page("docs/index.html", tag("main.js")),
    ];
    // The page of the app is there: it says what a visitor loads.
    expect(carrierOf(more, [...pages, page("index.html", tag("/assets/index-A9.js"))])).toBe("assets/vendor-D4.js");
    // A server writes it: the side page's own small file does not win.
    expect(carrierOf({ ...site, "offline.js": logic(50) }, pages.slice(0, 1))).toBe("assets/vendor-D4.js");
  });

  it("is not a chunk that is asked for later and imports the entry back", () => {
    // Vite and Rolldown keep the helpers of the chunks in the entry.
    const back = {
      "assets/chart-C3.js": `import{h}from"./index-A9.js";import"./shared-B1.js";${logic(160)}`,
      "assets/index-A9.js": `export const h=1;${logic(60)}globalThis.go=[()=>import("./chart-C3.js"),()=>import("./map-B1.js")];`,
      "assets/map-B1.js": `import{h}from"./index-A9.js";import"./shared-B1.js";${logic(170)}`,
      "assets/shared-B1.js": `import{h}from"./index-A9.js";${logic(200)}`,
    };
    expect(carrierOf(back)).toBe("assets/index-A9.js");
  });

  // The header of a chunk and the runtime's words for the same list, as each version writes them.
  const webpack = {
    "Webpack 5": [
      "(self.webpackChunkshop=self.webpackChunkshop||[])",
      "var r=self.webpackChunkshop=self.webpackChunkshop||[]",
    ],
    "Webpack 5.113": [
      "(Array.isArray(self.webpackChunkshop)?self.webpackChunkshop:self.webpackChunkshop=[])",
      "var r=self.webpackChunkshop;if(!Array.isArray(r))r=self.webpackChunkshop=[]",
    ],
    "another global object": [
      `(("u">typeof self?self:this).rspackChunkshop=("u">typeof self?self:this).rspackChunkshop||[])`,
      `var r=("u">typeof self?self:this).rspackChunkshop=("u">typeof self?self:this).rspackChunkshop||[]`,
    ],
    "Webpack 4": [
      `(this["webpackJsonpshop"]=this["webpackJsonpshop"]||[])`,
      `var r=this["webpackJsonpshop"]=this["webpackJsonpshop"]||[]`,
    ],
  } as const;

  it.each(Object.entries(webpack))("%s: is the entry before a chunk that hands itself over", (_name, [list, made]) => {
    const chunk = (id: number, code: string) => `"use strict";${list}.push([[${id}],{${id}:()=>{${code}}}]);`;
    const runtime = `${made};r.forEach((c)=>go(c)),r.push=((p,c)=>go(c)).bind(null,r.push.bind(r));function go(){}`;
    const app = `(()=>{${runtime}})();${logic(60)}`;
    expect(carrierOf({ "495.js": chunk(495, logic(100)), "app.js": app, "zoo.js": chunk(7, logic(200)) })).toBe(
      "app.js",
    );
    // esbuild as the minifier puts a function around the chunk.
    const wrapped = `"use strict";(()=>{${chunk(7, logic(200))}})();`;
    expect(carrierOf({ "app.js": app, "zoo.js": wrapped })).toBe("app.js");
    // Next.js: the runtime stands alone and is small, and beside it is a file for old browsers only.
    const next = {
      "framework.js": chunk(1, logic(200)),
      "polyfills.js": logic(150),
      "webpack.js": `(()=>{${runtime}})()`,
    };
    expect(carrierOf(next)).toBe("framework.js");
    // A worker with chunks of its own holds the runtime too, and makes no element of a page.
    const worker = `(()=>{${runtime};var p;typeof document<"u"&&(p=document.baseURI);go.i=(e)=>importScripts(p+e)})();${logic(200)}`;
    expect(carrierOf({ "app.js": app, "zoo.js": chunk(7, logic(90)), "work.js": worker })).toBe("app.js");
  });

  it("is what a Webpack entry needs where the runtime is a file of its own, as Symfony Encore and Next.js build", () => {
    const list = "(self.webpackChunkshop=self.webpackChunkshop||[])";
    const chunk = (id: number, count: number, more = "") =>
      `${list}.push([[${id}],{${id}0:()=>{${logic(count)}}}${more}]);`;
    const runtime = `(()=>{var r=self.webpackChunkshop=self.webpackChunkshop||[];r.push=((p,c)=>c).bind(null,r.push.bind(r))})();`;
    const lazy = { "454.js": chunk(454, 200), "499.js": chunk(499, 180) };
    const starts = chunk(974, 2, ",e=>{var s=s=>e(e.s=s);e.O(0,[441,794],()=>(s(9740),s(1))),_N_E=e.O()}");
    const vendor = { "441.js": chunk(441, 60), "794.js": chunk(794, 90) };
    expect(carrierOf({ ...lazy, ...vendor, "app.js": starts, "runtime.js": runtime })).toBe("794.js");
    // A server may write the runtime into the page.
    expect(carrierOf({ ...lazy, ...vendor, "app.js": starts })).toBe("794.js");
    // The entry itself where it has the room, and an id of another build's list is another chunk's.
    const large = starts.replace("()=>{", `()=>{${logic(100)}`);
    expect(carrierOf({ ...lazy, ...vendor, "app.js": large, "runtime.js": runtime })).toBe("app.js");
    const other = chunk(794, 150).replaceAll("webpackChunkshop", "webpackChunkadmin");
    expect(carrierOf({ ...lazy, ...vendor, "admin.js": other, "app.js": starts, "runtime.js": runtime })).toBe(
      "794.js",
    );
    // Webpack 4: a module to start, then the chunks that it needs. The first is no chunk's id.
    const four = chunk(974, 2, ",[[454,441,794]]");
    expect(carrierOf({ ...lazy, ...vendor, "app.js": four, "runtime.js": runtime })).toBe("794.js");
    // The runtime stands in the entry, and the libraries in a chunk that it waits for.
    const both = `(()=>{${runtime}var o=r.O(void 0,["794"],()=>r(123));o=r.O(o)})();`;
    expect(carrierOf({ ...lazy, ...vendor, "app.js": both })).toBe("794.js");
  });

  it("is no script that another one only names, as Vite writes the worker of pdf.js", () => {
    const pdf = "assets/pdf.worker.min-yatZIOMy.mjs";
    const at = (entry: string, more: Record<string, string> = {}) =>
      carrierOf({ "assets/app-A1.js": `${entry};${logic(60)}`, [pdf]: logic(200), ...more });
    for (const entry of [
      `const u="/${pdf}";globalThis.o={};o.workerSrc=u`,
      `globalThis.workerSrc=new URL("/${pdf}",import.meta.url).toString()`,
      `const u=""+new URL("pdf.worker.min-yatZIOMy.mjs",import.meta.url).href;globalThis.workerSrc=u`,
      `globalThis.workerSrc="/build/${pdf}"`,
      `globalThis.setWorker("${pdf}")`,
    ])
      expect(at(entry), entry).toBe("assets/app-A1.js");
    // An entry that a chunk of its own names back is still the entry, and a list of all files is no sign.
    const chunk = `globalThis.home="/assets/app-A1.js";${logic(200)}`;
    const names = `import("./map-B1.js")`;
    expect(carrierOf({ "assets/app-A1.js": `${names};${logic(60)}`, "assets/map-B1.js": chunk })).toBe(
      "assets/app-A1.js",
    );
    const list = `(()=>{const l=[{url:"assets/app-A1.js"},"assets/app-A1.js"];globalThis.l=l})()`;
    expect(carrierOf({ "assets/app-A1.js": logic(200), "cache.js": `${list};${logic(60)}` })).toBe("assets/app-A1.js");
    // Nor is a name in a file that runs beside the page.
    const sw = `importScripts("/lib.js");caches.add("/assets/app-A1.js")`;
    expect(carrierOf({ "assets/app-A1.js": logic(100), "b.js": logic(60), "sw.js": sw })).toBe("assets/app-A1.js");
  });

  it("is no worker, also where no script of the bundle tells that it is one", () => {
    const app = { "app.js": logic(60) };
    for (const worker of [
      `self.addEventListener("install",()=>{});${logic(200)}`,
      `addEventListener("fetch",(e)=>e);${logic(200)}`,
      `define(["./lib"],()=>{self.skipWaiting()});${logic(200)}`,
      `${logic(200)}globalThis.on=()=>self.clients.claim();`,
      `importScripts("https://cdn.example/lib.js");${logic(200)}`,
      `onmessage=(e)=>{importScripts(e.data)};${logic(200)}`,
      `importScripts("react.js");globalThis.v=React.createElement("p");${logic(200)}`,
      // Bundled, in a function that is called on the spot; SvelteKit's `const worker = self`.
      `"use strict";(()=>{self.addEventListener("activate",()=>{})})();${logic(200)}`,
      `!function(){var s=globalThis.self;s.addEventListener("install",()=>{})}();${logic(200)}`,
    ])
      expect(carrierOf({ ...app, "a-sw.js": worker }), worker.slice(0, 60)).toBe("app.js");
    for (const address of [
      `new URL("a-w.js",import.meta.url).href`,
      `""+new URL("a-w.js",import.meta.url).href`,
      `new URL(""+new URL("a-w.js",import.meta.url).href,import.meta.url)`,
    ]) {
      const entry = `new Worker(${address},{type:"module"});${logic(60)}`;
      expect(carrierOf({ "app.js": entry, "a-w.js": logic(200) }), address).toBe("app.js");
    }
    // The other way round: a script of the page that may run in a worker as well (the runtime of Turbopack).
    const both = `if(typeof importScripts==="function"){importScripts("lib.js")}else{document.createElement("script")}${logic(200)}`;
    expect(carrierOf({ "app.js": both, "small.js": logic(60) })).toBe("app.js");
    // Names of its own, and what a page listens for.
    for (const own of [
      `function importScripts(){}importScripts("a");${logic(200)}`,
      `addEventListener("load",()=>{});${logic(200)}`,
      `globalThis.tabs?.addEventListener("activate",()=>{});tabs.addEventListener("activate",()=>{});${logic(200)}`,
      `(()=>{function addEventListener(){}(()=>{addEventListener("push")})()})();${logic(200)}`,
      `globalThis.ask=()=>{const{skipWaiting}=useUpdate();skipWaiting()};${logic(200)}`,
    ])
      expect(carrierOf({ "app.js": own, "small.js": logic(60) })).toBe("app.js");
  });

  it("is not a small one with room for the Canaries alone, where another has room for the marker too", () => {
    const small = logic(35);
    const both = [page("index.html", tag("small.js"), tag("shop.js"))];
    const pages = [page("index.html", tag("small.js"))];
    // Alone it holds the Canaries, and no entry of the marker.
    const alone = hardenBundle({ sources: { "small.js": small } }, options);
    expect(alone.plantedIn).toBe("small.js");
    expect(alone.integrity).toEqual({ files: [], eligible: 1 });
    expect(carrierOf({ "small.js": small, "shop.js": logic(80) }, both)).toBe("shop.js");
    // The larger file may be the one without the room: what packs well adds little to what may be added.
    const long = `${logic(36)}globalThis.line="${"=".repeat(4000)}";`;
    expect(hardenBundle({ sources: { "long.js": long } }, options).integrity).toEqual({ files: [], eligible: 1 });
    expect(carrierOf({ "long.js": long, "shop.js": logic(60) })).toBe("shop.js");
    // One that loads later does not go before it: Guard would not see the marker, and the beacon would not run.
    expect(carrierOf({ "small.js": small, "later.js": logic(80) }, pages)).toBe("small.js");
  });

  it("is one that loads later where no other has the room, and a worker's last of all", () => {
    const tiny = `globalThis.go=()=>import("./later.js");new Worker("work.js");`;
    const loads = [page("index.html", tag("tiny.js"))];
    const sources = { "tiny.js": tiny, "later.js": logic(50), "work.js": logic(200) };
    expect(carrierOf(sources, loads)).toBe("later.js");
    expect(carrierOf({ "tiny.js": tiny, "work.js": logic(200) }, loads)).toBe("work.js");
    // Without a page too, and what only the worker imports is apart like the worker.
    const worker = `importScripts("lib.js");${logic(150)}`;
    expect(carrierOf({ "app.js": `new Worker("work.js");${logic(50)}`, "work.js": worker, "lib.js": logic(200) })).toBe(
      "app.js",
    );
  });

  it("gives up its strings for it before a file that loads later is asked", () => {
    const words = Array.from({ length: 4 }, (_, at) => `"message ${at * 7919} of the shop"`);
    const entry = `globalThis.go=()=>import("./later.js");globalThis.words=[${words}];${logic(60)}`;
    const sources = { "entry.js": entry, "later.js": logic(200) };
    const balanced = { ...options, profile: "balanced" } as const;
    // The strings of the entry fit its budget, but not with the Canaries beside them.
    const [file] = harden({ "entry.js": entry }, balanced).files;
    expect([file?.stringsEncrypted, file?.stringsPlain]).toEqual([5, undefined]);
    const result = hardenBundle({ sources, extraFiles: [page("index.html", tag("entry.js"))] }, balanced);
    expect(result.plantedIn).toBe("entry.js");
    expect(result.integrity).toEqual({ files: ["entry.js", "later.js"], eligible: 2 });
  });
});

describe("what loads with a page", () => {
  const loads = (sources: Record<string, string>, pages: Array<{ path: string; text: string }> = []) => {
    const { atOnce, apart } = loadingOf(sources, pages);
    return { atOnce: [...atOnce].sort(), apart: [...apart].sort() };
  };

  it("is what the page names and what that imports, circles included", () => {
    const sources = {
      "a.js": `import "./b.js"; import("./d.js");`,
      "b.js": `import "./c.js";`,
      "c.js": `import "./a.js";`,
      "d.js": "globalThis.x = 1;",
      "e.js": "globalThis.y = 1;",
    };
    expect(loads(sources, [page("index.html", tag("b.js")), page("e.html", tag("e.js"))]).atOnce).toEqual([
      "a.js",
      "b.js",
      "c.js",
    ]);
  });

  it("without a page: what no other file loads, and what that imports", () => {
    const sources = {
      "one.js": `import "./shared.js"; import("./later.js");`,
      // It imports itself, as a module may to reach its own exports.
      "two.js": `import * as self from "./two.js"; import "./shared.js"; navigator.serviceWorker.register("sw.js");`,
      "shared.js": "globalThis.x = 1;",
      "later.js": "globalThis.y = 1;",
      "sw.js": `importScripts("cache.js");`,
      "cache.js": "self.z = 1;",
      "work.js": `import "./own.js";`,
      "own.js": "globalThis.w = 1;",
      "start.js": `new Worker("work.js", { type: "module" });`,
      // Only a worklet can load what registers there, and so what imports it.
      "paint.js": `registerPaint("lines", class {});`,
      "paints.js": `import "./paint.js";`,
      // Started by nobody here.
      "sw2.js": `importScripts("cache2.js");`,
      "cache2.js": "self.q = 1;",
    };
    expect(loads(sources)).toEqual({
      atOnce: ["one.js", "shared.js", "start.js", "two.js"],
      apart: ["cache.js", "cache2.js", "own.js", "paint.js", "paints.js", "sw.js", "sw2.js", "work.js"],
    });
  });

  it("without a page: of files that load each other, what loads whichever of them the page starts", () => {
    const at = (sources: Record<string, string>) => loads(sources).atOnce;
    const entry = `export const h = 1; import("./lazy.js");`;
    expect(at({ "entry.js": entry, "lazy.js": `import "./entry.js";` })).toEqual(["entry.js"]);
    // Two entries that share a chunk; what an entry imports beside the circle.
    const two = `import "./vendor.js"; import("./lazy.js"); export const k = 1;`;
    const lazy = `import "./entry.js"; import "./two.js"; import "./deep.js";`;
    const more = { "deep.js": `import "./entry.js";`, "vendor.js": "globalThis.v = 1;" };
    expect(at({ "entry.js": entry, "two.js": two, "lazy.js": lazy, ...more })).toEqual([
      "entry.js",
      "two.js",
      "vendor.js",
    ]);
    // One that is asked for with import() counts only when there is no other. That it asks for itself is nothing.
    expect(at({ "a.js": `import("./b.js");`, "b.js": `import("./a.js");` })).toEqual(["a.js", "b.js"]);
    const asks = { "entry.js": `import("./entry.js"); import("./b.js");`, "b.js": `import("./c.js");` };
    expect(at({ ...asks, "c.js": `import "./entry.js";` })).toEqual(["entry.js"]);
    // A file outside the circle loads one of them: it is the start.
    expect(at({ "entry.js": entry, "lazy.js": `import "./entry.js";`, "main.js": `import("./lazy.js");` })).toEqual([
      "main.js",
    ]);
  });

  it("reads an address of the first page in whatever folder the site is served from", () => {
    const sources = { "a/b.js": "globalThis.x = 1;", "b.js": "globalThis.y = 1;", "c.js": "globalThis.z = 1;" };
    const at = (...tags: string[]) => loads(sources, [page("index.html", ...tags), page("env.json")]).atOnce;
    expect(at(tag("/shop/a/b.js"))).toEqual(["a/b.js"]);
    // Neither another site's file of the same name nor something that is no script is one of the bundle's.
    const all = Object.keys(sources);
    expect(at(tag("https://cdn.example/lib/c.js"))).toEqual(all);
    expect(at(tag("/shop/env.json", ""))).toEqual(all);
  });

  it("takes a script of another page for nothing", () => {
    const sources = { "a.js": `import("./b.js");`, "b.js": "globalThis.y = 1;" };
    expect(loads(sources, [page("side.html", `<script type="module">import "./b.js";</script>`)]).atOnce).toEqual([
      "a.js",
    ]);
  });

  it("knows a file that hands itself to a loader from one that calls something like it", () => {
    const at = (code: string) => loads({ "a.js": code, "b.js": "globalThis.y = 1;" }).atOnce;
    for (const chunk of [
      "(self.webpackChunkshop = self.webpackChunkshop || []).push([[7], {}]);",
      `(globalThis["webpackChunkshop"] = globalThis["webpackChunkshop"] || []).push([["7"], {}]);`,
      "(window.webpackJsonp = window.webpackJsonp || []).push([[7], {}]), 1;",
      "(function () { (this.webpackJsonp = this.webpackJsonp || []).push([[7], []]); }).call(this);",
      `System.register(["./c.js"], function () { return { execute() {} }; });`,
      // Vite's legacy plugin, where Babel put its helpers in front.
      `!function(){function e(){}System.register([],function(e){return{execute(){}}})}();`,
    ])
      expect(at(chunk), chunk).toEqual(["b.js"]);
    for (const other of [
      "(window.dataLayer = window.dataLayer || []).push({ event: 7 });",
      "(window._paq = window._paq || []).push(['trackPageView']);",
      "globalThis.rows.push([[7], {}]);",
      "(self.rows = self.rows || []).push([[7], 8]);",
      "(self.rows = self.rows || []).push([7, {}]);",
      "(self.rows = self.other).push([[7], {}]);",
      "(() => { (self.webpackChunkshop = self.webpackChunkshop || []).push([[7], {}]); });",
      `customElements.register("a-b", class {});`,
    ])
      expect(at(other), other).toEqual(["a.js", "b.js"]);
  });

  it("reads the address of a worker as Vite writes it, and no other text for one", () => {
    const at = (address: string) => loads({ "a.js": `new Worker(${address});`, "w.js": "globalThis.y = 1;" }).apart;
    expect(at(`"" + new URL("w.js", import.meta.url).href`)).toEqual(["w.js"]);
    expect(at(`new URL("w.js", import.meta.url)["href"]`)).toEqual(["w.js"]);
    expect(at(`new URL("" + new URL("w.js", import.meta.url).href, import.meta.url)`)).toEqual(["w.js"]);
    // Beside the script and not beside the page, and so it is known how the file is loaded.
    const nested = `new Worker(new URL("" + new URL("w.js", import.meta.url).href, location.href), { type: "module" });`;
    const { modules, classic } = loadingOf({ "a/a.js": nested, "a/w.js": "go();", "w.js": "go();" });
    expect([[...modules], [...classic]]).toEqual([["a/w.js"], []]);
    expect(at(`"lib/" + "w.js"`)).toEqual([]);
    expect(at(`new URL("w.js", import.meta.url).origin`)).toEqual([]);
  });

  it("a worklet's file in a function that may end before it registers says nothing of what imports it", () => {
    const paint = `(() => { if (!globalThis.registerPaint) return; registerPaint("lines", class {}); })();`;
    const { worklets } = loadingOf({ "app.js": `import "./paint.js";`, "paint.js": paint });
    expect([...worklets]).toEqual(["paint.js"]);
  });

  it("a file that a page loads and a worker too is the page's", () => {
    const sources = {
      "a.js": `import "./both.js"; new Worker("w.js", { type: "module" });`,
      "w.js": `import "./both.js";`,
      "both.js": "globalThis.x = 1;",
    };
    expect(loads(sources, [page("index.html", tag("a.js"))])).toEqual({ atOnce: ["a.js", "both.js"], apart: ["w.js"] });
  });
});
