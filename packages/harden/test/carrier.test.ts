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

  it("is the same one in a bundle without a page, where the imports say what loads later", () => {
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
    const three = { "a.js": logic(40), "b.js": logic(80), "c.js": logic(120) };
    for (const [text, carrier] of [
      [tag("a.js", ""), "a.js"],
      [tag("b.js", "defer"), "b.js"],
      [`<script type="module">import "./a.js";</script>`, "a.js"],
      // None of these runs when the page loads, in a browser that knows modules.
      [`${tag("a.js", "")}${tag("b.js", "nomodule")}`, "a.js"],
      [`${tag("a.js", "")}${tag("b.js", `type="text/template"`)}`, "a.js"],
      [`${tag("a.js", "")}<link rel="prefetch" href="b.js">`, "a.js"],
      [`${tag("a.js", "")}<script type="module">globalThis.later = () => import("./b.js");</script>`, "a.js"],
      [`${tag("a.js", "")}<template>${tag("b.js", "")}</template>`, "a.js"],
    ] as const)
      expect(carrierOf(three, [page("index.html", text)]), text).toBe(carrier);
  });

  it("is one that the most pages load, before a larger one of a single page", () => {
    const shop = { "admin.js": logic(200), "shared.js": logic(70), "shop.js": logic(100) };
    const pages = [
      page("index.html", tag("shared.js"), tag("shop.js")),
      page("admin/index.html", tag("../shared.js"), tag("../admin.js")),
    ];
    expect(carrierOf(shop, pages)).toBe("shared.js");
  });

  it("is not a small one with room for the Canaries alone, where another has room for the marker too", () => {
    const small = logic(35);
    const pages = [page("index.html", tag("small.js"), tag("shop.js")), page("b.html", tag("small.js"))];
    // Alone it holds the Canaries, and no entry of the marker.
    const alone = hardenBundle({ sources: { "small.js": small } }, options);
    expect(alone.plantedIn).toBe("small.js");
    expect(alone.integrity).toEqual({ files: [], eligible: 1 });
    expect(carrierOf({ "small.js": small, "shop.js": logic(80) }, pages)).toBe("shop.js");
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
    return { atOnce: Object.fromEntries([...atOnce].sort()), apart: [...apart].sort() };
  };

  it("counts the pages that load each file, each page once", () => {
    const sources = {
      "a.js": `import "./b.js"; import "./c.js";`,
      "b.js": `import "./c.js";`,
      "c.js": `import "./a.js";`,
    };
    const twice = page("one.html", tag("a.js"), tag("a.js"), tag("b.js"));
    expect(loads(sources, [twice, page("two.html", tag("c.js")), page("404.html")]).atOnce).toEqual({
      "a.js": 2,
      "b.js": 2,
      "c.js": 2,
    });
  });

  it("without a page: each file that no other loads counts as one", () => {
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
    };
    expect(loads(sources)).toEqual({
      atOnce: { "one.js": 1, "start.js": 1, "two.js": 1, "shared.js": 2 },
      apart: ["cache.js", "own.js", "paint.js", "paints.js", "sw.js", "work.js"],
    });
  });

  it("a file that a page loads and a worker too is the page's", () => {
    const sources = {
      "a.js": `import "./both.js"; new Worker("w.js", { type: "module" });`,
      "w.js": `import "./both.js";`,
      "both.js": "globalThis.x = 1;",
    };
    expect(loads(sources, [page("index.html", tag("a.js"))])).toEqual({
      atOnce: { "a.js": 1, "both.js": 1 },
      apart: ["w.js"],
    });
  });
});
