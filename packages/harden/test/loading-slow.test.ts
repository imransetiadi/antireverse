// Slice 47, after its independent review: reading a page costs what its length costs. The one test of the loading
// tests whose bound is a clock, in a file of its own (vitest.timing.ts; Jev own_file_in_timing, 0.94): the reader of
// slice 47's first version took 202 s for these pages, this one about 130 ms.
import { describe, expect, it } from "vitest";
import { staleHashes } from "../src/hashes.ts";
import { loadingOf } from "../src/scripts.ts";

const PLAIN = `const readable = "for nobody"; self.onmessage = () => self.postMessage(readable);`;

describe("reading costs what the length costs", () => {
  it("a long page of comments that do not end, tags that do not end, and small scripts", () => {
    const started = performance.now();
    const pages = [
      "<!-- ".repeat(300_000),
      `<script src="a.js" title="`.repeat(60_000),
      `<script type="module">import "./a.js";</script>`.repeat(4_000),
      `<a href="x" `.repeat(200_000),
      `<script>${"<!-- <script> ".repeat(100_000)}`,
      // The second review: tags that are read again wherever they stand, pictures, and marks of a picture.
      `<script x `.repeat(200_000),
      `<script a=`.repeat(200_000),
      `<script a="`.repeat(200_000),
      `<script a="x" <base href=`.repeat(100_000),
      `<svg><title/>`.repeat(150_000),
      `<svg><![CDATA[`.repeat(150_000),
      `<template><svg><p>`.repeat(100_000),
      `<! <? </ `.repeat(200_000),
    ];
    for (const text of pages) loadingOf({ "a.js": PLAIN }, [{ path: "index.html", text }]);
    expect(performance.now() - started).toBeLessThan(5000);
  });

  it("many files that import one file, many imports of one file, many pages with one import map", () => {
    const started = performance.now();
    const count = 30_000;
    const importers = Object.fromEntries(
      Array.from({ length: count }, (_unused, index) => [
        `m${index}.js`,
        `import { x } from "./shared.js"; export const y = x;`,
      ]),
    );
    expect(loadingOf({ ...importers, "shared.js": `import "./gone.js"; export const x = 1;` }).unseen.size).toBe(
      count + 1,
    );
    const lines = { "many.js": `import "./a.js";\n`.repeat(count), "a.js": PLAIN };
    expect(loadingOf(lines).circles.size).toBe(0);
    const entries = Array.from({ length: 100 }, (_unused, index) => `"lib${index}/": "./lib${index}/"`).join(", ");
    const map = `<script type="importmap">{ "imports": { ${entries} } }</script>`;
    const pages = Array.from({ length: 1500 }, (_unused, index) => ({ path: `p${index}.html`, text: map }));
    const imports = Array.from({ length: 500 }, (_unused, index) => `import "lib${index % 100}/m${index}.js";`).join(
      "\n",
    );
    expect(loadingOf({ "app.js": imports }, pages).modules.size).toBe(0);
    expect(performance.now() - started).toBeLessThan(5000);
  });

  // The third review: 8,000 of each took 162 s.
  it("many <base> and many scripts in one page, the same or each another", () => {
    const started = performance.now();
    const count = 8000;
    const same = `<base href=/i/>`.repeat(count) + `<script src=app.js></script>`.repeat(count);
    const each = Array.from({ length: count }, (_unused, index) => `<base href=/i${index}/>`).join("");
    const scripts = Array.from({ length: count }, (_unused, index) => `<script src=app${index}.js></script>`).join("");
    for (const text of [same, each + scripts]) {
      const loading = loadingOf({ "app.js": PLAIN, "app7.js": PLAIN }, [{ path: "index.html", text }]);
      expect(loading.classic.has(text === same ? "app.js" : "app7.js")).toBe(true);
    }
    expect(performance.now() - started).toBeLessThan(5000);
  });

  // Two costs that stay a product, measured in the third review and written down as limits (Jev
  // cap_with_filename_fallback, 0.84): the folders of the pages times the addresses that one script gives to workers,
  // and the import maps of one page times its imports. Thousands of each take seconds; this holds them there.
  it("many folders of pages and many workers of one script, many import maps and many imports in one page", () => {
    const started = performance.now();
    const count = 500;
    const pages = Array.from({ length: count }, (_unused, index) => ({
      path: `p${index}/index.html`,
      text: "<script src=../a.js></script>",
    }));
    const workers = Array.from({ length: count }, (_unused, index) => `new Worker("w${index}.js");`).join("\n");
    expect(loadingOf({ "a.js": workers }, pages).classic.has("a.js")).toBe(true);
    const maps = Array.from(
      { length: 5000 },
      (_unused, index) => `<script type=importmap>{"imports":{"k${index}/":"./d${index}/"}}</script>`,
    ).join("");
    const imports = Array.from({ length: 5000 }, (_unused, index) => `import "x${index}";`).join("");
    const text = `${maps}<script type=module>${imports}</script>`;
    expect(loadingOf({ "a.js": PLAIN }, [{ path: "index.html", text }]).modules.size).toBe(0);
    expect(performance.now() - started).toBeLessThan(5000);
  });

  // The third review: 400,000 backslashes in a row took 131 s, and 130,000 hashes in Angular's list ended the run.
  it("a file that is searched for hashes: a long row of backslashes, a long list", () => {
    const started = performance.now();
    const originals = { "a.js": PLAIN };
    const written = { "a.js": `${PLAIN} ` };
    const slashes = { path: "notes.txt", text: `Digest: SHA-256\nA row: "${"\\".repeat(400_000)}"\n` };
    expect(staleHashes(originals, written, [slashes])).toEqual([]);
    const words = Array.from({ length: 200_000 }, (_unused, index) => index.toString(16).padStart(40, "0"));
    const list = { path: "ngsw.json", text: JSON.stringify({ hashTable: words }) };
    expect(staleHashes(originals, written, [list])).toEqual([]);
    expect(performance.now() - started).toBeLessThan(5000);
  });
});
