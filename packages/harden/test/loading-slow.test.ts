// Slice 47, after its independent review: reading a page costs what its length costs. The one test of the loading
// tests whose bound is a clock, in a file of its own (vitest.timing.ts; Jev own_file_in_timing, 0.94): the reader of
// slice 47's first version took 202 s for these pages, this one about 130 ms.
import { describe, expect, it } from "vitest";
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
});
