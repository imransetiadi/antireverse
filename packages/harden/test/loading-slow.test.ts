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
    ];
    for (const text of pages) loadingOf({ "a.js": PLAIN }, [{ path: "index.html", text }]);
    expect(performance.now() - started).toBeLessThan(5000);
  });
});
