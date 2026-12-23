// Slice 48a: renaming costs what the length of the file costs. The one test of the renaming whose bound is a clock, in
// a file of its own (vitest.timing.ts). Babel's `scope.rename`, called once per name until 0.3.0, walked the scope of
// each name again: 4,001 names took 10 s and four times as many sixteen times as long. Now about a second.
import { describe, expect, it } from "vitest";
import { harden } from "../src/index.ts";

describe("renaming costs what the length costs", () => {
  it("twenty thousand names of five thousand functions in seconds", () => {
    const functions = Array.from(
      { length: 5000 },
      (_, i) =>
        `function handler${i}(request${i}, reply${i}) { const total${i} = request${i} + reply${i}; return total${i}; }`,
    );
    const code = `${functions.join("\n")}\nexport const all = [handler0, handler4999];\n`;
    const started = performance.now();
    const file = harden({ "a.mjs": code }, { profile: "light", seed: 7 }).files[0];
    expect(performance.now() - started).toBeLessThan(10_000);
    expect(file?.renamed).toBe(20_000);
    expect(file?.code).not.toMatch(/handler|request|reply|total/);
  });
});
