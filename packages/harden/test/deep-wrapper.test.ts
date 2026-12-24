// Slice 48c: the wrapper of `--integrity` asks whether a text is a module, and answers by its words where the text is
// too deep to read. No bundle is known where that happens to a file that the engine has read, so the wrapper is a
// stand-in here: a file that it met a stack overflow for must not go out on a guess.
import { expect, it, vi } from "vitest";
import { compute } from "../src/deep.ts";
import { noteStackOverflow } from "../src/stack.ts";
import { beaconHostModule } from "./helpers.ts";

const wrapper = vi.hoisted(() => ({ refuses: false }));
vi.mock("../src/passes/integrity.ts", () => ({
  applyIntegrity: (code: string, options: { path: string }) => {
    if (options.path === "s.js") noteStackOverflow(new RangeError("Maximum call stack size exceeded"), options.path);
    // The words of the text may say that it is a module.
    if (options.path === "s.js" && wrapper.refuses) throw new Error("needs non-ESM code");
    return `wrapped(${code})`;
  },
}));

it.each([false, true])(
  "a file whose wrapper met a stack overflow is too deep, whatever it guessed (refused: %s)",
  (refuses) => {
    wrapper.refuses = refuses;
    const script = beaconHostModule().replace(/export /g, "");
    const input = { sources: { "a.js": script, "s.js": script, "z.js": script } };
    const computed = compute({ input, options: { profile: "balanced", seed: 7 }, integrity: true });
    expect(computed.deep).toEqual(["s.js"]);
    expect(computed.wrapped).toBeUndefined();
    expect(computed.refused).toBeUndefined();
    const [a, s, z] = ["a.js", "s.js", "z.js"].map((path) => computed.result.files.find((file) => file.path === path));
    expect(s).toMatchObject({ tooDeep: true, skipped: true, code: script });
    expect(s?.error).toMatch(/^nested too deep/);
    expect([a?.error, z?.error]).toEqual([undefined, undefined]);
  },
);
