// Slice 53b (Jev ask_the_version_without_strings_first, 0.96): how often a bundle hardens a file again to find the one
// that holds what is planted. Counted, not timed: to harden a file again reads and prints it up to six times, and in a
// bundle of 3,200 small files, none of which has the room, that was 80 s for 14 s of work.
import { afterEach, describe, expect, it, vi } from "vitest";
import { harden, hardenBundle } from "../src/index.ts";

const made = vi.hoisted(() => ({ passes: 0 }));
vi.mock("../src/passes/mangle.ts", async (original) => {
  const module = await original<typeof import("../src/passes/mangle.ts")>();
  return {
    ...module,
    createManglePass: () => {
      made.passes += 1;
      return module.createManglePass();
    },
  };
});
afterEach(() => {
  made.passes = 0;
});

const counted = <T>(run: () => T): { result: T; passes: number } => {
  made.passes = 0;
  const result = run();
  return { result, passes: made.passes };
};

const WORDS =
  "the order was placed and could not be shipped because your address is missing please check payment".split(" ");
let state = 7;
const random = (): number => {
  state = (state * 1103515245 + 12345) >>> 0;
  return state / 2 ** 32;
};
const sentence = (): string =>
  Array.from({ length: 4 + Math.floor(random() * 9) }, () => WORDS[Math.floor(random() * WORDS.length)]).join(" ");
const catalogue = (count: number): string =>
  `export const messages = {\n${Array.from({ length: count }, (_, at) => `  m${at}: "${sentence()}",`).join("\n")}\n};\n`;

const options = { profile: "balanced", seed: 7 } as const;
// What is planted weighs some 640 bytes packed: more than a small file has room for, strings or none.
const planted = {
  ...options,
  integrityMarker: { buildId: "bld_0123456789abcdef01234567" },
  beacon: {
    appId: "app_0123456789abcdef01234567",
    token: "bcn_0123456789abcdef01234567",
    origins: ["https://shop.example.com", "https://www.example.com"],
    endpoint: "https://api.example.com",
  },
};

describe("the walk to the file that holds what is planted", () => {
  it("does not harden again the files that have no room for it without one string", () => {
    const sources: Record<string, string> = { "z.mjs": catalogue(1500) };
    for (let at = 10; at < 40; at++) sources[`locales/l${at}.mjs`] = catalogue(60);
    const alone = counted(() => harden(sources, options));
    expect(alone.result.files.filter((file) => file.stringsPlain !== undefined)).toHaveLength(31);
    const bundle = counted(() => hardenBundle({ sources }, planted));
    expect(bundle.result.plantedIn).toBe("z.mjs");
    expect(bundle.result.integrity?.files).toHaveLength(31);
    // The one file that holds it is hardened again: with all its strings, with none, and four tries between.
    expect(bundle.passes - alone.passes).toBeGreaterThan(0);
    expect(bundle.passes - alone.passes).toBeLessThanOrEqual(6);
  });

  it("reads a file that holds all its strings once more, to know its text without them", () => {
    // No file has the room, and each holds all its strings: the strings of none are of use.
    const sources: Record<string, string> = {};
    for (let at = 10; at < 30; at++) sources[`l${at}.mjs`] = `export const word = "${sentence()} ${at}";\n`;
    const wide = { sizePct: 450, runPct: 15 };
    const alone = counted(() => harden(sources, { ...options, budget: wide }));
    expect(alone.result.files.map((file) => [file.stringsEncrypted, file.stringsPlain])).toEqual(
      Object.keys(sources).map(() => [1, undefined]),
    );
    const bundle = counted(() => hardenBundle({ sources }, { ...planted, budget: wide }));
    expect(bundle.result.plantedIn).toBeNull();
    expect(bundle.result.plantError).toContain("(20 tried)");
    expect(bundle.passes - alone.passes).toBe(20);
  });
});
