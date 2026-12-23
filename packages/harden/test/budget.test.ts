// Review finding F3: the budget is a gate on the SHIPPED output. A file whose protected output still exceeds
// the size budget (even after the mangle-only fallback, and on the light profile) must be emitted unchanged.
import { gzipSync } from "node:zlib";
import { afterAll, describe, expect, it } from "vitest";
import { DEFAULT_BUDGET, harden, hardenBundle } from "../src/index.ts";
import { markerStatement } from "../src/marker.ts";
import { beaconHostModule, cleanupModules, importModule } from "./helpers.ts";

afterAll(cleanupModules);

function gzipOverhead(original: string, out: string): number {
  const before = gzipSync(Buffer.from(original, "utf8")).length;
  const after = gzipSync(Buffer.from(out, "utf8")).length;
  return ((after - before) / before) * 100;
}

// Many one-character locals: mangling them to 2–5 character names enlarges even the mangle-only output past 35%.
const TINY = `export function f() {
  let a = 1, b = 2, c = 3, d = 4, e = 5, g = 6, h = 7, i = 8, j = 9, k = 10,
      l = 11, m = 12, n = 13, o = 14, p = 15, q = 16, r = 17, s = 18, t = 19, u = 20;
  return a+b+c+d+e+g+h+i+j+k+l+m+n+o+p+q+r+s+t+u;
}`;

describe("F3 — nothing ships over the size budget", () => {
  it.each(["light", "balanced"] as const)("emits the file within budget or unchanged (%s)", (profile) => {
    const result = harden({ "tiny.ts": TINY }, { profile, seed: 1 });
    const file = result.files[0];
    if (file === undefined) throw new Error("no file");
    const overhead = gzipOverhead(TINY, file.code);
    if (file.code !== TINY) {
      expect(overhead).toBeLessThanOrEqual(DEFAULT_BUDGET.sizePct);
    } else {
      // Emitted unchanged because no transform fit the budget — recorded with a reason.
      expect(file.mangleOnly ?? file.skipped).toBeTruthy();
    }
  });

  it("records why a file could not be protected within budget", () => {
    const result = harden({ "tiny.ts": TINY }, { profile: "balanced", seed: 1 });
    const file = result.files[0];
    if (file === undefined) throw new Error("no file");
    if (file.code === TINY) {
      expect(String(file.mangleOnly)).toMatch(/budget/i);
    }
  });
});

// A catalogue of messages: nearly all of the file is strings, and all of them encrypted is twice the file.
const WORDS =
  "the order was placed and could not be shipped because your address is missing please check payment method account settings before trying again later thank you for waiting".split(
    " ",
  );
let state = 7;
const random = (): number => {
  state = (state * 1103515245 + 12345) >>> 0;
  return state / 2 ** 32;
};
const sentence = (words: number): string =>
  Array.from({ length: words }, () => WORDS[Math.floor(random() * WORDS.length)]).join(" ");
const MESSAGES = [...new Set(Array.from({ length: 400 }, () => sentence(6 + Math.floor(random() * 8))))];
const CATALOGUE = `export const messages = {\n${MESSAGES.map((message, at) => `  m${at}: "${message}",`).join("\n")}\n};\nexport function say(key) { return messages[key] ?? key; }\n`;

// Slice 48b (Jev longest_first, 0.98): where the strings of a file do not all fit the budget, the longest that fit are
// encrypted and the rest stay plain. Until then such a file kept every string plain: a catalogue of messages, which is
// nearly all strings, was the file with the most to hide and the one that hid nothing.
describe("a full budget leaves the rest of the strings plain", () => {
  const IN_PART =
    /^string encryption in part: the (\d+) longest of (\d+) strings; all of them would be gzip size \+[\d.]+%, over the 35% budget$/;
  const catalogue = () => {
    const file = harden({ "messages.mjs": CATALOGUE }, { profile: "balanced", seed: 7 }).files[0];
    if (file === undefined) throw new Error("no file");
    return file;
  };

  it("all of them would be twice the file", () => {
    const wide = harden(
      { "messages.mjs": CATALOGUE },
      { profile: "balanced", seed: 7, budget: { sizePct: 1e6, runPct: 1e6 } },
    ).files[0];
    expect(wide?.stringsEncrypted).toBe(MESSAGES.length);
    expect(wide?.mangleOnly).toBeUndefined();
    expect(wide?.stringsPlain).toBeUndefined();
    expect(gzipOverhead(CATALOGUE, wide?.code ?? "")).toBeGreaterThan(90);
  });

  it("the longest are encrypted, the rest stay, and the file is within the budget", () => {
    const file = catalogue();
    const overhead = gzipOverhead(CATALOGUE, file.code);
    expect(overhead).toBeLessThanOrEqual(DEFAULT_BUDGET.sizePct);
    // The budget is used: no more than a fifth of it is left.
    expect(overhead).toBeGreaterThan(DEFAULT_BUDGET.sizePct * 0.8);
    // Text that is encrypted does not pack, and the messages packed to a quarter: the budget holds about one in ten.
    expect(file.stringsEncrypted).toBeGreaterThan(20);
    expect(file.stringsEncrypted).toBeLessThan(60);
    expect(file.stringsPlain).toBe(MESSAGES.length - file.stringsEncrypted);
    const said = IN_PART.exec(file.mangleOnly ?? "");
    expect(said?.slice(1)).toEqual([String(file.stringsEncrypted), String(MESSAGES.length)]);
    const plain = MESSAGES.filter((message) => file.code.includes(`"${message}"`));
    const gone = MESSAGES.filter((message) => !file.code.includes(message));
    expect(plain.length).toBe(file.stringsPlain);
    expect(gone.length).toBe(file.stringsEncrypted);
    expect(Math.max(...plain.map((message) => message.length))).toBeLessThanOrEqual(
      Math.min(...gone.map((message) => message.length)),
    );
  });

  it("the file says the same, and is the same at every run", async () => {
    const file = catalogue();
    expect(catalogue().code).toBe(file.code);
    const before = await importModule(CATALOGUE);
    const after = await importModule(file.code);
    expect(after.messages).toEqual(before.messages);
    expect((after.say as (key: string) => string)("m7")).toBe(MESSAGES[7]);
  });

  it("where not one string fits, none is encrypted and the file says so, as before", () => {
    const file = harden(
      { "messages.mjs": CATALOGUE },
      { profile: "balanced", seed: 7, budget: { sizePct: 2, runPct: 15 } },
    ).files[0];
    expect(file?.stringsEncrypted).toBe(0);
    expect(file?.stringsPlain).toBeUndefined();
    expect(file?.mangleOnly).toMatch(/^string encryption skipped: gzip size \+[\d.]+% over the 2% budget$/);
    expect(gzipOverhead(CATALOGUE, file?.code ?? "")).toBeLessThanOrEqual(2);
  });

  it("a file that keeps its names because it calls eval says both, with some of its strings and with none", () => {
    const withEval = `export const viaEval = (text) => eval(text);\n${CATALOGUE}`;
    const some = harden({ "messages.mjs": withEval }, { profile: "balanced", seed: 7 }).files[0];
    expect(some?.stringsEncrypted).toBeGreaterThan(0);
    expect(some?.renamed).toBe(0);
    expect(some?.mangleOnly).toMatch(
      /^mangling skipped: the file calls eval[^;]*; string encryption in part: the \d+ longest /,
    );
    const none = harden(
      { "messages.mjs": withEval },
      { profile: "balanced", seed: 7, budget: { sizePct: 2, runPct: 15 } },
    ).files[0];
    expect(none?.stringsEncrypted).toBe(0);
    expect(none?.mangleOnly).toMatch(
      /^mangling skipped: the file calls eval[^;]*; string encryption skipped: gzip size /,
    );
  });

  it("the report of a bundle counts the strings that were encrypted", () => {
    const { transform } = harden({ "messages.mjs": CATALOGUE }, { profile: "balanced", seed: 7 });
    expect(transform.strings_encrypted).toBe(catalogue().stringsEncrypted);
    expect(transform.files_mangle_only).toBe(1);
  });
});

// Slice 48b (Jev holder_taken_again_with_planted_counted, 0.95, and marker_room_counted_always, 0.96). A file that has
// filled its budget with strings has no room for what a bundle plants: the Canaries found none, or the marker listed
// no file. The one file that holds what is planted is taken again with the planted text counted beside its strings.
describe("what a bundle plants comes before the strings that fill a budget", () => {
  const BUILD = "bld_0123456789abcdef01234567";
  const OTHER = "bld_fedcba9876543210fedcba98";
  const IN_PART_BESIDE =
    /^string encryption in part: the (\d+) longest of (\d+) strings; all of them beside what is planted would be gzip size \+[\d.]+%, over the 35% budget$/;
  const options = { profile: "balanced", seed: 7 } as const;
  const sources = { "messages.mjs": CATALOGUE };
  const alone = () => {
    const file = harden(sources, options).files[0];
    if (file === undefined) throw new Error("no file");
    return file;
  };

  it("the file that holds it keeps the longest strings that fit beside it, and the marker lists its files", () => {
    const result = hardenBundle({ sources }, { ...options, integrityMarker: { buildId: BUILD } });
    expect(result.plantError).toBeUndefined();
    expect(result.plantedIn).toBe("messages.mjs");
    expect(result.integrity).toEqual({ files: ["messages.mjs"], eligible: 1 });
    const file = result.files[0];
    if (file === undefined) throw new Error("no file");
    expect(file.code).toContain(markerStatement(BUILD, ["messages.mjs"]));
    // With all that is planted, the file is within the budget; and the strings use the room that is left.
    expect(gzipOverhead(CATALOGUE, file.code)).toBeLessThanOrEqual(DEFAULT_BUDGET.sizePct);
    expect(gzipOverhead(CATALOGUE, file.code)).toBeGreaterThan(DEFAULT_BUDGET.sizePct * 0.8);
    expect(file.stringsEncrypted).toBeGreaterThan(5);
    expect(file.stringsEncrypted).toBeLessThan(alone().stringsEncrypted);
    expect(IN_PART_BESIDE.exec(file.mangleOnly ?? "")?.slice(1)).toEqual([
      String(file.stringsEncrypted),
      String(MESSAGES.length),
    ]);
    expect(file.stringsPlain).toBe(MESSAGES.length - file.stringsEncrypted);
    expect(result.transform.strings_encrypted).toBe(file.stringsEncrypted);
  });

  it("the strings are the same whether a marker is planted or not, and whatever Build it names", () => {
    const marked = hardenBundle({ sources }, { ...options, integrityMarker: { buildId: BUILD } }).files[0]?.code ?? "";
    const other = hardenBundle({ sources }, { ...options, integrityMarker: { buildId: OTHER } }).files[0]?.code ?? "";
    const plain = hardenBundle({ sources }, options).files[0]?.code ?? "";
    expect(marked).toBe(`${plain}${markerStatement(BUILD, ["messages.mjs"])}\n`);
    expect(other).toBe(`${plain}${markerStatement(OTHER, ["messages.mjs"])}\n`);
  });

  it("a file with room for what is planted is not taken again: it is the file hardened alone, and the planted lines", () => {
    const wide = { ...options, budget: { sizePct: 150, runPct: 15 } };
    const before = harden(sources, wide).files[0];
    const result = hardenBundle({ sources }, { ...wide, integrityMarker: { buildId: BUILD } });
    const file = result.files[0];
    expect(before?.stringsEncrypted).toBe(MESSAGES.length);
    expect(file?.stringsEncrypted).toBe(MESSAGES.length);
    expect(file?.mangleOnly).toBeUndefined();
    expect(file?.code.startsWith(before?.code ?? "no file")).toBe(true);
    expect(result.integrity?.files).toEqual(["messages.mjs"]);
  });

  it("another file of the bundle keeps the strings that fill its budget", () => {
    // `a.mjs` is first by path and holds what is planted; the catalogue is as it is alone.
    const result = hardenBundle(
      { sources: { "messages.mjs": CATALOGUE, "a.mjs": beaconHostModule() } },
      { ...options, integrityMarker: { buildId: BUILD } },
    );
    expect(result.plantedIn).toBe("a.mjs");
    expect(result.integrity?.files).toEqual(["a.mjs", "messages.mjs"]);
    const catalogue = result.files.find((file) => file.path === "messages.mjs");
    expect(catalogue?.code).toBe(alone().code);
    expect(catalogue?.stringsEncrypted).toBe(alone().stringsEncrypted);
  });
});
