// Review finding F3: the budget is a gate on the SHIPPED output. A file whose protected output still exceeds
// the size budget (even after the mangle-only fallback, and on the light profile) must be emitted unchanged.
import { gzipSync } from "node:zlib";
import { deriveBeaconToken } from "@antireverse/protocol/server";
import { afterAll, describe, expect, it } from "vitest";
import { SPARE_BYTES, withStatement } from "../src/canaries.ts";
import { NO_BUILD } from "../src/engine.ts";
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
const catalogueOf = (messages: readonly string[]): string =>
  `export const messages = {\n${messages.map((message, at) => `  m${at}: "${message}",`).join("\n")}\n};\nexport function say(key) { return messages[key] ?? key; }\n`;
const CATALOGUE = catalogueOf(MESSAGES);
/** A page that loads these files: they are the first to be asked to hold what is planted (slice 49). */
const page = (...files: string[]) => ({
  path: "index.html",
  text: files.map((file) => `<script type="module" src="${file}"></script>`).join(""),
});
// Logic without one string: so many small functions.
const functionsOf = (count: number): string =>
  `${Array.from(
    { length: count },
    (_, at) =>
      `export function f${at}(a, b) { const c = a * ${at + 3} + b; return c > ${at * 7} ? c - ${at} : c + ${at * 2}; }`,
  ).join("\n")}\n`;
// Three strings, and logic after them.
const THREE = [
  "the order was placed and could not be shipped today",
  "please check your payment method and try again",
  "thank you for waiting, we are nearly there",
];
const threeAnd = (count: number): string =>
  `${THREE.map((text, at) => `export const key${at} = "${text}";`).join("\n")}\n${functionsOf(count)}`;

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

  // The review of slice 48b: where the decoder is most of what strings cost, the estimate said that not one string
  // fits, and none was tried. The longest one fits.
  it("the one longest string is tried where the estimate holds none", () => {
    const small = threeAnd(40);
    const wide = harden({ "small.mjs": small }, { profile: "balanced", seed: 7, budget: { sizePct: 1e6, runPct: 1e6 } })
      .files[0];
    // All three are over the budget, and with one of them the file is within it.
    expect(gzipOverhead(small, wide?.code ?? "")).toBeGreaterThan(DEFAULT_BUDGET.sizePct);
    const file = harden({ "small.mjs": small }, { profile: "balanced", seed: 7 }).files[0];
    expect(file?.stringsEncrypted).toBeGreaterThanOrEqual(1);
    expect(file?.stringsPlain).toBe(3 - (file?.stringsEncrypted ?? 0));
    expect(file?.code).not.toContain(THREE[0]);
    expect(gzipOverhead(small, file?.code ?? "")).toBeLessThanOrEqual(DEFAULT_BUDGET.sizePct);
  });

  // The review of slice 48b: nothing noticed a search of one try, or one that stopped at the first number that
  // fits. In both files the first number tried is too many, and the first that fits leaves room for more.
  it.each([160, 280])("the search goes on until the budget is well used (%i messages)", (count) => {
    const some = catalogueOf(MESSAGES.slice(0, count));
    const budget = { sizePct: 30, runPct: 15 };
    const file = harden({ "some.mjs": some }, { profile: "balanced", seed: 7, budget }).files[0];
    expect(file?.stringsPlain).toBeGreaterThan(0);
    expect(gzipOverhead(some, file?.code ?? "")).toBeLessThanOrEqual(budget.sizePct);
    expect(gzipOverhead(some, file?.code ?? "")).toBeGreaterThanOrEqual(budget.sizePct * 0.85);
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
    // The page loads `a.mjs`, which holds what is planted; the catalogue is as it is alone.
    const result = hardenBundle(
      { sources: { "messages.mjs": CATALOGUE, "a.mjs": beaconHostModule() }, extraFiles: [page("a.mjs")] },
      { ...options, integrityMarker: { buildId: BUILD } },
    );
    expect(result.plantedIn).toBe("a.mjs");
    expect(result.integrity?.files).toEqual(["a.mjs", "messages.mjs"]);
    const catalogue = result.files.find((file) => file.path === "messages.mjs");
    expect(catalogue?.code).toBe(alone().code);
    expect(catalogue?.stringsEncrypted).toBe(alone().stringsEncrypted);
  });

  // The review of slice 48b (Jev holder_chosen_as_before_the_slice, 0.78). The file that holds what is planted is the
  // file that held it before this slice: the first by path in which the Canaries fit, where a file that has filled
  // its budget in part counts as it is with the planted text beside its strings. As first built, such a file counted
  // as full: the Canaries went on to a small file where the marker listed nothing, or a file that held all its
  // strings gave them up although a filled file after it had the room.
  it("a file that has filled its budget in part holds what is planted when it is the first by path", () => {
    const two = { "a.mjs": catalogueOf(MESSAGES.slice(0, 60)), "b.mjs": functionsOf(30) };
    const before = harden(two, options).files;
    // Alone, the catalogue has some of its strings encrypted and its budget is full.
    expect(before[0]?.stringsPlain).toBeGreaterThan(0);
    expect(before[1]?.skipped).toBe(false);
    const result = hardenBundle({ sources: two }, { ...options, integrityMarker: { buildId: BUILD } });
    expect(result.plantError).toBeUndefined();
    expect(result.plantedIn).toBe("a.mjs");
    expect(result.integrity).toEqual({ files: ["a.mjs", "b.mjs"], eligible: 2 });
    expect(result.files.find((file) => file.path === "b.mjs")?.code).toBe(before[1]?.code);
    for (const file of result.files) {
      expect(gzipOverhead(two[file.path as "a.mjs"], file.code), file.path).toBeLessThanOrEqual(DEFAULT_BUDGET.sizePct);
    }
  });

  it("a file that holds all its strings keeps them when a filled file after it has the room", () => {
    // At this budget `a.mjs` holds every string and not one byte more; `z.mjs` is over it with all its strings.
    const host = beaconHostModule();
    const all = harden({ "a.mjs": host }, { ...options, budget: { sizePct: 1e6, runPct: 1e6 } }).files[0];
    const budget = { sizePct: gzipOverhead(host, all?.code ?? "") + 0.01, runPct: 15 };
    const two = { "a.mjs": host, "z.mjs": catalogueOf(MESSAGES.slice(0, 100)) };
    const before = harden(two, { ...options, budget }).files;
    expect(before[0]?.stringsEncrypted).toBe(all?.stringsEncrypted);
    expect(before[0]?.mangleOnly).toBeUndefined();
    expect(before[1]?.stringsPlain).toBeGreaterThan(0);
    const result = hardenBundle({ sources: two }, { ...options, budget, integrityMarker: { buildId: BUILD } });
    expect(result.plantError).toBeUndefined();
    expect(result.plantedIn).toBe("z.mjs");
    expect(result.integrity).toEqual({ files: ["z.mjs", "a.mjs"], eligible: 2 });
    expect(result.files.find((file) => file.path === "a.mjs")?.code).toBe(before[0]?.code);
    const holder = result.files.find((file) => file.path === "z.mjs");
    expect(holder?.stringsEncrypted).toBeLessThan(before[1]?.stringsEncrypted ?? 0);
    expect(gzipOverhead(two["z.mjs"], holder?.code ?? "")).toBeLessThanOrEqual(budget.sizePct);
  });

  // With a beacon, what is planted is some 640 bytes packed: more than a small file has room for, strings or none.
  const APP = "app_0123456789abcdef01234567";
  const beacon = {
    appId: APP,
    token: deriveBeaconToken(1, { appId: APP, version: "1.0.0" }),
    origins: ["https://shop.example.com"],
    endpoint: "https://api.antireverse.example",
  };

  it("a filled file too small for what is planted keeps its strings, and the next file holds it", () => {
    const two = { "a.mjs": catalogueOf(MESSAGES.slice(0, 40)), "b.mjs": beaconHostModule() };
    const before = harden(two, options).files;
    expect(before[0]?.stringsPlain).toBeGreaterThan(0);
    expect(before[0]?.stringsEncrypted).toBeGreaterThan(0);
    const result = hardenBundle({ sources: two }, { ...options, beacon, integrityMarker: { buildId: BUILD } });
    expect(result.plantError).toBeUndefined();
    expect(result.plantedIn).toBe("b.mjs");
    expect(result.integrity).toEqual({ files: ["b.mjs", "a.mjs"], eligible: 2 });
    expect(result.files.find((file) => file.path === "a.mjs")?.code).toBe(before[0]?.code);
  });

  it("where no file holds what is planted, the first that holds it without its strings gives them up", () => {
    // All hold their strings, and none the beacon beside them. `a.mjs`, which the most pages load, is too small for it
    // with no string at all; `b.mjs`, the next, is not. The declarations are large enough, and nothing is planted into declarations.
    const declarations = `${Array.from({ length: 1200 }, (_, at) => `export declare function g${at}(a: number, b: string): number;`).join("\n")}\n`;
    const three = {
      "a.mjs": threeAnd(100),
      "b.mjs": threeAnd(160),
      "c.mjs": threeAnd(170),
      "types.d.ts": declarations,
    };
    const before = harden(three, options).files;
    expect(before.map((file) => file.stringsEncrypted)).toEqual([3, 3, 3, 0]);
    expect(before.map((file) => file.mangleOnly)).toEqual([undefined, undefined, undefined, undefined]);
    const extraFiles = [page("a.mjs", "b.mjs", "c.mjs"), page("a.mjs", "b.mjs"), page("a.mjs")].map((each, at) => ({
      ...each,
      path: `${at}.html`,
    }));
    const result = hardenBundle(
      { sources: three, extraFiles },
      { ...options, beacon, integrityMarker: { buildId: BUILD } },
    );
    expect(result.plantError).toBeUndefined();
    expect(result.plantedIn).toBe("b.mjs");
    expect(result.integrity).toEqual({ files: ["b.mjs", "c.mjs", "a.mjs"], eligible: 3 });
    expect(result.files.find((file) => file.path === "a.mjs")?.code).toBe(before[0]?.code);
    // The next one that could hold it keeps its strings.
    expect(result.files.find((file) => file.path === "c.mjs")?.code).toBe(before[2]?.code);
    expect(result.files.find((file) => file.path === "types.d.ts")?.code).toBe(declarations);
    const holder = result.files.find((file) => file.path === "b.mjs");
    expect(holder?.stringsEncrypted).toBe(0);
    expect(holder?.mangleOnly).toBe("string encryption skipped: the file needed the room for what is planted");
    expect(gzipOverhead(three["b.mjs"], holder?.code ?? "")).toBeLessThanOrEqual(DEFAULT_BUDGET.sizePct);
  });

  // Digits that do not pack, as the hashes in a bundler's file names do not.
  const hashOf = (length: number, from: number): string => {
    let at = from;
    return Array.from({ length }, () => {
      at = (at * 1103515245 + 12345) >>> 0;
      return "0123456789abcdef"[Math.floor((at / 2 ** 32) * 16)];
    }).join("");
  };

  it("a file that holds all its strings and the Canaries gives its strings way to the marker's files", () => {
    // Twelve more files with a hash in their names: beside the three strings of `a.mjs` the marker lists some of
    // them, without the strings all of them.
    const host = threeAnd(120);
    const many: Record<string, string> = { "a.mjs": host };
    for (let at = 0; at < 12; at++) many[`lib/part-${hashOf(16, at + 1)}.mjs`] = functionsOf(30);
    expect(harden({ "a.mjs": host }, options).files[0]?.stringsEncrypted).toBe(3);
    const result = hardenBundle({ sources: many }, { ...options, integrityMarker: { buildId: BUILD } });
    expect(result.plantedIn).toBe("a.mjs");
    expect(result.integrity?.eligible).toBe(13);
    expect(result.integrity?.files).toHaveLength(13);
    const holder = result.files.find((file) => file.path === "a.mjs");
    expect(holder?.stringsEncrypted).toBe(0);
    expect(holder?.mangleOnly).toBe("string encryption skipped: the file needed the room for what is planted");
    expect(gzipOverhead(host, holder?.code ?? "")).toBeLessThanOrEqual(DEFAULT_BUDGET.sizePct);
  });

  // Slice 53b (Jev spare_bytes, 0.76). The Build id is new at every run, so the room of the marker is measured with
  // one that names no Build. 24 digits pack a little better or worse than 24 others: where the strings had filled the
  // room to the last byte, half of the ids found it a byte too small, and the marker listed one file fewer.
  const idsOf = (count: number): string[] => Array.from({ length: count }, (_, at) => `bld_${hashOf(24, 5000 + at)}`);
  /** Of 400 Build ids, the four that weigh most in this text, and the one that names no Build. */
  const heaviestIn = (code: string): string[] => {
    const weight = (id: string): number => gzipSync(Buffer.from(code.replaceAll(NO_BUILD, id), "utf8")).length;
    const weighed = idsOf(400).map((id) => ({ id, bytes: weight(id) }));
    weighed.sort((a, b) => b.bytes - a.bytes);
    expect(weighed[0]?.bytes).toBeGreaterThan(weight(NO_BUILD));
    return [NO_BUILD, ...weighed.slice(0, 4).map(({ id }) => id)];
  };

  it("whatever Build it names, the marker lists the same files beside a part of the strings", () => {
    // Two budgets at which the strings filled the room exactly.
    for (const [count, sizePct] of [
      [60, 40],
      [80, 53],
    ] as const) {
      const source = catalogueOf(MESSAGES.slice(0, count));
      const budget = { sizePct, runPct: 15 };
      expect(harden({ "a.mjs": source }, { ...options, budget }).files[0]?.stringsPlain).toBeGreaterThan(0);
      const first = hardenBundle(
        { sources: { "a.mjs": source } },
        { ...options, budget, integrityMarker: { buildId: NO_BUILD } },
      ).files[0]?.code;
      const files = new Set<string>();
      for (const buildId of heaviestIn(first ?? "")) {
        const result = hardenBundle(
          { sources: { "a.mjs": source } },
          { ...options, budget, integrityMarker: { buildId } },
        );
        expect(result.integrity, `${count} messages, ${buildId}`).toEqual({ files: ["a.mjs"], eligible: 1 });
        const code = result.files[0]?.code ?? "";
        expect(gzipOverhead(source, code)).toBeLessThanOrEqual(sizePct);
        files.add(code.replace(buildId, ""));
      }
      expect(files.size).toBe(1);
    }
  });

  it("whatever Build it names, the marker lists the same files beside all the strings", () => {
    // A budget that all the strings of the file and the marker of a Build that is none fill to the last byte.
    const host = threeAnd(80);
    const wide = { sizePct: 1e6, runPct: 1e6 };
    const whole = hardenBundle(
      { sources: { "a.mjs": host } },
      { ...options, budget: wide, integrityMarker: { buildId: NO_BUILD } },
    ).files[0]?.code;
    const budget = { sizePct: gzipOverhead(host, whole ?? ""), runPct: 15 };
    for (const buildId of heaviestIn(whole ?? "")) {
      const result = hardenBundle({ sources: { "a.mjs": host } }, { ...options, budget, integrityMarker: { buildId } });
      expect(result.integrity, buildId).toEqual({ files: ["a.mjs"], eligible: 1 });
      expect(gzipOverhead(host, result.files[0]?.code ?? "")).toBeLessThanOrEqual(budget.sizePct);
    }
  });

  it("no Build id weighs more than the room that is spared for it", () => {
    const host = harden({ "a.mjs": threeAnd(40) }, options).files[0]?.code ?? "";
    const sizeWith = (buildId: string): number =>
      gzipSync(Buffer.from(withStatement(host, markerStatement(buildId, ["a.mjs"])), "utf8")).length;
    const measured = sizeWith(NO_BUILD);
    const more = idsOf(2000).map((buildId) => sizeWith(buildId) - measured);
    expect(Math.max(...more)).toBeGreaterThan(0);
    expect(Math.max(...more)).toBeLessThan(SPARE_BYTES);
  });

  it("the strings do not give way to a marker that lists no more files for it", () => {
    // To list this path, the marker needs more room than the strings of `a.mjs` take.
    const long = `chunks/${hashOf(1600, 11)}.mjs`;
    const host = threeAnd(120);
    const two = { "a.mjs": host, [long]: functionsOf(30) };
    const result = hardenBundle({ sources: two }, { ...options, integrityMarker: { buildId: BUILD } });
    expect(result.plantedIn).toBe("a.mjs");
    expect(result.integrity).toEqual({ files: ["a.mjs"], eligible: 2 });
    const holder = result.files.find((file) => file.path === "a.mjs");
    expect(holder?.stringsEncrypted).toBe(3);
    expect(holder?.mangleOnly).toBeUndefined();
    expect(gzipOverhead(host, holder?.code ?? "")).toBeLessThanOrEqual(DEFAULT_BUDGET.sizePct);
  });

  // Slice 53c: until then such a file counted as not protected once its strings had given way, and nothing could be
  // planted into it.
  it("the strings of a file that a minifier wrote as Harden prints give way too, and the Canaries stay in it", () => {
    const light = harden({ "a.mjs": threeAnd(120) }, { profile: "light", seed: 7 }).files[0]?.code ?? "";
    expect(harden({ "a.mjs": light }, { profile: "light", seed: 7 }).files[0]).toMatchObject({
      code: light,
      skipped: false,
    });
    const many: Record<string, string> = { "a.mjs": light };
    for (let at = 0; at < 16; at++) many[`lib/part-${hashOf(24, at + 1)}.mjs`] = functionsOf(200);
    const result = hardenBundle(
      { sources: many, extraFiles: [page("a.mjs")] },
      { ...options, integrityMarker: { buildId: BUILD } },
    );
    expect(result.plantedIn).toBe("a.mjs");
    const holder = result.files.find((file) => file.path === "a.mjs");
    expect(holder?.code.startsWith(`${light}\nvoid {apiKey:`)).toBe(true);
    expect(holder?.stringsEncrypted).toBe(0);
    expect(result.integrity?.eligible).toBe(17);
    expect(result.integrity?.files).toHaveLength(17);
    expect(gzipOverhead(light, holder?.code ?? "")).toBeLessThanOrEqual(DEFAULT_BUDGET.sizePct);
  });

  // Slice 53c (D-434, Jev one_rule_protected_when_it_went_through, 0.71): a file that a minifier has printed as Harden
  // prints, and in which nothing is renamed and no string has the room, comes out as the text that it was. It counted as
  // not protected: a bundle of such files alone ended with "no protected file can hold the planted statement", and the
  // marker and the self-check left them out. 0.3.0, which printed with white space, had none of the three.
  describe("a file that comes out as the text that it was is protected like any other", () => {
    // As the minifier of Vite and Rolldown writes a file of messages, without a line end.
    const NAMES = "order price basket total label count menu panel theme open close save load item list".split(" ");
    const dataOf = (count: number): string =>
      `var e={${Array.from(
        { length: count },
        (_, at) => `${NAMES[at % 15]}${at}:"${NAMES[(at * 7) % 15]} ${NAMES[(at * 3 + 1) % 15]} ${(at * 7919) % 9973}"`,
      ).join(",")}};export{e as default};`;

    it.each([
      [40, 0],
      [90, 1],
      [130, 6],
    ])("holds the Canaries (%i messages, %i strings encrypted alone)", async (count, strings) => {
      const code = dataOf(count);
      expect(harden({ "en.js": code }, options).files[0]?.stringsEncrypted).toBe(strings);
      for (const more of [{}, { integrityMarker: { buildId: BUILD } }]) {
        const result = hardenBundle({ sources: { "en.js": code } }, { ...options, ...more });
        expect(result.plantError).toBeUndefined();
        expect(result.plantedIn).toBe("en.js");
        const [file] = result.files;
        expect(file?.code.startsWith(`${code}\nvoid {apiKey:`)).toBe(true);
        for (const { value } of result.canaries) expect(file?.code.split(value)).toHaveLength(2);
        expect(gzipOverhead(code, file?.code ?? "")).toBeLessThanOrEqual(DEFAULT_BUDGET.sizePct);
        const [before, after] = [await importModule(code), await importModule(file?.code ?? "")];
        expect(after.default).toEqual(before.default);
      }
    });

    it("is asked in its turn, and the marker lists it wherever it stands", () => {
      const sources = { "d.js": dataOf(200), "b.js": dataOf(250), "c.mjs": functionsOf(90), "a.js": dataOf(3) };
      const result = hardenBundle(
        { sources, extraFiles: [page("a.js", "b.js", "d.js")] },
        { profile: "light", seed: 7, integrityMarker: { buildId: BUILD } },
      );
      // The largest of those that the page loads.
      expect(result.plantedIn).toBe("b.js");
      expect(result.integrity?.eligible).toBe(4);
      expect(result.integrity?.files.toSorted()).toEqual(["a.js", "b.js", "c.mjs", "d.js"]);
      expect(result.files.map((file) => [file.path, file.skipped])).toEqual(
        Object.keys(sources).map((path) => [path, false]),
      );
      for (const path of ["d.js", "a.js"] as const)
        expect(result.files.find((file) => file.path === path)?.code).toBe(sources[path]);
    });

    it("a file that was excluded, did not parse, holds only types or is over the budget in every form is not", () => {
      const code = dataOf(60);
      const plant = (sources: Record<string, string>, more = {}) => {
        const result = hardenBundle({ sources }, { ...options, ...more });
        expect(result.files.map((file) => [file.skipped, file.code])).toEqual(
          Object.values(sources).map((source) => [true, source]),
        );
        return result.plantError;
      };
      const refused = /cannot plant Canaries: no protected file \(every file was skipped\)/;
      expect(plant({ "en.js": code }, { protectionMap: { "en.js": "skip" } })).toMatch(refused);
      expect(plant({ "en.js": `${code}(` })).toMatch(refused);
      expect(plant({ "en.d.ts": `export declare const all:{${"name:string;".repeat(200)}};` })).toMatch(refused);
      // Short names that get longer ones: more than the budget holds, with or without strings.
      const over = Array.from({ length: 400 }, (_, at) => `function add${at}(foo,bar){let baz=foo+bar;return baz}`);
      expect(plant({ "en.js": over.join("") }, { budget: { sizePct: 20, runPct: 15 } })).toMatch(refused);
    });
  });

  it("the strings give way to the marker in a file that the Canaries fill to the last byte", () => {
    // The bytes spared for a Build id count beside the marker, not beside the Canaries: this file holds them.
    const host = threeAnd(120);
    const wide = { sizePct: 1e6, runPct: 1e6 };
    const full = hardenBundle({ sources: { "a.mjs": host } }, { ...options, budget: wide }).files[0]?.code ?? "";
    const budget = { sizePct: gzipOverhead(host, full), runPct: 15 };
    const two = { "a.mjs": host, "b.mjs": functionsOf(200) };
    const result = hardenBundle(
      { sources: two, extraFiles: [page("a.mjs")] },
      { ...options, budget, integrityMarker: { buildId: BUILD } },
    );
    expect(result.plantedIn).toBe("a.mjs");
    expect(result.integrity).toEqual({ files: ["a.mjs", "b.mjs"], eligible: 2 });
  });

  // Jev try_without_spare_bytes_first, 0.95: a marker does not lose a file for want of the spare bytes.
  it("the spare bytes give way before the list of the marker does", () => {
    const light = (source: string): string =>
      harden({ "a.mjs": source }, { profile: "light", seed: 7 }).files[0]?.code ?? "";
    const words = [MESSAGES[0], "please check", "your address"];
    const few = light(
      `${words.map((word, at) => `export const word${at} = "${word}";`).join("\n")}\n${functionsOf(60)}`,
    );
    // One name that weighs more than the decoder and three strings: with the spare bytes counted the list is as short
    // without the strings as beside them.
    const other = `z/${hashOf(900, 5)}.mjs`;
    for (const [source, inPart] of [
      // A part of the strings fills the budget: the marker was counted when the file was chosen.
      [light(catalogueOf(MESSAGES.slice(0, 60))), true],
      // The file holds the Canaries beside all its strings, but not beside the whole list as well.
      [few, false],
    ] as const) {
      const sources: Record<string, string> = { "a.mjs": source, [other]: "export const n = (v) => v * 2;\n" };
      const bytes = gzipSync(Buffer.from(source, "utf8")).length;
      const marker = { integrityMarker: { buildId: NO_BUILD } };
      // The smallest budget, by the byte, at which the marker lists every file: what it weighs without strings.
      const wide = { profile: "light", seed: 7, budget: { sizePct: 1e6, runPct: 1e6 }, ...marker } as const;
      const whole = hardenBundle({ sources }, wide).files[0]?.code ?? "";
      const budgetOf = (room: number) => ({ sizePct: (room / bytes) * 100, runPct: 15 });
      const room = gzipSync(Buffer.from(whole, "utf8")).length - bytes;
      const at = (budget: { sizePct: number; runPct: number }) =>
        hardenBundle({ sources }, { ...options, budget, ...marker });
      expect(at(budgetOf(room - 1)).integrity?.files.length).toBeLessThan(2);
      expect(at(budgetOf(room)).integrity?.files).toHaveLength(2);
      expect(at(budgetOf(room)).files[0]?.code).toBe(whole);
      const alone = harden({ "a.mjs": source }, { ...options, budget: budgetOf(room) }).files[0];
      expect([alone?.stringsEncrypted === 0, alone?.stringsPlain !== undefined]).toEqual([false, inPart]);
      if (inPart) continue;
      const beside = hardenBundle({ sources }, { ...options, budget: wide.budget }).files[0];
      expect(beside?.stringsEncrypted).toBe(3);
      expect(gzipSync(Buffer.from(beside?.code ?? "", "utf8")).length - bytes).toBeLessThanOrEqual(room);
    }
  });

  it("a file has room when its text with new names has it, though its source has not", () => {
    // Long names: the file gets lighter with new ones. At this budget that decides.
    const named = (at: number): string => {
      const [one, two, three] = [WORDS[at % 27], WORDS[(at * 5) % 27], WORDS[(at * 11) % 27]];
      return `function ${one}Of${at}(${two}Value, ${three}Amount) { const ${one}Result = ${two}Value * ${at + 3} + ${three}Amount; return ${one}Result; }`;
    };
    const source = `${Array.from({ length: 12 }, (_, at) => named(at)).join("\n")}\n${catalogueOf(MESSAGES.slice(0, 48))}`;
    const names = harden({ "a.mjs": source }, { ...options, profile: "light" }).files[0]?.code ?? "";
    const wide = { sizePct: 1e6, runPct: 1e6 };
    const planted = (text: string): string => {
      const code = hardenBundle({ sources: { "a.mjs": source } }, { ...options, budget: wide, beacon }).files[0]?.code;
      return `${text}${(code ?? "").split("\n").slice(-3).join("\n")}`;
    };
    const [most, least] = [gzipOverhead(source, planted(source)), gzipOverhead(source, planted(`${names}\n`))];
    expect(most).toBeGreaterThan(least + 1);
    const budget = { sizePct: (most + least) / 2, runPct: 15 };
    expect(harden({ "a.mjs": source }, { ...options, budget }).files[0]?.stringsPlain).toBeGreaterThan(0);
    const result = hardenBundle({ sources: { "a.mjs": source } }, { ...options, budget, beacon });
    expect(result.plantError).toBeUndefined();
    expect(result.plantedIn).toBe("a.mjs");
  });

  it("in a file without encrypted strings the marker takes all the room there is", () => {
    const host = threeAnd(80);
    const light = { profile: "light", seed: 7, integrityMarker: { buildId: BUILD } } as const;
    const whole = hardenBundle({ sources: { "a.mjs": host } }, { ...light, budget: { sizePct: 1e6, runPct: 1e6 } });
    const budget = { sizePct: gzipOverhead(host, whole.files[0]?.code ?? ""), runPct: 15 };
    const result = hardenBundle({ sources: { "a.mjs": host } }, { ...light, budget });
    expect(result.integrity).toEqual({ files: ["a.mjs"], eligible: 1 });
  });

  it("a minified file with a part of its strings holds what is planted beside fewer of them", () => {
    const light = harden({ "a.mjs": catalogueOf(MESSAGES.slice(0, 200)) }, { profile: "light", seed: 7 }).files[0];
    const source = light?.code ?? "";
    expect(harden({ "a.mjs": source }, { profile: "light", seed: 7 }).files[0]?.code).toBe(source);
    const result = hardenBundle(
      { sources: { "a.mjs": source, "b.mjs": functionsOf(30) } },
      { ...options, integrityMarker: { buildId: BUILD } },
    );
    expect(result.plantedIn).toBe("a.mjs");
    expect(result.files[0]?.stringsEncrypted).toBeGreaterThan(0);
    expect(result.integrity?.files).toEqual(["a.mjs", "b.mjs"]);
  });
});
