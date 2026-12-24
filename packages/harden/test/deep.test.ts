// Slice 48c: a file nested too deep. The parser, the passes and the printer walk a tree by calling themselves, and
// the stack of the thread that Node starts with holds some hundred to two thousand levels: a text of 4,000 pieces
// joined by `+` ended the run with "parse error: Maximum call stack size exceeded". The command now does its
// computation again in a thread with a stack of 64 MB (Jev again_in_a_thread_when_too_deep 0.84,
// computation_again_in_thread 1.00), and a file too deep for that thread fails the run in plain words (Jev
// run_fails_with_plain_words_and_the_way_out 0.93).
//
// The command under test starts that thread itself (`node:worker_threads` in src/deep.ts): the thread loads the
// module that started it, the source here and the compiled file in the compiled run.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type BuildManifest, EXAMPLE_BUILD, RegisterBuildRequestSchema } from "@antireverse/protocol";
import { deriveCanaries, seedId } from "@antireverse/protocol/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type CliIo, main } from "../src/cli.ts";
import { type Computation, type Computed, compute, computeInThread, DEEP_STACK_MB } from "../src/deep.ts";
import { harden, hardenBundle } from "../src/engine.ts";
import { markerStatement } from "../src/marker.ts";
import { containsEsm } from "../src/passes/integrity.ts";
import { loadingOf } from "../src/scripts.ts";
import { isStackOverflow, stackOverflowsCaught } from "../src/stack.ts";
import { beaconHostModule } from "./helpers.ts";

/** Arrays inside arrays: quick to read, and too deep for the thread of a test from 2,000 levels on. */
const nested = (levels: number): string => `export const out = ${"[".repeat(levels)}1${"]".repeat(levels)};\n`;
/**
 * What the thread of a test cannot read (it stops before 2,000) and the thread with the larger stack can (it stops
 * before 28,000, measured with Node 22): well away from both edges.
 */
const LEVELS = 10_000;
const DEEP = nested(LEVELS);
/** The same in a script that is no module. */
const DEEP_SCRIPT = `var deep = ${"[".repeat(LEVELS)}1${"]".repeat(LEVELS)};`;
/** What no thread reads. */
const DEEPER = nested(400_000);
/**
 * A classic script that only a script can be (`with`), too deep for the thread of a test, with the word that makes
 * the engine name the error of its second reading, as a module: "'with' in strict mode".
 */
const WITHS = `var word = "import";\nvar a = { b: 1 };\n${"with (a) ".repeat(4_000)}b;\n`;
const MODULE = beaconHostModule();
/** The key of AWS's documentation: the leak scan stops a bundle that holds it. */
const AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE";
const NOTE = /^harden: (.+): nested very deep; Harden tries again with a larger stack, which takes longer\.$/m;

const temps: string[] = [];
afterEach(() => {
  vi.unstubAllGlobals();
  for (const folder of temps.splice(0)) rmSync(folder, { recursive: true, force: true });
});

function temp(prefix: string): string {
  const folder = mkdtempSync(join(tmpdir(), prefix));
  temps.push(folder);
  return folder;
}

function bundle(files: Record<string, string>): string {
  const folder = temp("harden-deep-");
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(folder, path, ".."), { recursive: true });
    writeFileSync(join(folder, path), text);
  }
  return folder;
}

async function run(argv: string[], cwd: string, more: Partial<CliIo> = {}) {
  let out = "";
  let err = "";
  const code = await main(argv, {
    env: { AR_ADMIN_KEY: "aro_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ" },
    cwd,
    stdout: (text) => {
      out += text;
    },
    stderr: (text) => {
      err += text;
    },
    ...more,
  });
  return { code, out, err };
}

const notes = (err: string): string[] => err.split("\n").filter((line) => NOTE.test(line));
/** Every line of the command about a text too deep. */
const said = (err: string): string[] => err.split("\n").filter((line) => /nested|larger stack/.test(line));
const readAgain = (path: string): string =>
  `harden: ${path}: nested very deep; Harden tries again with a larger stack, which takes longer.`;
const NOT_KNOWN =
  "What is loaded from there is not known: a file loaded from there as a classic script, in a worker or in a worklet may not work after Harden. Leave such a file as it is with --map as well, and check the output with --test.";

describe("the engine and a file nested too deep", () => {
  it("says that the file is nested too deep, not that it does not parse, and passes it through", () => {
    const file = harden({ "deep.mjs": DEEP }, { profile: "balanced", seed: 7 }).files[0];
    expect(file?.tooDeep).toBe(true);
    expect(file?.error).toMatch(/^nested too deep for the stack of this thread/);
    expect(file?.error).not.toMatch(/parse error/);
    expect(file?.skipped).toBe(true);
    expect(file?.code).toBe(DEEP);
  });

  it("a file that does not parse is still a parse error, and is not too deep", () => {
    const file = harden({ "broken.mjs": "export const out = [[[;\n" }, { profile: "balanced", seed: 7 }).files[0];
    expect(file?.error).toMatch(/^parse error: /);
    expect(file?.tooDeep).toBeUndefined();
  });

  it("a stack overflow in the first reading of a file is not answered by a second reading", () => {
    // A file that is no module is read as a script first and, where that fails, as a module. A script too deep failed
    // the first reading with a stack overflow, and the second answered for it: here with the syntax error of a module.
    const file = harden({ "withs.js": WITHS }, { profile: "balanced", seed: 7 }).files[0];
    expect(file?.error).toMatch(/^nested too deep for the stack of this thread/);
    expect(file?.tooDeep).toBe(true);
    // And where a page loads the file as a classic script, which is read first of all.
    const page = '<script src="withs.jsx"></script>';
    const loaded = hardenBundle(
      { sources: { "withs.jsx": WITHS }, extraFiles: [{ path: "index.html", text: page }] },
      { profile: "balanced", seed: 7 },
    ).files[0];
    expect(loaded?.error).toMatch(/^nested too deep for the stack of this thread/);
  });

  it("nor is one in the second reading answered by the syntax error of the first", () => {
    // A module without `import` or `export` that awaits at its top: as a script it fails at its first line, and the
    // reading as a module is the one that fills the stack (the review of this slice).
    const file = harden({ "tla.js": `await 0;\n${DEEP_SCRIPT}\n` }, { profile: "balanced", seed: 7 }).files[0];
    expect(file?.error).toMatch(/^nested too deep for the stack of this thread/);
    expect(file?.tooDeep).toBe(true);
    // A text that neither reading takes keeps its syntax error, however short the way to it.
    const broken = harden({ "tla.js": "await 0;\nvar out = [[[;\n" }, { profile: "balanced", seed: 7 }).files[0];
    expect(broken?.error).toMatch(/^parse error: /);
  });

  it("a file that was too deep only while it was read for how it loads is too deep all the same", () => {
    // The two readings do not take the same stack. At its edge a file overflowed the first and passed the second, and
    // was protected without what the first would have said: a worklet got strings that it cannot decode, with exit
    // code 0 (the review of this slice). `loadingOf` says which files those are, and the engine does not go on.
    const loading = loadingOf({ "worklet.js": DEEP_SCRIPT, "broken.js": "var out = [[[;", "fine.js": "var a = 1;" });
    expect([...loading.tooDeep]).toEqual(["worklet.js"]);
    // The same name with a text that this thread reads: only the first reading was too deep.
    const options = { profile: "balanced", seed: 7, loading } as const;
    const text = 'var said = "a text that is long enough to be encrypted";\n';
    const file = harden({ "worklet.js": text }, options).files[0];
    expect(file).toMatchObject({ tooDeep: true, skipped: true, code: text });
    expect(file?.error).toMatch(/^nested too deep for the stack of this thread/);
    expect(harden({ "fine.js": text }, options).files[0]?.tooDeep).toBeUndefined();
    // A file that is left as it is has no use for the answer.
    const left = harden({ "worklet.js": text }, { ...options, protectionMap: { "worklet.js": "skip" } }).files[0];
    expect(left?.error).toBeUndefined();
  });

  it("around the edge of the stack a file is read whole or is too deep, and nothing between", () => {
    for (let levels = 200; levels <= 3_000; levels += 40) {
      const text = `registerProcessor("gain", ${"f(".repeat(levels)}"the gain of the left channel"${")".repeat(levels)});\n`;
      const { result, deep } = compute({
        input: { sources: { "gain.js": text, "index.mjs": MODULE } },
        options: { profile: "balanced", seed: 7 },
        integrity: false,
      });
      const file = result.files.find((entry) => entry.path === "gain.js");
      expect(file?.tooDeep === true, `${levels} levels`).toBe(deep.includes("gain.js"));
      // Read: it runs in a worklet, where nothing decodes a string.
      if (file?.tooDeep !== true) expect(file?.stringsEncrypted, `${levels} levels`).toBe(0);
    }
  }, 60_000);

  it("counts a stack overflow of the engine once, by the name of the file, and no syntax error", () => {
    // How the files load is given, so that the engine alone reads the file: the count is its own. The command reads
    // the bundle again when the count moved, also where the result with the overflow was put aside (a file taken a
    // second time with fewer strings).
    const loading = loadingOf({});
    const before = stackOverflowsCaught().length;
    harden({ "deep.mjs": DEEP }, { profile: "balanced", seed: 7, loading });
    expect(stackOverflowsCaught().slice(before)).toEqual(["deep.mjs"]);
    harden({ "broken.mjs": "export const out = [[[;\n" }, { profile: "balanced", seed: 7, loading });
    expect(stackOverflowsCaught()).toHaveLength(before + 1);
  });

  it("knows a stack overflow from other errors", () => {
    const fall = (): number => fall() + 1;
    let caught: unknown;
    try {
      fall();
    } catch (error) {
      caught = error;
    }
    expect(isStackOverflow(caught)).toBe(true);
    expect(isStackOverflow(new RangeError("Invalid array length"))).toBe(false);
    expect(isStackOverflow(new Error("Maximum call stack size exceeded"))).toBe(false);
    expect(isStackOverflow("Maximum call stack size exceeded")).toBe(false);
  });
});

describe("the computation, here and in a thread with a larger stack", () => {
  const job = (sources: Record<string, string>, integrity = false): Computation => ({
    input: { sources },
    options: { profile: "balanced", seed: 7 },
    integrity,
  });

  it("the thread reads what this thread cannot, and both say whether they met a stack overflow", async () => {
    const two = job({ "deep.mjs": DEEP, "index.mjs": MODULE });
    const here = compute(two);
    expect(here.tooDeep).toBe(true);
    expect(here.deep).toEqual(["deep.mjs"]);
    expect(here.result.files.find((file) => file.path === "deep.mjs")?.tooDeep).toBe(true);
    const there = await computeInThread(two);
    expect(there.tooDeep).toBe(false);
    expect(there.deep).toEqual([]);
    expect(there.result.files.map((file) => file.error)).toEqual([undefined, undefined]);
    expect(there.result.files.find((file) => file.path === "deep.mjs")?.code).toMatch(/^export const out=\[\[\[\[/);
    expect(there.result.plantedIn).toBe("index.mjs");
    // The same input gives the same bytes, thread after thread.
    expect(JSON.stringify(await computeInThread(two))).toBe(JSON.stringify(there));
    expect(DEEP_STACK_MB).toBe(64);
  }, 60_000);

  it("a bundle that this thread reads is the same bytes here and in the thread", async () => {
    const script = MODULE.replace(/export /g, "");
    const plain = job({ "index.js": script, "other.js": nested(50).replace("export const", "var") }, true);
    const here = compute(plain);
    expect(here.tooDeep).toBe(false);
    expect(Object.keys(here.wrapped ?? {}).sort()).toEqual(["index.js", "other.js"]);
    expect(JSON.stringify(await computeInThread(plain))).toBe(JSON.stringify(here));
    // And one that the wrapper refuses.
    const refused = job({ "index.mjs": MODULE }, true);
    expect(compute(refused).refused?.path).toBe("index.mjs");
    expect(JSON.stringify(await computeInThread(refused))).toBe(JSON.stringify(compute(refused)));
  }, 60_000);

  it("a text deeper still ends in the thread as it ends here: too deep, and no exception", async () => {
    const there = await computeInThread(job({ "deeper.mjs": DEEPER, "index.mjs": MODULE }));
    expect(there.tooDeep).toBe(true);
    expect(there.deep).toEqual(["deeper.mjs"]);
    const file = there.result.files.find((entry) => entry.path === "deeper.mjs");
    expect(file?.tooDeep).toBe(true);
    expect(file?.error).toMatch(/^nested too deep/);
  }, 60_000);

  it("a stack overflow that is caught on purpose counts: a page whose script is too deep to walk", () => {
    const page = `<!doctype html><script>${DEEP_SCRIPT}</script>`;
    const withPage: Computation = {
      input: { sources: { "index.mjs": MODULE }, extraFiles: [{ path: "index.html", text: page }] },
      options: { profile: "balanced", seed: 7 },
      integrity: false,
    };
    const here = compute(withPage);
    expect(here.result.files.map((file) => file.error)).toEqual([undefined]);
    expect(here.tooDeep).toBe(true);
    // It has the name of its page, and is not the page: the page's own tags are read.
    expect(here.deep).toEqual(["a script in index.html"]);
    // And a bundle without such a text does not: the count is of this computation, not of the process.
    const plain = compute(job({ "index.mjs": MODULE }));
    expect(plain.tooDeep).toBe(false);
    expect(plain.deep).toEqual([]);
  });

  it("a page with two such scripts is named once", () => {
    const page = `<!doctype html><script>${DEEP_SCRIPT}</script><script>${DEEP_SCRIPT}</script>`;
    const here = compute({
      input: { sources: { "index.mjs": MODULE }, extraFiles: [{ path: "index.html", text: page }] },
      options: { profile: "balanced", seed: 7 },
      integrity: false,
    });
    expect(here.deep).toEqual(["a script in index.html"]);
  });

  it("so do a file that is left as it is and a script that is not protected, each by its name", () => {
    const script = `${DEEP_SCRIPT}\n`;
    const here = compute({
      input: {
        sources: { "index.mjs": MODULE, "left.js": script },
        extraFiles: [{ path: "vendor/lib.js", text: script }],
      },
      options: { profile: "balanced", seed: 7, protectionMap: { "left.js": "skip" } },
      integrity: false,
    });
    // No file has an error: both are read only for what they load, and that is answered with care.
    expect(here.result.files.map((file) => file.error)).toEqual([undefined, undefined]);
    expect(here.tooDeep).toBe(true);
    expect(here.deep).toEqual(["left.js", "vendor/lib.js"]);
  });

  it("with the integrity wrapper: the wrapped files, or the file that the wrapper refuses", () => {
    const script = MODULE.replace(/export /g, "");
    const wrapped = compute(job({ "s.js": script }, true));
    expect(wrapped.refused).toBeUndefined();
    expect(wrapped.wrapped?.["s.js"]).toMatch(/^\(function\(\)\{\nfunction __h\(/);
    expect(wrapped.wrapped?.["s.js"]).not.toBe(wrapped.result.files[0]?.code);
    const refused = compute(job({ "index.mjs": MODULE }, true));
    expect(refused.wrapped).toBeUndefined();
    expect(refused.refused?.path).toBe("index.mjs");
    expect(refused.refused?.message).toMatch(/--integrity needs already-bundled, non-ESM code/);
    expect(compute(job({ "s.js": script })).wrapped).toBeUndefined();
    // A file that is left as it is, is not wrapped; and a file that a page loads as a module is wrapped as one.
    const page = '<script type="module" src="m.js"></script><script src="s.js"></script>';
    const three: Computation = {
      input: {
        sources: { "m.js": script, "s.js": script, "left.js": script },
        extraFiles: [{ path: "p.html", text: page }],
      },
      options: { profile: "balanced", seed: 7, protectionMap: { "left.js": "skip" } },
      integrity: true,
    };
    const mixed = compute(three).wrapped ?? {};
    expect(Object.keys(mixed).sort()).toEqual(["m.js", "s.js"]);
    expect(mixed["m.js"]).toContain('var __payload="(function(){\\"use strict\\";\\n');
    expect(mixed["s.js"]).not.toContain('(function(){\\"use strict\\";');
    // Nothing is wrapped where the command stops before the wrapper: here a file that does not parse.
    const stopped = compute(job({ "s.js": script, "broken.js": "var out = [[[;\n" }, true));
    expect(stopped.wrapped).toBeUndefined();
    expect(stopped.refused).toBeUndefined();
    // Or a file too small for the Canaries, or a leak: the wrapper would refuse the module, and is not asked.
    const noRoom = compute(job({ "s.js": "var a = 1;\n" }, true));
    expect(noRoom.result.plantError).toBeDefined();
    expect(noRoom.wrapped).toBeUndefined();
    const leaking = compute(job({ "index.mjs": `${MODULE}\nexport const key = "${AWS_EXAMPLE}";\n` }, true));
    expect(leaking.result.leakScan.status).toBe("failed");
    expect(leaking.refused).toBeUndefined();
  });

  it("whether a text too deep is a module is answered by its words, and counted", () => {
    const before = stackOverflowsCaught().length;
    expect(containsEsm(DEEP_SCRIPT, "deep.js")).toBe(false);
    expect(stackOverflowsCaught()).toHaveLength(before + 1);
    expect(containsEsm(DEEP)).toBe(true);
    // Counted by its name, where the caller gives it one.
    expect(stackOverflowsCaught().slice(before)).toEqual(["deep.js", ""]);
    // One that is no script and fills the stack when it is read as a module: `await` is one of the words.
    expect(containsEsm(`await 0;\n${DEEP_SCRIPT}`, "tla.js")).toBe(true);
    expect(stackOverflowsCaught().slice(before)).toEqual(["deep.js", "", "tla.js"]);
    // A text that does not parse either way is answered by its words too, and is no stack overflow.
    expect(containsEsm("var deep = [[[;")).toBe(false);
    expect(stackOverflowsCaught()).toHaveLength(before + 3);
  });

  it("a thread that ends with an error and no result rejects with that error", async () => {
    const broken = { ...job({ "index.mjs": MODULE }), input: null } as unknown as Computation;
    await expect(computeInThread(broken)).rejects.toThrow(/sources|null/);
  }, 60_000);
});

describe("the command and a file nested too deep", () => {
  it("reads the bundle again with a larger stack, says so once, and protects every file", async () => {
    const folder = bundle({ "deep.mjs": DEEP, "index.mjs": MODULE });
    const out = join(temp("harden-deep-out-"), "out");
    const r = await run(["harden", folder, "--seed", "1", "--out", out, "--json"], folder);
    expect(r.code).toBe(0);
    expect(notes(r.err)).toEqual([
      "harden: deep.mjs: nested very deep; Harden tries again with a larger stack, which takes longer.",
    ]);
    // One document on the standard output, whatever was read twice.
    const report = JSON.parse(r.out);
    expect(report.files.map((file: { path: string }) => file.path).sort()).toEqual(["deep.mjs", "index.mjs"]);
    expect(readFileSync(join(out, "deep.mjs"), "utf8")).toMatch(/^export const out=\[\[\[\[/);
    expect(readFileSync(join(out, "index.mjs"), "utf8")).not.toBe(MODULE);
  }, 60_000);

  it("a classic script too deep is read in the thread as the script that it is", async () => {
    const folder = bundle({ "withs.js": WITHS, "index.mjs": MODULE });
    const out = join(temp("harden-deep-out-"), "out");
    const r = await run(["harden", folder, "--seed", "1", "--out", out], folder);
    expect(r.err).not.toMatch(/strict mode|parse error/);
    expect(r.code).toBe(0);
    expect(notes(r.err)).toEqual([
      "harden: withs.js: nested very deep; Harden tries again with a larger stack, which takes longer.",
    ]);
    // Still a script: `with` stands, and the names that it may reach are kept.
    expect(readFileSync(join(out, "withs.js"), "utf8")).toMatch(/^var word=.*;var a=\{b:1\};with\(a\)with\(a\)/);
  }, 60_000);

  it.each([
    ["given", ["--seed", "5"]],
    ["derived", []],
  ] as const)(
    "uses one seed (%s) and one Build id from start to end, and registers once",
    async (_, seed) => {
      const manifests: BuildManifest[] = [];
      vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
        manifests.push(RegisterBuildRequestSchema.parse(JSON.parse(String(init.body))).manifest);
        return new Response(JSON.stringify({ build: EXAMPLE_BUILD }), {
          status: 201,
          headers: { "content-type": "application/json" },
        });
      });
      const folder = bundle({ "deep.mjs": DEEP, "index.mjs": MODULE });
      const out = join(temp("harden-deep-out-"), "out");
      const jobs: Computation[] = [];
      const inThread = (job: Computation): Promise<Computed> => {
        jobs.push(job);
        return computeInThread(job);
      };
      const register = ["--register", "--endpoint", "https://api.example.test", "--key-env", "AR_ADMIN_KEY"];
      const build = ["--app", EXAMPLE_BUILD.app_id, "--environment", "development", "--build-version", "1.0.0"];
      const r = await run(["harden", folder, ...seed, "--out", out, ...register, ...build, "--json"], folder, {
        inThread,
      });
      expect(r.code).toBe(0);
      expect(notes(r.err)).toHaveLength(1);
      expect(manifests).toHaveLength(1);
      const [manifest] = manifests;
      if (manifest === undefined) throw new Error("nothing was registered");
      const written = readFileSync(join(out, "index.mjs"), "utf8");
      // The marker that the thread planted names the Build that this thread registered.
      expect(written.trimEnd().split("\n").at(-1)).toBe(markerStatement(manifest.build_id, ["index.mjs", "deep.mjs"]));
      // And the Canaries that the thread planted are those of the seed that this thread chose.
      const used = jobs[0]?.options.seed ?? -1;
      if (seed.length > 0) expect(used).toBe(5);
      expect(manifest.seed_id).toBe(seedId(String(used)));
      const canaries = deriveCanaries(used, { appId: EXAMPLE_BUILD.app_id, version: "1.0.0" });
      expect(canaries.length).toBeGreaterThan(0);
      for (const canary of canaries) expect(written, canary.kind).toContain(canary.value);
      expect(manifest.canaries?.map((canary) => canary.id)).toEqual(canaries.map((canary) => canary.id));
    },
    60_000,
  );

  it("with --integrity the wrapper of the thread is what is written", async () => {
    const script = MODULE.replace(/export /g, "");
    const deep = `${DEEP_SCRIPT}\n`;
    const folder = bundle({ "deep.js": deep, "s.js": script });
    const out = join(temp("harden-deep-out-"), "out");
    const r = await run(["harden", folder, "--seed", "1", "--out", out, "--integrity"], folder);
    expect(r.code).toBe(0);
    expect(notes(r.err)).toHaveLength(1);
    for (const path of ["deep.js", "s.js"]) {
      expect(readFileSync(join(out, path), "utf8"), path).toMatch(/^\(function\(\)\{\nfunction __h\(/);
    }
  }, 60_000);

  it("a file too deep for the larger stack fails the run: the file, the cause and the ways out", async () => {
    const folder = bundle({ "deeper.mjs": DEEPER, "index.mjs": MODULE });
    const out = join(temp("harden-deep-out-"), "out");
    const r = await run(["harden", folder, "--seed", "1", "--out", out], folder);
    expect(r.code).toBe(1);
    expect(said(r.err)).toHaveLength(2);
    expect(r.err).toContain(
      "harden: deeper.mjs: nested too deep for Harden to read, also with a stack of 64 MB. Split the expression that is so deep (tens of thousands of terms in a row, or calls inside calls), or leave the file as it is with --map. Nothing was written or registered.\n",
    );
    expect(r.err).not.toContain("parse error");
    expect(r.err).not.toContain("call stack");
    expect(existsSync(out)).toBe(false);
  }, 60_000);

  it("the way out works: left as it is with --map, and what is not known then is said", async () => {
    const folder = bundle({ "deeper.mjs": DEEPER, "deep.mjs": DEEP, "index.mjs": MODULE });
    const map = join(temp("harden-deep-map-"), "map.json");
    writeFileSync(map, JSON.stringify({ "deeper.mjs": "skip", "deep.mjs": "skip" }));
    const out = join(temp("harden-deep-out-"), "out");
    const r = await run(["harden", folder, "--seed", "1", "--out", out, "--map", map, "--json"], folder);
    expect(r.code).toBe(0);
    // Both are still read for what they load. The thread reads one of them; the other stays unread, and what it loads
    // may be protected in a way that does not work there (the review of this slice: a worker's library was renamed).
    expect(said(r.err)).toEqual([
      expect.stringMatching(/^harden: deep(er)?\.mjs, deep(er)?\.mjs: nested very deep; Harden tries again/),
      `harden: deeper.mjs: nested too deep to read, also with a stack of 64 MB. ${NOT_KNOWN}`,
    ]);
    expect(JSON.parse(r.out).files).toHaveLength(3);
    expect(readFileSync(join(out, "deeper.mjs"), "utf8")).toBe(DEEPER);
    expect(readFileSync(join(out, "index.mjs"), "utf8")).not.toBe(MODULE);
  }, 60_000);

  it("a bundle without such a file starts no thread", async () => {
    const folder = bundle({ "index.mjs": MODULE });
    let started = 0;
    const inThread = (job: Computation): Promise<Computed> => {
      started++;
      return computeInThread(job);
    };
    const r = await run(["harden", folder, "--seed", "1"], folder, { inThread });
    expect(r.code).toBe(0);
    expect(started).toBe(0);
    expect(notes(r.err)).toEqual([]);
  });

  it("the thread gets the computation that this thread could not do, whole and once", async () => {
    const page = '<!doctype html><script type="module" src="./index.mjs"></script>';
    const folder = bundle({ "deep.mjs": DEEP, "index.mjs": MODULE, "left.mjs": MODULE, "index.html": page });
    const map = join(temp("harden-deep-map-"), "map.json");
    writeFileSync(map, JSON.stringify({ "left.mjs": "skip" }));
    const jobs: Computation[] = [];
    const inThread = (job: Computation): Promise<Computed> => {
      jobs.push(job);
      return computeInThread(job);
    };
    const r = await run(["harden", folder, "--seed", "5", "--profile", "light", "--map", map], folder, { inThread });
    expect(r.code).toBe(0);
    expect(jobs).toHaveLength(1);
    const { input, options, integrity } = jobs[0] as Computation;
    expect(input.sources).toEqual({ "deep.mjs": DEEP, "index.mjs": MODULE, "left.mjs": MODULE });
    expect(input.extraFiles).toEqual([{ path: "index.html", text: page }]);
    expect([...(input.fileNames ?? [])].sort()).toEqual(["deep.mjs", "index.html", "index.mjs", "left.mjs"]);
    expect(options).toEqual({
      profile: "light",
      seed: 5,
      allow: { version: 1, allow: [] },
      protectionMap: { "left.mjs": "skip" },
    });
    expect(integrity).toBe(false);
  }, 60_000);

  const noThread = (): Promise<Computed> => Promise.reject(new Error("the thread ended with code 1 and no result"));

  it("a thread that fails ends the run with what it said, and nothing is written", async () => {
    const folder = bundle({ "deep.mjs": DEEP, "index.mjs": MODULE });
    const out = join(temp("harden-deep-out-"), "out");
    const r = await run(["harden", folder, "--seed", "1", "--out", out], folder, { inThread: noThread });
    expect(r.code).toBe(1);
    expect(said(r.err)).toEqual([
      readAgain("deep.mjs"),
      "harden: the bundle could not be read with a larger stack (the thread ended with code 1 and no result). Nothing was written or registered.",
    ]);
    expect(existsSync(out)).toBe(false);
  });

  it("a page whose script is too deep to walk makes the bundle be read again too", async () => {
    const page = `<!doctype html><script>${DEEP_SCRIPT}</script><script type="module" src="./index.mjs"></script>`;
    const folder = bundle({ "index.html": page, "index.mjs": MODULE });
    const r = await run(["harden", folder, "--seed", "1"], folder);
    expect(r.code).toBe(0);
    // The thread reads it: nothing more is said.
    expect(said(r.err)).toEqual([readAgain("a script in index.html")]);
  }, 60_000);

  it("where the thread fails and every protected file was read, the run goes on and says what is not known", async () => {
    // The release before completed such a run and said nothing. A system that gives no thread must not turn it into a
    // failure, and the user must hear what may follow.
    const page = `<!doctype html><script>${DEEP_SCRIPT}</script><script type="module" src="./index.mjs"></script>`;
    const folder = bundle({ "index.html": page, "index.mjs": MODULE });
    const out = join(temp("harden-deep-out-"), "out");
    const r = await run(["harden", folder, "--seed", "1", "--out", out], folder, { inThread: noThread });
    expect(r.code).toBe(0);
    expect(said(r.err)).toEqual([
      readAgain("a script in index.html"),
      `harden: a script in index.html: nested too deep to read, and a larger stack could not be used (the thread ended with code 1 and no result). ${NOT_KNOWN}`,
    ]);
    // This page's script loads nothing, so the thread's answer is the same bytes.
    const other = join(temp("harden-deep-out-"), "out");
    expect((await run(["harden", folder, "--seed", "1", "--out", other], folder)).code).toBe(0);
    expect(readFileSync(join(out, "index.mjs"), "utf8")).toBe(readFileSync(join(other, "index.mjs"), "utf8"));
    expect(readFileSync(join(out, "index.mjs"), "utf8")).not.toBe(MODULE);
  }, 60_000);
});
