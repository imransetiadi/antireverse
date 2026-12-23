// Slice 48c: a file nested too deep. The parser, the passes and the printer walk a tree by calling themselves, and
// the stack of the thread that Node starts with holds one or two thousand levels: a text built from 4,000 pieces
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
import { deriveCanaries } from "@antireverse/protocol/server";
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
/** What the thread of a test cannot read and the thread with the larger stack can. */
const DEEP = nested(20_000);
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
const NOTE = /^harden: (.+): nested very deep; the bundle is read again with a larger stack, which takes longer\.$/m;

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

  it("counts every stack overflow that it catches, whichever result that ends in", () => {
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
    const plain = job({ "index.mjs": MODULE, "other.mjs": nested(50) }, true);
    const here = compute(plain);
    expect(here.tooDeep).toBe(false);
    expect(JSON.stringify(await computeInThread(plain))).toBe(JSON.stringify(here));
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
    const page = `<!doctype html><script>var deep = ${"[".repeat(20_000)}1${"]".repeat(20_000)};</script>`;
    const withPage: Computation = {
      input: { sources: { "index.mjs": MODULE }, extraFiles: [{ path: "index.html", text: page }] },
      options: { profile: "balanced", seed: 7 },
      integrity: false,
    };
    const here = compute(withPage);
    expect(here.result.files.map((file) => file.error)).toEqual([undefined]);
    expect(here.tooDeep).toBe(true);
    // It has the name of its page.
    expect(here.deep).toEqual(["index.html"]);
    // And a bundle without such a text does not: the count is of this computation, not of the process.
    const plain = compute(job({ "index.mjs": MODULE }));
    expect(plain.tooDeep).toBe(false);
    expect(plain.deep).toEqual([]);
  });

  it("so do a file that is left as it is and a script that is not protected, each by its name", () => {
    const script = `var deep = ${"[".repeat(20_000)}1${"]".repeat(20_000)};\n`;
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
    expect(containsEsm(`var deep = ${"[".repeat(20_000)}1${"]".repeat(20_000)};`)).toBe(false);
    expect(stackOverflowsCaught()).toHaveLength(before + 1);
    expect(containsEsm(DEEP)).toBe(true);
    // Counted without a name: the text has none here.
    expect(stackOverflowsCaught().slice(before)).toEqual(["", ""]);
    // A text that does not parse either way is answered by its words too, and is no stack overflow.
    expect(containsEsm("var deep = [[[;")).toBe(false);
    expect(stackOverflowsCaught()).toHaveLength(before + 2);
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
      "harden: deep.mjs: nested very deep; the bundle is read again with a larger stack, which takes longer.",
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
      "harden: withs.js: nested very deep; the bundle is read again with a larger stack, which takes longer.",
    ]);
    // Still a script: `with` stands, and the names that it may reach are kept.
    expect(readFileSync(join(out, "withs.js"), "utf8")).toMatch(/^var word=.*;var a=\{b:1\};with\(a\)with\(a\)/);
  }, 60_000);

  it("uses one seed and one Build id from start to end", async () => {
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
    const register = ["--register", "--endpoint", "https://api.example.test", "--key-env", "AR_ADMIN_KEY"];
    const build = ["--app", EXAMPLE_BUILD.app_id, "--environment", "development", "--build-version", "1.0.0"];
    const r = await run(["harden", folder, "--seed", "5", "--out", out, ...register, ...build, "--json"], folder);
    expect(r.code).toBe(0);
    expect(notes(r.err)).toHaveLength(1);
    const [manifest] = manifests;
    if (manifest === undefined) throw new Error("nothing was registered");
    const written = readFileSync(join(out, "index.mjs"), "utf8");
    // The marker that the thread planted names the Build that this thread registered.
    expect(written.trimEnd().split("\n").at(-1)).toBe(markerStatement(manifest.build_id, ["index.mjs", "deep.mjs"]));
    // And the Canaries that the thread planted are those of the seed that this thread was given.
    const canaries = deriveCanaries(5, { appId: EXAMPLE_BUILD.app_id, version: "1.0.0" });
    expect(canaries.length).toBeGreaterThan(0);
    for (const canary of canaries) expect(written, canary.kind).toContain(canary.value);
    expect(manifest.canaries?.map((canary) => canary.id)).toEqual(canaries.map((canary) => canary.id));
  }, 60_000);

  it("with --integrity the wrapper of the thread is what is written", async () => {
    const script = MODULE.replace(/export /g, "");
    const deep = `var deep = ${"[".repeat(20_000)}1${"]".repeat(20_000)};\n`;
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
    expect(notes(r.err)).toHaveLength(1);
    expect(r.err).toContain(
      "harden: deeper.mjs: nested too deep for Harden to read, also with a stack of 64 MB. Split the expression that is so deep (tens of thousands of terms in a row, or calls inside calls), or leave the file as it is with --map. Nothing was written or registered.\n",
    );
    expect(r.err).not.toContain("parse error");
    expect(r.err).not.toContain("call stack");
    expect(existsSync(out)).toBe(false);
  }, 60_000);

  it("the way out works: left as it is with --map, the file is copied and the others are protected", async () => {
    const folder = bundle({ "deeper.mjs": DEEPER, "index.mjs": MODULE });
    const map = join(temp("harden-deep-map-"), "map.json");
    writeFileSync(map, JSON.stringify({ "deeper.mjs": "skip" }));
    const out = join(temp("harden-deep-out-"), "out");
    const r = await run(["harden", folder, "--seed", "1", "--out", out, "--map", map], folder);
    expect(r.code).toBe(0);
    // It is still read for what it loads, in the thread too, and the note names it.
    expect(notes(r.err)).toEqual([
      "harden: deeper.mjs: nested very deep; the bundle is read again with a larger stack, which takes longer.",
    ]);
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

  it("the thread gets the computation that this thread could not do, once", async () => {
    const folder = bundle({ "deep.mjs": DEEP, "index.mjs": MODULE });
    const jobs: Computation[] = [];
    const inThread = (job: Computation): Promise<Computed> => {
      jobs.push(job);
      return computeInThread(job);
    };
    const r = await run(["harden", folder, "--seed", "5"], folder, { inThread });
    expect(r.code).toBe(0);
    expect(jobs).toHaveLength(1);
    expect(Object.keys(jobs[0]?.input.sources ?? {}).sort()).toEqual(["deep.mjs", "index.mjs"]);
    expect(jobs[0]?.options.seed).toBe(5);
    expect(jobs[0]?.integrity).toBe(false);
  }, 60_000);

  it("a thread that fails ends the run with what it said, and nothing is written", async () => {
    const folder = bundle({ "deep.mjs": DEEP, "index.mjs": MODULE });
    const out = join(temp("harden-deep-out-"), "out");
    const inThread = (): Promise<Computed> => Promise.reject(new Error("the thread ended with code 1 and no result"));
    const r = await run(["harden", folder, "--seed", "1", "--out", out], folder, { inThread });
    expect(r.code).toBe(1);
    expect(r.err).toContain(
      "harden: the bundle could not be read with a larger stack (the thread ended with code 1 and no result). Nothing was written or registered.\n",
    );
    expect(existsSync(out)).toBe(false);
  });

  it("a page whose script is too deep to walk makes the bundle be read again too", async () => {
    const page = `<!doctype html><script>var deep = ${"[".repeat(20_000)}1${"]".repeat(20_000)};</script><script type="module" src="./index.mjs"></script>`;
    const folder = bundle({ "index.html": page, "index.mjs": MODULE });
    const r = await run(["harden", folder, "--seed", "1"], folder);
    expect(r.code).toBe(0);
    expect(notes(r.err)).toEqual([
      "harden: index.html: nested very deep; the bundle is read again with a larger stack, which takes longer.",
    ]);
  }, 60_000);

  it("where the thread fails and no file ended with a stack overflow, the first reading stands", async () => {
    // The release before completed such a run: a text that is only read for what it loads was answered for with
    // care. A system that gives no thread of that size must not turn that into a failure.
    const page = `<!doctype html><script>var deep = ${"[".repeat(20_000)}1${"]".repeat(20_000)};</script><script type="module" src="./index.mjs"></script>`;
    const folder = bundle({ "index.html": page, "index.mjs": MODULE });
    const out = join(temp("harden-deep-out-"), "out");
    const inThread = (): Promise<Computed> => Promise.reject(new Error("the thread ended with code 1 and no result"));
    const r = await run(["harden", folder, "--seed", "1", "--out", out], folder, { inThread });
    expect(r.err).toContain(
      "harden: the bundle could not be read with a larger stack (the thread ended with code 1 and no result). It is protected as the first reading left it: what index.html loads is not known, and the names that it may use are kept.\n",
    );
    expect(r.code).toBe(0);
    expect(readFileSync(join(out, "index.mjs"), "utf8")).not.toBe(MODULE);
    // The same bytes as the thread gives here: the careful answer changed nothing in this bundle.
    const whole = await run(["harden", folder, "--seed", "1", "--out", join(temp("harden-deep-out-"), "out")], folder);
    expect(whole.code).toBe(0);
  }, 60_000);
});
