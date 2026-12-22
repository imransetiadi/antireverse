// Slice 18e: each check turns its child process's exit code and output into pass / fail / not-checkable with evidence.
// The child process is faked: these tests read what a real run prints.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { type CheckContext, createExecutors } from "../src/checks.ts";
import {
  compare,
  DETECTION_BASELINE,
  DETECTION_PACKS,
  type DetectionBaseline,
  type DetectionCounts,
  misses,
  type PackCounts,
  rates,
} from "../src/detection.ts";
import { MATRICES, selectMatrixFiles } from "../src/matrix.ts";
import { MIN_BENCH_SAMPLES } from "../src/parsers.ts";
import { REPO_ROOT } from "../src/paths.ts";
import type { RunOptions, RunResult } from "../src/run.ts";

function context(reply: (options: RunOptions) => Partial<RunResult>) {
  const calls: RunOptions[] = [];
  const ctx: CheckContext = {
    root: REPO_ROOT,
    async run(options) {
      calls.push(options);
      return { exitCode: 0, signal: null, timedOut: false, durationMs: 1234, output: "", ...reply(options) };
    },
  };
  return { ctx, calls };
}

const VITEST_OK = " Test Files  10 passed (10)\n      Tests  120 passed (120)\n";
const VITEST_FAIL = " Test Files  1 failed | 9 passed (10)\n      Tests  2 failed | 118 passed (120)\n";

describe("verify", () => {
  it("passes on exit 0 with a vitest summary, recording the counts and the command", async () => {
    const { ctx, calls } = context(() => ({ output: `biome ok\ntsc ok\n${VITEST_OK}` }));
    const out = await createExecutors(ctx).verify();
    expect(calls[0]).toMatchObject({ command: "npm", args: ["run", "verify"], cwd: REPO_ROOT });
    expect(calls[0]?.timeoutMs).toBeGreaterThanOrEqual(10 * 60_000);
    expect(out).toMatchObject({ state: "pass", command: "npm run verify", durationMs: 1234 });
    expect(out.measurements).toMatchObject({ tests_passed: 120, tests_failed: 0, files: 10 });
  });

  it("fails on a non-zero exit, on a timeout, and on exit 0 without a summary", async () => {
    expect((await createExecutors(context(() => ({ exitCode: 1, output: VITEST_FAIL })).ctx).verify()).state).toBe(
      "fail",
    );
    const timedOut = await createExecutors(context(() => ({ exitCode: null, timedOut: true })).ctx).verify();
    expect(timedOut).toMatchObject({ state: "fail", summary: expect.stringMatching(/timed out/) });
    expect((await createExecutors(context(() => ({ output: "lint only" })).ctx).verify()).state).toBe("fail");
  });

  it("keeps a trimmed excerpt of the output", async () => {
    const long = `${Array.from({ length: 500 }, (_, i) => `line ${i}`).join("\n")}\n${VITEST_OK}`;
    const out = await createExecutors(context(() => ({ output: long })).ctx).verify();
    expect(out.excerpt?.split("\n").length).toBeLessThanOrEqual(41);
    expect(out.excerpt).toContain("Tests  120 passed (120)");
  });
});

describe("e2e-browser", () => {
  it("runs the Playwright suite through its own config and passes when all passed", async () => {
    const { ctx, calls } = context(() => ({ output: "  25 passed (3.1m)\n" }));
    const out = await createExecutors(ctx)["e2e-browser"]();
    expect(calls[0]).toMatchObject({ command: "npm", args: ["run", "e2e"] });
    expect(out).toMatchObject({ state: "pass", measurements: { passed: 25, failed: 0 } });
  });

  it("fails on a failed or flaky test, or no summary", async () => {
    const run = async (output: string, exitCode = 1) =>
      (await createExecutors(context(() => ({ output, exitCode })).ctx)["e2e-browser"]()).state;
    expect(await run("  1 failed\n  24 passed (3m)\n")).toBe("fail");
    expect(await run("  1 flaky\n  24 passed (3m)\n", 0)).toBe("fail");
    expect(await run("Error: browser missing")).toBe("fail");
  });
});

describe("matrices", () => {
  it("runs the selected files whole, by project, and passes when all their tests pass", async () => {
    // The JSON reporter's file, as vitest writes it: every matching name of every selected file ran and passed.
    const { ctx, calls } = context((options) => {
      const arg = options.args.find((a) => a.startsWith("--outputFile.json="));
      const spec = MATRICES.find((m) => m.id === "matrix-tenant") as (typeof MATRICES)[number];
      const testResults = selectMatrixFiles(spec, REPO_ROOT).map((f) => ({
        name: join(REPO_ROOT, f.file),
        assertionResults: f.names.map((title) => ({ title, ancestorTitles: [], status: "passed" })),
      }));
      if (arg) writeFileSync(arg.slice("--outputFile.json=".length), JSON.stringify({ testResults }));
      return { output: VITEST_OK };
    });
    const out = await createExecutors(ctx)["matrix-tenant"]();
    const args = calls[0]?.args ?? [];
    expect(calls[0]?.command).toBe(process.execPath);
    expect(args.join(" ")).toMatch(/vitest\.mjs run/);
    expect(args).toContain("--project");
    expect(args).not.toContain("-t");
    expect(args.some((a) => a.startsWith("apps/api/test/"))).toBe(true);
    expect(out.state).toBe("pass");
    expect(out.measurements).toMatchObject({ tests_passed: 120 });
    expect(Number(out.measurements?.matching_test_names)).toBeGreaterThan(0);
  });

  it("fails when a test fails or nothing ran", async () => {
    expect(
      (await createExecutors(context(() => ({ exitCode: 1, output: VITEST_FAIL })).ctx)["matrix-authz"]()).state,
    ).toBe("fail");
    const none = " Test Files  0 passed (0)\n      Tests  0 passed (0)\n";
    expect((await createExecutors(context(() => ({ output: none })).ctx)["matrix-privacy"]()).state).toBe("fail");
  });

  // Slice 18h review M1: a check that names its files must see every one of them, with tests in it. Before, a file
  // that was deleted or emptied simply was not selected, and the rest passed for the whole check.
  describe("a check with fixed files", () => {
    const TEST = 'import { it } from "vitest";\nit("restores", () => {});\n';
    /** A repository of its own under the temporary directory, and a child that reports every selected test as passed. */
    async function run(
      id: "rollback-local" | "campaign-safety" | "matrix-audit" | "sdk-reproducible" | "sdk-signed-manifest",
      files: Record<string, string>,
    ) {
      const root = mkdtempSync(join(tmpdir(), "airverse-gate-fixed-"));
      try {
        for (const [file, content] of Object.entries(files)) {
          mkdirSync(dirname(join(root, file)), { recursive: true });
          writeFileSync(join(root, file), content);
        }
        const spec = MATRICES.find((m) => m.id === id) as (typeof MATRICES)[number];
        const calls: RunOptions[] = [];
        const ctx: CheckContext = {
          root,
          async run(options) {
            calls.push(options);
            const arg = options.args.find((a) => a.startsWith("--outputFile.json="));
            const testResults = selectMatrixFiles(spec, root).map((f) => ({
              name: join(root, f.file),
              assertionResults: f.names.map((title) => ({ title, ancestorTitles: [], status: "passed" })),
            }));
            if (arg) writeFileSync(arg.slice("--outputFile.json=".length), JSON.stringify({ testResults }));
            return { exitCode: 0, signal: null, timedOut: false, durationMs: 5, output: VITEST_OK };
          },
        };
        return { out: await createExecutors(ctx)[id](), calls };
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    }
    const BACKUP = "apps/api/test/backup.test.ts";
    const REHEARSAL = "apps/api/test/rollback-rehearsal.test.ts";

    it("passes when every listed file is there with tests", async () => {
      const { out } = await run("rollback-local", { [BACKUP]: TEST, [REHEARSAL]: TEST });
      expect(out.state).toBe("pass");
    });

    it("fails, naming the file, when a listed file is missing — whatever the others do", async () => {
      const { out } = await run("rollback-local", { [BACKUP]: TEST });
      expect(out.state).toBe("fail");
      expect(out.summary).toContain(`${REHEARSAL} is missing`);
    });

    it("fails, naming the file, when a listed file holds no test", async () => {
      const { out } = await run("rollback-local", { [BACKUP]: TEST, [REHEARSAL]: "// emptied\n" });
      expect(out.state).toBe("fail");
      expect(out.summary).toContain(`${REHEARSAL} holds no test`);
    });

    it("the older fixed-file checks follow the same rule", async () => {
      const safety = MATRICES.find((m) => m.id === "campaign-safety")?.files ?? [];
      const all = Object.fromEntries(safety.map((file) => [file, TEST]));
      expect((await run("campaign-safety", all)).out.state).toBe("pass");
      const { [safety[0] as string]: _dropped, ...rest } = all;
      const missing = await run("campaign-safety", rest);
      expect(missing.out.state).toBe("fail");
      expect(missing.out.summary).toContain(`${safety[0]} is missing`);
      const none = await run("matrix-audit", {});
      expect(none.out.state).toBe("fail");
      expect(none.out.summary).toContain("apps/api/test/audit-coverage.test.ts is missing");
    });

    it("slice 23: so do the SDK checks", async () => {
      const files = MATRICES.find((m) => m.id === "sdk-reproducible")?.files ?? [];
      expect(files.length).toBe(3);
      const all = Object.fromEntries(files.map((file) => [file, TEST]));
      expect((await run("sdk-reproducible", all)).out.state).toBe("pass");
      const { [files[2] as string]: _dropped, ...rest } = all;
      const missing = await run("sdk-reproducible", rest);
      expect(missing.out.state).toBe("fail");
      expect(missing.out.summary).toContain(`${files[2]} is missing`);
      const emptied = await run("sdk-signed-manifest", { "tools/sdk/test/manifest.test.ts": "// emptied\n" });
      expect(emptied.out.state).toBe("fail");
      expect(emptied.out.summary).toContain("tools/sdk/test/manifest.test.ts holds no test");
    });
  });
});

describe("bench-shield", () => {
  // As many scenarios as the real bench measures per budget (MIN_BENCH_SAMPLES).
  const lines = (n: number, p99: string) =>
    Array.from({ length: n }, (_, i) => `  GET /s${i}\n    p50 3.21 µs   p99 ${p99} µs   mean 3 µs   max 9 µs`).join(
      "\n",
    );
  const bench = (p99: string) =>
    `Built-in Policy (no Rules)\n${lines(MIN_BENCH_SAMPLES["PB-02"], p99)}\nAttested (budget PB-01: p99 <= 1500 µs)\n${lines(MIN_BENCH_SAMPLES["PB-01"], "70.00")}\n`;

  it("passes within PB-01 and PB-02, with the worst numbers", async () => {
    const { ctx, calls } = context(() => ({ output: bench("10.00") }));
    const out = await createExecutors(ctx)["bench-shield"]();
    expect(calls[0]).toMatchObject({ command: "npm", args: ["run", "bench"] });
    expect(out.state).toBe("pass");
    expect(out.measurements).toMatchObject({ "PB-02 p99 µs": 10, "PB-01 p99 µs": 70 });
  });

  it("fails on a breach and on a non-zero exit", async () => {
    expect((await createExecutors(context(() => ({ output: bench("600.00") })).ctx)["bench-shield"]()).state).toBe(
      "fail",
    );
    expect(
      (await createExecutors(context(() => ({ output: bench("10.00"), exitCode: 1 })).ctx)["bench-shield"]()).state,
    ).toBe("fail");
  });
});

describe("rrs-stand-in and load-smoke read their child's GATE-RESULT line", () => {
  it("rrs-stand-in: runs its child script and judges the gates", async () => {
    const result = {
      variants: [
        {
          profile: "balanced",
          threshold: 70,
          exitCode: 5,
          gate: { result: "failed", rrs: 40, threshold: 70, status: "scored", reason: null, weakest: [] },
        },
      ],
    };
    const { ctx, calls } = context(() => ({ output: `GATE-RESULT ${JSON.stringify(result)}\n` }));
    const out = await createExecutors(ctx)["rrs-stand-in"]();
    expect(calls[0]?.args.join(" ")).toMatch(/rrs-run\.ts/);
    expect(out).toMatchObject({ state: "fail", measurements: { "balanced RRS": 40 } });
  });

  it("load-smoke: judges the latencies its child measured", async () => {
    const series = { "control-read": [2], "control-write": [3], ingest: [4], attest: [5] };
    const { ctx, calls } = context(() => ({ output: `GATE-RESULT ${JSON.stringify({ series, errors: [] })}\n` }));
    const out = await createExecutors(ctx)["load-smoke"]();
    expect(calls[0]?.args.join(" ")).toMatch(/load-smoke\.ts/);
    expect(calls[0]?.timeoutMs).toBeLessThanOrEqual(120_000);
    expect(out.state).toBe("pass");
    expect(out.measurements).toMatchObject({ "PB-21 control-read p95 ms": 2, "SLO-01 attest p99 ms": 5 });
  });

  it("a child without a result line fails", async () => {
    expect((await createExecutors(context(() => ({ output: "crash", exitCode: 1 })).ctx)["load-smoke"]()).state).toBe(
      "fail",
    );
  });
});

describe("the detection replay", () => {
  const root = mkdtempSync(join(tmpdir(), "gate-detection-"));
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  const good: PackCounts = { variants: { fast: "2/2", slow: "2/2" }, benign: 1_500, flagged: {} };
  const packs = (over: Record<string, PackCounts> = {}): DetectionCounts["packs"] => ({
    ...Object.fromEntries(DETECTION_PACKS.map((id) => [id, good])),
    ...over,
  });
  const counts = (over: Record<string, PackCounts> = {}): DetectionCounts => ({ corpusVersion: 1, packs: packs(over) });
  /** Both checks on one replay that printed `run`, in a checkout whose baseline is `held`. */
  const both = async (run: unknown, exitCode: number | null, held = counts(), over: Partial<RunResult> = {}) => {
    mkdirSync(dirname(join(root, DETECTION_BASELINE)), { recursive: true });
    writeFileSync(join(root, DETECTION_BASELINE), JSON.stringify({ decision: "D-1", recorded: "2026-12-22", ...held }));
    const output = typeof run === "string" ? run : `GATE-RESULT ${JSON.stringify(run)}\n`;
    const { ctx, calls } = context(() => ({ output, exitCode, ...over }));
    const executors = createExecutors({ ...ctx, root });
    const targets = await executors["detection-targets"]();
    const regression = await executors["detection-regression"]();
    return { targets, regression, calls };
  };

  it("one replay answers both checks", async () => {
    const { targets, regression, calls } = await both(counts(), 0);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.args.join(" ")).toMatch(/replay\/cli\.ts$/);
    expect(targets).toMatchObject({
      id: "detection-targets",
      state: "pass",
      measurements: { "clone recall %": 100, "clone false positives %": 0, "clone benign sessions": 1_500 },
    });
    expect(regression).toMatchObject({ id: "detection-regression", state: "pass" });
  });

  it("judges the counts itself, whatever the replay says of them", async () => {
    const short = counts({ scraping: { ...good, variants: { fast: "0/2" } } });
    const { targets, regression } = await both({ ...short, misses: [], worse: [], better: [] }, 0, short);
    expect(targets).toMatchObject({ state: "fail", summary: "scraping: recall 0 % < 95 %" });
    expect(regression.state).toBe("pass");
    // Not the baseline's, and the child says that all is well.
    const silent = await both(short, 0);
    expect(silent.targets.state).toBe("fail");
    expect(silent.regression.state).toBe("fail");
  });

  it("judges the targets all the same when the counts are not the baseline's", async () => {
    const flagged = counts({ clone: { ...good, flagged: { "page report": 1 } } });
    const fell = await both(flagged, 1);
    expect(fell.targets.state).toBe("pass");
    expect(fell.regression).toMatchObject({
      state: "fail",
      summary: "worse: clone: flagged page report: 0 → 1",
      measurements: { "clone false positives %": 0.07 },
    });
    const rose = await both(counts(), 1, flagged);
    expect(rose.regression.summary).toBe("needs a new baseline: clone: flagged page report: 1 → 0");
  });

  it("fails the targets when a pack was not measured, or by too few benign sessions", async () => {
    const { clone: _clone, ...rest } = packs();
    const without = await both({ corpusVersion: 1, packs: rest }, 1);
    expect(without.targets).toMatchObject({ state: "fail", summary: "clone: not measured" });
    expect(without.regression.summary).toBe("worse: clone: not in the run");
    const few = counts({ clone: { ...good, benign: 60 } });
    expect((await both(few, 0, few)).targets).toMatchObject({
      state: "fail",
      summary: "clone: only 60 benign sessions could show a mistake",
    });
  });

  it("fails both checks when the replay broke", async () => {
    const line = `GATE-RESULT ${JSON.stringify(counts())}\n`;
    for (const [output, exitCode, over] of [
      ["crash", 1],
      ['GATE-RESULT {"packs":{}}\n', 0],
      [`GATE-RESULT {"corpusVersion":1,"packs":{}}\n`, 0],
      [line.replace('"2/2"', '"3/2"'), 0],
      [line.replace('"2/2"', "2"), 0],
      [line.replace('"benign":1500', '"benign":null'), 0],
      [line.replace('"flagged":{}', '"flagged":{"x":-1}'), 0],
      [line.replace('"flagged":{}', '"flagged":null'), 0],
      [line, 1],
      [line, 2],
      [line, null, { timedOut: true }],
    ] as [string, number | null, Partial<RunResult>?][]) {
      const { targets, regression } = await both(output, exitCode, counts(), over);
      expect(targets.state, `${output.slice(0, 200)} ${exitCode}`).toBe("fail");
      expect(regression.state, `${output.slice(0, 200)} ${exitCode}`).toBe("fail");
    }
  });
});

describe("the detection counts, judged", () => {
  const pack = (over: Partial<PackCounts>): PackCounts => ({ variants: {}, benign: 1_000, flagged: {}, ...over });
  const run = (over: Partial<PackCounts>, corpusVersion = 1): DetectionBaseline => ({
    decision: "D-1",
    recorded: "2026-12-22",
    corpusVersion,
    packs: Object.fromEntries(DETECTION_PACKS.map((id) => [id, id === "clone" ? pack(over) : pack({})])),
  });

  it("rounds against us: 94.99 % is not 95 %, and 0.101 % is over 0.1 %", () => {
    const { recall, falsePositiveRate } = rates(
      pack({ variants: { a: "9499/9999", b: "0/1" }, benign: 990, flagged: { x: 1 } }),
    );
    expect(recall).toBe(94.9);
    expect(falsePositiveRate).toBe(0.11);
    expect(rates(pack({ flagged: { x: 1 } })).falsePositiveRate).toBe(0.1);
    expect(misses(run({ variants: { a: "19/20" }, flagged: { x: 1 } })).filter((m) => m.startsWith("clone"))).toEqual(
      [],
    );
    expect(misses(run({ variants: { a: "18/20" }, flagged: { x: 1, y: 1 } }))).toEqual(
      expect.arrayContaining(["clone: recall 90 % < 95 %", "clone: false positives 0.2 % > 0.1 %"]),
    );
  });

  it("compares variant by variant and persona by persona: a gain never hides a loss", () => {
    const was = run({ variants: { a: "2/2", b: "0/2" }, flagged: { x: 2, y: 0 } });
    expect(compare(was, was)).toEqual({ worse: [], better: [] });
    const swapped = compare(run({ variants: { a: "0/2", b: "2/2" }, flagged: { y: 2 } }), was);
    expect(swapped).toEqual({
      worse: ["clone: a: found 2/2 → 0/2", "clone: flagged y: 0 → 2"],
      better: ["clone: b: found 0/2 → 2/2", "clone: flagged x: 2 → 0"],
    });
  });

  it("never takes another set of sessions for a comparison", () => {
    const was = run({ variants: { a: "1/2" } });
    expect(compare(run({ variants: { a: "1/2" } }, 2), was).worse).toHaveLength(1);
    expect(compare(run({ variants: { a: "3/3" } }), was).worse).toEqual(["clone: a: found 1/2 → 3/3"]);
    expect(compare(run({ variants: { a: "1/2", b: "2/2" } }), was).worse).toEqual(["clone: b: found – → 2/2"]);
    expect(compare(run({}), was).worse).toEqual(["clone: a: found 1/2 → –"]);
    expect(compare(run({ variants: { a: "1/2" }, benign: 999 }), was).worse).toEqual([
      "clone: benign sessions 1000 → 999",
    ]);
    const { clone: _clone, ...rest } = was.packs;
    expect(compare(was, { ...was, packs: rest }).worse).toEqual(["clone: not in the baseline"]);
  });
});

describe("security-scans", () => {
  const line = (result: unknown) => `GATE-RESULT ${JSON.stringify(result)}\n`;

  it("takes the state its child read from GitHub, for the checkout's commit", async () => {
    for (const state of ["pass", "fail", "not-checkable"]) {
      const { ctx, calls } = context(() => ({ output: line({ state, summary: "scans of 4ace073" }) }));
      const out = await createExecutors(ctx)["security-scans"]();
      expect(out).toMatchObject({ state, summary: "scans of 4ace073" });
      expect(calls[0]?.args.at(-1)).toMatch(/scan-status\.ts$/);
    }
  });

  it("never passes without a result, on another state or when the child failed", async () => {
    const state = async (reply: Partial<RunResult>) =>
      (await createExecutors(context(() => reply).ctx)["security-scans"]()).state;
    expect(await state({ output: "" })).toBe("fail");
    expect(await state({ output: line({ state: "ok", summary: "x" }) })).toBe("fail");
    expect(await state({ output: line({ state: "pass", summary: "x" }), exitCode: 1 })).toBe("fail");
  });
});

describe("npm-audit", () => {
  it("fails on a high or critical vulnerability, passes on none", async () => {
    const audit = (high: number) =>
      JSON.stringify({ metadata: { vulnerabilities: { low: 1, moderate: 0, high, critical: 0, total: 1 + high } } });
    const { ctx, calls } = context(() => ({ output: audit(0), exitCode: 1 }));
    expect((await createExecutors(ctx)["npm-audit"]()).state).toBe("pass");
    expect(calls[0]).toMatchObject({ command: "npm", args: ["audit", "--json"] });
    expect((await createExecutors(context(() => ({ output: audit(2), exitCode: 1 })).ctx)["npm-audit"]()).state).toBe(
      "fail",
    );
    expect((await createExecutors(context(() => ({ output: "offline" })).ctx)["npm-audit"]()).state).toBe("fail");
  });
});
