// The test files that run late (slice 23b; D-147, D-148, D-149). `npm test` runs four hundred files at once. A
// test whose time bound measures CPU work, a ratio of two timings, or the start of a process then reads several
// times slower than the code is: Guard's 25 ms budget (5.6 ms alone) read 25.6 ms and failed a release gate with
// unchanged code. Such a test is not weakened: its file runs whole, one file at a time, after every other file of
// the run — in a project named <project>-timing. No test file is changed.
//
// The rule for a new test: if its bound is on CPU work, on a ratio of two measured times, or on starting a process
// or a worker, its file belongs here. A deliberate wait with slack ("is stopped at the time limit", "waits at most
// 2 s", an end-to-end budget that waits for a poll) does not move under load and stays where it is.
//
// One list, read by vitest.config.ts, tools/sdk/vitest.dist.config.ts, the gate's matrices
// (tools/gate/src/matrix.ts) and tools/gate/test/timing.test.ts.

export interface TimingFile {
  /** The Vitest project the file belonged to; it now runs in `<project>-timing`. */
  project: string;
  /** Relative to the repository root. */
  file: string;
  /** What the bound measures. */
  kind: "cpu" | "ratio" | "start-up";
  /**
   * Where the bound is, when it is not a clock in the file: "test-timeout", the project's own test timeout over a test
   * that starts processes (D-196). Absent, the file measures time itself.
   */
  bound?: "test-timeout";
  why: string;
}

export const TIMING_SUFFIX = "-timing";

export const TIMING_FILES: readonly TimingFile[] = [
  {
    project: "guard",
    file: "packages/guard/test/integrity.test.ts",
    kind: "cpu",
    why: "PB-06: plan(), locate() and the marker search each stay one short task, under 25 ms (best of five). Alone 1.6 to 8.7 ms; in the full run up to 25.6 ms, which failed the gate twice.",
  },
  {
    project: "shield-node",
    file: "packages/shield-node/test/decide.test.ts",
    kind: "cpu",
    why: "decide() against a 16 KB path: p99 of 200 calls under 0.5 ms (1.5 ms where CI is set: shared runners are slower). Alone 0.21 ms, in the full run 0.34 ms.",
  },
  {
    project: "shield-node",
    file: "packages/shield-node/test/patches-differential.test.ts",
    kind: "ratio",
    why: "Matching grows linearly with the body: four times the body costs under ten times the time. A ratio of two measured times.",
  },
  {
    project: "shield-node",
    file: "packages/shield-node/test/shield.test.ts",
    kind: "start-up",
    why: "Three child processes must start, work and exit within 2 s. Alone 350 to 530 ms, in the full run up to 790 ms: most of it is starting Node.",
  },
  {
    project: "shield-node",
    file: "packages/shield-node/test/counter-store.test.ts",
    kind: "cpu",
    why: "Slice 25c: 600,000 hits on a full table must each cost under 0.01 ms (an eviction that steps over holes grows with the table). A mean of CPU work under a tight bound.",
  },
  {
    project: "shield-node",
    file: "packages/shield-node/test/match.test.ts",
    kind: "cpu",
    why: "Slice 25c: 50 patterns against a 16,000 character path take under 5 ms per Decision: CPU work under a bound.",
  },
  {
    project: "shield-node",
    file: "packages/shield-node/test/patches.test.ts",
    kind: "cpu",
    why: "Slice 25c: matching 16,000 character values against patch conditions stays under 500 ms, where a quadratic match costs seconds: CPU work under a bound.",
  },
  {
    project: "harden",
    file: "packages/harden/test/loading-slow.test.ts",
    kind: "cpu",
    why: "Slice 47: reading five hostile pages (300,000 comments that do not end and the like) under 5 s. Alone about 130 ms, 202 s with the quadratic reader that the review found: CPU work under a bound.",
  },
  {
    project: "harden",
    file: "packages/harden/test/mangle-slow.test.ts",
    kind: "cpu",
    why: "Slice 48a: 20,000 names of one file renamed under 10 s. Alone about a second; with one walk of the scope per name, as until 0.3.0, 4,001 names took 10 s and this file minutes: CPU work under a bound.",
  },
  {
    project: "harden",
    file: "packages/harden/test/leaks.test.ts",
    kind: "ratio",
    why: "L4: ten times the findings cost under thirty times the scan time. A ratio of two measured times; it failed once under load in the equivalence run.",
  },
  {
    project: "prove",
    file: "packages/prove/test/sandbox.test.ts",
    kind: "start-up",
    why: "The sandbox child process starts in well under a second. Alone 48 ms, in the full run 433 ms: nine times slower.",
  },
  {
    project: "prove",
    file: "packages/prove/test/assess-worker.test.ts",
    kind: "start-up",
    why: "A run with a 1 s limit reports at most 1.5 s: the slack is what a worker needs to start and stop. Alone 1.04 s, in the full run 1.35 s; with a second suite running beside it, 1.96 and 2.70 s (failed).",
  },
  {
    project: "prove",
    file: "packages/prove/test/logic.test.ts",
    kind: "start-up",
    why: "Vectors run in a sandbox child under short limits (150 ms a vector, 5 s a batch). With a second suite running beside the full run, one batch ran out of time before its child had started, and a test that expects a refusal got a timeout.",
  },
  {
    project: "prove",
    file: "packages/prove/test/tamper.test.ts",
    kind: "start-up",
    why: "The same sandbox child under the same kind of limits as logic.test.ts: a loop is stopped at the time limit, within 3 s. Alone 372 ms, in the full run 445 ms.",
  },
  {
    project: "prove",
    file: "packages/prove/test/stand-in.test.ts",
    kind: "ratio",
    why: "The stand-in scans adversarial text in linear time: four times the text costs under ten times the time. A ratio of two measured times; between 2.7 and 9.3 across runs, and 10.8 (failed) in one full run.",
  },
  {
    project: "prove",
    file: "packages/prove/test/campaign-child.test.ts",
    kind: "start-up",
    why: "Slice 15b: engine children are started and killed under bounds — gone within 2 s of the kill, an idle watchdog of 300 ms, and the network-denial self-test. The bounds are mostly starting Node (and the wrapper).",
  },
  {
    project: "prove",
    file: "packages/prove/test/campaign-broker.test.ts",
    kind: "start-up",
    why: "Slice 15b: the broker child confirms an abort within 3 s, or is killed at a shortened 300 ms: bounds on a process that has just started.",
  },
  {
    project: "prove",
    file: "packages/prove/test/campaign-model-run.test.ts",
    kind: "start-up",
    why: "Slice 15b: the model relay's child is gone within 2 s of a stop, and hostile children are killed at a 300 ms idle watchdog and a 300 ms deadline that a slow start would hit first.",
  },
  {
    project: "api",
    file: "apps/api/test/campaign-scan-cost.test.ts",
    kind: "cpu",
    why: "Slice 52: what the scanner reads of one answer (512 KB) holds the process of the API under 1.5 s, on the texts that held it for 3 s to minutes. Alone 20 to 200 ms.",
  },
  {
    project: "api",
    file: "apps/api/test/campaign-model-host.test.ts",
    kind: "start-up",
    why: "Slice 15b: a stop during a model call kills the engine child within 2 s, and hostile children are killed at a 400 ms idle watchdog: bounds on starting and stopping a process.",
  },
  {
    project: "api",
    file: "apps/api/test/campaign-model-links.test.ts",
    kind: "cpu",
    why: "Slice 15b: link extraction on hostile 64 KB bodies within 2 s: CPU work under a bound.",
  },
  {
    project: "api",
    file: "apps/api/test/campaign-review3-runner.test.ts",
    kind: "cpu",
    why: "F4 race: with 3 ms slept in every transaction, no request of a killed Campaign arrives more than 4 ms after the kill commits. A busy machine delays an arrival: +4.1 ms failed one full Linux run (main e75f972); alone it passes in 3 to 4 s.",
  },
  {
    project: "api",
    file: "apps/api/test/integrity-review.test.ts",
    kind: "cpu",
    why: "Forged integrity reports must not delay another visitor or cost the database: bounds on measured request times that read 16 to 22 ms in a quiet run and up to 186 ms of 250 in a busy one.",
  },
  {
    project: "api",
    file: "apps/api/test/campaign-redact.test.ts",
    kind: "cpu",
    why: "Slice 25c: redactText on hostile bodies under 500 ms each, the sibling of the two redaction files below: CPU work under a bound.",
  },
  {
    project: "api",
    file: "apps/api/test/campaign-review-redact.test.ts",
    kind: "cpu",
    why: "redactText on hostile 64 KB bodies under 250 ms each (alone up to 87 ms), and a ratio of two measured times for linear growth.",
  },
  {
    project: "api",
    file: "apps/api/test/campaign-review2-redact.test.ts",
    kind: "cpu",
    why: "Redaction and the stand-in's detectors on hostile 64 KB bodies under 250 ms each. Alone up to 57 ms, in the full run 50 ms.",
  },
  {
    project: "e2e",
    file: "tests/e2e/campaign-model.http.test.ts",
    kind: "start-up",
    why: "D-196: every test starts the model engine — the sandbox self-test, engine children and the broker child — and a stop must end the broker and the Campaign within bounds. Timed out at the 20 s test timeout in the release gate's full run at a load average of 40 to 50; alone, its 24 tests pass (47 of 47 with campaign-spend and kill-switch-drill).",
  },
  {
    project: "e2e",
    file: "tests/e2e/campaign-model-injection.http.test.ts",
    kind: "start-up",
    bound: "test-timeout",
    why: "D-196: every test starts the model engine — the sandbox self-test, engine children and the broker child — within the 20 s test timeout. Timed out there in a `--project e2e` run beside other work (load average about 17); alone, its 10 tests pass in 7.4 s.",
  },
  {
    project: "e2e",
    file: "tests/e2e/campaign-spend.http.test.ts",
    kind: "start-up",
    bound: "test-timeout",
    why: "D-196: every test starts the model engine — the sandbox self-test, engine children and the broker child — within the 20 s test timeout. Timed out there in the release gate's full run at a load average of 40 to 50; alone, its 16 tests pass (47 of 47 with campaign-model and kill-switch-drill).",
  },
  {
    project: "fuzz",
    file: "tests/e2e/fuzz/slow.test.ts",
    kind: "cpu",
    why: "Slice 43: Shield's patches on 15 KB of head and 100 KB of body, and the API on 60 KB of one text, each under 250 ms (best of three) for input that repeats itself. Alone at most 15 ms: CPU work under a bound.",
  },
];

export interface ClockClearance {
  /** Relative to the repository root. */
  file: string;
  why: string;
}

/**
 * Test files that measure time (`performance.now()` or `process.hrtime`) and still run in the ordinary parallel group,
 * each with the reason (slice 25c; tools/gate/test/timing-list.test.ts). A file belongs here when its bound is a deliberate
 * wait with slack, a lower bound, or no duration at all; a bound on CPU work, a ratio or a start-up belongs in
 * TIMING_FILES. Sorted by path.
 */
export const CLOCK_CLEARED: readonly ClockClearance[] = [
  {
    file: "apps/api/test/assessment-engine.test.ts",
    why: "A stop is acknowledged within 1 s and the engine has ended within 2 s: a deliberate wait with slack, not CPU work.",
  },
  {
    file: "apps/api/test/campaign-review-runner.test.ts",
    why: "Stamps the arrival of requests and asserts a gap of at least 500 ms: a lower bound, which a busy machine only widens.",
  },
  {
    file: "apps/api/test/campaign-review2-runner.test.ts",
    why: "Stamps the arrival of requests, but asserts counts and order, not a duration.",
  },
  {
    file: "apps/api/test/campaign-review2-transport.test.ts",
    why: "Answers 'at once' within 1.5 s against a 2.5 s deadline: tells an immediate answer from the deadline, a wait with slack.",
  },
  {
    file: "apps/api/test/campaign-review6-runner.test.ts",
    why: "A kill switch stops a running Campaign within 3 s: a deliberate wait with slack.",
  },
  {
    file: "apps/api/test/integrity.test.ts",
    why: "One handshake answers within 2 s while a forged slow one is pending: tells delayed from not delayed, a wait with slack.",
  },
  {
    file: "apps/api/test/prove-assessor.test.ts",
    why: "The caller's timers still run (300 ms) within 2 s and an abort ends the run within 3 s: deliberate waits with slack.",
  },
  {
    file: "apps/api/test/safe-mode-shield.test.ts",
    why: "Polls every 50 ms until Shield applies a mode, with a 30 s bound that only guards against hanging; the measured time is reported, not asserted tightly.",
  },
  {
    file: "apps/range/test/main.test.ts",
    why: "Shutdown ends within 3 s when ingest is unreachable: tells 'does not wait for ingest' from waiting, a wait with slack.",
  },
  {
    file: "packages/protocol/test/object-path.test.ts",
    why: "Linear against quadratic reading of hostile bodies of 300 KB: a bound of 2 s for each (all of them together take 0.3 s alone), where quadratic reading takes far longer. CPU work, but the protocol project has no late twin; move it if it ever flakes.",
  },
  {
    file: "packages/protocol/test/patches.test.ts",
    why: "Linear against quadratic matching: bounds of 500 ms and 1 s where a quadratic match costs seconds. CPU work, but the protocol project has no late twin; move it if it ever flakes.",
  },
  {
    file: "packages/protocol/test/policy.test.ts",
    why: "A pattern that fails at its last character answers within 50 ms, where backtracking would take far longer. CPU work, but the protocol project has no late twin; move it if it ever flakes.",
  },
  {
    file: "packages/shield-node/test/block.test.ts",
    why: "Forty requests through Shield within 2 s: a coarse end-to-end bound with slack.",
  },
  {
    file: "packages/shield-node/test/transport.test.ts",
    why: "A request times out after 150 ms (between 140 ms and 1 s) and a capped body ends the call within 2 s, not at the 5 s timeout: deliberate waits with slack.",
  },
  {
    file: "tools/sdk/test/release.test.ts",
    why: "A pause between two questions to a registry lasted at least 1.4 s, and a wait of 2 s at least 2 s: lower bounds, which a busy machine only widens.",
  },
];

/** Where each project's files live, relative to the repository root. */
const PROJECT_ROOTS: Readonly<Record<string, string>> = {
  guard: "packages/guard",
  "shield-node": "packages/shield-node",
  harden: "packages/harden",
  prove: "packages/prove",
  api: "apps/api",
  e2e: "tests/e2e",
  fuzz: "tests/e2e/fuzz",
};

/** The name of the project that runs a project's late files. */
export const timingProjectOf = (project: string): string => `${project}${TIMING_SUFFIX}`;

/** A project's late files, relative to the project's root (as `include` and `exclude` want them). Sorted. */
export function timingFilesOf(project: string): string[] {
  const root = PROJECT_ROOTS[project];
  return TIMING_FILES.filter((entry) => entry.project === project)
    .map((entry) => {
      if (root === undefined || !entry.file.startsWith(`${root}/`))
        throw new Error(`${entry.file} is not in ${project}`);
      return entry.file.slice(root.length + 1);
    })
    .sort();
}

/** Whether a file (relative to the repository root) runs late. */
export const isTimingFile = (file: string): boolean => TIMING_FILES.some((entry) => entry.file === file);

/** The projects that have late files, in the order their late projects run. */
export const TIMED_PROJECTS: readonly string[] = [...new Set(TIMING_FILES.map((entry) => entry.project))];
