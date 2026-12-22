// Slice 31a: the release gate reads the result of the CI scans of the very commit it runs on (Jev read_ci_result 0.81).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { REPO_ROOT } from "../src/paths.ts";
import {
  type CiJob,
  type CiRun,
  judgeScanRuns,
  SCAN_JOBS,
  SCAN_MAX_AGE_DAYS,
  SCAN_WORKFLOW,
} from "../src/scan-runs.ts";
import { loadAccepted } from "../src/scans.ts";

const COMMIT = "4ace0731d5e63920f1f5dd3bae76fe95574ac472";
const NOW = new Date("2026-12-22T12:00:00Z");
const run = (over: Partial<CiRun> = {}): CiRun => ({
  id: 1,
  event: "push",
  status: "completed",
  conclusion: "success",
  head_sha: COMMIT,
  path: ".github/workflows/scans.yml",
  run_started_at: "2026-12-21T12:00:00Z",
  ...over,
});
const jobs = (over: Partial<CiJob> = {}): CiJob[] =>
  SCAN_JOBS.map((name, i) => ({
    name,
    conclusion: "success",
    started_at: "2026-12-21T12:00:05Z",
    ...(i === 1 ? over : {}),
  }));
const judge = (runs: CiRun[], of: (id: number) => CiJob[] = () => jobs(), dirty = false) =>
  judgeScanRuns({ commit: COMMIT, dirty, runs, jobsOf: async (id) => of(id), now: NOW });

describe("the scans of the released commit", () => {
  it("pass when every scan job of its latest run succeeded", async () => {
    const out = await judge([run()]);
    expect(out.state).toBe("pass");
    expect(out.summary).toContain("4ace073");
    expect(out.summary).toContain("2026-12-21");
  });

  it("fail when a scan failed, or did not run in a run that calls itself a success", async () => {
    const failed = await judge([run({ conclusion: "failure" })], () => jobs({ conclusion: "failure" }));
    expect(failed).toMatchObject({ state: "fail", summary: expect.stringContaining(SCAN_JOBS[1] as string) });
    expect((await judge([run()], () => jobs({ conclusion: "skipped" }))).state).toBe("fail");
    expect((await judge([run()], () => jobs().slice(1))).state).toBe("fail");
  });

  it("take the newest run: a later failure counts, an earlier one does not", async () => {
    const old = run({ id: 1, run_started_at: "2026-12-20T00:00:00Z" });
    const fresh = run({ id: 2, run_started_at: "2026-12-21T00:00:00Z", event: "schedule" });
    const bad = (id: number) => (failing: number) => jobs(id === failing ? { conclusion: "failure" } : {});
    expect((await judge([old, fresh], bad(2))).state).toBe("fail");
    expect((await judge([old, fresh], bad(1))).state).toBe("pass");
  });

  it.each([
    ["there is none", []],
    ["it is of another commit", [run({ head_sha: "b".repeat(40) })]],
    ["it is of a pull request, whose workflow file is the request's own", [run({ event: "pull_request" })]],
    ["it is of another workflow", [run({ path: ".github/workflows/ci.yml" })]],
    ["it has not finished", [run({ status: "in_progress", conclusion: null })]],
    ["it is too old for today's vulnerability data", [run({ run_started_at: "2026-12-10T00:00:00Z" })]],
    ["its date cannot be read", [run({ run_started_at: "" })]],
  ])("are not checkable when %s", async (_why, runs) => {
    expect((await judge(runs as CiRun[])).state).toBe("not-checkable");
  });

  it("are as old as the oldest scan: running one job again does not renew the others", async () => {
    // GitHub resets the run's own date on a re-run and carries the untouched jobs over with theirs.
    const again = run({ run_started_at: "2026-12-22T11:00:00Z" });
    const out = await judge([again], () => jobs({ started_at: "2026-11-25T08:00:05Z" }));
    expect(out).toMatchObject({ state: "not-checkable", summary: expect.stringContaining("2026-11-25") });
    expect((await judge([again], () => jobs({ started_at: null }))).state).toBe("not-checkable");
  });

  it("are not checkable for files that are not the commit's", async () => {
    const out = await judge([run()], undefined, true);
    expect(out).toMatchObject({ state: "not-checkable", summary: expect.stringMatching(/not committed/) });
  });

  it("are asked for once a week at least", () => {
    expect(SCAN_MAX_AGE_DAYS).toBeGreaterThanOrEqual(7);
    expect(SCAN_MAX_AGE_DAYS).toBeLessThanOrEqual(8);
  });
});

describe("the workflow", () => {
  const workflow = readFileSync(join(REPO_ROOT, SCAN_WORKFLOW), "utf8");

  it("names the jobs the gate asks for", () => {
    const names = [...workflow.matchAll(/^ {4}name: (.+)$/gm)].map((m) => m[1]);
    expect(names).toEqual([...SCAN_JOBS]);
  });

  // Slice 31c: the CodeQL action reports only the changed lines of a pull request, so that main could turn red after a
  // green one. The variable turns that off. It is the action's own, so the accepted list is the proof that it still
  // works: a report that leaves out unchanged lines lacks these findings, and a stale entry of `code` fails the check.
  it("reads all code on a pull request too, and would notice if it did not", () => {
    const code = workflow.slice(workflow.indexOf("\n  code:\n"), workflow.indexOf("\n  images:\n"));
    expect(code).toMatch(/^ {4}env:\n(?: {6}.*\n)*? {6}CODEQL_ACTION_DIFF_INFORMED_QUERIES: "false"$/m);
    expect(workflow.match(/^ *CODEQL_ACTION_DIFF_INFORMED_QUERIES:/gm)).toHaveLength(1);
    const accepted = loadAccepted(REPO_ROOT).code;
    const proof = accepted.filter(({ file }) => file === "apps/range/src/server.ts");
    expect(proof.map(({ rule }) => rule)).toEqual(["js/reflected-xss"]);
    // The log prints the reason of a stale entry beside "delete it".
    for (const { reason } of accepted) expect(reason).toContain("OPERATION.md §5.1 before you delete this entry");
  });
});
