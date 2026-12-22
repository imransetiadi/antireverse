// What the release gate accepts as a scan of the commit it runs on (slice 31a; Jev read_ci_result 0.81): the newest
// finished run of the scan workflow on exactly that commit, started by a push, the weekly schedule or by hand, with
// every scan job a success, and recent enough for the vulnerability data it used. Anything else is not a pass.
import type { State } from "./verdict.ts";

export const SCAN_WORKFLOW = ".github/workflows/scans.yml";
export const SCAN_JOBS = ["Secret scan", "Static analysis", "Image scan"] as const;
/** The workflow runs weekly on main; a day more, so that a release does not wait for the hour it starts. */
export const SCAN_MAX_AGE_DAYS = 8;
/** Not `pull_request`: such a run uses the workflow file of the request's own merge. */
const EVENTS = ["push", "schedule", "workflow_dispatch"];

export interface CiRun {
  id: number;
  event: string;
  status: string | null;
  conclusion: string | null;
  head_sha: string;
  path: string;
  run_started_at: string;
}
export interface CiJob {
  name: string;
  conclusion: string | null;
  started_at: string | null;
}

export async function judgeScanRuns(input: {
  commit: string;
  /** The checkout holds changes that are not in the commit. */
  dirty: boolean;
  runs: readonly CiRun[];
  jobsOf(runId: number): Promise<readonly CiJob[]>;
  now: Date;
}): Promise<{ state: State; summary: string }> {
  const { commit, dirty, runs, jobsOf, now } = input;
  const short = commit.slice(0, 7);
  const unchecked = (why: string) => ({ state: "not-checkable" as const, summary: why });
  if (dirty) return unchecked(`the checkout holds changes that are not committed: no scan of ${short} covers them`);
  const [latest] = runs
    .filter((r) => r.head_sha === commit && r.path === SCAN_WORKFLOW && EVENTS.includes(r.event))
    .sort((a, b) => (Date.parse(b.run_started_at) || 0) - (Date.parse(a.run_started_at) || 0));
  if (!latest) return unchecked(`no scan of ${short} on GitHub: push it to main, or start the workflow for it by hand`);
  if (latest.status !== "completed") return unchecked(`the scan of ${short} (run ${latest.id}) has not finished`);
  const jobs = await jobsOf(latest.id);
  // The run's own date is reset when one job is run again, and the other jobs keep theirs: the oldest scan counts.
  const starts = jobs.filter((job) => (SCAN_JOBS as readonly string[]).includes(job.name)).map((j) => j.started_at);
  const since = [latest.run_started_at, ...starts.map((at) => at ?? "")].sort((a, b) =>
    (Date.parse(a) || 0) < (Date.parse(b) || 0) ? -1 : 1,
  )[0] as string;
  const days = (now.getTime() - Date.parse(since)) / 86_400_000;
  if (!(days <= SCAN_MAX_AGE_DAYS))
    return unchecked(
      `the scan of ${short} (run ${latest.id}, ${since || "no date"}) is older than ${SCAN_MAX_AGE_DAYS} days: run all of it again`,
    );
  const bad = SCAN_JOBS.filter((name) => {
    const named = jobs.filter((job) => job.name === name);
    return named.length === 0 || named.some((job) => job.conclusion !== "success");
  });
  const at = `run ${latest.id} of ${since} on ${short}`;
  return bad.length === 0 && latest.conclusion === "success"
    ? { state: "pass", summary: `${SCAN_JOBS.join(", ")}: no unaccepted finding (${at})` }
    : { state: "fail", summary: `not a success: ${bad.join(", ") || `the run (${latest.conclusion})`} (${at})` };
}
