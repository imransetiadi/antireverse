// The security-scans check's child (slice 31a): reads from GitHub's public API what CI's scans said about the commit
// of this checkout. Sends no token: the repository is public. Prints one `GATE-RESULT {"state","summary"}` line.
import { execFileSync } from "node:child_process";
import { PUBLIC_REPOSITORY } from "../../sdk/src/packages.ts";
import { REPO_ROOT } from "./paths.ts";
import { type CiJob, type CiRun, judgeScanRuns, SCAN_WORKFLOW } from "./scan-runs.ts";

const API = PUBLIC_REPOSITORY.replace("https://github.com/", "https://api.github.com/repos/");
const git = (...args: string[]) => execFileSync("git", args, { cwd: REPO_ROOT, encoding: "utf8" }).trim();

async function get(path: string): Promise<unknown> {
  const response = await fetch(`${API}${path}`, {
    headers: { accept: "application/vnd.github+json", "user-agent": "airverse-release-gate" },
    signal: AbortSignal.timeout(20_000),
  });
  if (!response.ok) throw new Error(`GitHub answered ${response.status} for ${path}`);
  return response.json();
}

const commit = git("rev-parse", "HEAD");
const workflow = SCAN_WORKFLOW.split("/").at(-1);
const { workflow_runs: runs } = (await get(`/actions/workflows/${workflow}/runs?head_sha=${commit}&per_page=100`)) as {
  workflow_runs: CiRun[];
};
const result = await judgeScanRuns({
  commit,
  dirty: git("status", "--porcelain") !== "",
  runs,
  jobsOf: async (id) => ((await get(`/actions/runs/${id}/jobs?per_page=100`)) as { jobs: CiJob[] }).jobs,
  now: new Date(),
});
console.log(`GATE-RESULT ${JSON.stringify(result)}`);
