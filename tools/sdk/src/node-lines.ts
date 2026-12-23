// Slice 44: is the list of Node lines that the compatibility workflow tries (node-lines.json) still the right one?
// Its first entry is the oldest version that the packages accept; the others must be the lines that Node itself
// calls active or maintenance LTS today. The list is written down, not looked up in each run, so that a pull request
// does not begin to fail on the day Node changes something; the night run says when to change it.
//
//   node tools/sdk/src/node-lines.ts
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const SCHEDULE_URL = "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json";

/** What must change in `lines` on the day `today` (YYYY-MM-DD), given Node's schedule: a sentence for each. */
export function outdated(
  lines: readonly string[],
  schedule: Readonly<Record<string, { lts?: string; end: string }>>,
  today: string,
): string[] {
  const supported = Object.entries(schedule)
    .filter(([, { lts, end }]) => lts !== undefined && lts <= today && today < end)
    .map(([name]) => name.replace(/^v/, ""));
  if (supported.length === 0)
    return ["Node's schedule names no LTS line for today: it is not what this script expects."];
  const [oldest = "", ...listed] = lines;
  const problems: string[] = [];
  for (const line of supported) if (!listed.includes(line)) problems.push(`Node ${line} is an LTS line: add it.`);
  for (const line of listed) if (!supported.includes(line)) problems.push(`Node ${line} is no LTS line: take it out.`);
  if (!supported.includes(oldest.split(".")[0] ?? ""))
    problems.push(`The oldest version that the packages accept, ${oldest}, is of a line that has ended.`);
  return problems;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const lines = JSON.parse(readFileSync(new URL("../compat/node-lines.json", import.meta.url), "utf8"));
  const response = await fetch(SCHEDULE_URL, { signal: AbortSignal.timeout(30_000) });
  if (!response.ok) throw new Error(`${SCHEDULE_URL} answered ${response.status}`);
  const schedule = (await response.json()) as Parameters<typeof outdated>[1];
  const problems = outdated(lines, schedule, new Date().toISOString().slice(0, 10));
  for (const problem of problems) console.log(problem);
  console.log(
    problems.length === 0
      ? `Up to date: ${lines.join(", ")}`
      : "Change tools/sdk/compat/node-lines.json (OPERATION.md §5.3).",
  );
  process.exitCode = problems.length === 0 ? 0 : 1;
}
