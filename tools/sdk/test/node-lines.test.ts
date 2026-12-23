// Slice 44: the list of Node lines that the compatibility workflow tries.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { REPO_ROOT } from "../../gate/src/paths.ts";
import { outdated } from "../src/node-lines.ts";

const LINES = JSON.parse(readFileSync(join(REPO_ROOT, "tools/sdk/compat/node-lines.json"), "utf8")) as string[];
/** As nodejs/Release has it, in December 2026. */
const SCHEDULE = {
  "v0.12": { start: "2015-02-06", end: "2016-12-31" },
  v20: { start: "2023-04-18", lts: "2023-10-24", maintenance: "2024-10-22", end: "2026-04-30" },
  v22: { start: "2024-04-24", lts: "2024-10-29", maintenance: "2025-10-21", end: "2027-04-30" },
  v23: { start: "2024-10-16", end: "2025-06-01" },
  v24: { start: "2025-05-06", lts: "2025-10-28", maintenance: "2026-10-20", end: "2028-04-30" },
  v26: { start: "2026-04-22", lts: "2026-10-28", maintenance: "2027-10-20", end: "2029-04-30" },
};

describe("the Node lines of the compatibility workflow", () => {
  it("are Node's LTS lines on the day they were written down, after the oldest version the packages accept", () => {
    expect(outdated(LINES, SCHEDULE, "2026-12-23")).toEqual([]);
    const { engines } = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8"));
    expect(`>=${LINES[0]}`).toBe(`${engines.node}.0`);
  });

  it("are too few when a line becomes LTS, and too many when one ends", () => {
    expect(outdated(["22.12.0", "22", "24"], SCHEDULE, "2026-10-27")).toEqual([]);
    expect(outdated(["22.12.0", "22", "24"], SCHEDULE, "2026-10-28")).toEqual(["Node 26 is an LTS line: add it."]);
    expect(outdated(LINES, SCHEDULE, "2027-04-30")).toEqual([
      "Node 22 is no LTS line: take it out.",
      "The oldest version that the packages accept, 22.12.0, is of a line that has ended.",
    ]);
  });

  it("a schedule that says nothing about today is a problem, not an empty list", () => {
    expect(outdated([], {}, "2026-12-23")).toHaveLength(1);
  });
});
