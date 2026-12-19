// The rule of vitest.timing.ts, enforced: a test file that measures time (`performance.now()` or `process.hrtime`)
// either runs late (TIMING_FILES) or is cleared, with the reason, in CLOCK_CLEARED. Without this, the first reading of
// the list missed five files, and a new file with a tight bound would sit in the parallel group until it flaked.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { CLOCK_CLEARED, TIMING_FILES } from "../../../vitest.timing.ts";
import { REPO_ROOT } from "../src/paths.ts";

const ROOTS = ["apps", "packages", "tools", "tests"];
const SKIP = new Set(["node_modules", "dist", ".next", ".data", "test-results"]);
const CLOCK = /performance\.now\(|hrtime/;

function testFiles(directory: string, found: string[] = []): string[] {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (SKIP.has(entry.name)) continue;
    const path = join(directory, entry.name);
    if (entry.isDirectory()) testFiles(path, found);
    else if (/\.test\.tsx?$/.test(entry.name)) found.push(relative(REPO_ROOT, path));
  }
  return found;
}

const withClock = ROOTS.flatMap((root) => testFiles(join(REPO_ROOT, root)))
  // This file names the patterns it scans for.
  .filter((file) => !file.endsWith("tools/gate/test/timing-list.test.ts"))
  .filter((file) => CLOCK.test(readFileSync(join(REPO_ROOT, file), "utf8")))
  .sort();

describe("test files that measure time", () => {
  const late = new Set(TIMING_FILES.map((entry) => entry.file));
  const cleared = new Set(CLOCK_CLEARED.map((entry) => entry.file));

  it("run late or are cleared with a reason", () => {
    const loose = withClock.filter((file) => !late.has(file) && !cleared.has(file));
    expect(loose, "add each to TIMING_FILES, or clear it in CLOCK_CLEARED with the reason").toEqual([]);
  });

  it("are in one list, not both", () => {
    expect(CLOCK_CLEARED.filter((entry) => late.has(entry.file)).map((entry) => entry.file)).toEqual([]);
  });

  it("leave no stale clearance: each cleared file exists, measures time and has a reason", () => {
    for (const entry of CLOCK_CLEARED) {
      expect(withClock, entry.file).toContain(entry.file);
      expect(entry.why.length, entry.file).toBeGreaterThan(30);
    }
    expect(CLOCK_CLEARED.map((entry) => entry.file)).toEqual(CLOCK_CLEARED.map((entry) => entry.file).sort());
    expect(new Set(CLOCK_CLEARED.map((entry) => entry.file)).size).toBe(CLOCK_CLEARED.length);
  });
});
