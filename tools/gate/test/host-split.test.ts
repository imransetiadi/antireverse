// The CI split (vitest.macos.ts): most files run on Linux, the files that need macOS run there, and every file runs
// in exactly one of the two jobs. The last test asks Vitest itself, for the three ways to run it.
import { execFile } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { allProjects } from "../../../vitest.config.ts";
import { ALONE_SUFFIX, forHost, hostSplit, MACOS_FILES, MACOS_PROJECTS } from "../../../vitest.macos.ts";
import { TIMED_PROJECTS } from "../../../vitest.timing.ts";
import { REPO_ROOT } from "../src/paths.ts";

const project = (name: string, root: string, include: string[], exclude?: string[]) => ({
  test: { name, root, include, ...(exclude === undefined ? {} : { exclude }) },
});
const names = (projects: Array<{ test: { name: string } }>) => projects.map((p) => p.test.name);

describe("the list of files that need macOS", () => {
  it("names real files, once each, with a reason, in order", () => {
    const files = MACOS_FILES.map((entry) => entry.file);
    expect(new Set(files).size).toBe(files.length);
    expect([...files].sort()).toEqual(files);
    for (const entry of MACOS_FILES) {
      expect(existsSync(join(REPO_ROOT, entry.file)), entry.file).toBe(true);
      expect(entry.why.length, entry.file).toBeGreaterThan(20);
    }
  });

  it("names real projects, and files outside them", () => {
    const all = names(allProjects as unknown as Array<{ test: { name: string } }>);
    for (const name of MACOS_PROJECTS) expect(all).toContain(name);
    for (const entry of MACOS_FILES) expect(entry.file.startsWith("packages/prove/"), entry.file).toBe(false);
  });
});

// Since 2026-12-19 no CI job runs the files of this list (the owner dropped the macOS job). That loss of coverage is
// written down in QASUITE.md, file by file, so that adding a file here, or a project, cannot go unnoticed: the document
// must name it in the same change.
describe("the files that no CI job runs are written down", () => {
  const text = readFileSync(join(REPO_ROOT, "QASUITE.md"), "utf8");
  const section = text.slice(text.indexOf("## Tests that no CI job runs"));

  it("has the section", () => {
    expect(text).toContain("## Tests that no CI job runs");
  });

  it("names every macOS file and every macOS project", () => {
    for (const entry of MACOS_FILES) expect(section, entry.file).toContain(`\`${entry.file}\``);
    for (const name of MACOS_PROJECTS) expect(section, name).toContain(`\`${name}\``);
  });

  it("names no file that is not on the list", () => {
    const named = [...section.matchAll(/`((?:apps|packages|tools|tests)\/[^`]+\.test\.ts)`/g)].map((m) => m[1]);
    const listed = MACOS_FILES.map((entry) => entry.file);
    for (const file of named) expect(listed, file).toContain(file);
  });
});

describe("hostSplit", () => {
  it("reads VITEST_HOST: macos or linux, else both halves", () => {
    expect(hostSplit({ VITEST_HOST: "macos" })).toBe("macos");
    expect(hostSplit({ VITEST_HOST: "linux" })).toBe("linux");
    expect(hostSplit({ VITEST_HOST: "windows" })).toBeUndefined();
    expect(hostSplit({})).toBeUndefined();
  });
});

describe("forHost", () => {
  const e2eFile = MACOS_FILES.find((entry) => entry.file.startsWith("tests/e2e/campaign-model.http"))?.file ?? "";
  const lateE2e = e2eFile.slice("tests/e2e/".length);
  const projects = [
    project("guard", "./packages/guard", ["test/**/*.test.ts"]),
    project("prove", "./packages/prove", ["test/**/*.test.ts"]),
    project("prove-timing", "./packages/prove", ["test/late.test.ts"]),
    project("shield-node", "./packages/shield-node", ["test/**/*.test.ts"]),
    project("sdk", "./tools/sdk", ["test/**/*.test.ts"]),
    project("e2e", "./tests/e2e", ["*.test.ts", "test/**/*.test.ts"], [lateE2e]),
    project("e2e-timing", "./tests/e2e", [lateE2e, "slo.http.test.ts"]),
  ];

  it("keeps everything when no half is named", () => {
    expect(forHost(projects, undefined)).toEqual(projects);
  });

  it("Linux: every project but the macOS ones, and a project that has macOS files leaves them out", () => {
    const linux = forHost(projects, "linux");
    expect(names(linux)).toEqual(["guard", "shield-node", "sdk", "e2e", "e2e-timing"]);
    const byName = (name: string) => linux.find((p) => p.test.name === name)?.test;
    expect(byName("guard")?.exclude).toBeUndefined();
    expect(byName("shield-node")?.exclude).toEqual(["test/static.test.ts"]);
    expect(byName("sdk")?.exclude).toEqual(["test/equivalence.test.ts"]);
    expect(byName("e2e")?.exclude).toEqual([
      lateE2e,
      ...MACOS_FILES.filter((m) => m.file.startsWith("tests/e2e/")).map((m) => m.file.slice(10)),
    ]);
    expect(byName("e2e-timing")?.include).toEqual([lateE2e, "slo.http.test.ts"]);
  });

  it("macOS: the macOS projects, and of the others only their macOS files; a late file stays in its twin", () => {
    const mac = forHost(projects, "macos");
    expect(names(mac)).toEqual(["prove", "prove-timing", "shield-node", "e2e", "e2e-timing", `sdk${ALONE_SUFFIX}`]);
    const byName = (name: string) => mac.find((p) => p.test.name === name)?.test;
    expect(byName("shield-node")?.include).toEqual(["test/static.test.ts"]);
    const e2eOwn = byName("e2e")?.include ?? [];
    expect(e2eOwn).not.toContain(lateE2e);
    expect(e2eOwn).toContain("campaign.http.test.ts");
    expect(byName("e2e")?.exclude).toEqual([lateE2e]);
    expect(byName("e2e-timing")?.include).toEqual([lateE2e]);
  });

  it("macOS: a file marked alone leaves its project for one that runs after every other group, one file at a time", () => {
    const mac = forHost(projects, "macos") as Array<{ test: Record<string, unknown> & { name: string } }>;
    expect(mac.some((p) => p.test.name === "sdk")).toBe(false);
    const alone = mac.find((p) => p.test.name === `sdk${ALONE_SUFFIX}`)?.test;
    expect(alone?.include).toEqual(["test/equivalence.test.ts"]);
    expect(alone?.fileParallelism).toBe(false);
    const later = (alone?.sequence as { groupOrder?: number } | undefined)?.groupOrder ?? 0;
    expect(later).toBe(TIMED_PROJECTS.length + 1);
    for (const other of allProjects as unknown as Array<{ test: { sequence?: { groupOrder?: number } } }>) {
      expect(other.test.sequence?.groupOrder ?? 0, "every other project runs before it").toBeLessThan(later);
    }
  });

  it("drops a project that has no macOS file", () => {
    expect(names(forHost([project("guard", "./packages/guard", ["test/**/*.test.ts"])], "macos"))).toEqual([]);
  });
});

/** The files a run of Vitest would run, as "project path" lines of `vitest list --filesOnly`. */
function listFiles(host: string | undefined): Promise<string[]> {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) if (!/^(VITEST|NODE_OPTIONS$)/.test(key)) env[key] = value;
  if (host !== undefined) env.VITEST_HOST = host;
  return new Promise((resolve, reject) => {
    execFile(
      process.execPath,
      [join(REPO_ROOT, "node_modules/vitest/vitest.mjs"), "list", "--filesOnly"],
      { cwd: REPO_ROOT, env, maxBuffer: 16 * 1024 * 1024 },
      (error, stdout) => {
        if (error) reject(error);
        else resolve(stdout.split("\n").filter((line) => /^\[[^\]]+\] \S/.test(line)));
      },
    );
  });
}

describe("a real listing", () => {
  it("splits every file into exactly one half, and the macOS half is what the list says", async () => {
    const [all, linux, mac] = await Promise.all([listFiles(undefined), listFiles("linux"), listFiles("macos")]);
    const pathOf = (line: string) => line.replace(/^\[[^\]]+\] /, "");
    const projectOf = (line: string) => /^\[([^\]]+)\]/.exec(line)?.[1] ?? "";
    const allPaths = all.map(pathOf);
    const linuxPaths = linux.map(pathOf);
    const macPaths = mac.map(pathOf);
    // A file is in one project, so once in the full list; each file once in a half, none in both, none lost.
    expect(new Set(allPaths).size).toBe(allPaths.length);
    expect(new Set(linuxPaths).size).toBe(linuxPaths.length);
    expect(new Set(macPaths).size).toBe(macPaths.length);
    expect([...linuxPaths, ...macPaths].sort()).toEqual([...allPaths].sort());
    expect(linuxPaths.filter((path) => macPaths.includes(path))).toEqual([]);
    // The macOS half: every listed file, every file of the macOS projects, and nothing else.
    for (const entry of MACOS_FILES) expect(macPaths, entry.file).toContain(entry.file);
    for (const line of mac) {
      const listed = MACOS_FILES.some((entry) => entry.file === pathOf(line));
      expect(MACOS_PROJECTS.includes(projectOf(line)) || listed, line).toBe(true);
    }
    // The Linux half has none of them, and is most of the suite.
    for (const line of linux) {
      expect(MACOS_PROJECTS.includes(projectOf(line)), line).toBe(false);
      expect(
        MACOS_FILES.some((entry) => entry.file === pathOf(line)),
        line,
      ).toBe(false);
    }
    expect(linux.length).toBeGreaterThan(mac.length * 5);
  }, 120_000);
});
