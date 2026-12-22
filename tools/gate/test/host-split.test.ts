// The CI split (vitest.macos.ts): most files run in the Linux job, a file that needs a quiet machine in a job of its
// own, the files that need macOS on a Mac, and every file in exactly one of the three parts. The last test asks Vitest
// itself, for the four ways to run it.
import { execFile } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { allProjects } from "../../../vitest.config.ts";
import { ALONE_FILES, ALONE_SUFFIX, forHost, hostSplit, MACOS_FILES, MACOS_PROJECTS } from "../../../vitest.macos.ts";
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
    expect(ALONE_FILES.map((entry) => entry.file).filter((file) => files.includes(file))).toEqual([]);
    for (const entry of [...MACOS_FILES, ...ALONE_FILES]) {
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

/** The jobs of a workflow as text, comment lines left out: id → the lines of its block. */
function jobsOf(file: string): Map<string, string> {
  const text = readFileSync(join(REPO_ROOT, ".github/workflows", file), "utf8").replace(/^\s*#.*\n/gm, "");
  const blocks = text.slice(text.indexOf("\njobs:\n") + 7).split(/^ {2}(?=\w[\w-]*:$)/m);
  return new Map(blocks.slice(1).map((block) => [block.slice(0, block.indexOf(":")), block]));
}

describe("the CI workflow runs the parts that need no Mac", () => {
  it("has one job for the Linux part and one for the files that run alone, each with a whole run, and none for macOS", () => {
    const parts = [...jobsOf("ci.yml").values()].flatMap((job) => {
      const part = /^ {4}env:\n {6}VITEST_HOST: (\w+)$/m.exec(job)?.[1];
      return part === undefined
        ? []
        : [{ part, whole: /^ +run: node node_modules\/vitest\/vitest\.mjs run$/m.test(job) }];
    });
    expect(parts.sort((a, b) => a.part.localeCompare(b.part))).toEqual([
      { part: "alone", whole: true },
      { part: "linux", whole: true },
    ]);
  });

  it("CONTRIBUTING.md names every check a pull request waits for", () => {
    const checks = ["ci.yml", "scans.yml"].flatMap((file) =>
      [...jobsOf(file).values()].map((job) => /^ {4}name: (.+)$/m.exec(job)?.[1] ?? ""),
    );
    expect(checks.length).toBeGreaterThanOrEqual(9);
    const text = readFileSync(join(REPO_ROOT, "CONTRIBUTING.md"), "utf8");
    for (const check of checks) expect(text).toContain(`**${check}**`);
  });
});

describe("hostSplit", () => {
  it("reads VITEST_HOST: macos, linux or alone, else every part", () => {
    expect(hostSplit({ VITEST_HOST: "macos" })).toBe("macos");
    expect(hostSplit({ VITEST_HOST: "linux" })).toBe("linux");
    expect(hostSplit({ VITEST_HOST: "alone" })).toBe("alone");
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

  it("keeps everything when no part is named", () => {
    expect(forHost(projects, undefined)).toEqual(projects);
  });

  it("Linux: every project but the macOS ones, without the macOS files and the files that run alone", () => {
    const linux = forHost(projects, "linux");
    expect(names(linux)).toEqual(["guard", "shield-node", "sdk", "e2e", "e2e-timing"]);
    const byName = (name: string) => linux.find((p) => p.test.name === name)?.test;
    expect(byName("guard")?.exclude).toBeUndefined();
    expect(byName("shield-node")?.exclude).toBeUndefined();
    expect(byName("sdk")?.exclude).toEqual(["test/equivalence.test.ts"]);
    expect(byName("e2e")?.exclude).toEqual([
      lateE2e,
      ...MACOS_FILES.filter((m) => m.file.startsWith("tests/e2e/")).map((m) => m.file.slice(10)),
    ]);
    expect(byName("e2e-timing")?.include).toEqual([lateE2e, "slo.http.test.ts"]);
  });

  it("macOS: the macOS projects, and of the others only their macOS files; a late file stays in its twin", () => {
    const mac = forHost(projects, "macos");
    expect(names(mac)).toEqual(["prove", "prove-timing", "e2e", "e2e-timing"]);
    const byName = (name: string) => mac.find((p) => p.test.name === name)?.test;
    expect(byName("shield-node")).toBeUndefined();
    const e2eOwn = byName("e2e")?.include ?? [];
    expect(e2eOwn).not.toContain(lateE2e);
    expect(e2eOwn).toContain("campaign.http.test.ts");
    expect(byName("e2e")?.exclude).toEqual([lateE2e]);
    expect(byName("e2e-timing")?.include).toEqual([lateE2e]);
  });

  it("alone: only the files that need a quiet machine, in a project of their own, one file at a time", () => {
    const alone = forHost(projects, "alone") as Array<{ test: Record<string, unknown> & { name: string } }>;
    expect(names(alone)).toEqual([`sdk${ALONE_SUFFIX}`]);
    expect(alone[0]?.test.include).toEqual(["test/equivalence.test.ts"]);
    expect(alone[0]?.test.fileParallelism).toBe(false);
  });

  it("alone: two projects with such a file run one after the other", () => {
    const two = [
      project("sdk", "./tools/sdk", ["test/**/*.test.ts"]),
      project("sdk-two", "./tools/sdk", ["test/**/*.test.ts"]),
    ];
    const orders = (forHost(two, "alone") as Array<{ test: { sequence?: { groupOrder?: number } } }>).map(
      (p) => p.test.sequence?.groupOrder,
    );
    expect(new Set(orders).size).toBe(2);
    expect(orders).not.toContain(undefined);
  });

  it("drops a project that has no file of the part", () => {
    const guard = [project("guard", "./packages/guard", ["test/**/*.test.ts"])];
    expect(names(forHost(guard, "macos"))).toEqual([]);
    expect(names(forHost(guard, "alone"))).toEqual([]);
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
  it("puts every file into exactly one part, and each part is what the lists say", async () => {
    const [all, linux, mac, alone] = await Promise.all([undefined, "linux", "macos", "alone"].map(listFiles));
    if (all === undefined || linux === undefined || mac === undefined || alone === undefined)
      throw new Error("no list");
    const pathOf = (line: string) => line.replace(/^\[[^\]]+\] /, "");
    const projectOf = (line: string) => /^\[([^\]]+)\]/.exec(line)?.[1] ?? "";
    // A file is in one project, so once in the full list; each file once in a part, none in two, none lost.
    const parts = [...linux, ...mac, ...alone].map(pathOf);
    const allPaths = all.map(pathOf);
    expect(new Set(allPaths).size).toBe(allPaths.length);
    expect(new Set(parts).size).toBe(parts.length);
    expect([...parts].sort()).toEqual([...allPaths].sort());
    // The macOS part: every listed file, every file of the macOS projects, and nothing else.
    const macPaths = mac.map(pathOf);
    for (const entry of MACOS_FILES) expect(macPaths, entry.file).toContain(entry.file);
    for (const line of mac) {
      const listed = MACOS_FILES.some((entry) => entry.file === pathOf(line));
      expect(MACOS_PROJECTS.includes(projectOf(line)) || listed, line).toBe(true);
    }
    expect(alone.map(pathOf).sort()).toEqual(ALONE_FILES.map((entry) => entry.file).sort());
    // The Linux part has no macOS project, and is most of the suite.
    for (const line of linux) expect(MACOS_PROJECTS.includes(projectOf(line)), line).toBe(false);
    expect(linux.length).toBeGreaterThan((mac.length + alone.length) * 5);
  }, 120_000);
});
