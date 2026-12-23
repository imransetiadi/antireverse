// Slice 27b, from the independent review of slice 28f: the gate check `sdk-upgrade` never passes without every released
// version having run. The gate reads the release folders itself; the test file's own list is not trusted.
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type CheckContext, createExecutors } from "../src/checks.ts";
import { MATRICES, releasedSdkGroups, selectMatrixFiles } from "../src/matrix.ts";
import { REPO_ROOT } from "../src/paths.ts";

const FILE = "tests/e2e/sdk-upgrade.http.test.ts";
const AHEAD_FILE = "tests/e2e/sdk-ahead.http.test.ts";
const AHEAD_GROUP = "the packages of this checkout against the API of the newest release";
const TITLES = [
  "runs the code of that release",
  "Shield applies the signed Policy: a request without a token is refused",
  "Guard attests and its signed request passes Shield",
  "Shield's Events reach the API",
  "Harden registers a Build",
];
type Assertion = { title: string; ancestorTitles: string[]; status: string };
const versionRun = (version: string, status = "passed"): Assertion[] =>
  TITLES.map((title) => ({ title, ancestorTitles: [`Guard and Shield ${version} against this API`], status }));
/** The released versions as the folders say, oldest first: a new release joins these tests by itself. */
const VERSIONS = readdirSync(join(REPO_ROOT, "releases"))
  .filter((name) => /^\d/.test(name))
  .sort((a, b) => a.localeCompare(b, "en", { numeric: true }));
const NEWEST = VERSIONS.at(-1) as string;
const older = VERSIONS.slice(0, -1).flatMap((version) => versionRun(version));
const LISTED: Assertion = {
  title: "lists at least 0.1.0",
  ancestorTitles: ["the released SDK versions"],
  status: "passed",
};

const spec = MATRICES.find((m) => m.id === "sdk-upgrade") as (typeof MATRICES)[number];
/** The packages of this checkout against the API of the newest release (slice 45): every test of that file. */
const ahead: Assertion[] = (selectMatrixFiles(spec, REPO_ROOT).find((f) => f.file === AHEAD_FILE)?.names ?? [])
  .filter((title) => title !== AHEAD_GROUP)
  .map((title) => ({ title, ancestorTitles: [AHEAD_GROUP], status: "passed" }));

/** The check against this repository, with a child that reports `released` and `newest` for its two files. */
async function check(released: Assertion[] | null, exitCode = 0, newest = ahead) {
  const assertions = released && [...released, ...newest];
  const passed = (assertions ?? []).filter((a) => a.status === "passed").length;
  const skipped = (assertions ?? []).filter((a) => a.status === "skipped").length;
  const ctx: CheckContext = {
    root: REPO_ROOT,
    async run(options) {
      const arg = options.args.find((a) => a.startsWith("--outputFile.json="));
      if (arg && assertions)
        writeFileSync(
          arg.slice("--outputFile.json=".length),
          JSON.stringify({
            testResults: [
              { name: join(REPO_ROOT, FILE), assertionResults: released },
              { name: join(REPO_ROOT, AHEAD_FILE), assertionResults: newest },
            ],
          }),
        );
      const tests = [skipped ? `${skipped} skipped` : "", `${passed} passed`].filter(Boolean).join(" | ");
      return {
        exitCode,
        signal: null,
        timedOut: false,
        durationMs: 5,
        output: ` Test Files  2 passed (2)\n      Tests  ${tests} (${passed + skipped})\n`,
      };
    },
  };
  return createExecutors(ctx)["sdk-upgrade"]();
}

describe("the check sdk-upgrade", () => {
  it("selects its two files, with every name in them", () => {
    const [second, selected, ...rest] = selectMatrixFiles(spec, REPO_ROOT);
    expect(rest).toEqual([]);
    expect(selected?.file).toBe(FILE);
    expect(selected?.names).toEqual(expect.arrayContaining(TITLES));
    expect(second?.file).toBe(AHEAD_FILE);
    expect(second?.names).toContain(AHEAD_GROUP);
    expect(ahead.length).toBeGreaterThan(3);
  });

  it("fails when the packages of this checkout did not meet the API of the newest release", async () => {
    const released = [LISTED, ...older, ...versionRun(NEWEST)];
    expect((await check(released, 0, [])).state).toBe("fail");
    const part = await check(released, 0, ahead.slice(1));
    expect(part.state).toBe("fail");
    expect(part.summary).toContain(`"${ahead[0]?.title}" did not run`);
  });

  it("passes when every released version ran, and fails when nothing ran, a version was skipped or no report exists", async () => {
    expect((await check([LISTED, ...older, ...versionRun(NEWEST)])).state).toBe("pass");
    expect((await check([])).state).toBe("fail");
    expect((await check(null)).state).toBe("fail");
    expect((await check([LISTED])).state).toBe("fail");
    expect((await check([LISTED, ...older, ...versionRun(NEWEST, "skipped")])).state).toBe("fail");
    expect((await check([LISTED, ...older, ...versionRun(NEWEST)], 1)).state).toBe("fail");
  });

  it("fails when a released version did not run at all", async () => {
    expect(VERSIONS.length).toBeGreaterThan(1);
    const out = await check([LISTED, ...older]);
    expect(out.state, out.summary).toBe("fail");
    expect(out.summary).toContain(`"Guard and Shield ${NEWEST} against this API" did not run`);
  });

  it("fails when only part of a version's tests ran", async () => {
    const out = await check([LISTED, ...older, ...versionRun(NEWEST).slice(0, 1)]);
    expect(out.state, out.summary).toBe("fail");
    expect(out.summary).toContain(
      `"Guard and Shield ${NEWEST} against this API": "Shield's Events reach the API" did not run`,
    );
  });

  it("asks for every folder of releases/ but the name placeholder, whatever it is called and holds", () => {
    const root = mkdtempSync(join(tmpdir(), "airverse-gate-releases-"));
    try {
      for (const name of ["0.10.0", "0.2.0", "v1.0.0", "placeholder-antireverse"])
        mkdirSync(join(root, "releases", name), { recursive: true });
      writeFileSync(join(root, "releases/README.md"), "");
      expect(releasedSdkGroups(root)).toEqual([
        "Guard and Shield 0.2.0 against this API",
        "Guard and Shield 0.10.0 against this API",
        "Guard and Shield v1.0.0 against this API",
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
