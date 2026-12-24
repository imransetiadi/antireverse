import { existsSync, globSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { compareSemver, type EnvironmentShieldVersions, SHIELD_VERSION_LIMITS } from "@antireverse/protocol";
import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { exposure, judgeShieldVersion } from "@/features/shield-version/judge.ts";
import { ShieldUpgradeLink, ShieldVersionNotice } from "@/features/shield-version/notice.tsx";
import { ShieldVersions } from "@/features/shield-version/versions.tsx";
import { RELEASED_VERSION, SHIELD_SECURITY_RELEASES } from "@/lib/released-version.ts";
import { ROUTES } from "@/lib/routes.ts";

// Slice 56 (D-420 to D-430): the Console says when an App runs a Shield with a known hole.

const ROOT = resolve(import.meta.dirname, "../../..");
const APP = "app_0123456789abcdef01234567";
const T0 = Date.parse("2026-12-24T08:00:00.000Z");
const HOUR = SHIELD_VERSION_LIMITS.runningMs;
const seen = (version: string, lastMs = T0, firstMs = T0 - 24 * HOUR) => ({
  version,
  first_seen_at: new Date(firstMs).toISOString(),
  last_seen_at: new Date(lastMs).toISOString(),
});
const environment = (
  name: EnvironmentShieldVersions["environment"],
  ...versions: EnvironmentShieldVersions["versions"]
): EnvironmentShieldVersions => ({ environment: name, versions });

describe("the releases that closed a hole in Shield", () => {
  /** The released versions with an entry of Shield in the change log that has "security" in its bold words. */
  function marked(changelog: string): string[] {
    const found: string[] = [];
    for (const part of changelog.split(/^## /m).slice(1)) {
      const version = part.slice(0, part.indexOf("\n")).trim();
      const shield = part.split(/^### /m).find((section) => section.startsWith("@antireverse/shield-node\n"));
      if (/\*\*[^*]*\bsecurity\b[^*]*\*\*/i.test(shield ?? "") && compareSemver(version, RELEASED_VERSION) <= 0)
        found.push(version);
    }
    return found.sort(compareSemver);
  }

  it("are those that the change log marks", () => {
    const changelog = readFileSync(join(ROOT, "CHANGELOG.md"), "utf8");
    expect(SHIELD_SECURITY_RELEASES.map((release) => release.version)).toEqual(marked(changelog));
    // Each of them was released.
    for (const { version } of SHIELD_SECURITY_RELEASES) expect(existsSync(join(ROOT, "releases", version))).toBe(true);
  });

  it("the reading of the change log finds an entry of Shield, and none of another package or a later version", () => {
    const text = (version: string, shield: string, harden: string) =>
      `## ${version}\n\n### @antireverse/shield-node\n\n- ${shield}\n\n### @antireverse/harden\n\n- ${harden}\n\n`;
    const log = [
      text("99.0.0", "**Security: later.**", "x"),
      text("0.2.0", "**Security, Windows only: a.**", "x"),
      text("0.1.0", "x", "**Security: b.**"),
    ].join("");
    expect(marked(`# What changed\n\n${log}`)).toEqual(["0.2.0"]);
    // However the entry says it.
    for (const entry of ["On Windows, **Security: a.**", "**A security hole: a.**", "x\n* **Security: a.**"])
      expect(marked(`# What changed\n\n${text("0.2.0", entry, "x")}`), entry).toEqual(["0.2.0"]);
  });
});

describe("judgeShieldVersion", () => {
  const releases = [
    { version: "0.3.0", what: "shieldVersion.hole.0.3.0" },
    { version: "0.5.0", what: "shieldVersion.hole.0.3.0" },
  ] as const;
  const judge = (version: string) => judgeShieldVersion(version, "0.6.0", releases);

  it("names every later release that closed a hole", () => {
    expect(judge("0.2.0")).toEqual({ kind: "hole", releases: [releases[0], releases[1]] });
    expect(judge("0.3.0")).toEqual({ kind: "hole", releases: [releases[1]] });
    // A pre-release comes before its release.
    expect(judge("0.5.0-rc.1")).toEqual({ kind: "hole", releases: [releases[1]] });
  });

  it("tells an older version without a hole from the newest and from one it does not know", () => {
    expect(judge("0.5.0")).toEqual({ kind: "older" });
    expect(judge("0.6.0")).toEqual({ kind: "newest" });
    expect(judge("0.6.0+local")).toEqual({ kind: "newest" });
    expect(judge("0.7.0")).toEqual({ kind: "newer" });
  });

  it("uses the releases of this Console: 0.2.0 has a hole, the released version has none", () => {
    expect(judgeShieldVersion("0.2.0").kind).toBe("hole");
    expect(judgeShieldVersion(RELEASED_VERSION).kind).toBe("newest");
  });
});

describe("exposure", () => {
  it("is what runs now with a known hole, by Environment, the newest first, and each hole once", () => {
    const versions = [
      environment(
        "production",
        seen(RELEASED_VERSION),
        seen("0.1.0", T0 - 1),
        seen("0.2.0", T0 - HOUR),
        seen("0.1.1", T0 - HOUR - 1),
      ),
      environment("staging", seen(RELEASED_VERSION), seen("0.2.0", T0 - 2 * HOUR)),
      environment("development", seen("0.1.0", T0 - 400 * HOUR)),
    ];
    expect(exposure(versions, T0)).toEqual({
      environments: [
        { environment: "production", versions: ["0.2.0", "0.1.0"] },
        { environment: "development", versions: ["0.1.0"] },
      ],
      releases: SHIELD_SECURITY_RELEASES,
    });
    expect(exposure([environment("staging", seen(RELEASED_VERSION))], T0)).toEqual({ environments: [], releases: [] });
  });

  it("ends an hour after the last report of the old version, also when nobody comes after the upgrade", () => {
    const versions = [environment("staging", seen(RELEASED_VERSION, T0 + 1000), seen("0.2.0", T0))];
    expect(exposure(versions, T0 + HOUR).environments).toHaveLength(1);
    expect(exposure(versions, T0 + HOUR + 1).environments).toEqual([]);
  });
});

describe("the notice", () => {
  const exposed = [environment("production", seen("0.2.0"))];

  it("names the Environment, the version, the release and the hole, and leads to the versions", () => {
    render(<ShieldVersionNotice appId={APP} versions={exposed} now={T0} />);
    const notice = screen.getByRole("region", { name: "Upgrade Shield" });
    expect(within(notice).getByTestId("shield-version-exposed").textContent).toBe(
      "production runs Shield 0.2.0, with a known security hole.",
    );
    expect(within(notice).getByTestId("shield-version-hole").textContent).toContain(
      "Closed in 0.3.0: on Windows, a Rule on a path could be passed by",
    );
    expect(within(notice).getByRole("link", { name: "How to upgrade" }).getAttribute("href")).toBe(
      ROUTES.shieldVersions(APP),
    );
  });

  it("asks the clock of the Console when no time is given", () => {
    const now = Date.now();
    const versions = [environment("production", seen(RELEASED_VERSION, now), seen("0.2.0", now - 2 * HOUR))];
    const { container, rerender } = render(<ShieldVersionNotice appId={APP} versions={versions} />);
    expect(container.innerHTML).toBe("");
    rerender(<ShieldVersionNotice appId={APP} versions={[environment("production", seen("0.2.0", now))]} />);
    expect(screen.getAllByTestId("shield-version-exposed")).toHaveLength(1);
  });

  it("goes down the page where the versions are listed, and keeps the address with its Environment", () => {
    render(<ShieldVersionNotice appId={APP} versions={exposed} now={T0} listed />);
    expect(screen.getByRole("link", { name: "How to upgrade" }).getAttribute("href")).toBe("#shield-versions");
  });

  it("has one line for each Environment and one for each hole, however many versions report", () => {
    const ten = Array.from({ length: SHIELD_VERSION_LIMITS.perEnvironment }, (_, n) => seen(`0.0.${n}`));
    render(
      <ShieldVersionNotice
        appId={APP}
        versions={[environment("production", ...ten), environment("staging", seen("0.1.0"), seen("0.2.0"))]}
        now={T0}
      />,
    );
    expect(screen.getAllByTestId("shield-version-exposed").map((line) => line.textContent)).toEqual([
      "production runs Shield 0.0.9, 0.0.8, 0.0.7 and 7 more, with a known security hole.",
      "staging runs Shield 0.2.0, 0.1.0, with a known security hole.",
    ]);
    expect(screen.getAllByTestId("shield-version-hole")).toHaveLength(SHIELD_SECURITY_RELEASES.length);
  });

  it.each([
    ["the versions could not be read", null],
    ["nothing was reported", []],
    ["the newest version runs", [environment("production", seen(RELEASED_VERSION), seen("0.2.0", T0 - 2 * HOUR))]],
    ["a version runs that this Console does not know", [environment("production", seen("99.0.0"))]],
  ])("is not there when %s", (_why, versions) => {
    const { container } = render(<ShieldVersionNotice appId={APP} versions={versions} now={T0} />);
    expect(container.innerHTML).toBe("");
  });

  it("is a word with a link in the list of Apps", () => {
    const { container, rerender } = render(
      <ShieldUpgradeLink appId={APP} appName="Shop" versions={exposed} now={T0} />,
    );
    const link = screen.getByRole("link", { name: "Upgrade Shield in Shop: it has a known security hole" });
    expect(link.textContent).toBe("Upgrade Shield");
    expect(link.getAttribute("href")).toBe(ROUTES.shieldVersions(APP));
    rerender(<ShieldUpgradeLink appId={APP} appName="Shop" versions={null} />);
    expect(container.innerHTML).toBe("");
  });
});

describe("the versions on the set-up page", () => {
  it("lists what was reported, with its times and what it means", () => {
    render(
      <ShieldVersions
        appName="Shop"
        versions={[
          environment("production", seen("0.2.0"), seen("0.1.0", T0 - 2 * HOUR)),
          environment("staging", seen(RELEASED_VERSION), seen("99.0.0")),
        ]}
        now={T0}
      />,
    );
    const section = screen.getByRole("region", { name: "Shield versions" });
    // Where the links of the notice and of the list of Apps lead.
    expect(section.id).toBe(ROUTES.shieldVersions(APP).split("#")[1]);
    const rows = within(section).getAllByTestId("shield-version-row");
    expect(rows.map((row) => row.getAttribute("data-state"))).toEqual(["hole", "gone", "newest", "newer"]);
    expect(rows[0]?.textContent).toContain("Runs now, with a known security hole");
    expect(rows[0]?.querySelectorAll("time")[1]?.getAttribute("dateTime")).toBe("2026-12-24T08:00:00.000Z");
    expect(rows[1]?.textContent).toContain("No longer seen");
    expect(rows[2]?.textContent).toContain("Runs now, the newest version this Console knows");
    expect(rows[3]?.textContent).toMatch(/Runs now$/);
    // The command that installs the newest version stands there while something older runs.
    expect(section.textContent).toContain(`npm install --save-exact @antireverse/shield-node@${RELEASED_VERSION}`);
  });

  it("has a quiet line for an older version without a hole", () => {
    const older = `${RELEASED_VERSION}-rc.1`;
    render(
      <ShieldVersions appName="Shop" versions={[environment("production", seen(older))]} security={[]} now={T0} />,
    );
    expect(screen.getByTestId("shield-version-row").getAttribute("data-state")).toBe("older");
    expect(screen.getByTestId("shield-version-row").textContent).toContain(
      `Runs now. ${RELEASED_VERSION} is available`,
    );
    // The command stands there too: something older runs.
    expect(document.body.textContent).toContain(
      `npm install --save-exact @antireverse/shield-node@${RELEASED_VERSION}`,
    );
  });

  it("shows no command when nothing older runs, and nothing at all when nothing was reported", () => {
    const { container, rerender } = render(
      <ShieldVersions
        appName="Shop"
        versions={[environment("production", seen(RELEASED_VERSION), seen("0.2.0", T0 - 2 * HOUR))]}
        now={T0}
      />,
    );
    expect(container.textContent).not.toContain("npm install");
    for (const versions of [null, []]) {
      rerender(<ShieldVersions appName="Shop" versions={versions} />);
      expect(container.innerHTML).toBe("");
    }
  });
});

describe("every page of an App", () => {
  it("has the notice under its tabs", () => {
    const pages = globSync("src/app/apps/**/page.tsx", { cwd: resolve(import.meta.dirname, "..") })
      .map((file) => ({ file, source: readFileSync(resolve(import.meta.dirname, "..", file), "utf8") }))
      .filter(({ source }) => source.includes("<AppNav"));
    expect(pages.length).toBeGreaterThanOrEqual(7);
    for (const { file, source } of pages) {
      expect(source, file).toMatch(
        /<AppNav [^>]*\/>\n\s*<ShieldVersionNotice appId=\{app\.id\} versions=\{shieldVersions\}(?: listed)? \/>/,
      );
      // And what it shows is what the API answered, with the set-up that the page asks for anyway.
      const hints =
        /\{ setupDone, shieldVersions \}\] = await Promise\.all\(\[[^\]]*\n\s*loadAppHints\(key, appId\),\n/;
      const setup = /\{ setup, shield_versions: shieldVersions = null \}[^=]*\] = await Promise\.all\(\[/;
      expect(hints.test(source) || setup.test(source), file).toBe(true);
    }
  });
});
