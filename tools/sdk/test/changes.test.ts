// Slice 45: the list of changes. A release without one for its version cannot be built, each tarball carries the part
// about its own package, and the version in the repository is never that of a published package with other code.
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { describe, expect, it } from "vitest";
import { REPO_ROOT } from "../../gate/src/paths.ts";
import { CHANGES_FILE, changesFor, readChanges } from "../src/changes.ts";
import { RELEASED_PACKAGES, SDK_PACKAGES, sdkPackage } from "../src/packages.ts";
import { sdkVersion } from "../src/stage.ts";

const list = readFileSync(join(REPO_ROOT, CHANGES_FILE), "utf8");
const sections = (said = "- One.") => RELEASED_PACKAGES.map((pkg) => `### ${pkg.name}\n\n${said}\n`).join("\n");
const sample = `# What changed\n\nAn introduction.\n\n## 0.10.0\n\n### Upgrading\n\n- Do this.\n\n${sections("- Ten.")}\n## 0.9.1\n\n${sections()}`;

describe("the list of changes", () => {
  it("has the version of the packages on top, and every released version below it", () => {
    const versions = readChanges(list).versions.map((entry) => entry.version);
    expect(versions[0]).toBe(sdkVersion());
    const released = readdirSync(join(REPO_ROOT, "releases")).filter((name) => /^\d/.test(name));
    expect(released.length).toBeGreaterThan(1);
    expect(versions).toEqual(expect.arrayContaining(released));
  });

  it("gives a package its own part of each version and what all have to do, and nothing about the others", () => {
    const text = changesFor(sdkPackage("guard"), "0.10.0", sample);
    expect(text).toBe(
      "# What changed\n\nAn introduction.\n\nThis copy holds what concerns `@antireverse/guard`. The whole list: https://github.com/imransetiadi/antireverse/blob/main/CHANGELOG.md\n\n## 0.10.0\n\n### Upgrading\n\n- Do this.\n\n### @antireverse/guard\n\n- Ten.\n\n## 0.9.1\n\n### @antireverse/guard\n\n- One.\n",
    );
  });

  it("refuses a list that does not begin with the version that is built", () => {
    expect(() => changesFor(sdkPackage("guard"), "0.11.0", sample)).toThrow(
      /CHANGELOG\.md begins with 0\.10\.0, not with 0\.11\.0: write what changed/,
    );
    expect(() => readChanges("# What changed\n")).toThrow(/names no version/);
  });

  it.each([
    [
      "a version without one of the packages",
      sample.replace("### @antireverse/harden\n\n- Ten.\n", ""),
      /0\.10\.0 does not say what changed in @antireverse\/harden/,
    ],
    [
      "a package without a word",
      sample.replace("### @antireverse/harden\n\n- Ten.\n", "### @antireverse/harden\n"),
      /0\.10\.0 does not say what changed in @antireverse\/harden/,
    ],
    [
      "a heading that is none of theirs",
      sample.replace("### Upgrading", "### Upgrade"),
      /0\.10\.0 has a part named "Upgrade"/,
    ],
    [
      "a part twice",
      `${sample}\n### @antireverse/guard\n\n- Again.\n`,
      /0\.9\.1 has two parts named "@antireverse\/guard"/,
    ],
    ["versions out of order", sample.replace("## 0.9.1", "## 0.10.1"), /0\.10\.1 stands below 0\.10\.0/],
    ["a version twice", sample.replace("## 0.9.1", "## 0.10.0"), /0\.10\.0 stands below 0\.10\.0/],
    ["what is not a version", sample.replace("## 0.9.1", "## Unreleased"), /"Unreleased" is not a version/],
    [
      "text before the first part",
      sample.replace("## 0.9.1\n", "## 0.9.1\n\nStray.\n"),
      /0\.9\.1 has text outside its parts/,
    ],
    [
      "a link that works in the repository only",
      sample.replace("- Do this.", "- Read [this](docs/shield.md)."),
      /a link to docs\/shield\.md/,
    ],
    [
      "the same link with its address elsewhere",
      sample.replace("- Do this.", "- Read [this].\n\n[this]: docs/a.md"),
      /HTML or a link/,
    ],
    ["the same link as HTML", sample.replace("- Do this.", '- Read <a href="docs/a.md">this</a>.'), /HTML or a link/],
    ["what nobody sees", sample.replace("- Ten.", "<!-- what changed? -->"), /HTML or a link/],
    ["what is still to be written", sample.replace("- Ten.", "- TODO"), /has "TODO"/],
    ["an upgrade that says nothing", sample.replace("- Do this.\n", ""), /0\.10\.0 has an empty part "Upgrading"/],
    ["a merge that was not finished", sample.replace("- Do this.", "<<<<<<< HEAD\n- Do this."), /has "<<<<<<<"/],
    [
      "a block of code, whose lines may look like headings",
      sample.replace("- Do this.", "```\n## 0.9.9\n```"),
      /has "```"/,
    ],
    ["a version with a space before it", sample.replace("## 0.9.1", " ## 0.9.1"), /the heading " ## 0\.9\.1"/],
    ["a version as a title", sample.replace("## 0.9.1", "# 0.9.1"), /the heading "# 0\.9\.1"/],
    ["a heading within a part", sample.replace("- Do this.", "#### First\n\n- Do this."), /the heading "#### First"/],
  ])("refuses %s", (_what, text, reason) => {
    expect(text).not.toBe(sample);
    expect(() => readChanges(text)).toThrow(reason);
  });

  it("takes code for code", () => {
    const text = sample.replace("- Do this.", "- `list[0](x)`, `<script>` and `# one` are code; 1 < 2.");
    expect(readChanges(text).versions[0]?.parts.get("Upgrading")).toContain("`list[0](x)`");
  });
});

describe("the version in the repository", () => {
  it("is not the newest published one while the code of a package differs from it", () => {
    const newest = readdirSync(join(REPO_ROOT, "releases"))
      .filter((name) => /^\d/.test(name))
      .sort((a, b) => a.localeCompare(b, "en", { numeric: true }))
      .at(-1) as string;
    const manifest = JSON.parse(readFileSync(join(REPO_ROOT, "releases", newest, "sdk-manifest.json"), "utf8"));
    const git = (...args: string[]) => execFileSync("git", args, { cwd: REPO_ROOT, encoding: "utf8" });
    const folders = SDK_PACKAGES.map((pkg) => `packages/${pkg.short}/src`);
    // What a package needs, runs on and exports is what customers meet as much as its code is.
    const described = SDK_PACKAGES.map((pkg) => `packages/${pkg.short}/package.json`).filter((file) => {
      const { version: _was, ...then } = JSON.parse(git("show", `${manifest.source.commit}:${file}`));
      const { version: _is, ...now } = JSON.parse(readFileSync(join(REPO_ROOT, file), "utf8"));
      return !isDeepStrictEqual(then, now);
    });
    const changed = [
      git("diff", "--name-only", manifest.source.commit, "--", ...folders).trim(),
      git("ls-files", "--others", "--exclude-standard", "--", ...folders).trim(),
      ...described,
    ]
      .filter((files) => files !== "")
      .join("\n");
    const order = sdkVersion().localeCompare(newest, "en", { numeric: true });
    expect(
      order > 0 || (order === 0 && changed === ""),
      `raise the version of the packages and open its section in ${CHANGES_FILE}: these differ from ${newest}:\n${changed}`,
    ).toBe(true);
  });
});
