// Slice 27b, from the independent review of slice 28f: the list of released SDK versions the upgrade check runs
// (fixtures/published.ts) never leaves a release out in silence.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { releasedVersions } from "./fixtures/published.ts";

const root = mkdtempSync(join(tmpdir(), "airverse-releases-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

const release = (name: string, manifest = true) => {
  mkdirSync(join(root, "releases", name), { recursive: true });
  if (manifest) writeFileSync(join(root, "releases", name, "sdk-manifest.json"), "{}");
};

describe("releasedVersions", () => {
  it("lists the releases of this repository", () => {
    expect(releasedVersions()).toEqual(expect.arrayContaining(["0.1.0", "0.2.0"]));
  });

  it("lists every folder named like a version, in order, and no other", () => {
    for (const name of ["0.10.0", "0.2.0", "1.0.0-rc.1"]) release(name);
    release("placeholder-antireverse", false);
    expect(releasedVersions(root)).toEqual(["0.2.0", "0.10.0", "1.0.0-rc.1"]);
  });

  it("refuses a release folder without its manifest", () => {
    release("0.3.0", false);
    expect(() => releasedVersions(root)).toThrow("releases/0.3.0 has no sdk-manifest.json");
  });
});
