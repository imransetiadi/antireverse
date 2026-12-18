import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { forHost, MACOS_E2E_FILES } from "../../../vitest.sandbox.ts";

const project = (name: string, include: string[], exclude?: string[]) => ({
  test: { name, include, ...(exclude === undefined ? {} : { exclude }) },
});

describe("CI host split (vitest.sandbox.ts)", () => {
  it("lists only end-to-end files that exist", () => {
    for (const file of MACOS_E2E_FILES) {
      expect(existsSync(fileURLToPath(new URL(`../../../tests/e2e/${file}`, import.meta.url)))).toBe(true);
    }
  });

  it("keeps everything when no half is named", () => {
    const all = [project("guard", ["a"]), project("prove", ["b"])];
    expect(forHost(all, undefined)).toEqual(all);
  });

  it("puts prove on macOS only and the rest on Linux", () => {
    const all = [project("guard", ["a"]), project("prove", ["b"]), project("prove-timing", ["c"])];
    expect(forHost(all, "linux").map((p) => p.test.name)).toEqual(["guard"]);
    expect(forHost(all, "macos").map((p) => p.test.name)).toEqual(["prove", "prove-timing"]);
  });

  it("splits the end-to-end files with no file in both halves", () => {
    const late = "campaign-model.http.test.ts";
    const e2e = [project("e2e", ["*.test.ts"], [late]), project("e2e-timing", [late, "slo.http.test.ts"])];
    const linux = forHost(e2e, "linux");
    expect(linux[0]?.test.exclude).toEqual([late, ...MACOS_E2E_FILES]);
    const mac = forHost(e2e, "macos");
    expect(mac[0]?.test.include).toEqual([...MACOS_E2E_FILES]);
    expect(mac[0]?.test.exclude).toEqual([late]);
    expect(mac[1]?.test.include).toEqual([late]);
  });
});
