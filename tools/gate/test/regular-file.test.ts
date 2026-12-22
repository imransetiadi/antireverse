// Slice 31a: the release tools check and read one opened file, so what was checked is what is read.
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { readRegular } from "../src/regular-file.ts";

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "airverse-regular-"));
  writeFileSync(join(dir, "file"), "1234");
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe("readRegular", () => {
  it("reads a regular file whose size is accepted", () => {
    const read = readRegular(join(dir, "file"), (size) => size === 4);
    expect(read.state === "read" && read.bytes.toString()).toBe("1234");
  });

  it("does not read a file whose size is refused, and says the size", () => {
    expect(readRegular(join(dir, "file"), (size) => size < 4)).toEqual({ state: "size", size: 4 });
  });

  it("says that a file is missing", () => {
    expect(readRegular(join(dir, "none"))).toEqual({ state: "missing" });
  });

  it("refuses a symbolic link, a folder and a pipe, without waiting for a writer", () => {
    symlinkSync(join(dir, "file"), join(dir, "link"));
    symlinkSync(join(dir, "none"), join(dir, "dangling"));
    mkdirSync(join(dir, "folder"));
    execFileSync("mkfifo", [join(dir, "pipe")]);
    for (const name of ["link", "dangling", "folder", "pipe"])
      expect(readRegular(join(dir, name)), name).toEqual({ state: "not-regular" });
  });
});
