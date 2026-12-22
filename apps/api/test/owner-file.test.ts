// Slice 31a: the API's key files are opened once, so the file whose permissions are tightened is the file that is read.
import { chmodSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { readOwnerOnly } from "../src/owner-file.ts";

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "airverse-owner-file-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe("readOwnerOnly", () => {
  it.each([0o644, 0o640, 0o604, 0o660])("reads a file and closes it to everyone else (from %o)", (mode) => {
    const file = join(dir, "key.json");
    writeFileSync(file, "text ✓");
    chmodSync(file, mode);
    expect(readOwnerOnly(file)).toBe("text ✓");
    expect(statSync(file).mode & 0o777).toBe(0o600);
  });

  it("leaves a stricter mode as it is", () => {
    const file = join(dir, "key.json");
    writeFileSync(file, "text");
    chmodSync(file, 0o400);
    expect(readOwnerOnly(file)).toBe("text");
    expect(statSync(file).mode & 0o777).toBe(0o400);
  });

  it("throws the system's error, by its code, for a missing file and for a folder", () => {
    const code = (path: string) => {
      try {
        readOwnerOnly(path);
      } catch (error) {
        return (error as NodeJS.ErrnoException).code;
      }
    };
    expect(code(join(dir, "none.json"))).toBe("ENOENT");
    expect(code(dir)).toBe("EISDIR");
  });
});
