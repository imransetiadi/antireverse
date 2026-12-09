// The published 0.1.0 code of Guard and Shield, for tests that must keep proving what pages and servers in the field
// run (slice 18i, step E). The 0.1.0 tarballs were built from commit `source.commit` of releases/0.1.0/sdk-manifest.json
// with a clean working tree; Guard's tarball holds its src files as they are (kind "copy"), Shield's their compiled
// form. No tarball is kept in the repository, so the sources are taken from that commit with `git archive` into a
// temporary folder and imported from there (Shield's TypeScript through Vitest's transform). The workspace packages
// are the next version (0.2.0) and are not used.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

type GuardModule = typeof import("@antireverse/guard");
type ShieldModule = typeof import("@antireverse/shield-node");

const ROOT = join(import.meta.dirname, "../../..");

/** The commit the 0.1.0 release record names. */
export function publishedCommit(): string {
  const manifest = JSON.parse(readFileSync(join(ROOT, "releases/0.1.0/sdk-manifest.json"), "utf8")) as {
    source: { commit: string; dirty: boolean };
    packages: { name: string; version: string }[];
  };
  if (manifest.source.dirty) throw new Error("the 0.1.0 record names a dirty tree");
  return manifest.source.commit;
}

/** Imports Guard 0.1.0 and Shield 0.1.0 from the released commit. `close()` removes the temporary folder. */
export async function loadPublished(): Promise<{
  guard: GuardModule;
  shield: ShieldModule;
  commit: string;
  close(): void;
}> {
  const commit = publishedCommit();
  const dir = mkdtempSync(join(tmpdir(), "airverse-published-0.1.0-"));
  try {
    const archive = execFileSync(
      "git",
      ["archive", "--format=tar", commit, "packages/guard/src", "packages/shield-node/src"],
      {
        cwd: ROOT,
        maxBuffer: 64 * 1024 * 1024,
      },
    );
    execFileSync("tar", ["-x", "-C", dir], { input: archive });
    const at = (path: string) => pathToFileURL(join(dir, path)).href;
    const guard = (await import(/* @vite-ignore */ at("packages/guard/src/index.js"))) as GuardModule;
    const shield = (await import(/* @vite-ignore */ at("packages/shield-node/src/index.ts"))) as ShieldModule;
    if ((shield.SDK_VERSION as string) !== "0.1.0")
      throw new Error(`Shield of ${commit} is ${shield.SDK_VERSION}, not 0.1.0`);
    return { guard, shield, commit, close: () => rmSync(dir, { recursive: true, force: true }) };
  } catch (error) {
    rmSync(dir, { recursive: true, force: true });
    throw error;
  }
}
