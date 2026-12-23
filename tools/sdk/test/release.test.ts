// Slice 23b: the release build. Three packages — Shield, Guard, Harden — packed so that the owner can publish them:
// no `private`, public metadata, a README for the npm page, a signed manifest of exactly those files. Nothing here
// publishes; the checks that talk to a registry talk to a loopback one. The ordinary pack stays private.
import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, cpSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { beforeAll, describe, expect, it } from "vitest";
import { REPO_ROOT } from "../../gate/src/paths.ts";
import { type GateKey, loadOrCreateKey } from "../../gate/src/sign.ts";
import { CHANGES_FILE, changesFor } from "../src/changes.ts";
import { checkCommand } from "../src/check-command.ts";
import { exec } from "../src/exec.ts";
import { artifactFile, MANIFEST_FILE, type SdkManifest, verifyArtifacts, writeManifest } from "../src/manifest.ts";
import { npmPack } from "../src/pack.ts";
import { PUBLIC_REPOSITORY, RELEASED_PACKAGES, SDK_PACKAGES, sdkPackage } from "../src/packages.ts";
import { buildAndPack, type PackResult } from "../src/pipeline.ts";
import { publishedCheck, releaseCheck, shellQuote } from "../src/publish.ts";
import { INTEGRITY_FILE, recordCheck, writeRecord } from "../src/record.ts";
import { startRegistry } from "../src/registry.ts";
import { normaliseRemote, type ReleaseInfo, releaseState } from "../src/release.ts";
import { BUILD_MARKER, TEMP_PREFIX } from "../src/safe.ts";
import { sdkVersion } from "../src/stage.ts";
import { tarFile, tarNames } from "../src/tar.ts";
import { filesOf, layoutIn, tempBase } from "./helpers.ts";

const base = tempBase("release");
const layout = layoutIn(base, "pack");
const again = layoutIn(base, "again");
const ordinary = layoutIn(base, "ordinary");
/** The project's public repository: the one a release may name (pinned in packages.ts), whatever this checkout's origin is. */
const repository = PUBLIC_REPOSITORY;
/** The version of the packages in this checkout. */
const version = sdkVersion();
const commit = "c".repeat(40);
let key: GateKey;
let info: ReleaseInfo;
let released: PackResult;
let private_: PackResult;

const git = (cwd: string, ...args: string[]) =>
  exec("git", ["-c", "user.name=Test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false", ...args], {
    cwd,
  });
/** The source files of the four packages as the working tree has them: what a release commit would track. */
function workingTreeSources(): string[] {
  return SDK_PACKAGES.flatMap((pkg) =>
    filesOf(join(REPO_ROOT, "packages", pkg.short, "src")).map((file) => `packages/${pkg.short}/src/${file}`),
  );
}
const packedManifest = (path: string) =>
  JSON.parse(tarFile(gunzipSync(readFileSync(path)), "package/package.json").toString("utf8")) as Record<
    string,
    unknown
  >;
const packedReadme = (result: PackResult, short: string) => {
  const tarball = result.tarballs.find((t) => t.name === sdkPackage(short).name);
  return tarFile(gunzipSync(readFileSync(tarball?.path as string)), "package/README.md").toString("utf8");
};

beforeAll(async () => {
  key = loadOrCreateKey(join(base, "keys/gate-key.json"));
  info = { repository, commit, tracked: workingTreeSources() };
  released = await buildAndPack(layout, { key, release: info });
  private_ = await buildAndPack(ordinary, { key });
});

describe("versions (D-144)", () => {
  it("the four packages are one version, Shield says so in what it sends, and the protocol stays private and is not released", () => {
    for (const pkg of SDK_PACKAGES) {
      const manifest = JSON.parse(readFileSync(join(REPO_ROOT, "packages", pkg.short, "package.json"), "utf8"));
      expect(manifest.version, pkg.short).toBe(version);
      expect(manifest.private, pkg.short).toBe(true);
    }
    expect(readFileSync(join(REPO_ROOT, "packages/shield-node/src/types.ts"), "utf8")).toContain(
      `export const SDK_VERSION = "${version}";`,
    );
    expect(RELEASED_PACKAGES.map((pkg) => pkg.name)).toEqual([
      "@antireverse/shield-node",
      "@antireverse/guard",
      "@antireverse/harden",
    ]);
    const lock = JSON.parse(readFileSync(join(REPO_ROOT, "package-lock.json"), "utf8")) as {
      packages: Record<string, { version?: string }>;
    };
    for (const pkg of SDK_PACKAGES) expect(lock.packages[`packages/${pkg.short}`]?.version, pkg.short).toBe(version);
  });
});

describe("the origin remote as a public URL", () => {
  it("normalises https and ssh forms to https without .git", () => {
    expect(normaliseRemote("https://github.com/acme/airverse.git")).toBe("https://github.com/acme/airverse");
    expect(normaliseRemote("https://github.com/acme/airverse")).toBe("https://github.com/acme/airverse");
    expect(normaliseRemote("git@github.com:acme/airverse.git")).toBe("https://github.com/acme/airverse");
    expect(normaliseRemote("ssh://git@github.com/acme/airverse.git")).toBe("https://github.com/acme/airverse");
    expect(normaliseRemote("https://github.com/acme/airverse.git\n")).toBe("https://github.com/acme/airverse");
  });

  it("refuses a remote that holds credentials, without repeating them, and anything that is not a repository URL", () => {
    for (const remote of [
      "https://alice:s3cr3t-token@github.com/acme/airverse.git",
      "https://ghp_abcdefghijklmnop@github.com/acme/airverse.git",
      "https://x-access-token:ghs_secretvalue@github.com/acme/airverse",
    ]) {
      let message = "";
      try {
        normaliseRemote(remote);
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message).toMatch(/holds credentials/);
      expect(message).not.toMatch(/s3cr3t|ghp_|ghs_|alice/);
    }
    for (const remote of [
      "",
      "/local/path/repo.git",
      "file:///repo.git",
      "http://github.com/acme/airverse.git",
      "https://github.com/acme",
      "https://github.com/acme/airverse/extra/path",
    ]) {
      expect(() => normaliseRemote(remote), remote).toThrow(/not a repository URL|must be https/);
    }
  });
});

describe("what the release command refuses (on small repositories of its own)", () => {
  /** A repository with one commit, the packages' source folders, an origin remote and origin/main at that commit. */
  async function repo(name: string, remote = `${PUBLIC_REPOSITORY}.git`): Promise<string> {
    const dir = join(base, "repos", name);
    mkdirSync(dir, { recursive: true });
    await git(dir, "init", "-q", "-b", "main");
    writeFileSync(join(dir, "a.txt"), "one\n");
    writeFileSync(join(dir, ".gitignore"), "node_modules\n.env*\ndist/\n");
    for (const pkg of SDK_PACKAGES) {
      mkdirSync(join(dir, "packages", pkg.short, "src"), { recursive: true });
      writeFileSync(join(dir, "packages", pkg.short, "src/index.ts"), "export const one = 1;\n");
    }
    await git(dir, "add", ".");
    await git(dir, "commit", "-q", "-m", "one");
    await git(dir, "remote", "add", "origin", remote);
    await git(dir, "update-ref", "refs/remotes/origin/main", "HEAD");
    return dir;
  }

  it("accepts a clean tree whose HEAD is origin/main, and says which commit and repository", async () => {
    const dir = await repo("clean");
    const head = (await git(dir, "rev-parse", "HEAD")).stdout.trim();
    expect(await releaseState(dir)).toEqual({
      repository: PUBLIC_REPOSITORY,
      commit: head,
      tracked: SDK_PACKAGES.map((pkg) => `packages/${pkg.short}/src/index.ts`).sort(),
    });
  });

  it("refuses uncommitted changes: a changed file, a staged file, an untracked file", async () => {
    const changed = await repo("changed");
    appendFileSync(join(changed, "a.txt"), "two\n");
    await expect(releaseState(changed)).rejects.toThrow(/uncommitted changes[\s\S]*a\.txt/);
    const staged = await repo("staged");
    writeFileSync(join(staged, "b.txt"), "b\n");
    await git(staged, "add", "b.txt");
    await expect(releaseState(staged)).rejects.toThrow(/uncommitted changes[\s\S]*b\.txt/);
    const untracked = await repo("untracked");
    writeFileSync(join(untracked, "c.txt"), "c\n");
    await expect(releaseState(untracked)).rejects.toThrow(/uncommitted changes[\s\S]*c\.txt/);
  });

  it("refuses a HEAD that is not origin/main: ahead of it, behind it, or with no origin/main known", async () => {
    const ahead = await repo("ahead");
    writeFileSync(join(ahead, "a.txt"), "two\n");
    await git(ahead, "commit", "-q", "-am", "two");
    await expect(releaseState(ahead)).rejects.toThrow(/HEAD .* is not origin\/main/);
    const behind = await repo("behind");
    writeFileSync(join(behind, "a.txt"), "two\n");
    await git(behind, "commit", "-q", "-am", "two");
    await git(behind, "update-ref", "refs/remotes/origin/main", "HEAD");
    await git(behind, "reset", "-q", "--hard", "HEAD~1");
    await expect(releaseState(behind)).rejects.toThrow(/HEAD .* is not origin\/main/);
    const unknown = await repo("unknown");
    await git(unknown, "update-ref", "-d", "refs/remotes/origin/main");
    await expect(releaseState(unknown)).rejects.toThrow(/origin\/main is not known here.*git fetch origin/);
  });

  it("refuses a remote with credentials and a folder that is not a repository, and never fetches", async () => {
    const secret = await repo("secret", PUBLIC_REPOSITORY.replace("https://", "https://bob:hunter2token@"));
    await expect(releaseState(secret)).rejects.toThrow(/holds credentials/);
    await expect(releaseState(secret)).rejects.not.toThrow(/hunter2token/);
    mkdirSync(join(base, "repos/plain"), { recursive: true });
    await expect(releaseState(join(base, "repos/plain"))).rejects.toThrow(/not a git repository|no commit/);
    const source = readFileSync(join(REPO_ROOT, "tools/sdk/src/release.ts"), "utf8");
    expect(source).not.toMatch(/"(fetch|pull|push)"/);
  });
});

// Review S2: `git status` does not show an ignored file, and a tracked file can be hidden from it. Each would have
// been compiled or copied into a tarball while the tree read as clean.
describe("what a clean `git status` hides (on small repositories of its own)", () => {
  async function repo(name: string): Promise<string> {
    const dir = join(base, "hidden", name);
    mkdirSync(dir, { recursive: true });
    await git(dir, "init", "-q", "-b", "main");
    writeFileSync(join(dir, ".gitignore"), "node_modules\n.env*\ndist/\n");
    for (const pkg of SDK_PACKAGES) {
      mkdirSync(join(dir, "packages", pkg.short, "src"), { recursive: true });
      writeFileSync(join(dir, "packages", pkg.short, "src/index.ts"), "export const one = 1;\n");
    }
    await git(dir, "add", ".");
    await git(dir, "commit", "-q", "-m", "one");
    await git(dir, "remote", "add", "origin", `${PUBLIC_REPOSITORY}.git`);
    await git(dir, "update-ref", "refs/remotes/origin/main", "HEAD");
    return dir;
  }

  it("refuses an ignored file in a package's source folder: an .env file, a file under an ignored dist folder", async () => {
    const env = await repo("env");
    writeFileSync(join(env, "packages/guard/src/.env.local"), "SECRET=1\n");
    expect((await git(env, "status", "--porcelain")).stdout).toBe("");
    await expect(releaseState(env)).rejects.toThrow(/git ignores[\s\S]*packages\/guard\/src\/\.env\.local/);
    const nested = await repo("nested");
    mkdirSync(join(nested, "packages/shield-node/src/dist"));
    writeFileSync(join(nested, "packages/shield-node/src/dist/extra.ts"), "export const extra = 1;\n");
    expect((await git(nested, "status", "--porcelain")).stdout).toBe("");
    await expect(releaseState(nested)).rejects.toThrow(/git ignores[\s\S]*packages\/shield-node\/src\/dist\/extra\.ts/);
    // The protocol's folder counts too: Harden carries its compiled files.
    const vendored = await repo("vendored");
    writeFileSync(join(vendored, "packages/protocol/src/.env"), "x\n");
    await expect(releaseState(vendored)).rejects.toThrow(/packages\/protocol\/src\/\.env/);
  });

  it("refuses a tracked file that git was told not to look at: skip-worktree, assume-unchanged", async () => {
    const skip = await repo("skip");
    await git(skip, "update-index", "--skip-worktree", "packages/harden/src/index.ts");
    writeFileSync(join(skip, "packages/harden/src/index.ts"), "export const one = 2; // not what was committed\n");
    expect((await git(skip, "status", "--porcelain")).stdout).toBe("");
    await expect(releaseState(skip)).rejects.toThrow(
      /skip-worktree or assume-unchanged[\s\S]*packages\/harden\/src\/index\.ts/,
    );
    const assume = await repo("assume");
    await git(assume, "update-index", "--assume-unchanged", "packages/guard/src/index.ts");
    writeFileSync(join(assume, "packages/guard/src/index.ts"), "export const one = 3;\n");
    await expect(releaseState(assume)).rejects.toThrow(
      /skip-worktree or assume-unchanged[\s\S]*packages\/guard\/src\/index\.ts/,
    );
  });

  it("an ignored file elsewhere (node_modules, a dist folder at the root) does not stop a release", async () => {
    const dir = await repo("elsewhere");
    mkdirSync(join(dir, "node_modules/x"), { recursive: true });
    writeFileSync(join(dir, "node_modules/x/index.js"), "");
    mkdirSync(join(dir, "dist"));
    writeFileSync(join(dir, "dist/old.tgz"), "");
    await expect(releaseState(dir)).resolves.toMatchObject({ repository: PUBLIC_REPOSITORY });
  });

  it("refuses an origin that is not the project's repository", async () => {
    const dir = await repo("other-origin");
    await git(dir, "remote", "set-url", "origin", "https://github.com/someone-else/antireverse.git");
    await expect(releaseState(dir)).rejects.toThrow(
      /origin is https:\/\/github\.com\/someone-else\/antireverse, not the project's repository/,
    );
  });
});

// Review S2, second half: what ships is what the release commit tracks, not what lies in the folder.
describe("a release ships only files of tracked sources", () => {
  it("a compiled file whose source the commit does not track stops the release: nothing is packed", async () => {
    const layoutStray = layoutIn(base, "stray");
    const tracked = workingTreeSources().filter((file) => file !== "packages/guard/src/signals.js");
    await expect(buildAndPack(layoutStray, { key, release: { repository, commit, tracked } })).rejects.toThrow(
      /@antireverse\/guard: dist\/signals\.js would ship, but packages\/guard\/src\/signals\.js is not tracked at the release commit/,
    );
    expect(existsSync(layoutStray.release)).toBe(false);
    const layoutTs = layoutIn(base, "stray-ts");
    const withoutTs = workingTreeSources().filter((file) => file !== "packages/shield-node/src/uuidv7.ts");
    await expect(buildAndPack(layoutTs, { key, release: { repository, commit, tracked: withoutTs } })).rejects.toThrow(
      /@antireverse\/shield-node: dist\/uuidv7\.js would ship, but packages\/shield-node\/src\/uuidv7\.ts is not tracked/,
    );
    // The protocol Harden carries is held to the same rule.
    const layoutVendored = layoutIn(base, "stray-vendored");
    const withoutProtocol = workingTreeSources().filter((file) => file !== "packages/protocol/src/slo.ts");
    await expect(
      buildAndPack(layoutVendored, { key, release: { repository, commit, tracked: withoutProtocol } }),
    ).rejects.toThrow(
      /@antireverse\/harden: dist\/_protocol\/slo\.(d\.ts|js) would ship, but packages\/protocol\/src\/slo\.ts is not tracked/,
    );
  });

  it("the release built from the full list has, in each tarball, a file for a tracked source and nothing else", () => {
    const tracked = new Set(info.tracked);
    for (const tarball of released.tarballs) {
      const pkg = sdkPackage(tarball.name);
      const entries = tarNames(gunzipSync(readFileSync(tarball.path))).filter((name) =>
        name.startsWith("package/dist/"),
      );
      expect(entries.length, pkg.short).toBeGreaterThan(5);
      for (const entry of entries) {
        const rel = entry.slice("package/dist/".length);
        const vendored = rel.startsWith("_protocol/");
        const short = vendored ? "protocol" : pkg.short;
        const file = vendored ? rel.slice("_protocol/".length) : rel;
        const source = pkg.kind === "copy" && !vendored ? file : file.replace(/\.d\.ts$|\.js$/, ".ts");
        expect(tracked.has(`packages/${short}/src/${source}`), `${pkg.short}: ${entry}`).toBe(true);
      }
    }
  });
});

describe("the release folder", () => {
  it("holds exactly three tarballs, their bills of materials, the manifest and the marker; the protocol is not there", () => {
    const version = sdkVersion();
    expect(released.tarballs.map((t) => t.file)).toEqual(
      ["shield-node", "guard", "harden"].map((n) => `antireverse-${n}-${version}.tgz`),
    );
    expect(filesOf(layout.release)).toEqual(
      [BUILD_MARKER, MANIFEST_FILE, ...released.manifest.packages.flatMap((p) => [p.tarball.file, p.sbom.file])].sort(),
    );
    expect(filesOf(layout.release).join(" ")).not.toMatch(/protocol/);
    // The ordinary folder of this layout was not written by the release, and the release wrote no ordinary folder.
    expect(existsSync(layout.out)).toBe(false);
    expect(existsSync(ordinary.release)).toBe(false);
  });

  it("each packed manifest can be published: no private, public access, and the public metadata of the project", () => {
    for (const tarball of released.tarballs) {
      const pkg = sdkPackage(tarball.name);
      const manifest = packedManifest(tarball.path);
      expect("private" in manifest, pkg.short).toBe(false);
      expect(manifest.publishConfig, pkg.short).toEqual({ access: "public" });
      expect(manifest.name).toBe(pkg.name);
      expect(manifest.version).toBe(version);
      expect(manifest.description).toBe(pkg.description);
      expect(manifest.license).toBe("Apache-2.0");
      expect(manifest.repository).toEqual({
        type: "git",
        url: `git+${repository}.git`,
        directory: `packages/${pkg.short}`,
      });
      expect(manifest.homepage).toBe(`${repository}/blob/main/${pkg.guide}`);
      expect(manifest.bugs).toEqual({ url: `${repository}/issues` });
      expect((manifest.keywords as string[]).length, pkg.short).toBeGreaterThanOrEqual(3);
      expect(manifest.keywords).toContain("airverse");
      expect(manifest.files).toEqual(["dist", "NOTICE", CHANGES_FILE]);
      expect(manifest.type).toBe("module");
      expect(Object.keys(manifest.dependencies as object).filter((name) => name.startsWith("@antireverse/"))).toEqual(
        [],
      );
      expect(JSON.stringify(manifest)).not.toMatch(/devDependencies|"scripts"|src\/|workspace/);
    }
    const manifest = (short: string) =>
      packedManifest(released.tarballs.find((t) => t.name === sdkPackage(short).name)?.path as string);
    expect(manifest("shield-node").engines).toEqual({ node: ">=22.12" });
    expect(manifest("guard").engines).toEqual({ node: ">=22.12" });
    expect(manifest("harden").engines).toEqual({ node: "^22.18.0 || >=24.11.0" });
    expect(manifest("harden").bin).toEqual({ antireverse: "./dist/cli.js" });
    expect(manifest("shield-node").dependencies).toEqual({});
    expect(manifest("guard").dependencies).toEqual({});
  });

  it("the ordinary pack is as it was: four tarballs, every one private, none with release metadata", () => {
    expect(private_.tarballs.map((t) => t.name)).toEqual(SDK_PACKAGES.map((pkg) => pkg.name));
    for (const tarball of private_.tarballs) {
      const manifest = packedManifest(tarball.path);
      expect(manifest.private, tarball.name).toBe(true);
      for (const field of ["publishConfig", "repository", "homepage", "bugs", "keywords"])
        expect(field in manifest, `${tarball.name} ${field}`).toBe(false);
      expect(Object.keys(manifest)).toEqual([
        "name",
        "version",
        "private",
        "description",
        "license",
        "type",
        ...(tarball.name.endsWith("/guard") ? ["sideEffects"] : []),
        "engines",
        "exports",
        "types",
        ...(tarball.name.endsWith("/harden") ? ["bin"] : []),
        "files",
        "dependencies",
      ]);
      expect(tarFile(gunzipSync(readFileSync(tarball.path)), "package/README.md").toString("utf8")).toMatch(
        /not the package published on npm/,
      );
    }
    expect((private_.manifest as SdkManifest).kind).toBe("local");
  });

  it("the compiled files are the same in both: a release changes the manifest and the README, not the code", () => {
    for (const tarball of released.tarballs) {
      const other = private_.tarballs.find((t) => t.name === tarball.name);
      const a = gunzipSync(readFileSync(tarball.path));
      const b = gunzipSync(readFileSync(other?.path as string));
      for (const file of ["package/dist/index.js", "package/dist/index.d.ts", "package/LICENSE", "package/NOTICE"]) {
        expect(tarFile(a, file).equals(tarFile(b, file)), `${tarball.name} ${file}`).toBe(true);
      }
    }
  });

  it("each carries the list of changes of its own package, the ordinary pack's too", () => {
    for (const tarball of [...released.tarballs, ...private_.tarballs]) {
      const pkg = sdkPackage(tarball.name);
      if (!pkg.released) continue;
      const text = tarFile(gunzipSync(readFileSync(tarball.path)), `package/${CHANGES_FILE}`).toString("utf8");
      expect(text, tarball.name).toBe(changesFor(pkg, version));
      expect(text, tarball.name).toContain(`## ${version}\n`);
    }
  });

  it("a second release build of the same commit gives the same tarballs and bills of materials, byte for byte", async () => {
    const second = await buildAndPack(again, { key, release: info });
    expect(second.manifest.packages.map((p) => [p.tarball.sha256, p.sbom.sha256])).toEqual(
      released.manifest.packages.map((p) => [p.tarball.sha256, p.sbom.sha256]),
    );
  });
});

describe("the README for the npm page", () => {
  it("says what the package is, how to install it by name, and the honest status of the project", () => {
    for (const pkg of RELEASED_PACKAGES) {
      const readme = packedReadme(released, pkg.short);
      expect(readme, pkg.short).toContain(`[What changed](${repository}/blob/main/${CHANGES_FILE})`);
      expect(readme.startsWith(`# ${pkg.name}\n\n${pkg.description}\n`), pkg.short).toBe(true);
      expect(readme, pkg.short).toContain(
        pkg.short === "harden" ? "npm install --save-dev @antireverse/harden" : `npm install ${pkg.name}`,
      );
      expect(readme, pkg.short).toContain(`**Early release (${version}).**`);
      expect(readme, pkg.short).toMatch(/There is no hosted Airverse service/);
      expect(readme, pkg.short).toMatch(/you run them yourself, from the repository/);
      expect(readme, pkg.short).toMatch(/release gate is still blocked/);
      expect(readme, pkg.short).toMatch(/scripted stand-in/);
      expect(readme, pkg.short).toContain(`commit ${commit}`);
      expect(readme, pkg.short).toMatch(/## Honest limits/);
      expect(readme, pkg.short).toContain(repository);
    }
    expect(packedReadme(released, "harden")).toMatch(/obfuscation, not secrecy/);
    expect(packedReadme(released, "harden")).toMatch(/npx --no-install antireverse harden <bundle-dir>/);
    expect(packedReadme(released, "guard")).toMatch(
      /not that the client is genuine|not bot protection|does not prove/i,
    );
  });

  it("has nothing for a clone and nothing about tarballs, and every link is an absolute URL into the repository's docs", () => {
    for (const pkg of RELEASED_PACKAGES) {
      const readme = packedReadme(released, pkg.short);
      expect(readme, pkg.short).not.toMatch(
        /packages\/(shield-node|guard|harden|protocol)\/src|npx tsx|experimental-strip-types|sdk:pack|\.tgz|tarball|not published/,
      );
      const links = [...readme.matchAll(/\]\(([^)]+)\)/g)].map((m) => m[1] as string);
      for (const link of links)
        expect(link, pkg.short).toMatch(
          new RegExp(
            `^(#[a-z0-9-]+|${repository.replace(/[.]/g, "\\.")}(/blob/main/(docs/[a-z-]+\\.md|README\\.md|CHANGELOG\\.md)(#[a-z0-9-]+)?)?)$`,
          ),
        );
      expect(links.filter((link) => link.startsWith(repository)).length, pkg.short).toBeGreaterThan(0);
    }
    expect(packedReadme(released, "harden")).toContain(`](${repository}/blob/main/docs/reverse-assessment.md)`);
  });

  it("does not claim more than is true: no 'verified', no hosted service, no promise of provenance, and it names what the signature is not", () => {
    for (const pkg of RELEASED_PACKAGES) {
      const readme = packedReadme(released, pkg.short);
      expect(readme, pkg.short).not.toMatch(/production-ready|battle-tested|guarantee/i);
      // It cannot say that this version has an attestation: the text is written before anybody publishes it.
      expect(readme, pkg.short).toMatch(/`npm audit signatures` checks .* where the version has one/);
      expect(readme, pkg.short).toMatch(/that signature is not provenance/);
      expect(readme, pkg.short).toMatch(/One person approves a release/);
      expect(readme, pkg.short).not.toMatch(/without user accounts|provenance attestation from/);
    }
  });
});

// Review B1: the unscoped npm name `antireverse` is not the project's. `npx antireverse` asks the registry for it
// whenever the command is not installed locally, so no text a user reads may show it (D-146).
describe("no documented command can fetch a package by a name the project does not hold", () => {
  const BARE = /npx (?!--no-install )(?:-\S+ )*antireverse\b/;
  const texts = (): Array<[string, string]> => [
    ...RELEASED_PACKAGES.map((pkg): [string, string] => [
      `release README of ${pkg.short}`,
      packedReadme(released, pkg.short),
    ]),
    ...SDK_PACKAGES.map((pkg): [string, string] => [
      `ordinary README of ${pkg.short}`,
      packedReadme(private_, pkg.short),
    ]),
    ...[
      "README.md",
      "docs/getting-started.md",
      "docs/shield.md",
      "docs/guard.md",
      "docs/harden.md",
      "docs/reverse-assessment.md",
      "skills/airverse-setup/SKILL.md",
      "skills/airverse-setup/scripts/preflight.mjs",
    ].map((file): [string, string] => [file, readFileSync(join(REPO_ROOT, file), "utf8")]),
  ];

  it("no text shows `npx antireverse` without --no-install, `npx @antireverse/…`, or an npx that says yes", () => {
    for (const [name, text] of texts()) {
      expect(text.match(BARE)?.[0], name).toBeUndefined();
      expect(text, name).not.toMatch(/npx (?:-\S+ )*@antireverse\//);
      expect(text, name).not.toMatch(/npx (--yes|-y)\b/);
      expect(text, name).not.toMatch(/"npx",\s*"antireverse"/);
    }
    // The pattern itself: it finds the bare form and passes the safe one. (Written with match: the gate takes a
    // string literal handed to a RegExp's test method for the name of a test.)
    expect("npx antireverse harden".match(BARE)).not.toBeNull();
    expect("npx --no-install antireverse harden".match(BARE)).toBeNull();
  });

  it("Harden's READMEs show the safe form in every command, and say in one sentence why", () => {
    for (const result of [released, private_]) {
      const readme = packedReadme(result, "harden");
      expect(readme.match(/npx --no-install antireverse/g)?.length).toBeGreaterThanOrEqual(9);
      expect(readme).toMatch(
        /`--no-install` makes npx run only the copy installed in your project: it never downloads or runs a package named `antireverse` from the registry/,
      );
    }
    expect(readFileSync(join(REPO_ROOT, "docs/harden.md"), "utf8")).toMatch(
      /never downloads or runs a package named `antireverse`/,
    );
  });

  it("nothing in a packed README is about the repository's own furniture", () => {
    for (const [name, text] of texts().slice(0, RELEASED_PACKAGES.length + SDK_PACKAGES.length)) {
      expect(text, name).not.toMatch(/reference target|this repository/);
    }
    expect(packedReadme(released, "shield-node")).toMatch(/\| `AR_SHIELD_KEY` \| your code \(as in the example\) \|/);
    expect(packedReadme(released, "shield-node")).not.toMatch(/AR_API_URL/);
    expect(packedReadme(released, "harden")).toMatch(/not a commit of the Airverse repository/);
  });
});

describe("the signed release manifest", () => {
  it("covers exactly the three tarballs and their bills of materials, with the version, the commit and the repository", () => {
    const manifest = JSON.parse(readFileSync(join(layout.release, MANIFEST_FILE), "utf8")) as SdkManifest;
    expect(manifest.kind).toBe("release");
    expect(manifest.packages.map((p) => [p.name, p.version])).toEqual(
      RELEASED_PACKAGES.map((pkg) => [pkg.name, version]),
    );
    expect(manifest.source).toEqual({ commit, dirty: false });
    expect(manifest.repository).toBe(repository);
    expect(manifest.statement).toMatch(/not provenance/);
    expect(manifest.statement).toMatch(/for publication/);
    expect(manifest.statement).not.toMatch(/local build/);
    expect(manifest.packages[2]?.vendored).toEqual(["@antireverse/protocol"]);
  });

  it("sdk:verify's check accepts it, and fails when a tarball changed", () => {
    expect(verifyArtifacts(layout.release, { localFingerprint: key.fingerprint }).ok).toBe(true);
    const copy = join(base, "tampered");
    cpSync(layout.release, copy, { recursive: true });
    appendFileSync(join(copy, released.tarballs[0]?.file as string), "x");
    expect(verifyArtifacts(copy, { localFingerprint: key.fingerprint }).ok).toBe(false);
  });

  it("Harden's bill of materials names the protocol it carries by version and by the digest of the carried files", () => {
    const sbom = JSON.parse(
      readFileSync(join(layout.release, released.manifest.packages[2]?.sbom.file as string), "utf8"),
    );
    const inside = sbom.metadata.component.components as Array<{
      name: string;
      version: string;
      hashes?: unknown;
      properties: Array<{ name: string; value: string }>;
    }>;
    expect(inside).toHaveLength(1);
    expect(inside[0]).toMatchObject({ group: "@antireverse", name: "protocol", version });
    expect(inside[0]?.properties.find((p) => p.name === "airverse:vendored-files-sha256")?.value).toMatch(
      /^[0-9a-f]{64}$/,
    );
    expect(sbom.metadata.component.hashes).toEqual([
      { alg: "SHA-256", content: released.manifest.packages[2]?.tarball.sha256 },
    ]);
  });
});

describe("the owner's checks, against a loopback registry", () => {
  const work = join(base, "npm-checks");
  const options = (registry: string) => ({ registry, work, localFingerprint: key.fingerprint });
  const served = () =>
    released.tarballs.map((tarball) => ({
      manifest: packedManifest(tarball.path) as Record<string, unknown>,
      tarball,
    }));

  it("release-check: nothing is on the registry yet, so it lists every tarball and prints the commands to copy — and runs none", async () => {
    const registry = await startRegistry([]);
    try {
      const result = await releaseCheck(layout.release, options(registry.url));
      expect(result.problems).toEqual([]);
      expect(result.ok).toBe(true);
      expect(result.tarballs.map((t) => t.name)).toEqual(RELEASED_PACKAGES.map((pkg) => pkg.name));
      for (const tarball of result.tarballs) {
        const bytes = readFileSync(tarball.path);
        expect(tarball.size).toBe(bytes.length);
        expect(tarball.sha256).toBe(createHash("sha256").update(bytes).digest("hex"));
        expect(tarball.integrity).toBe(`sha512-${createHash("sha512").update(bytes).digest("base64")}`);
        expect(tarball.registry).toBe("absent");
      }
      expect(result.asked).toBe(true);
      expect(result.commands).toEqual([
        "npm login",
        ...released.tarballs.map((t) => `npm publish ${shellQuote(t.path)} --access public`),
      ]);
      // Read-only: three questions, each a GET for a name, and nothing else.
      expect(registry.requests.map((r) => r.path).sort()).toEqual(RELEASED_PACKAGES.map((pkg) => pkg.name).sort());
      expect(readFileSync(join(REPO_ROOT, "tools/sdk/src/publish.ts"), "utf8")).not.toMatch(
        /"(publish|login|adduser|token|access|link)"/,
      );
    } finally {
      await registry.close();
    }
  });

  it("release-check fails when a version is already on the registry: a published version can never be used again", async () => {
    const registry = await startRegistry(served().slice(0, 1));
    try {
      const result = await releaseCheck(layout.release, options(registry.url));
      expect(result.ok).toBe(false);
      expect(result.problems).toEqual([
        `@antireverse/shield-node@${version} is already on the registry: that version can never be published again`,
      ]);
      expect(result.commands).toEqual([]);
    } finally {
      await registry.close();
    }
  });

  it("release-check says so plainly when the registry cannot be reached, and prints no commands", async () => {
    const registry = await startRegistry([]);
    const url = registry.url;
    await registry.close();
    const result = await releaseCheck(layout.release, options(url));
    expect(result.ok).toBe(false);
    expect(result.problems.join(" ")).toMatch(/the registry could not be reached/);
    expect(result.problems.join(" ")).toMatch(/nothing was checked/i);
    expect(result.commands).toEqual([]);
  });

  it("release-check refuses the ordinary folder, a changed folder and an unknown signer before it asks any registry", async () => {
    const registry = await startRegistry([]);
    try {
      const local = await releaseCheck(ordinary.out, options(registry.url));
      expect(local.ok).toBe(false);
      expect(local.problems.join(" ")).toMatch(/not a release folder/);
      const unknown = await releaseCheck(layout.release, { registry: registry.url, work, localFingerprint: null });
      expect(unknown.ok).toBe(false);
      expect(unknown.problems.join(" ")).toMatch(/signer .* is not trusted/);
      const changed = await releaseCheck(join(base, "tampered"), options(registry.url));
      expect(changed.ok).toBe(false);
      expect(changed.problems.join(" ")).toMatch(/size|SHA-256/);
      expect(registry.requests).toEqual([]);
      for (const result of [local, unknown, changed]) {
        expect(result.commands).toEqual([]);
        expect(result.asked).toBe(false);
      }
    } finally {
      await registry.close();
    }
  });

  it("a signed release folder that holds a private tarball is refused by both checks before any registry is asked", async () => {
    // The ordinary pack's three tarballs (private) under a release manifest signed with the trusted key.
    const dir = join(base, "private-in-release");
    mkdirSync(dir, { recursive: true });
    const packages = private_.manifest.packages
      .filter((entry) => RELEASED_PACKAGES.some((pkg) => pkg.name === entry.name))
      .map((entry) => {
        for (const file of [entry.tarball.file, entry.sbom.file]) cpSync(join(ordinary.out, file), join(dir, file));
        return { ...entry, tarball: artifactFile(dir, entry.tarball.file), sbom: artifactFile(dir, entry.sbom.file) };
      });
    writeManifest(dir, { ...released.manifest, packages }, key);
    expect(verifyArtifacts(dir, { localFingerprint: key.fingerprint }).ok).toBe(true);
    const registry = await startRegistry([]);
    try {
      for (const check of [releaseCheck, publishedCheck]) {
        const result = await check(dir, options(registry.url));
        expect(result.ok).toBe(false);
        expect(
          result.problems.filter((p) => /its package\.json is private; it cannot be published/.test(p)),
        ).toHaveLength(3);
        expect(result.commands).toEqual([]);
        expect(result.asked).toBe(false);
      }
      expect(registry.requests).toEqual([]);
    } finally {
      await registry.close();
    }
  });

  it("the printed commands quote the path for a POSIX shell, whatever it holds", async () => {
    expect(shellQuote("/plain/path.tgz")).toBe("'/plain/path.tgz'");
    expect(shellQuote("it's")).toBe("'it'\\''s'");
    const awkward = join(base, "a dir with $HOME `id` !bang and 'quotes'");
    cpSync(layout.release, awkward, { recursive: true });
    const registry = await startRegistry([]);
    try {
      const result = await releaseCheck(awkward, options(registry.url));
      expect(result.ok).toBe(true);
      for (const [index, tarball] of result.tarballs.entries()) {
        const command = result.commands[index + 1] as string;
        expect(command.startsWith("npm publish '")).toBe(true);
        // A shell gives the program exactly the path: nothing is expanded, substituted or split.
        const echoed = await exec("/bin/sh", ["-c", command.replace(/^npm publish /, "printf '%s\\n' ")], {
          cwd: base,
        });
        expect(echoed.stdout).toBe(`${tarball.path}\n--access\npublic\n`);
      }
    } finally {
      await registry.close();
    }
  });

  // Observed on 2026-11-28: npm stages the first publish of a new name. The registry then lists a placeholder
  // version, 0.0.0-stage, and holds the real one back until a maintainer approves it on npmjs.com.
  it("published-check tells a staged package from a missing one: the name is there, the version is not", async () => {
    const stubDir = join(base, "stage-stub");
    mkdirSync(stubDir, { recursive: true });
    const stubManifest = {
      name: "@antireverse/guard",
      version: "0.0.0-stage",
      description: "Temporary package placeholder for staged publishing",
    };
    writeFileSync(join(stubDir, "package.json"), JSON.stringify(stubManifest));
    const [stub] = await npmPack([stubDir], join(base, "stage-out"), work);
    const items = served();
    const registry = await startRegistry([
      items[0] as (typeof items)[number],
      { manifest: stubManifest, tarball: stub as (typeof items)[number]["tarball"] },
    ]);
    try {
      const result = await publishedCheck(layout.release, options(registry.url));
      expect(result.ok).toBe(false);
      expect(result.tarballs.map((t) => t.registry)).toEqual(["same", "unlisted", "absent"]);
      expect(result.problems.sort()).toEqual([
        `@antireverse/guard: the name is on the registry but ${version} is not listed. A first publish may be staged: approve it on npmjs.com (Staged Packages), then run this again`,
        `@antireverse/harden@${version} is not on the registry`,
      ]);
      // Before publishing, a name that exists without the version is no obstacle.
      const before = await releaseCheck(
        layout.release,
        options(
          (await startRegistry([{ manifest: stubManifest, tarball: stub as (typeof items)[number]["tarball"] }])).url,
        ),
      );
      expect(before.ok).toBe(true);
      expect(before.tarballs.map((t) => t.registry)).toEqual(["absent", "unlisted", "absent"]);
    } finally {
      await registry.close();
    }
  });

  it("release-check says, after the commands, that a first publish may be staged and must be approved", async () => {
    const registry = await startRegistry([]);
    try {
      const result = await releaseCheck(layout.release, options(registry.url));
      expect(result.notes.join(" ")).toMatch(/first publish of a new package name may be staged/);
      expect(result.notes.join(" ")).toMatch(/0\.0\.0-stage/);
      expect(result.notes.join(" ")).toMatch(/approve.*npmjs\.com/);
      expect(result.notes.join(" ")).toMatch(/409.*harmless/);
      expect((await publishedCheck(layout.release, options(registry.url))).notes).toEqual([]);
    } finally {
      await registry.close();
    }
  });

  it("published-check: passes when the registry has the same bytes for all three", async () => {
    const registry = await startRegistry(served());
    try {
      const result = await publishedCheck(layout.release, options(registry.url));
      expect(result.problems).toEqual([]);
      expect(result.ok).toBe(true);
      expect(result.tarballs.every((t) => t.registry === "same")).toBe(true);
    } finally {
      await registry.close();
    }
  });

  it("published-check: fails when a package is missing, and when the registry's bytes are others", async () => {
    // Guard is not there; Harden is there with other bytes under the same name and version.
    const other = join(base, "other-harden");
    mkdirSync(other, { recursive: true });
    writeFileSync(join(other, "package.json"), JSON.stringify({ name: "@antireverse/harden", version }));
    const [different] = await npmPack([other], join(base, "other-out"), work);
    const items = served();
    const registry = await startRegistry([
      items[0] as (typeof items)[number],
      {
        manifest: { name: "@antireverse/harden", version },
        tarball: different as (typeof items)[number]["tarball"],
      },
    ]);
    try {
      const result = await publishedCheck(layout.release, options(registry.url));
      expect(result.ok).toBe(false);
      expect(result.problems.sort()).toEqual([
        `@antireverse/guard@${version} is not on the registry`,
        `@antireverse/harden@${version} on the registry has another integrity than the local tarball`,
      ]);
      expect(result.tarballs.map((t) => t.registry)).toEqual(["same", "absent", "different"]);
    } finally {
      await registry.close();
    }
  });

  // Seen on 2026-12-23: npm lists a version minutes after `npm publish` has answered, and the release run asked two
  // seconds later. It was red although every package was published with the right bytes.
  describe("published-check with a wait", () => {
    type Told = { names: string[]; answered: boolean };
    /** A clock that only the waiting moves, and what was waited for. */
    const clock = (seconds: number, during: (nth: number) => void | Promise<void> = () => {}) => {
      const waits: number[] = [];
      let at = 0;
      const told: Told[] = [];
      const wait = {
        seconds,
        now: () => at,
        sleep: async (ms: number) => {
          // A wait that does not end fails the test instead of holding it.
          if (waits.length === 50) throw new Error("the wait does not end");
          waits.push(ms);
          at += ms;
          await during(waits.length);
        },
        onWait: (waiting: Told) => void told.push(waiting),
      };
      return { wait, waits, told };
    };
    type Item = ReturnType<typeof served>[number];
    /** The name is known to the registry by an older version only. */
    const older = (name: string): Item =>
      ({
        manifest: { name, version: "0.0.1" },
        tarball: { ...released.tarballs[0], name, version: "0.0.1", file: `older-${name.replace(/\W/g, "-")}.tgz` },
      }) as Item;
    const [SHIELD, GUARD, HARDEN] = ["@antireverse/shield-node", "@antireverse/guard", "@antireverse/harden"] as const;
    /** A Harden of the same version with other bytes. */
    const otherHarden = async (folder: string): Promise<Item> => {
      const other = join(base, folder);
      mkdirSync(other, { recursive: true });
      writeFileSync(join(other, "package.json"), JSON.stringify({ name: HARDEN, version }));
      const [different] = await npmPack([other], join(base, `${folder}-out`), work);
      return { manifest: { name: HARDEN, version }, tarball: different } as Item;
    };

    it("asks again while a version is not listed yet, and passes once it is", async () => {
      const [shield, guard, harden] = served() as [Item, Item, Item];
      // Shield is listed; Guard is known by an older version; Harden is not known yet.
      const registry = await startRegistry([shield, older(GUARD)]);
      const { wait, waits, told } = clock(600, (nth) => {
        if (nth === 1) registry.add(guard);
        if (nth === 2) registry.add(harden);
      });
      try {
        const result = await publishedCheck(layout.release, { ...options(registry.url), wait });
        expect(result.problems).toEqual([]);
        expect(result.ok).toBe(true);
        expect(result.tarballs.map((t) => t.registry)).toEqual(["same", "same", "same"]);
        expect(waits).toEqual([15_000, 15_000]);
        expect(told).toEqual([
          { names: [GUARD, HARDEN], answered: true },
          { names: [HARDEN], answered: true },
        ]);
      } finally {
        await registry.close();
      }
    });

    it("does not wait when the registry lists other bytes: time does not change those", async () => {
      const [shield] = served() as [Item];
      const registry = await startRegistry([shield, await otherHarden("other-harden-wait")]);
      const { wait, waits } = clock(600);
      try {
        const result = await publishedCheck(layout.release, { ...options(registry.url), wait });
        expect(result.ok).toBe(false);
        expect(result.tarballs.map((t) => t.registry)).toEqual(["same", "absent", "different"]);
        expect(waits).toEqual([]);
      } finally {
        await registry.close();
      }
    });

    it("other bytes that are listed during the wait end it at the next question", async () => {
      const [shield, guard] = served() as [Item, Item];
      const different = await otherHarden("other-harden-later");
      const registry = await startRegistry([shield, guard]);
      const { wait, waits } = clock(600, (nth) => {
        if (nth === 1) registry.add(different);
      });
      try {
        const result = await publishedCheck(layout.release, { ...options(registry.url), wait });
        expect(result.ok).toBe(false);
        expect(result.tarballs.map((t) => t.registry)).toEqual(["same", "same", "different"]);
        expect(waits).toEqual([15_000]);
      } finally {
        await registry.close();
      }
    });

    it("the last question is asked when the time is over, and the end says what one question says", async () => {
      const registry = await startRegistry(served().slice(0, 1));
      try {
        const once = await publishedCheck(layout.release, options(registry.url));
        expect(once.ok).toBe(false);
        for (const [seconds, pauses] of [
          [40, [15_000, 15_000, 10_000]],
          [30, [15_000, 15_000]],
          [29, [15_000, 14_000]],
          [14, [14_000]],
          [1, [1000]],
        ] as const) {
          const { wait, waits } = clock(seconds);
          const result = await publishedCheck(layout.release, { ...options(registry.url), wait });
          expect(result, String(seconds)).toEqual(once);
          expect(waits, String(seconds)).toEqual(pauses);
        }
      } finally {
        await registry.close();
      }
    });

    it("what is reported at the end is the last answer, not the first", async () => {
      const [shield, guard] = served() as [Item, Item];
      const registry = await startRegistry([shield, older(GUARD)]);
      const { wait, waits } = clock(20, (nth) => {
        if (nth === 1) registry.add(guard);
      });
      try {
        const result = await publishedCheck(layout.release, { ...options(registry.url), wait });
        expect(result.ok).toBe(false);
        expect(result.tarballs.map((t) => t.registry)).toEqual(["same", "same", "absent"]);
        expect(result.problems).toEqual([`${HARDEN}@${version} is not on the registry`]);
        expect(waits).toEqual([15_000, 5000]);
      } finally {
        await registry.close();
      }
    });

    it("a registry that does not answer is asked again too, and the waiting says that it did not answer", async () => {
      const gone = await startRegistry([]);
      await gone.close();
      const { wait, waits, told } = clock(40);
      const result = await publishedCheck(layout.release, { ...options(gone.url), wait });
      expect(result.ok).toBe(false);
      expect(result.asked).toBe(true);
      expect(result.problems.join("\n")).toMatch(/the registry could not be reached/);
      expect(waits).toEqual([15_000, 15_000, 10_000]);
      expect(told[0]).toEqual({ names: [SHIELD, GUARD, HARDEN], answered: false });
    });

    it("a registry that goes away during the wait is not answered for from npm's cache", async () => {
      const registry = await startRegistry([older(SHIELD), older(GUARD), older(HARDEN)]);
      const { wait, waits, told } = clock(20, async (nth) => {
        if (nth === 1) await registry.close();
      });
      const result = await publishedCheck(layout.release, { ...options(registry.url), wait });
      // One question, as the command asks it: in a folder that has no cache of an earlier one.
      const once = await publishedCheck(layout.release, { ...options(registry.url), work: join(base, "npm-gone") });
      expect(once.problems.join("\n")).toMatch(/the registry could not be reached/);
      expect(result).toEqual(once);
      expect(waits).toEqual([15_000, 5000]);
      expect(told.map((t) => t.answered)).toEqual([true, false]);
    });

    it("a time that is no number of seconds is no wait", async () => {
      const registry = await startRegistry(served().slice(0, 1));
      try {
        for (const seconds of [Number.NaN, Number.POSITIVE_INFINITY, -5, 0]) {
          const { wait, waits } = clock(seconds);
          const result = await publishedCheck(layout.release, { ...options(registry.url), wait });
          expect(result.ok, String(seconds)).toBe(false);
          expect(waits, String(seconds)).toEqual([]);
        }
      } finally {
        await registry.close();
      }
    });

    it("a folder that is refused is refused at once", async () => {
      const { wait, waits } = clock(600);
      const result = await publishedCheck(ordinary.out, { ...options("http://127.0.0.1:9/"), wait });
      expect(result.ok).toBe(false);
      expect(result.asked).toBe(false);
      expect(waits).toEqual([]);
    });

    // The command itself, in this process and with the real clock: only the registry and the pause between two
    // questions are the test's. The command line always asks npm's registry, every 15 seconds.
    describe("as a command", () => {
      const command = async (registryUrl: string, args: string[], onErr: (text: string) => void = () => {}) => {
        let stdout = "";
        let stderr = "";
        const started = performance.now();
        const code = await checkCommand("published-check", [layout.release, ...args], {
          out: (text) => {
            stdout += text;
          },
          err: (text) => {
            stderr += text;
            onErr(text);
          },
          usage: "usage\n",
          cwd: REPO_ROOT,
          registry: registryUrl,
          env: { AR_GATE_KEY_FILE: join(base, "keys/gate-key.json") },
          every: 1500,
        });
        return { code, stdout, stderr, ms: performance.now() - started };
      };

      it("--wait finds a version that is listed during the wait; the waiting is told on the error stream only", async () => {
        const [shield, guard, harden] = served() as [Item, Item, Item];
        const registry = await startRegistry([shield, guard]);
        let toldAt = 0;
        try {
          const waited = await command(registry.url, ["--wait", "60"], (text) => {
            if (toldAt !== 0 || !text.includes("asking again")) return;
            toldAt = performance.now();
            registry.add(harden);
          });
          const ended = performance.now();
          expect(waited.stdout).toMatch(/published: the registry has 3 packages/);
          expect(waited.code).toBe(0);
          expect(waited.stderr).toBe(`published-check: not listed yet: ${HARDEN}; asking again\n`);
          // The pause is a real one.
          expect(ended - toldAt).toBeGreaterThanOrEqual(1400);
          // Six questions: three, a pause, three.
          expect(registry.requests).toHaveLength(6);
          const plain = await command(registry.url, []);
          expect(plain.code).toBe(0);
          expect(plain.stderr).toBe("");
          expect(waited.stdout).toBe(plain.stdout);
        } finally {
          await registry.close();
        }
      }, 60_000);

      it("--wait gives up when its seconds are over, and prints what it prints without a wait", async () => {
        const registry = await startRegistry(served().slice(0, 1));
        try {
          const waited = await command(registry.url, ["--wait", "2"]);
          expect(waited.code).toBe(1);
          expect(waited.ms).toBeGreaterThanOrEqual(2000);
          expect(waited.stderr).toContain(`published-check: not listed yet: ${GUARD}, ${HARDEN}; asking again\n`);
          const plain = await command(registry.url, []);
          expect(plain.code).toBe(1);
          expect(plain.stderr).toBe("");
          expect(waited.stdout).toBe(plain.stdout);
        } finally {
          await registry.close();
        }
      }, 60_000);

      it("a registry that does not answer is named as that while the command waits", async () => {
        const gone = await startRegistry([]);
        await gone.close();
        const waited = await command(gone.url, ["--wait", "1"]);
        expect(waited.code).toBe(1);
        expect(waited.stderr).toBe("published-check: the registry did not answer; asking again\n");
        expect(waited.stdout).toMatch(/the registry could not be reached/);
      }, 60_000);

      it("stopped during the wait, the command takes its temporary folder with it", async () => {
        const [shield] = served() as [Item];
        const registry = await startRegistry([shield]);
        const tmp = join(base, "stopped-tmp");
        mkdirSync(tmp, { recursive: true });
        const script = join(base, "stopped.mts");
        writeFileSync(
          script,
          `import { checkCommand, cleanWhenStopped } from ${JSON.stringify(join(REPO_ROOT, "tools/sdk/src/check-command.ts"))};
const [dir, registry] = process.argv.slice(2);
process.exitCode = await checkCommand("published-check", [dir, "--wait", "600"], {
  out: () => {},
  err: (text) => void process.stderr.write(text),
  usage: "",
  cwd: process.cwd(),
  registry,
  env: process.env,
  whileRunning: cleanWhenStopped,
});
`,
        );
        const child = spawn(process.execPath, ["--import", "tsx", script, layout.release, registry.url], {
          cwd: REPO_ROOT,
          env: { ...process.env, TMPDIR: tmp, AR_GATE_KEY_FILE: join(base, "keys/gate-key.json") },
          stdio: ["ignore", "ignore", "pipe"],
        });
        try {
          const ended = new Promise<number | null>((done) => child.once("exit", (code) => done(code)));
          await new Promise<void>((waiting, failed) => {
            let stderr = "";
            child.stderr.on("data", (chunk: Buffer) => {
              stderr += chunk.toString("utf8");
              if (stderr.includes("asking again")) waiting();
            });
            child.once("exit", () => failed(new Error(`ended before it waited: ${stderr}`)));
            // A child that never says that it waits is stopped below, not left for its ten minutes.
            setTimeout(() => failed(new Error(`did not say that it waits: ${stderr}`)), 30_000).unref();
          });
          // (tsx keeps a cache of its own in the temporary directory.)
          const folders = () => readdirSync(tmp).filter((name) => name.startsWith(TEMP_PREFIX));
          expect(folders()).toHaveLength(1);
          child.kill("SIGTERM");
          expect(await ended).toBe(143);
          expect(folders()).toEqual([]);
        } finally {
          child.kill("SIGKILL");
          await registry.close();
        }
      }, 60_000);
    });
  });
});

describe("the commands", () => {
  const tsx = join(REPO_ROOT, "node_modules/tsx/dist/cli.mjs");
  const run = (args: string[]) =>
    new Promise<{ code: number; stdout: string; stderr: string }>((done) => {
      execFile(
        process.execPath,
        [tsx, join(REPO_ROOT, "tools/sdk/src/cli.ts"), ...args],
        { cwd: REPO_ROOT, env: { ...process.env, AR_GATE_KEY_FILE: join(base, "keys/gate-key.json") } },
        (error, stdout, stderr) =>
          done({ code: error ? (typeof error.code === "number" ? error.code : -1) : 0, stdout, stderr }),
      );
    });

  it("release-check and published-check refuse the ordinary folder without asking a registry, and need a folder", async () => {
    for (const command of ["release-check", "published-check"]) {
      const refused = await run([command, ordinary.out]);
      expect(refused.code, command).toBe(1);
      expect(refused.stdout, command).toMatch(/not a release folder/);
      // No registry was asked, and the output does not say that one was.
      expect(refused.stdout, command).not.toMatch(/Registry asked/);
      expect(refused.stdout, command).not.toMatch(/npm publish/);
      expect((await run([command])).code, command).toBe(2);
    }
  });

  it("--wait is a number of seconds for published-check, and nothing for release-check", async () => {
    for (const wait of ["", "soon", "0", "-5", "1.5", "3601", "03", " 5", "5s", "+5", "1e2", "0x10"]) {
      const refused = await run(["published-check", ordinary.out, "--wait", wait]);
      expect(refused.code, wait).toBe(2);
      expect(refused.stderr, wait).toMatch(/--wait needs a number of seconds from 1 to 3600/);
    }
    expect((await run(["published-check", ordinary.out, "--wait"])).code).toBe(2);
    expect((await run(["release-check", ordinary.out, "--wait", "60"])).code).toBe(2);
    expect((await run(["published-check", ordinary.out, "--wait=60"])).code).toBe(2);
    // With a good number the folder is looked at as ever, and refused at once.
    const refused = await run(["published-check", ordinary.out, "--wait", "600"]);
    expect(refused.code).toBe(1);
    expect(refused.stdout).toMatch(/not a release folder/);
  });

  it("the release workflow lets the registry have ten minutes", () => {
    const workflow = readFileSync(join(REPO_ROOT, ".github/workflows/release.yml"), "utf8");
    expect(workflow).toMatch(/sdk:published-check -- dist\/sdk-release --expect "\$fingerprint" --wait 600\n/);
  });

  it("the usage names the release commands and says who publishes", async () => {
    const usage = await run([]);
    expect(usage.code).toBe(2);
    for (const name of ["sdk:release", "sdk:release-check", "sdk:published-check"])
      expect(usage.stderr).toContain(name);
    const root = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as {
      scripts: Record<string, string>;
    };
    expect(root.scripts["sdk:release"]).toBe("tsx tools/sdk/src/cli.ts release");
    expect(root.scripts["sdk:release-check"]).toBe("tsx tools/sdk/src/cli.ts release-check");
    expect(root.scripts["sdk:published-check"]).toBe("tsx tools/sdk/src/cli.ts published-check");
    // No script of the repository publishes.
    expect(Object.values(root.scripts).join("\n")).not.toMatch(/npm (publish|login|adduser|token)/);
    expect(
      readdirSync(join(REPO_ROOT, "tools/sdk/src"))
        .map((f) => readFileSync(join(REPO_ROOT, "tools/sdk/src", f), "utf8"))
        .join("\n"),
    ).not.toMatch(/\["(publish|login|adduser)"/);
  });
});

// The record of a release kept in the repository (releases/<version>/): the signed manifest and the bills of
// materials, without the tarballs, and beside them the sha512 the registry reports, derived and unsigned.
describe("the release record", () => {
  const committed = join(REPO_ROOT, "releases/0.1.0");
  /** What registry.npmjs.org reported as dist.integrity on 2026-11-28 (checked by the coordinator). */
  const PUBLISHED = {
    "@antireverse/shield-node@0.1.0":
      "sha512-Zfry5DTiNT5CWSUJ6XyTjarZwwlognXESayoVUZ/0sJdQf6TWC78YjSa/pwEHhFoeY3EJeLpOHUgn/tFnU+/zQ==",
    "@antireverse/guard@0.1.0":
      "sha512-Voprp7dbUcNhwW1EdjvDzKMCTSg1TsfYE8NRAWl2ZobnKueN6UJ8QExDe0zUqwLU1NKrSHnIAk5MrFztjp8Ugw==",
    "@antireverse/harden@0.1.0":
      "sha512-zWGUnyvwcWWF3jqgA47HKenNeqXOvgMqt7ruYoLB493mwkcvf83WYS7lWQUvmVVMIgQpFkBjW/RZy02cswuM7A==",
  };

  it("0.1.0 is recorded: signed manifest, three bills of materials, the published integrities; no tarball, nothing private", async () => {
    expect(readdirSync(committed).sort()).toEqual([
      "antireverse-guard-0.1.0.cdx.json",
      "antireverse-harden-0.1.0.cdx.json",
      "antireverse-shield-node-0.1.0.cdx.json",
      INTEGRITY_FILE,
      MANIFEST_FILE,
    ]);
    const result = await recordCheck(committed);
    expect(result.problems).toEqual([]);
    expect(result.ok).toBe(true);
    expect(result.commit).toBe("bf1767ab62bb7fb3f882401a9a89ed9771650dd3");
    expect(result.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(Object.fromEntries(result.packages.map((p) => [`${p.name}@${p.version}`, p.integrity]))).toEqual(PUBLISHED);
    expect(result.asked).toBe(false);
    for (const file of readdirSync(committed)) {
      const text = readFileSync(join(committed, file), "utf8");
      expect(text, file).not.toMatch(/\/Users\/|\/private\/|\/var\/folders|PRIVATE KEY/);
    }
    expect(JSON.parse(readFileSync(join(committed, INTEGRITY_FILE), "utf8"))).toMatchObject({
      derived: true,
      signed: false,
    });
  });

  it("every version folder under releases/ is a record that checks; other folders there are not its business", async () => {
    for (const entry of readdirSync(join(REPO_ROOT, "releases"))) {
      if (!/^\d+\.\d+\.\d+$/.test(entry)) continue;
      expect((await recordCheck(join(REPO_ROOT, "releases", entry))).problems, entry).toEqual([]);
    }
  });

  it("a record written from a release folder checks, and a changed file, manifest or integrity list does not", async () => {
    const dir = join(base, "record");
    writeRecord(layout.release, dir);
    expect(readdirSync(dir).filter((file) => file.endsWith(".tgz"))).toEqual([]);
    const good = await recordCheck(dir);
    expect(good.problems).toEqual([]);
    expect(good.fingerprint).toBe(key.fingerprint);
    const sbom = join(base, "record-sbom");
    cpSync(dir, sbom, { recursive: true });
    appendFileSync(join(sbom, released.manifest.packages[0]?.sbom.file as string), " ");
    expect((await recordCheck(sbom)).problems.join(" ")).toMatch(/cdx\.json: size/);
    const edited = join(base, "record-manifest");
    cpSync(dir, edited, { recursive: true });
    const manifest = JSON.parse(readFileSync(join(edited, MANIFEST_FILE), "utf8"));
    manifest.source.commit = "d".repeat(40);
    writeFileSync(join(edited, MANIFEST_FILE), JSON.stringify(manifest));
    expect((await recordCheck(edited)).problems).toContain(`${MANIFEST_FILE}: signature does not verify`);
    const other = join(base, "record-integrity");
    cpSync(dir, other, { recursive: true });
    const list = JSON.parse(readFileSync(join(other, INTEGRITY_FILE), "utf8"));
    delete list.packages[`@antireverse/guard@${version}`];
    list.packages["@antireverse/guard@9.9.9"] = "sha512-AAAA";
    writeFileSync(join(other, INTEGRITY_FILE), JSON.stringify(list));
    expect((await recordCheck(other)).problems.join(" ")).toMatch(
      /integrity\.json does not list exactly the manifest's packages/,
    );
    const extra = join(base, "record-extra");
    cpSync(dir, extra, { recursive: true });
    writeFileSync(join(extra, "notes.txt"), "x");
    expect((await recordCheck(extra)).problems).toContain("notes.txt: not part of a release record");
    expect((await recordCheck(dir, { expect: "0".repeat(64) })).problems.join(" ")).toMatch(
      /signed by .* not by the expected/,
    );
  });

  it("asked to, it compares the record with a registry: the same, other bytes, staged, missing", async () => {
    const dir = join(base, "record");
    const work = join(base, "npm-record");
    const items = released.tarballs.map((tarball) => ({
      manifest: packedManifest(tarball.path) as Record<string, unknown>,
      tarball,
    }));
    const same = await startRegistry(items);
    const partial = await startRegistry(items.slice(0, 1));
    try {
      const ok = await recordCheck(dir, { online: { registry: same.url, work } });
      expect(ok.problems).toEqual([]);
      expect(ok.asked).toBe(true);
      expect(ok.packages.map((p) => p.registry)).toEqual(["same", "same", "same"]);
      const missing = await recordCheck(dir, { online: { registry: partial.url, work } });
      expect(missing.ok).toBe(false);
      expect(missing.problems).toEqual([
        `@antireverse/guard@${version} is not on the registry`,
        `@antireverse/harden@${version} is not on the registry`,
      ]);
      // The integrity list is what is compared: a record that names other bytes does not match the registry.
      const wrong = join(base, "record-wrong");
      cpSync(dir, wrong, { recursive: true });
      const list = JSON.parse(readFileSync(join(wrong, INTEGRITY_FILE), "utf8"));
      list.packages[`@antireverse/guard@${version}`] = "sha512-AAAA";
      writeFileSync(join(wrong, INTEGRITY_FILE), JSON.stringify(list));
      expect((await recordCheck(wrong, { online: { registry: same.url, work } })).problems).toEqual([
        `@antireverse/guard@${version}: the registry's integrity is not the record's`,
      ]);
    } finally {
      await same.close();
      await partial.close();
    }
  });
});

// The packages are on npm (2026-11-28): the guides say so, name the last recorded release exactly, and nothing
// in them still says the opposite. The protocol is the one package that is not there.
describe("the guides after the first release", () => {
  const latest = readdirSync(join(REPO_ROOT, "releases"))
    .filter((name) => /^\d+\.\d+\.\d+$/.test(name))
    .sort((a, b) => a.localeCompare(b, "en", { numeric: true }))
    .at(-1) as string;
  const read = (file: string): string => readFileSync(join(REPO_ROOT, file), "utf8");
  const installs: [string, RegExp][] = [
    ["docs/shield.md", /npm install --save-exact @antireverse\/shield-node@(\S+)/],
    ["docs/guard.md", /npm install --save-exact @antireverse\/guard@(\S+)/],
    ["docs/harden.md", /npm install --save-dev --save-exact @antireverse\/harden@(\S+)/],
    ["docs/getting-started.md", /npm install --save-exact @antireverse\/shield-node@(\S+)/],
    ["README.md", /npm install --save-dev --save-exact @antireverse\/harden@(\S+)/],
  ];

  it("each guide installs from npm, and every line that names the released version names the last recorded one", () => {
    expect(latest).toMatch(/^\d/);
    for (const [file, pattern] of installs) expect(pattern.test(read(file)), file).toBe(true);
    const naming = [
      /@antireverse\/[a-z-]+@(\d+\.\d+\.\d+)/g,
      /\breleases\/(\d+\.\d+\.\d+)/g,
      /\bon npm,? at version (\d+\.\d+\.\d+)/g,
      /\bexact version it names \(`(\d+\.\d+\.\d+)`\)/g,
      /\bRELEASED_VERSION = "(\d+\.\d+\.\d+)"/g,
    ];
    const files = [
      "README.md",
      ...readdirSync(join(REPO_ROOT, "docs"), { encoding: "utf8" }).map((name) => `docs/${name}`),
      ...readdirSync(join(REPO_ROOT, "skills"), { encoding: "utf8", recursive: true }).map((name) => `skills/${name}`),
      "apps/console/src/lib/released-version.ts",
    ].filter((file) => /\.(?:md|mjs|ts)$/.test(file));
    const met = naming.map(() => 0);
    // All of them at once: on the day of a release this is the list of what to change.
    const stale = files.flatMap((file) =>
      read(file)
        .split("\n")
        .flatMap((line, index) =>
          naming.flatMap((pattern, which) =>
            [...line.matchAll(pattern)].flatMap(([text, version]) => {
              met[which] = (met[which] ?? 0) + 1;
              return version === latest ? [] : [`${file}:${index + 1} says ${text}`];
            }),
          ),
        ),
    );
    expect(stale, `the newest release is ${latest}`).toEqual([]);
    expect(met.every((times) => times > 0)).toBe(true);
  });

  it("no guide, policy text or skill still says the packages are not on npm", () => {
    const stale =
      /not (yet )?published to npm|(packages|package) (are|is) not on npm|nothing is published|no package is published|holds no package|finds no package/i;
    for (const file of [
      ...installs.map(([file]) => file),
      "docs/reverse-assessment.md",
      "SECURITY.md",
      "skills/airverse-setup/SKILL.md",
      "tools/gate/src/catalog.ts",
    ]) {
      expect(read(file).match(stale)?.[0], file).toBeUndefined();
      // Which version is on npm stands in the install lines and nowhere else: elsewhere nobody would change it.
      expect(read(file).match(/npm has \d|release on npm is \d|built but not published/)?.[0], file).toBeUndefined();
    }
    expect(read("README.md")).toMatch(/Not on npm: `@antireverse\/protocol`/);
  });

  it("the README tells the owner about staged publishing and anyone how to check a published package", () => {
    const readme = read("README.md");
    expect(readme).toMatch(/0\.0\.0-stage/);
    expect(readme).toMatch(/Staged Packages/);
    expect(readme).toMatch(/409 Conflict/);
    expect(readme).toMatch(/npm view @antireverse\/shield-node@\d\S* dist\.integrity/);
    expect(readme).toMatch(/npm run sdk:record-check -- releases\/\d/);
    expect(readme).toMatch(/`integrity\.json` is derived[^.]*\*\*not signed\*\*/);
    expect(JSON.parse(read("package.json")).scripts["sdk:record-check"]).toBeDefined();
  });
});
