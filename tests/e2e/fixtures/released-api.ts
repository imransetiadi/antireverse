// The API of a released version (releases/<version>/sdk-manifest.json), started as a customer starts it, in a process of
// its own (slice 45), and the released packages with their own dependencies. Customers run the API from the repository and install the packages from npm, so one of them may be
// upgraded long before the other. The sources come from the commit of the release (`git archive`) into a temporary
// folder; what they import from npm is what this checkout has installed, and what they import from the workspace is the
// folder itself, never this checkout.
import { type ChildProcess, execFile, execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { promisify } from "node:util";
import { releasedCommit } from "./published.ts";

const ROOT = join(import.meta.dirname, "../../..");
/** The workspaces that the API imports, and their folders. */
const WORKSPACES = {
  api: "apps/api",
  protocol: "packages/protocol",
  prove: "packages/prove",
  "shield-node": "packages/shield-node",
  guard: "packages/guard",
  harden: "packages/harden",
} as const;
/** Each of the two processes. Together less than the time limit of the hook that waits, so that the folder is removed. */
const START_BUDGET_MS = 25_000;
/** Ends the API with the process that started it, whatever ended that one: its standard input is then closed. */
const WITH_PARENT = `data:text/javascript,${encodeURIComponent('process.stdin.on("end", () => process.exit(1)).resume().unref?.();')}`;

export interface ReleasedApi {
  url: string;
  commit: string;
  close(): Promise<void>;
}

/** The folder `node_modules` of the released code: today's packages from npm, and the release's own workspaces. */
function linkModules(dir: string): void {
  const installed = join(ROOT, "node_modules");
  const modules = join(dir, "node_modules");
  mkdirSync(join(modules, "@antireverse"), { recursive: true });
  for (const name of readdirSync(installed)) {
    if (name === "@antireverse" || name === ".vite" || name.startsWith(".vitest")) continue;
    symlinkSync(realpathSync(join(installed, name)), join(modules, name));
  }
  for (const [name, folder] of Object.entries(WORKSPACES))
    symlinkSync(join(dir, folder), join(modules, "@antireverse", name));
}

/** The code of the release `version` in a temporary folder, with what it imports. `remove()` deletes it. */
export function releasedCheckout(version: string): { dir: string; commit: string; remove(): void } {
  const commit = releasedCommit(version);
  const dir = realpathSync(mkdtempSync(join(tmpdir(), `airverse-api-${version}-`)));
  const remove = () => rmSync(dir, { recursive: true, force: true });
  try {
    const archive = execFileSync(
      "git",
      ["archive", "--format=tar", commit, "tsconfig.base.json", ...Object.values(WORKSPACES)],
      { cwd: ROOT, maxBuffer: 256 * 1024 * 1024 },
    );
    execFileSync("tar", ["-x", "-C", dir], { input: archive });
    linkModules(dir);
    const shield = realpathSync(join(dir, "node_modules/@antireverse/shield-node"));
    if (!shield.startsWith(dir + sep) || !readFileSync(join(shield, "src/types.ts"), "utf8").includes(`"${version}"`))
      throw new Error(`the Shield beside the code of ${version} is not its own: ${shield}`);
    return { dir, commit, remove };
  } catch (error) {
    remove();
    throw error;
  }
}

/** The environment without the settings of a developer's own API (mail server, database, keys). */
export function plainEnvironment(): NodeJS.ProcessEnv {
  return {
    ...Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith("AR_"))),
    NODE_OPTIONS: "",
  };
}

/**
 * Starts the API of `version` on an empty database with the advisories of `advisories` (a file for `vulns:sync
 * --fixture`). `close()` stops it and removes the folder.
 */
export async function startReleasedApi(version: string, advisories: string): Promise<ReleasedApi> {
  const { dir, commit, remove } = releasedCheckout(version);
  let child: ChildProcess | undefined;
  const close = async (): Promise<void> => {
    if (child !== undefined && child.exitCode === null && child.signalCode === null) {
      const gone = new Promise((resolve) => child?.once("exit", resolve));
      child.kill("SIGTERM");
      const late = setTimeout(() => child?.kill("SIGKILL"), 10_000);
      await gone;
      clearTimeout(late);
    }
    remove();
  };
  try {
    const env = {
      ...plainEnvironment(),
      HOST: "127.0.0.1",
      PORT: "0",
      AR_DATA_DIR: join(dir, "data/pg"),
      AR_PUBLIC_ORGANIZATIONS: "1",
    };
    const tsx = ["--import", "tsx"];
    await promisify(execFile)(process.execPath, [...tsx, "apps/api/src/vulns/cli.ts", "--fixture", advisories], {
      cwd: dir,
      env,
      timeout: START_BUDGET_MS,
    });
    const started = spawn(
      process.execPath,
      ["--import", "./apps/api/src/no-inspector.mjs", "--import", WITH_PARENT, ...tsx, "apps/api/src/main.ts"],
      { cwd: dir, env, stdio: ["pipe", "pipe", "pipe"] },
    );
    child = started;
    let output = "";
    const url = await new Promise<string>((resolve, reject) => {
      const failed = (why: string) => reject(new Error(`the API of ${version} ${why}:\n${output.slice(-2_000)}`));
      const timer = setTimeout(() => failed(`did not listen within ${START_BUDGET_MS} ms`), START_BUDGET_MS);
      const read = (chunk: Buffer): void => {
        output = (output + chunk.toString("utf8")).slice(-20_000);
        const found = /api listening on (http:\/\/\S+)/.exec(output);
        if (found === null) return;
        clearTimeout(timer);
        resolve(found[1] as string);
      };
      started.stdout.on("data", read);
      started.stderr.on("data", read);
      started.once("exit", (code) => {
        clearTimeout(timer);
        failed(`ended with code ${code}`);
      });
    });
    return { url, commit, close };
  } catch (error) {
    await close();
    throw error;
  }
}
