// The API of a released version (releases/<version>/sdk-manifest.json), started as a customer starts it, in a process of
// its own (slice 45). Customers run the API from the repository and install the packages from npm, so one of them may be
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
const START_BUDGET_MS = 25_000;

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

/**
 * Starts the API of `version` on an empty database with the advisories of `advisories` (a file for `vulns:sync
 * --fixture`). `close()` stops it and removes the folder.
 */
export async function startReleasedApi(version: string, advisories: string): Promise<ReleasedApi> {
  const commit = releasedCommit(version);
  const dir = realpathSync(mkdtempSync(join(tmpdir(), `airverse-api-${version}-`)));
  let child: ChildProcess | undefined;
  const close = async (): Promise<void> => {
    if (child !== undefined && child.exitCode === null && child.signalCode === null) {
      const gone = new Promise((resolve) => child?.once("exit", resolve));
      child.kill("SIGTERM");
      const late = setTimeout(() => child?.kill("SIGKILL"), 10_000);
      await gone;
      clearTimeout(late);
    }
    rmSync(dir, { recursive: true, force: true });
  };
  try {
    const archive = execFileSync(
      "git",
      ["archive", "--format=tar", commit, "tsconfig.base.json", ...Object.values(WORKSPACES)],
      {
        cwd: ROOT,
        maxBuffer: 256 * 1024 * 1024,
      },
    );
    execFileSync("tar", ["-x", "-C", dir], { input: archive });
    linkModules(dir);
    const shield = realpathSync(join(dir, "node_modules/@antireverse/shield-node"));
    if (!shield.startsWith(dir + sep) || !readFileSync(join(shield, "src/types.ts"), "utf8").includes(`"${version}"`))
      throw new Error(`the API's own Shield is not that of ${version}: ${shield}`);

    const env = {
      ...process.env,
      HOST: "127.0.0.1",
      PORT: "0",
      AR_DATA_DIR: join(dir, "data/pg"),
      AR_PUBLIC_ORGANIZATIONS: "1",
      AR_DATABASE_URL: "",
      NODE_OPTIONS: "",
    };
    const tsx = ["--import", "tsx"];
    await promisify(execFile)(process.execPath, [...tsx, "apps/api/src/vulns/cli.ts", "--fixture", advisories], {
      cwd: dir,
      env,
    });
    const started = spawn(
      process.execPath,
      ["--import", "./apps/api/src/no-inspector.mjs", ...tsx, "apps/api/src/main.ts"],
      { cwd: dir, env, stdio: ["ignore", "pipe", "pipe"] },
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
