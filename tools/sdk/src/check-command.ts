// The two checks around a publish, as commands: `release-check` before it, `published-check` after it. They ask the
// registry (read-only) and publish nothing. Apart from cli.ts so that a test can run a command in its own process
// against a loopback registry: the command line always asks npm's.
import { existsSync, mkdtempSync, rmdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { defaultKeyFile, loadOrCreateKey } from "../../gate/src/sign.ts";
import { type CheckResult, publishedCheck, releaseCheck, shellQuote } from "./publish.ts";
import { cleanBuildDir, prepareBuildDir, TEMP_PREFIX, tempLayout } from "./safe.ts";

export interface CheckIo {
  out: (text: string) => void;
  err: (text: string) => void;
  /** Printed with a wrong argument. */
  usage: string;
  /** What a relative folder is relative to. */
  cwd: string;
  /** The registry that is asked. */
  registry: string;
  /** Where the local gate key is looked for (`AR_GATE_KEY_FILE`, or the home folder). */
  env: Record<string, string | undefined>;
  /** Milliseconds between two questions of a wait; 15 seconds unless a test says otherwise. */
  every?: number;
  /**
   * Called with what removes the command's temporary folder, for as long as that folder exists; returns what takes
   * the call back. The command line gives `cleanWhenStopped`.
   */
  whileRunning?: (clean: () => void) => () => void;
}

/**
 * For `whileRunning`: when the process is told to stop (Ctrl-C, SIGTERM), which a wait of minutes invites, the
 * temporary folder goes with it. Node would otherwise end at once and leave it.
 */
export function cleanWhenStopped(clean: () => void): () => void {
  const stop = (signal: NodeJS.Signals) => {
    try {
      clean();
    } catch {}
    process.exit(signal === "SIGINT" ? 130 : 143);
  };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  return () => {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
  };
}

/** Exit code: 0 ready or published, 1 not, 2 usage. */
export async function checkCommand(
  command: "release-check" | "published-check",
  args: string[],
  io: CheckIo,
): Promise<number> {
  let expect: string | undefined;
  let waitSeconds: number | undefined;
  const paths: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === "--expect") {
      expect = args[++i];
      if (expect === undefined || !/^[0-9a-f]{64}$/.test(expect)) {
        io.err(`--expect needs a 64-character hex fingerprint\n${io.usage}`);
        return 2;
      }
    } else if (arg === "--wait" && command === "published-check") {
      const seconds = args[++i] ?? "";
      if (!/^[1-9]\d{0,3}$/.test(seconds) || Number(seconds) > 3600) {
        io.err(`--wait needs a number of seconds from 1 to 3600\n${io.usage}`);
        return 2;
      }
      waitSeconds = Number(seconds);
    } else if (arg.startsWith("--")) {
      io.err(io.usage);
      return 2;
    } else paths.push(arg);
  }
  if (paths.length !== 1) {
    io.err(io.usage);
    return 2;
  }
  const dir = resolve(io.cwd, paths[0] as string);
  const keyFile = defaultKeyFile(io.env);
  let local: string | null = null;
  if (existsSync(keyFile)) {
    try {
      local = loadOrCreateKey(keyFile).fingerprint;
    } catch {}
  }
  // npm's cache and (empty) configuration for the read-only questions: a build folder of this run's own, in the
  // temporary directory, removed through the same function as every other.
  const base = mkdtempSync(join(tmpdir(), `${TEMP_PREFIX}check-`));
  const work = tempLayout(base).work;
  prepareBuildDir(work);
  const clean = () => {
    cleanBuildDir(work);
    rmdirSync(base);
  };
  const forget = io.whileRunning?.(clean);
  let result: CheckResult;
  try {
    const options = {
      registry: io.registry,
      work,
      localFingerprint: local,
      ...(expect === undefined ? {} : { expect }),
      ...(waitSeconds === undefined
        ? {}
        : {
            wait: {
              seconds: waitSeconds,
              ...(io.every === undefined ? {} : { every: io.every }),
              onWait: (waiting: { names: string[]; answered: boolean }) =>
                io.err(
                  waiting.answered
                    ? `published-check: not listed yet: ${waiting.names.join(", ")}; asking again\n`
                    : "published-check: the registry did not answer; asking again\n",
                ),
            },
          }),
    };
    result = command === "release-check" ? await releaseCheck(dir, options) : await publishedCheck(dir, options);
  } finally {
    forget?.();
    clean();
  }
  io.out(`${command}: ${dir}\n`);
  io.out(
    result.asked
      ? `Registry asked (read-only): ${io.registry}\n\n`
      : "No registry was asked: the folder itself was refused.\n\n",
  );
  for (const tarball of result.tarballs) {
    io.out(
      `${tarball.name}@${tarball.version}\n  file       ${tarball.file}\n  size       ${tarball.size} bytes\n  sha256     ${tarball.sha256}\n  integrity  ${tarball.integrity}\n  registry   ${tarball.registry}\n`,
    );
  }
  if (!result.ok) {
    io.out(`\nNOT READY:\n`);
    for (const problem of result.problems) io.out(`  ${problem}\n`);
    return 1;
  }
  if (command === "published-check") {
    io.out(
      `\npublished: the registry has ${result.tarballs.length} packages with exactly the bytes of the local tarballs (signed by ${result.fingerprint}).\n`,
    );
    return 0;
  }
  io.out(
    `\nready: the folder verifies (signed by ${result.fingerprint}, a local signature, not provenance) and none of these versions is on the registry.\n` +
      "This command published nothing. To publish, run these yourself, one by one, with your own npm login and one-time code:\n\n",
  );
  for (const line of result.commands) io.out(`${line}\n`);
  io.out("\n");
  for (const note of result.notes) io.out(`${note}\n`);
  io.out(
    "\nA published version can never be used again, and unpublishing is restricted: check the list above first.\n" +
      `Afterwards: npm run sdk:published-check -- ${shellQuote(dir)}\n`,
  );
  return 0;
}
