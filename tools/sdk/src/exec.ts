// Child processes of the SDK tooling: never through a shell, always with a time limit.
import { execFile } from "node:child_process";
import { dirname, join } from "node:path";

export interface ExecResult {
  code: number;
  stdout: string;
  stderr: string;
}

/**
 * What starts `command`. On Windows npm and npx are shell scripts, which only a shell can start: there Node runs
 * their JavaScript, which its installer puts beside it (slice 44).
 */
function program(command: string): [string, ...string[]] {
  if (process.platform !== "win32" || (command !== "npm" && command !== "npx")) return [command];
  return [process.execPath, join(dirname(process.execPath), "node_modules", "npm", "bin", `${command}-cli.js`)];
}

export function exec(
  command: string,
  args: string[],
  options: { cwd: string; env?: NodeJS.ProcessEnv; timeoutMs?: number },
): Promise<ExecResult> {
  const [file, ...before] = program(command);
  return new Promise((done) => {
    execFile(
      file,
      [...before, ...args],
      {
        cwd: options.cwd,
        env: options.env ?? process.env,
        timeout: options.timeoutMs ?? 180_000,
        maxBuffer: 64 * 1024 * 1024,
      },
      (error, stdout, stderr) => {
        const code = error === null ? 0 : typeof error.code === "number" ? error.code : -1;
        done({ code, stdout, stderr: error !== null && code === -1 ? `${stderr}\n${error.message}` : stderr });
      },
    );
  });
}
