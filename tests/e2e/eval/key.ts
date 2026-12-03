// How the evaluation command gets the provider key (slice 15b, step D pre-flight review): it reads it ITSELF — from
// the terminal with the echo off, or from its standard input when that is a pipe — and holds it in memory only. The
// key is never in the command's environment (the command refuses to run if the variable is set there: `ps` shows a
// process's environment to every process of the same user), never in an argument, a file or anything printed.
import type { Readable } from "node:stream";

interface Terminal extends Readable {
  isTTY?: boolean;
  setRawMode?(mode: boolean): unknown;
}

/** Reads one line: the key. From a terminal nothing typed is echoed. Empty when nothing was given. */
export function readKey(input: Terminal, prompt: (text: string) => void): Promise<string> {
  return new Promise((resolve) => {
    let typed = "";
    const terminal = input.isTTY === true && typeof input.setRawMode === "function";
    const done = (): void => {
      input.off("data", onData);
      input.off("end", done);
      if (terminal) input.setRawMode?.(false);
      input.pause();
      if (terminal) prompt("\n");
      resolve(typed.trim());
    };
    const onData = (chunk: Buffer | string): void => {
      for (const char of chunk.toString("utf8")) {
        if (char === "\n" || char === "\r" || char === "\u0004") {
          done();
          return;
        }
        // Ctrl-C: nothing was given.
        if (char === "\u0003") {
          typed = "";
          done();
          return;
        }
        if (char === "\u007f" || char === "\b") typed = typed.slice(0, -1);
        else typed += char;
      }
    };
    if (terminal) {
      prompt("Provider key (typed here, not shown; never paste it anywhere else): ");
      input.setRawMode?.(true);
    }
    input.on("data", onData);
    input.on("end", done);
    input.resume();
  });
}
