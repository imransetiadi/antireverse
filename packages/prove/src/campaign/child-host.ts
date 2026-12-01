// Starting an engine child (slice 15b, D-154): a fresh `node` process per Campaign, built on the pattern of the
// Reverse Assessment sandbox (../child.ts) — the permission model with read access to its own script files only (no
// writes, child processes, workers or addons), code generation from strings disabled, an empty environment, a heap
// limit, and standard streams as the only channel. Unlike that child it is long-lived and two-way: stdin stays open
// and the host answers what the child asks.
//
// Everything the child writes is untrusted. A line counts only when it is a JSON object carrying the random token of
// this run; anything else — and a line that is too long, too many lines, too many bytes — kills the child (SIGKILL).
// So do the deadline, a watchdog while the host waits for the child, and `kill()`.
//
// For a model Campaign the child is started through an operating-system wrapper that denies network (netdeny.ts,
// D-156): the permission model of this Node version does not. A child asked to run with network denial is never
// started where no wrapper exists.
import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFile, realpathSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { type NetworkDenyWrapper, networkDenyWrapper, wrapperArgs } from "./netdeny.ts";

const file = (name: string): string => fileURLToPath(new URL(name, import.meta.url));
const CHANNEL = file("./engine-child.mjs");
const GUARD = file("./no-inspector.mjs");
/** What each entry runs and may read: its own script files in this directory, and nothing else. */
const ENTRIES = {
  "stand-in": {
    script: file("./worker.ts"),
    reads: [file("./worker.ts"), file("./stand-in-core.ts"), CHANNEL, GUARD],
    permissionModel: true,
  },
  model: {
    script: file("./model-engine.mjs"),
    reads: [file("./model-engine.mjs"), CHANNEL, GUARD],
    permissionModel: true,
  },
  // The self-test's probe: without Node's permission flags, so that it reports what the wrapper alone holds.
  "net-probe": {
    script: file("./self-test-child.mjs"),
    reads: [file("./self-test-child.mjs"), CHANNEL, GUARD],
    permissionModel: false,
  },
} as const;

/** One of the engine's own entries, or (tests only) another script: a hostile child. */
export type EngineChildEntry =
  | keyof typeof ENTRIES
  | {
      script: string;
      argv?: readonly string[];
      /** `false`: started without Node's permission flags, to prove what the wrapper holds alone (step A review, M-3). */
      permissionModel?: boolean;
    };

const PERMISSION_FLAG = process.allowedNodeEnvironmentFlags.has("--permission")
  ? "--permission"
  : "--experimental-permission";

export const ENGINE_CHILD_LIMITS = Object.freeze({
  /** Old-generation heap of the child, in MB. */
  heapMb: 128,
  /** Bytes of one line. A model engine hands over its whole conversation (at most 1 MB) for a turn. */
  lineBytesMax: 1_572_864,
  /** Lines accepted from one child. */
  linesMax: 2_000,
  /** Bytes accepted from one child, in all. */
  totalBytesMax: 48 * 1024 * 1024,
  /** Milliseconds the host waits for the child to say something once it is the child's turn. */
  idleMs: 15_000,
  /**
   * MB of resident memory above which the host kills a child (step A reviews, M-1 and M-C: the heap limit does not
   * bound Buffers, and no resource limit of the operating system can be set on macOS — `ulimit -v`, `-m` and `-d`
   * all fail there with "invalid argument"). Sampled by the host at the start and every `rssSampleMs`. It is NOT a
   * cap: a child that allocates as fast as it can is over the limit by what it gets done in one interval and one
   * `ps` before the kill lands — measured on the development machine, 20 runs: the sample that had it killed read 394 to 721 MB (2,971 MB before the second review), and
   * asserted below `rssWorstCaseMb`.
   */
  rssMbMax: 384,
  rssSampleMs: 20,
  /** The stated worst case of what a child holds when the kill lands. */
  rssWorstCaseMb: 2048,
  /** Samples in a row that could not be read before the child is killed: an unwatched child is not kept (L-1). */
  rssUnreadableMax: 5,
});

/** How a child ended: on its own (`exit`), or killed and why. `no_wrapper`: it was never started. */
export interface EngineChildEnd {
  by:
    | "exit"
    | "kill"
    | "deadline"
    | "idle"
    | "flood"
    | "oversized"
    | "malformed"
    | "memory"
    /** Its memory could not be read `rssUnreadableMax` times in a row. */
    | "unmonitored"
    | "spawn_failed"
    | "no_wrapper";
  code: number | null;
  /** For `memory`: the MB of resident memory of the sample that had it killed. */
  rssMb?: number;
}

/** The child's memory could not be read and it was killed (`ENGINE_CHILD_LIMITS.rssUnreadableMax`). */
export function unmonitoredError(): Error {
  return Object.assign(new Error("The Campaign engine child could not be watched."), {
    name: "EngineUnmonitoredError",
  });
}

/** The child held more memory than it may and was killed (`ENGINE_CHILD_LIMITS.rssMbMax`). */
export function memoryError(): Error {
  return Object.assign(new Error("The Campaign engine child held too much memory."), { name: "EngineMemoryError" });
}

export interface EngineChildOptions {
  entry: EngineChildEntry;
  /** The child's start data: all it is given. Never a secret. */
  init: Record<string, unknown>;
  /** Start it through the network-denial wrapper. */
  netDeny: boolean;
  /** Tests only: another wrapper, or none (null). Default: this platform's. */
  wrapper?: NetworkDenyWrapper | null;
  /** Called with each accepted message, in order. */
  onMessage(message: Record<string, unknown>): void;
  /** Milliseconds after which the child is killed. */
  deadlineMs: number;
  /** Milliseconds without a line while it is the child's turn (from the start, and after each `send`). */
  idleMs?: number;
  /** Tests only: another way to read the child's resident memory (MB, or null when it cannot be read). */
  residentMb?: (pid: number) => Promise<number | null>;
}

export interface EngineChild {
  /** Undefined when it could not be started. */
  readonly pid: number | undefined;
  /** Writes one line to the child. After its end, nothing. */
  send(message: Record<string, unknown>): void;
  /** SIGKILL, now. */
  kill(): void;
  /** Resolves once the process is gone. Never rejects. */
  readonly ended: Promise<EngineChildEnd>;
}

/** The files an entry may read: its own scripts. */
function readsOf(entry: EngineChildEntry): { script: string; reads: readonly string[]; permissionModel: boolean } {
  return typeof entry === "string"
    ? ENTRIES[entry]
    : { script: entry.script, reads: [entry.script], permissionModel: entry.permissionModel !== false };
}

/**
 * The resident memory of a process in MB, or null when it cannot be read: `/proc` on Linux, `ps` elsewhere (one
 * short process per sample; a Campaign has one child).
 */
function residentMb(pid: number): Promise<number | null> {
  return new Promise((resolve) => {
    if (process.platform === "linux") {
      readFile(`/proc/${pid}/statm`, "utf8", (error, text) => {
        const pages = error ? Number.NaN : Number(text.split(" ")[1]);
        resolve(Number.isFinite(pages) ? (pages * 4096) / 1_048_576 : null);
      });
      return;
    }
    execFile("/bin/ps", ["-o", "rss=", "-p", String(pid)], { timeout: 2_000 }, (error, stdout) => {
      const kilobytes = error ? Number.NaN : Number(stdout.trim());
      resolve(Number.isFinite(kilobytes) && stdout.trim() !== "" ? kilobytes / 1024 : null);
    });
  });
}

/** The arguments of `node` for an entry (without a wrapper). */
export function engineChildArgs(entry: EngineChildEntry): string[] {
  const known = readsOf(entry);
  const permission = known.permissionModel;
  const strips = (process.features as { typescript?: unknown }).typescript;
  const typescript = known.script.endsWith(".ts") && strips !== "strip" && strips !== "transform";
  return [
    ...(permission ? [PERMISSION_FLAG, ...known.reads.map((path) => `--allow-fs-read=${path}`)] : []),
    "--disallow-code-generation-from-strings",
    `--max-old-space-size=${ENGINE_CHILD_LIMITS.heapMb}`,
    "--no-warnings",
    ...(typescript ? ["--experimental-strip-types"] : []),
    // The SIGUSR1 guard, evaluated before the entry's imports are read (the engine's entries name it in their reads).
    ...(known.reads.includes(GUARD) ? [`--import=${pathToFileURL(GUARD).href}`] : []),
    known.script,
    ...(typeof entry === "string" ? [] : (entry.argv ?? [])),
  ];
}

function parse(line: string, token: string): Record<string, unknown> | null {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return null;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const { token: carried, m, ...rest } = value as Record<string, unknown>;
  if (carried !== token || Object.keys(rest).length > 0) return null;
  if (typeof m !== "object" || m === null || Array.isArray(m)) return null;
  return m as Record<string, unknown>;
}

/** Starts an engine child. Never throws: a child that cannot be started has ended (`spawn_failed`, `no_wrapper`). */
export function startEngineChild(options: EngineChildOptions): EngineChild {
  const wrapper = options.netDeny ? (options.wrapper === undefined ? networkDenyWrapper() : options.wrapper) : null;
  if (options.netDeny && wrapper === null) {
    return { pid: undefined, send() {}, kill() {}, ended: Promise.resolve({ by: "no_wrapper", code: null }) };
  }
  const token = randomBytes(16).toString("hex");
  const nodeArgs = engineChildArgs(options.entry);
  const command = wrapper === null ? process.execPath : wrapper.command;
  // The wrapper is told what this child may read by its real paths: its own script files and the `node` binary.
  const real = (path: string): string => {
    try {
      return realpathSync(path);
    } catch {
      return path;
    }
  };
  const args =
    wrapper === null
      ? nodeArgs
      : [
          ...wrapperArgs(wrapper, { node: real(process.execPath), reads: readsOf(options.entry).reads.map(real) }),
          process.execPath,
          ...nodeArgs,
        ];
  const idleMs = options.idleMs ?? ENGINE_CHILD_LIMITS.idleMs;

  let by: EngineChildEnd["by"] | null = null;
  let over = false;
  let pending: Buffer[] = [];
  let pendingBytes = 0;
  let totalBytes = 0;
  let lines = 0;
  let idle: ReturnType<typeof setTimeout> | undefined;
  let settle: (end: EngineChildEnd) => void = () => {};
  const ended = new Promise<EngineChildEnd>((resolve) => {
    settle = resolve;
  });

  const child = spawn(command, args, { env: {}, stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
  const kill = (reason: EngineChildEnd["by"]): void => {
    by ??= reason;
    over = true;
    clearTimeout(idle);
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
  };
  const deadline = setTimeout(() => kill("deadline"), options.deadlineMs);
  // The memory watchdog: what the child holds outside its heap is watched here, by the host — at once, then at a
  // short interval. A child whose memory cannot be read is not kept.
  const read = options.residentMb ?? residentMb;
  let sampling = false;
  let unreadable = 0;
  let rssMb: number | undefined;
  const sample = (): void => {
    if (over || sampling || child.pid === undefined) return;
    sampling = true;
    void read(child.pid)
      .then(
        (mb) => mb,
        () => null,
      )
      .then((mb) => {
        sampling = false;
        if (over) return;
        if (mb === null) {
          if (++unreadable >= ENGINE_CHILD_LIMITS.rssUnreadableMax) kill("unmonitored");
          return;
        }
        unreadable = 0;
        if (mb > ENGINE_CHILD_LIMITS.rssMbMax) {
          rssMb = Math.round(mb);
          kill("memory");
        }
      });
  };
  const memory = setInterval(sample, ENGINE_CHILD_LIMITS.rssSampleMs);
  memory.unref?.();
  sample();
  const armIdle = (): void => {
    clearTimeout(idle);
    if (!over) idle = setTimeout(() => kill("idle"), idleMs);
  };

  const accept = (line: Buffer): void => {
    if (over) return;
    if (++lines > ENGINE_CHILD_LIMITS.linesMax) {
      kill("flood");
      return;
    }
    const message = parse(line.toString("utf8"), token);
    if (message === null) {
      kill("malformed");
      return;
    }
    // The child spoke: the watchdog rests until the host answers it.
    clearTimeout(idle);
    try {
      options.onMessage(message);
    } catch {
      kill("kill");
    }
  };
  child.stdout.on("data", (chunk: Buffer) => {
    if (over) return;
    totalBytes += chunk.length;
    if (totalBytes > ENGINE_CHILD_LIMITS.totalBytesMax) {
      kill("flood");
      return;
    }
    let rest = chunk;
    for (let at = rest.indexOf(10); at !== -1 && !over; at = rest.indexOf(10)) {
      const head = rest.subarray(0, at);
      rest = rest.subarray(at + 1);
      if (pendingBytes + head.length > ENGINE_CHILD_LIMITS.lineBytesMax) {
        kill("oversized");
        return;
      }
      accept(pending.length === 0 ? head : Buffer.concat([...pending, head]));
      pending = [];
      pendingBytes = 0;
    }
    if (over) return;
    pending.push(rest);
    pendingBytes += rest.length;
    if (pendingBytes > ENGINE_CHILD_LIMITS.lineBytesMax) kill("oversized");
  });
  // Nothing of stderr is read: it is drained so that the child cannot block on it, and dropped.
  child.stderr.resume();
  child.stdin.on("error", () => {});
  child.on("error", () => {
    by ??= "spawn_failed";
    over = true;
    clearTimeout(deadline);
    clearInterval(memory);
    clearTimeout(idle);
    settle({ by, code: null });
  });
  child.on("close", (code) => {
    over = true;
    clearTimeout(deadline);
    clearInterval(memory);
    clearTimeout(idle);
    settle({ by: by ?? "exit", code, ...(by === "memory" && rssMb !== undefined ? { rssMb } : {}) });
  });
  child.stdin.write(`${JSON.stringify({ token, init: options.init })}\n`);
  armIdle();

  return {
    pid: child.pid,
    send(message) {
      if (over) return;
      child.stdin.write(`${JSON.stringify(message)}\n`);
      armIdle();
    },
    kill: () => kill("kill"),
    ended,
  };
}
