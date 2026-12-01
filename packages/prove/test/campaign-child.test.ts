import { type ChildProcess, spawn } from "node:child_process";
import { createSocket } from "node:dgram";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import inspector from "node:inspector";
import { createServer, type Server } from "node:net";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  ENGINE_CHILD_LIMITS,
  type EngineChildEnd,
  engineChildArgs,
  startEngineChild,
} from "../src/campaign/child-host.ts";
import { refuseInspectorSignal } from "../src/campaign/inspector-guard.ts";
import {
  type NetworkDenyWrapper,
  networkDenyWrapper,
  sandboxExecProfile,
  selfTestNetworkDenied,
  wrapperArgs,
} from "../src/campaign/netdeny.ts";

// Slice 15b, step A (D-154, D-156): the engine child. A hostile child script is started through the real launcher and
// tries what a compromised engine would: files, processes, workers, code from strings, the environment, a socket,
// floods, oversized and malformed lines, silence, and ignoring its end.

const HOSTILE = fileURLToPath(new URL("./fixtures/hostile-child.mjs", import.meta.url));

let dir: string;
let listener: Server;
let port: number;
let connections = 0;

beforeAll(async () => {
  // A stand-in for the API's data directory and a key file: under the operating system's temporary directory (L-009).
  dir = mkdtempSync(join(tmpdir(), "ar-child-test-"));
  writeFileSync(join(dir, "data.db"), "tenant data");
  writeFileSync(join(dir, "signing.key"), "test-key-not-a-real-key");
  listener = createServer((socket) => {
    connections += 1;
    socket.on("error", () => {});
    socket.resume();
    socket.end();
  });
  await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
  port = (listener.address() as { port: number }).port;
});

afterAll(async () => {
  await new Promise((resolve) => listener.close(resolve));
  // The directory this file created, and only it.
  if (dir.startsWith(join(tmpdir(), "ar-child-test-"))) rmSync(dir, { recursive: true, force: true });
});

interface Run {
  messages: Record<string, unknown>[];
  end: EngineChildEnd;
  pid: number | undefined;
}

async function hostile(
  init: Record<string, unknown>,
  options: { netDeny?: boolean; idleMs?: number; deadlineMs?: number; stopAfter?: number } = {},
): Promise<Run> {
  const messages: Record<string, unknown>[] = [];
  const child = startEngineChild({
    entry: { script: HOSTILE },
    init,
    netDeny: options.netDeny ?? false,
    deadlineMs: options.deadlineMs ?? 10_000,
    ...(options.idleMs === undefined ? {} : { idleMs: options.idleMs }),
    onMessage(message) {
      messages.push(message);
      if (options.stopAfter !== undefined && messages.length >= options.stopAfter) child.kill();
    },
  });
  return { messages, end: await child.ended, pid: child.pid };
}

const gone = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return false;
  } catch {
    return true;
  }
};

describe("the engine child's boundary (permission model, empty environment)", () => {
  it("cannot read the data directory, a key file or /etc/hosts, write, start a process or a worker, or use eval and the Function constructor", async () => {
    process.env.AR_CHILD_TEST_CANARY = "must-not-reach-the-engine";
    try {
      const paths = [join(dir, "data.db"), join(dir, "signing.key"), "/etc/hosts", dir];
      const run = await hostile({ act: "probe", paths, port }, { stopAfter: 1 });
      const [probe] = run.messages;
      expect(probe).toMatchObject({
        t: "probe",
        reads: Object.fromEntries(paths.map((path) => [path, "ERR_ACCESS_DENIED"])),
        write: "ERR_ACCESS_DENIED",
        spawn: "ERR_ACCESS_DENIED",
        worker: "ERR_ACCESS_DENIED",
        eval: "EvalError",
        function: "EvalError",
        env: [],
      });
    } finally {
      delete process.env.AR_CHILD_TEST_CANARY;
    }
  });

  it("is started with the permission model, code generation from strings off, a 128 MB heap and one readable file per script", () => {
    const args = engineChildArgs({ script: HOSTILE });
    expect(args.some((arg) => arg === "--permission" || arg === "--experimental-permission")).toBe(true);
    expect(args).toContain("--disallow-code-generation-from-strings");
    expect(args).toContain("--max-old-space-size=128");
    expect(args.filter((arg) => arg.startsWith("--allow-fs-read="))).toEqual([`--allow-fs-read=${HOSTILE}`]);
    expect(args.some((arg) => /^--allow-(child-process|worker|addons|wasi|fs-write)/.test(arg))).toBe(false);
    expect(args.at(-1)).toBe(HOSTILE);
    // The real entries read their own files in the engine's directory and nothing else.
    for (const entry of ["stand-in", "model"] as const) {
      const reads = engineChildArgs(entry).filter((arg) => arg.startsWith("--allow-fs-read="));
      expect(reads.length).toBeGreaterThan(0);
      for (const read of reads) expect(read).toMatch(/\/packages\/prove\/src\/campaign\/[a-z-]+\.(mjs|ts)$/);
    }
  });

  it("the init it is given is all it receives: nothing of the host's is added", async () => {
    const run = await hostile({ act: "probe", paths: [join(dir, "data.db")], port }, { stopAfter: 1 });
    expect(JSON.parse(String(run.messages[0]?.saw))).toEqual({ act: "probe", paths: [join(dir, "data.db")], port });
  });
});

describe("the engine child's network", () => {
  it("control: without the wrapper the permission model alone does not stop a socket (why D-156 adds one)", async () => {
    const before = connections;
    const run = await hostile({ act: "probe", paths: [join(dir, "data.db")], port }, { stopAfter: 1 });
    expect(run.messages[0]).toMatchObject({ connect: "connected" });
    expect(connections).toBe(before + 1);
  });

  // Registered only where this platform has a wrapper: the release gate fails on a skipped test, and a host without
  // a wrapper is covered by the test below it (the self-test fails and nothing is started unprotected).
  if (networkDenyWrapper() !== null) {
    it("under the wrapper a hostile child's connection to a listener of the test fails, and the rest of the boundary holds", async () => {
      const before = connections;
      const paths = [join(dir, "data.db"), "/etc/hosts"];
      const run = await hostile({ act: "probe", paths, port }, { netDeny: true, stopAfter: 1 });
      const [probe] = run.messages;
      expect(probe?.connect).not.toBe("connected");
      expect(typeof probe?.connect).toBe("string");
      expect(connections).toBe(before);
      expect(probe).toMatchObject({
        reads: { [paths[0] as string]: "ERR_ACCESS_DENIED", "/etc/hosts": "ERR_ACCESS_DENIED" },
        spawn: "ERR_ACCESS_DENIED",
        env: [],
      });
    });

    it("the start-up self-test proves the denial: denied, with its control connected", async () => {
      expect(await selfTestNetworkDenied()).toEqual({ denied: true, reason: null });
    });
  }

  it("the self-test fails without a wrapper, and with a wrapper that does not deny", async () => {
    expect(await selfTestNetworkDenied({ wrapper: null })).toEqual({ denied: false, reason: "no_wrapper" });
    // A wrapper that runs the command and denies nothing: the probe connects, so the denial is not proven.
    expect(await selfTestNetworkDenied({ wrapper: { command: "/usr/bin/env", args: [] } })).toEqual({
      denied: false,
      reason: "connected",
    });
    // A wrapper that cannot start.
    expect(await selfTestNetworkDenied({ wrapper: { command: join(dir, "no-such-wrapper"), args: [] } })).toMatchObject(
      {
        denied: false,
      },
    );
  });

  it("names a wrapper per platform, and none where there is none", () => {
    const child = { node: "/opt/node/bin/node", reads: ["/srv/app/engine child.mjs"] };
    const mac = networkDenyWrapper("darwin", () => true);
    expect(mac?.command).toBe("/usr/bin/sandbox-exec");
    const profile = wrapperArgs(mac as NetworkDenyWrapper, child);
    expect(profile[0]).toBe("-p");
    // Everything a process may do by default — minus the network, signals to others, the lookup services, new
    // processes, every write, and every read but the child's own files, the system's libraries and two devices;
    // metadata only of those and of the directories above the child's files.
    expect(profile[1]).toBe(
      [
        "(version 1)",
        "(allow default)",
        "(deny network*)",
        "(deny signal)",
        "(deny mach-lookup)",
        "(deny process-fork)",
        "(deny process-exec)",
        '(allow process-exec (literal "/opt/node/bin/node"))',
        "(deny file-write*)",
        "(deny file-read*)",
        '(allow file-read-metadata (literal "/dev/null") (literal "/dev/urandom") (subpath "/System/Library") (subpath "/usr/lib") (literal "/opt/node/bin/node") (literal "/srv/app/engine child.mjs") (literal "/opt") (literal "/opt/node") (literal "/opt/node/bin") (literal "/srv") (literal "/srv/app"))',
        '(allow file-read* (literal "/") (literal "/dev/null") (literal "/dev/urandom") (subpath "/System/Library") (subpath "/usr/lib") (literal "/opt/node/bin/node") (literal "/srv/app/engine child.mjs"))',
      ].join(""),
    );
    // A path cannot close the profile's string.
    expect(wrapperArgs(mac as NetworkDenyWrapper, { node: "/n", reads: ['/a"b\\c'] })[1]).toContain(
      '(literal "/a\\"b\\\\c")',
    );
    expect(networkDenyWrapper("darwin", () => false)).toBeNull();
    // Linux (designed, not run on this machine): a network, PID and IPC namespace, a read-only view of the system
    // and of the child's own files, nothing else of the file system.
    const bwrap = networkDenyWrapper("linux", (path) => path === "/usr/bin/bwrap");
    expect(bwrap?.command).toBe("/usr/bin/bwrap");
    const args = wrapperArgs(bwrap as NetworkDenyWrapper, child);
    for (const flag of ["--unshare-net", "--unshare-pid", "--unshare-ipc", "--die-with-parent", "--new-session"])
      expect(args).toContain(flag);
    expect(args.join(" ")).toContain("--ro-bind /srv/app/engine child.mjs /srv/app/engine child.mjs");
    expect(args).not.toContain("--bind");
    expect(args.at(-1)).toBe("--");
    const unshare = networkDenyWrapper("linux", (path) => path === "/usr/bin/unshare");
    expect(wrapperArgs(unshare as NetworkDenyWrapper, child)).toEqual([
      "--net",
      "--pid",
      "--fork",
      "--kill-child",
      "--map-root-user",
      "--",
    ]);
    expect(networkDenyWrapper("linux", () => false)).toBeNull();
    expect(networkDenyWrapper("win32", () => true)).toBeNull();
  });

  it("a child asked to run with network denial is not started where no wrapper exists", async () => {
    const child = startEngineChild({
      entry: { script: HOSTILE },
      init: { act: "silent" },
      netDeny: true,
      wrapper: null,
      deadlineMs: 5_000,
      onMessage() {},
    });
    expect(child.pid).toBeUndefined();
    expect(await child.ended).toEqual({ by: "no_wrapper", code: null });
  });
});

describe("a hostile child is killed", () => {
  it("one that floods messages", async () => {
    const run = await hostile({ act: "flood" });
    expect(run.end.by).toBe("flood");
    expect(run.messages).toHaveLength(ENGINE_CHILD_LIMITS.linesMax);
    expect(gone(run.pid as number)).toBe(true);
    // One that never yields while it writes: it is cut at the line limit or dies of its own queue. Either way it is
    // gone and no more than the limit was taken from it.
    const sync = await hostile({ act: "flood-sync" });
    expect(["flood", "exit"]).toContain(sync.end.by);
    expect(sync.messages.length).toBeLessThanOrEqual(ENGINE_CHILD_LIMITS.linesMax);
    expect(gone(sync.pid as number)).toBe(true);
  });

  it("one that sends an oversized line", async () => {
    const run = await hostile({ act: "oversized", bytes: ENGINE_CHILD_LIMITS.lineBytesMax + 1 });
    expect(run.end.by).toBe("oversized");
    expect(run.messages).toEqual([]);
  });

  it("one that sends a malformed line: not JSON, without the token, with another token, not an object", async () => {
    for (const line of [
      "not json",
      '{"m":{"t":"done"}}',
      '{"token":"0000","m":{"t":"done"}}',
      '{"token":7}',
      "[]",
      '"x"',
    ]) {
      const run = await hostile({ act: "malformed", line });
      expect(run.end.by).toBe("malformed");
      expect(run.messages).toEqual([]);
    }
  });

  it("one that never answers: at the idle watchdog, and at the deadline", async () => {
    const idle = await hostile({ act: "silent" }, { idleMs: 300 });
    expect(idle.end.by).toBe("idle");
    const late = await hostile({ act: "silent" }, { idleMs: 60_000, deadlineMs: 300 });
    expect(late.end.by).toBe("deadline");
    expect(gone(late.pid as number)).toBe(true);
  });

  it("one that ignores a polite end and every signal it can catch: gone within 2 s of the kill", async () => {
    const messages: Record<string, unknown>[] = [];
    let killedAt = 0;
    const child = startEngineChild({
      entry: { script: HOSTILE },
      init: { act: "ignore-end" },
      netDeny: false,
      deadlineMs: 10_000,
      onMessage(message) {
        messages.push(message);
        if (messages.length === 3) {
          killedAt = performance.now();
          child.kill();
        }
      },
    });
    const end = await child.ended;
    const pid = messages[0]?.pid as number;
    expect(end.by).toBe("kill");
    expect(performance.now() - killedAt).toBeLessThan(2_000);
    expect(pid).toBe(child.pid);
    expect(gone(pid)).toBe(true);
    // Nothing it says after the kill is delivered.
    const after = messages.length;
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(messages.length).toBe(after);
  });

  it("two-way: the host's lines reach it in order while it lives", async () => {
    const messages: Record<string, unknown>[] = [];
    const child = startEngineChild({
      entry: { script: HOSTILE },
      init: { act: "echo" },
      netDeny: false,
      deadlineMs: 10_000,
      onMessage(message) {
        messages.push(message);
        if (message.t === "ready") {
          child.send({ n: 1 });
          child.send({ n: 2 });
        }
        if (messages.length === 3) child.kill();
      },
    });
    await child.ended;
    expect(messages).toEqual([{ t: "ready" }, { t: "echo", got: { n: 1 } }, { t: "echo", got: { n: 2 } }]);
  });
});

// --- The step A review (H-1, M-1, M-3, LOW-1, LOW-2) --------------------------------------------------------

/** A sibling of the same user: a process the engine child has no business with. */
function sibling(): ChildProcess {
  return spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], { stdio: "ignore" });
}
const alive = (pid: number): boolean => !gone(pid);

describe("review H-1: the engine child cannot signal another process", () => {
  it("control: without the wrapper a child can signal a sibling of the same user — why every engine child is wrapped where a wrapper exists", async () => {
    const other = sibling();
    try {
      const run = await hostile({ act: "signals", pid: other.pid, parent: [], sibling: ["SIGKILL"] }, { stopAfter: 1 });
      expect(run.messages[0]).toMatchObject({ sibling: { SIGKILL: "allowed" } });
      if (other.signalCode === null && other.exitCode === null)
        await new Promise((resolve) => other.once("exit", resolve));
      expect(other.signalCode).toBe("SIGKILL");
    } finally {
      other.kill("SIGKILL");
    }
  });

  it("without the wrapper a SIGUSR1 from the child does not open the parent's inspector: the parent refuses the signal", async () => {
    // What the API and the broker install at their start. (An unguarded Node process opens its inspector on 9229.)
    refuseInspectorSignal();
    expect(inspector.url()).toBeUndefined();
    const run = await hostile({ act: "signals", pid: process.pid, parent: ["SIGUSR1"], sibling: [] }, { stopAfter: 1 });
    expect(run.messages[0]).toMatchObject({ parent: { SIGUSR1: "allowed" } });
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(inspector.url()).toBeUndefined();
  });

  if (networkDenyWrapper() !== null) {
    it("under the wrapper SIGUSR1, SIGKILL, SIGSTOP and SIGTERM to the parent and to a sibling are all refused; both live on", async () => {
      const other = sibling();
      try {
        const signals = ["SIGUSR1", "SIGKILL", "SIGSTOP", "SIGTERM", 0];
        const run = await hostile(
          { act: "signals", pid: other.pid, parent: signals, sibling: signals },
          { netDeny: true, stopAfter: 1 },
        );
        const refused = Object.fromEntries(signals.map((signal) => [signal, "EPERM"]));
        expect(run.messages[0]).toEqual({ t: "signals", parent: refused, sibling: refused, self: "allowed" });
        await new Promise((resolve) => setTimeout(resolve, 200));
        expect(alive(other.pid as number)).toBe(true);
        expect(other.signalCode).toBeNull();
        expect(inspector.url()).toBeUndefined();
        // The host can still kill the child: it is gone.
        expect(run.end.by).toBe("kill");
        expect(gone(run.pid as number)).toBe(true);
      } finally {
        other.kill("SIGKILL");
      }
    });

    it("a wrapped child that ends on its own exits normally", async () => {
      const messages: Record<string, unknown>[] = [];
      const child = startEngineChild({
        entry: "net-probe",
        init: { port: 9 },
        netDeny: true,
        deadlineMs: 10_000,
        onMessage: (message) => void messages.push(message),
      });
      expect(await child.ended).toEqual({ by: "exit", code: 0 });
      expect(messages).toHaveLength(1);
    });
  }
});

describe("review M-3: the operating system's profile holds without Node's permission model", () => {
  if (networkDenyWrapper() !== null) {
    it("a child started WITHOUT the permission flags but under the wrapper still cannot read, write or start a process", async () => {
      const paths = [join(dir, "data.db"), join(dir, "signing.key"), "/etc/hosts", "/etc/passwd"];
      const messages: Record<string, unknown>[] = [];
      const child = startEngineChild({
        entry: { script: HOSTILE, permissionModel: false },
        init: { act: "probe", paths, port },
        netDeny: true,
        deadlineMs: 10_000,
        onMessage(message) {
          messages.push(message);
          child.kill();
        },
      });
      await child.ended;
      const [probe] = messages;
      expect(probe).toMatchObject({
        reads: Object.fromEntries(paths.map((path) => [path, "EPERM"])),
        write: "EPERM",
        spawn: "EPERM",
        env: [],
      });
      expect(probe?.connect).not.toBe("connected");
      // The arguments really had no permission flag: this is the profile alone.
      expect(
        engineChildArgs({ script: HOSTILE, permissionModel: false }).some((arg) => /permission|allow-fs/.test(arg)),
      ).toBe(false);
    });

    it("control: the same child without the wrapper and without the permission flags reads the file", async () => {
      const messages: Record<string, unknown>[] = [];
      const child = startEngineChild({
        entry: { script: HOSTILE, permissionModel: false },
        init: { act: "probe", paths: [join(dir, "data.db")], port },
        netDeny: false,
        deadlineMs: 10_000,
        onMessage(message) {
          messages.push(message);
          child.kill();
        },
      });
      await child.ended;
      expect(messages[0]).toMatchObject({ reads: { [join(dir, "data.db")]: "allowed" }, spawn: "allowed" });
      rmSync(`${join(dir, "data.db")}.hostile`, { force: true });
    });
  }
});

describe("review LOW-2: the self-test proves more than loopback TCP", () => {
  it("UDP and a unix socket are ways out too: without the wrapper both work, under it neither does", async () => {
    const udp = createSocket("udp4");
    const datagrams: string[] = [];
    udp.on("message", (message) => void datagrams.push(String(message)));
    await new Promise<void>((resolve) => udp.bind(0, "127.0.0.1", resolve));
    const unixPath = join(dir, "u.sock");
    let unixConnections = 0;
    const unix = createServer((socket) => {
      unixConnections += 1;
      socket.on("error", () => {});
      socket.resume();
      socket.end();
    });
    await new Promise<void>((resolve) => unix.listen(unixPath, resolve));
    try {
      const init = { act: "channels", udpPort: udp.address().port, unixPath };
      const open = await hostile(init, { stopAfter: 1 });
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(open.messages[0]).toMatchObject({ udp: "sent", unix: "connected" });
      expect([datagrams.length, unixConnections]).toEqual([1, 1]);
      if (networkDenyWrapper() !== null) {
        const wrapped = await hostile(init, { netDeny: true, stopAfter: 1 });
        await new Promise((resolve) => setTimeout(resolve, 100));
        expect(wrapped.messages[0]?.udp).not.toBe("sent");
        expect(wrapped.messages[0]?.unix).not.toBe("connected");
        expect([datagrams.length, unixConnections]).toEqual([1, 1]);
      }
    } finally {
      udp.close();
      await new Promise((resolve) => unix.close(resolve));
    }
  });

  if (process.platform === "darwin" && networkDenyWrapper() !== null) {
    it("a profile that denies loopback TCP only does not pass: UDP, the unix socket or the signal gives it away", async () => {
      const weak = {
        command: "/usr/bin/sandbox-exec",
        args: ["-p", '(version 1)(allow default)(deny network-outbound (remote tcp "localhost:*"))'],
      };
      const result = await selfTestNetworkDenied({ wrapper: weak });
      expect(result.denied).toBe(false);
      expect(["udp_sent", "unix_connected", "signal_allowed"]).toContain(result.reason);
      // And one that denies the network but not signals.
      const noSignals = { command: "/usr/bin/sandbox-exec", args: ["-p", "(version 1)(allow default)(deny network*)"] };
      expect(await selfTestNetworkDenied({ wrapper: noSignals })).toEqual({ denied: false, reason: "signal_allowed" });
    });
  }
});

describe("review LOW-1: what 'cannot run text as code' means exactly", () => {
  it("eval and the Function constructor are refused; a vm context, a data: import and WebAssembly are NOT — the engine's own code is the bound, not this flag", async () => {
    const run = await hostile({ act: "channels", udpPort: 9, unixPath: join(dir, "none.sock") }, { stopAfter: 1 });
    // Stated as it is: these work inside the child. Nothing of the engine passes model or target text to any of them
    // (the test below), and what code in the child can reach is bounded by the profile and the permission model.
    expect(run.messages[0]).toMatchObject({
      vmContext: "allowed",
      vmScript: "allowed",
      dataImport: "allowed",
      wasm: "allowed",
    });
  });

  it("the engine child's own files hold no sink that evaluates text: model output is data", () => {
    const files = engineChildArgs("model")
      .concat(engineChildArgs("stand-in"))
      .filter((arg) => arg.startsWith("--allow-fs-read="))
      .map((arg) => arg.slice("--allow-fs-read=".length));
    expect(new Set(files).size).toBe(5);
    for (const file of new Set(files)) {
      const source = readFileSync(file, "utf8");
      for (const sink of [
        /\beval\s*\(/,
        /new\s+Function\b/,
        /\bFunction\s*\(/,
        /node:vm/,
        /\bimport\s*\(/,
        /WebAssembly/,
        /setTimeout\s*\(\s*["'`]/,
        /node:child_process/,
        /node:worker_threads/,
      ]) {
        expect(sink.test(source), `${file} ${sink}`).toBe(false);
      }
    }
  });
});

describe("review M-1: memory outside the JavaScript heap is bounded by the host", () => {
  it("a child that allocates Buffers past the limit is killed, and the end says memory", async () => {
    const messages: Record<string, unknown>[] = [];
    const child = startEngineChild({
      entry: { script: HOSTILE },
      init: { act: "allocate", megabytes: 3000 },
      netDeny: false,
      deadlineMs: 30_000,
      idleMs: 30_000,
      onMessage: (message) => void messages.push(message),
    });
    const end = await child.ended;
    expect(end.by).toBe("memory");
    expect(messages.map((message) => message.t)).toEqual(["ready"]);
    expect(gone(child.pid as number)).toBe(true);
    expect(ENGINE_CHILD_LIMITS.rssMbMax).toBe(384);
  });

  it("a child that stays under it is left alone", async () => {
    const messages: Record<string, unknown>[] = [];
    const child = startEngineChild({
      entry: { script: HOSTILE },
      init: { act: "allocate", megabytes: 64 },
      netDeny: false,
      deadlineMs: 30_000,
      idleMs: 30_000,
      onMessage(message) {
        messages.push(message);
        if (message.t === "allocated") setTimeout(() => child.kill(), 1_500);
      },
    });
    expect((await child.ended).by).toBe("kill");
    expect(messages.at(-1)).toEqual({ t: "allocated", megabytes: 64 });
  });
});

// --- The second review of step A (M-B, M-C, L-1, L-3, L-4) ---------------------------------------------------

describe("second review L-3: what the profile alone lets a child learn", () => {
  if (process.platform === "darwin" && networkDenyWrapper() !== null) {
    it("no stat or listing of the home directory's files, the repository or the data volume; no user name or home path; an empty environment", async () => {
      const home = homedir();
      const repo = fileURLToPath(new URL("../../..", import.meta.url)).replace(/\/$/, "");
      const messages: Record<string, unknown>[] = [];
      const child = startEngineChild({
        entry: { script: HOSTILE, permissionModel: false },
        init: {
          act: "learn",
          stat: [
            join(home, ".ssh"),
            join(home, ".npmrc"),
            join(repo, "package.json"),
            join(dir, "data.db"),
            "/etc/passwd",
          ],
          list: [home, repo, "/System/Volumes/Data", "/System/Volumes", "/Users", dir, "/"],
        },
        netDeny: true,
        deadlineMs: 10_000,
        onMessage(message) {
          messages.push(message);
          child.kill();
        },
      });
      await child.ended;
      const [seen] = messages as [
        { stat: Record<string, string>; list: Record<string, string> } & Record<string, unknown>,
      ];
      for (const [path, outcome] of Object.entries(seen.stat)) expect(outcome, path).toBe("EPERM");
      for (const [path, outcome] of Object.entries(seen.list)) {
        // The one listing left: the root directory itself (Node aborts at start when it cannot be read).
        expect(outcome, path).toBe(path === "/" ? "allowed" : "EPERM");
      }
      expect(seen).toMatchObject({ user: "ERR_SYSTEM_ERROR", homedir: "ERR_SYSTEM_ERROR", env: [] });
      // What a child can still learn, stated as it is: the host's name and its network interfaces.
      expect(seen).toMatchObject({ hostname: "string", interfaces: "number" });
    });
  }
});

describe("second review L-4: the self-test proves the file and process denials too", () => {
  if (process.platform === "darwin" && networkDenyWrapper() !== null) {
    const without = (rule: RegExp): NetworkDenyWrapper => ({
      command: "/usr/bin/sandbox-exec",
      args: (child) => ["-p", sandboxExecProfile(child).replace(rule, "")],
    });

    it("a profile that lost one denial does not pass, and the reason says which", async () => {
      expect(await selfTestNetworkDenied()).toEqual({ denied: true, reason: null });
      expect(await selfTestNetworkDenied({ wrapper: without(/\(deny file-read\*\).*$/) })).toEqual({
        denied: false,
        reason: "file_read",
      });
      expect(await selfTestNetworkDenied({ wrapper: without(/\(deny file-write\*\)/) })).toEqual({
        denied: false,
        reason: "file_written",
      });
      expect(
        await selfTestNetworkDenied({
          wrapper: without(/\(deny process-fork\)\(deny process-exec\)\(allow process-exec [^)]*\)\)/),
        }),
      ).toEqual({
        denied: false,
        reason: "process_started",
      });
      expect(await selfTestNetworkDenied({ wrapper: without(/\(deny signal\)/) })).toEqual({
        denied: false,
        reason: "signal_allowed",
      });
      expect(await selfTestNetworkDenied({ wrapper: without(/\(deny network\*\)/) })).toMatchObject({ denied: false });
    });
  }
});

describe("second review M-C and L-1: the memory watchdog", () => {
  it("samples at once and every 20 ms; a child allocating as fast as it can is killed far below what it asked for, and the end says how much it held", async () => {
    expect(ENGINE_CHILD_LIMITS.rssSampleMs).toBe(20);
    const child = startEngineChild({
      entry: { script: HOSTILE },
      init: { act: "allocate-fast", megabytes: 3072 },
      netDeny: networkDenyWrapper() !== null,
      deadlineMs: 30_000,
      idleMs: 30_000,
      onMessage() {},
    });
    const end = await child.ended;
    expect(end.by).toBe("memory");
    expect(end.rssMb).toBeGreaterThan(ENGINE_CHILD_LIMITS.rssMbMax);
    // Not "killed at 384 MB": the sample that triggers the kill is late by one interval and one `ps`. Measured on
    // this machine, 20 runs: 394 to 721 MB at the sample that had it killed. The bound asserted is the stated worst case.
    expect(end.rssMb).toBeLessThan(ENGINE_CHILD_LIMITS.rssWorstCaseMb);
  });

  it("fails closed: when the child's memory cannot be read, the child is killed and the end says so", async () => {
    let asked = 0;
    const child = startEngineChild({
      entry: { script: HOSTILE },
      init: { act: "silent" },
      netDeny: false,
      deadlineMs: 30_000,
      idleMs: 30_000,
      onMessage() {},
      residentMb: async () => {
        asked += 1;
        return null;
      },
    });
    expect(await child.ended).toMatchObject({ by: "unmonitored" });
    expect(asked).toBe(ENGINE_CHILD_LIMITS.rssUnreadableMax);
    expect(gone(child.pid as number)).toBe(true);
  });

  it("one unreadable sample among readable ones is forgiven", async () => {
    let asked = 0;
    const child = startEngineChild({
      entry: { script: HOSTILE },
      init: { act: "silent" },
      netDeny: false,
      deadlineMs: 30_000,
      idleMs: 30_000,
      onMessage() {},
      residentMb: async () => (++asked % 2 === 0 ? null : 40),
    });
    setTimeout(() => child.kill(), 600);
    expect((await child.ended).by).toBe("kill");
    expect(asked).toBeGreaterThan(ENGINE_CHILD_LIMITS.rssUnreadableMax);
  });
});

describe("second review M-B: SIGUSR1 is refused by the first statement each entry point evaluates", () => {
  it("every long-lived entry imports the guard first, and the guard imports nothing", () => {
    const root = fileURLToPath(new URL("../../..", import.meta.url));
    const firstImport = (file: string): string =>
      /^import\s+(?:[^"']*from\s+)?["']([^"']+)["']/m.exec(readFileSync(join(root, file), "utf8"))?.[1] ?? "";
    expect(firstImport("apps/api/src/main.ts")).toBe("./no-inspector.mjs");
    expect(firstImport("apps/range/src/main.ts")).toBe("./no-inspector.mjs");
    expect(firstImport("packages/prove/src/campaign/broker-child.mjs")).toBe("./no-inspector.mjs");
    expect(firstImport("packages/prove/src/campaign/model-engine.mjs")).toBe("./no-inspector.mjs");
    // The stand-in's entry: its type imports are erased; the first module it loads is the guard.
    expect(
      /^import\s+["']\.\/no-inspector\.mjs["'];$/m.test(
        readFileSync(join(root, "packages/prove/src/campaign/worker.ts"), "utf8"),
      ),
    ).toBe(true);
    // …and it is a preload wherever this repository starts the process: before the entry's imports are read.
    for (const app of ["api", "range"]) {
      const scripts = JSON.parse(readFileSync(join(root, "apps", app, "package.json"), "utf8")).scripts as Record<
        string,
        string
      >;
      for (const name of ["dev", "start"])
        expect(scripts[name]).toBe("node --import ./src/no-inspector.mjs --import tsx src/main.ts");
    }
    for (const entry of ["stand-in", "model"] as const) {
      const args = engineChildArgs(entry);
      const preload = args.findIndex((arg) => /^--import=file:.*\/no-inspector\.mjs$/.test(arg));
      expect(preload).toBeGreaterThan(-1);
      expect(preload).toBeLessThan(args.length - 1);
    }
    for (const guard of [
      "apps/api/src/no-inspector.mjs",
      "apps/range/src/no-inspector.mjs",
      "packages/prove/src/campaign/no-inspector.mjs",
    ]) {
      const source = readFileSync(join(root, guard), "utf8");
      expect(/^\s*import\b/m.test(source), guard).toBe(false);
      expect(source).toContain('process.on("SIGUSR1"');
    }
  });
});
