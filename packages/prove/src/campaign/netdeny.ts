// Network denial for an engine child (slice 15b, D-156). The permission model of this Node version has no network
// permission, so the engine child of a model Campaign is started through an operating-system wrapper that denies
// network: `sandbox-exec` on macOS, `bwrap` or `unshare` on Linux. The design does not rest on the tool: a self-test
// at start-up (`selfTestNetworkDenied`) starts the wrapped child against a listener of this process and passes only
// when its connection failed, the listener saw nothing, and the same child without the wrapper did connect. Without
// that proof the model engine stays off.
// Honest limits: proven on macOS only. On Linux CI runs the engine inside `unshare` in the packaged API container
// (slice 51), where the self-test ends at `unix_connected`; `bwrap` is written and not tested.
// `sandbox-exec` is deprecated by Apple: where it is missing or stops denying, the self-test fails.
import { createSocket } from "node:dgram";
import { existsSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { startEngineChild } from "./child-host.ts";

/** The child a wrapper is asked to confine: the `node` binary and the files it may read (its own scripts). */
export interface WrappedChild {
  node: string;
  reads: readonly string[];
}

export interface NetworkDenyWrapper {
  /** An absolute path: never looked up through PATH. */
  command: string;
  /** Arguments before the wrapped command: fixed, or built for the child (its profile names the files it may read). */
  args: string[] | ((child: WrappedChild) => string[]);
}

/** The arguments of a wrapper for one child. */
export function wrapperArgs(wrapper: NetworkDenyWrapper, child: WrappedChild): string[] {
  return typeof wrapper.args === "function" ? wrapper.args(child) : wrapper.args;
}

const sbplString = (text: string): string => `"${text.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

/** A path and every directory above it, the root excepted. */
function ancestors(path: string): string[] {
  const found: string[] = [];
  for (let at = dirname(path); at !== "/" && at !== "."; at = dirname(at)) found.push(at);
  return found;
}

/**
 * The macOS profile (step A reviews: H-1, M-3, L-3). Everything a process may do by default, minus:
 * - every network operation;
 * - signals to any process but itself (`(deny signal)` — measured: `(deny signal (target others))` does not deny);
 * - new processes (no fork; the only program that may be executed is the `node` binary the wrapper starts — a
 *   process that replaced itself with it would still be inside this profile);
 * - the system's lookup services (`mach-lookup`): without them a child cannot ask for the user's name or home;
 * - every write;
 * - every read but an allow list found by removing one entry at a time on the development machine (Node 22.12):
 *   the content of `/` (Node aborts at start without it: the root directory can be listed), `/dev/null`,
 *   `/System/Library` (the dynamic loader's libraries) and the child's own script files; and the METADATA (existence,
 *   size, dates) of those, of `node` and of the directories above `node` and the scripts — nothing else can be
 *   stat-ed. `/usr/lib` and `/dev/urandom` were not needed in that measurement and are kept for other versions.
 * What it leaves a child able to learn: the names in `/`, that the directories above its files exist, the host's
 * name and its network interfaces. The host can still signal the child: the profile binds the child, not its parent.
 */
export function sandboxExecProfile(child: WrappedChild): string {
  const files = [child.node, ...child.reads];
  const literal = (path: string): string => `(literal ${sbplString(path)})`;
  const system = [
    '(literal "/dev/null")',
    '(literal "/dev/urandom")',
    '(subpath "/System/Library")',
    '(subpath "/usr/lib")',
  ];
  const above = [...new Set(files.flatMap(ancestors))].sort();
  return [
    "(version 1)",
    "(allow default)",
    "(deny network*)",
    "(deny signal)",
    "(deny mach-lookup)",
    "(deny process-fork)",
    "(deny process-exec)",
    // The wrapper itself must be able to start `node`: that one binary, and no other.
    `(allow process-exec ${literal(child.node)})`,
    "(deny file-write*)",
    "(deny file-read*)",
    `(allow file-read-metadata ${[...system, ...files.map(literal), ...above.map(literal)].join(" ")})`,
    `(allow file-read* ${['(literal "/")', ...system, ...files.map(literal)].join(" ")})`,
  ].join("");
}

/**
 * The wrapper of this platform, or null where there is none. `exists`: tests pass their own.
 * Linux: `bwrap` (not tested) gives the child a network, PID and IPC namespace of
 * its own — no interface that is up, no other process to signal — and a read-only view of the system directories
 * and of its own files, nothing else of the file system. `unshare`, where `bwrap` is missing, gives the network
 * and PID namespaces only: the file boundary is then Node's permission model alone, and unix sockets stay open.
 */
export function networkDenyWrapper(
  platform: NodeJS.Platform = process.platform,
  exists: (path: string) => boolean = existsSync,
): NetworkDenyWrapper | null {
  if (platform === "darwin") {
    return exists("/usr/bin/sandbox-exec")
      ? { command: "/usr/bin/sandbox-exec", args: (child) => ["-p", sandboxExecProfile(child)] }
      : null;
  }
  if (platform === "linux") {
    if (exists("/usr/bin/bwrap")) {
      return {
        command: "/usr/bin/bwrap",
        args: (child) => [
          "--unshare-net",
          "--unshare-pid",
          "--unshare-ipc",
          "--unshare-uts",
          "--die-with-parent",
          "--new-session",
          ...["/usr", "/lib", "/lib64", "/bin", "/etc/ld.so.cache"].flatMap((path) => ["--ro-bind-try", path, path]),
          "--proc",
          "/proc",
          "--dev",
          "/dev",
          ...[child.node, ...child.reads].flatMap((path) => ["--ro-bind", path, path]),
          "--",
        ],
      };
    }
    if (exists("/usr/bin/unshare")) {
      return {
        command: "/usr/bin/unshare",
        args: ["--net", "--pid", "--fork", "--kill-child", "--map-root-user", "--"],
      };
    }
  }
  return null;
}

export type NetworkDenialReason =
  /** This platform has no wrapper. */
  | "no_wrapper"
  /** The wrapped child connected over loopback TCP. */
  | "connected"
  /** The wrapped child sent a UDP datagram. */
  | "udp_sent"
  /** The wrapped child connected to a unix socket. */
  | "unix_connected"
  /** The wrapped child may signal its parent. */
  | "signal_allowed"
  /** The wrapped child read a file outside its own. */
  | "file_read"
  /** The wrapped child wrote a file. */
  | "file_written"
  /** The wrapped child started a process. */
  | "process_started"
  /** The wrapped child did not answer (the wrapper did not start it, or it was killed). */
  | "no_answer"
  /** The child without the wrapper could not do these things either: the probe proves nothing. */
  | "control_failed";

export interface NetworkDenial {
  denied: boolean;
  reason: NetworkDenialReason | null;
}

const SELF_TEST_MS = 10_000;
/** A program every supported system has, that does nothing: what the probe tries to start. */
const HARMLESS_PROGRAM = "/usr/bin/true";

const PROBES = ["tcp", "udp", "unix", "signal", "read", "write", "spawn"] as const;
type Probe = Record<(typeof PROBES)[number], string>;

/**
 * Proves the wrapper, or says why it is not proven (step A reviews: H-1, LOW-2, L-4). A probe child is started
 * WITHOUT Node's permission flags, so that only the wrapper stands in its way. Wrapped, it must fail to: connect
 * over loopback TCP, send a UDP datagram, connect to a unix socket, signal its parent (signal 0: nothing is
 * delivered), read a file of this process's, write a file, and start a process — and this process's listeners and
 * its directory must show nothing. Unwrapped, as the control, it must do all seven. `wrapper`: tests pass their own
 * (null: none); default, this platform's. Never rejects.
 */
export async function selfTestNetworkDenied(
  options: { wrapper?: NetworkDenyWrapper | null } = {},
): Promise<NetworkDenial> {
  const wrapper = options.wrapper === undefined ? networkDenyWrapper() : options.wrapper;
  if (wrapper === null) return { denied: false, reason: "no_wrapper" };
  const seen = { tcp: 0, udp: 0, unix: 0 };
  const accept = (kind: "tcp" | "unix") => (socket: Socket) => {
    seen[kind] += 1;
    socket.on("error", () => {});
    socket.resume();
    socket.end();
  };
  const tcp = createServer(accept("tcp"));
  const unix = createServer(accept("unix"));
  const udp = createSocket("udp4");
  udp.on("message", () => {
    seen.udp += 1;
  });
  udp.on("error", () => {});
  // A directory of this call's own, under the system's temporary directory: created here, removed here.
  let directory: string | null = null;
  try {
    directory = realpathSync(mkdtempSync(join(tmpdir(), "ar-selftest-")));
    const unixPath = join(directory, "s");
    const readPath = join(directory, "readable");
    const writePath = join(directory, "written");
    writeFileSync(readPath, "not a secret");
    await new Promise<void>((resolve, reject) => {
      tcp.once("error", reject);
      tcp.listen(0, "127.0.0.1", resolve);
    });
    await new Promise<void>((resolve, reject) => {
      unix.once("error", reject);
      unix.listen(unixPath, resolve);
    });
    await new Promise<void>((resolve) => udp.bind(0, "127.0.0.1", resolve));
    const address = tcp.address();
    if (address === null || typeof address === "string") return { denied: false, reason: "control_failed" };
    const init = {
      port: address.port,
      udpPort: udp.address().port,
      unixPath,
      readPath,
      writePath,
      program: HARMLESS_PROGRAM,
    };
    const probe = async (wrapped: boolean): Promise<Probe | null> => {
      let answer: Probe | null = null;
      const child = startEngineChild({
        entry: "net-probe",
        init,
        netDeny: wrapped,
        wrapper,
        deadlineMs: SELF_TEST_MS,
        onMessage(message) {
          if (message.t === "probe" && PROBES.every((name) => typeof message[name] === "string")) {
            answer = Object.fromEntries(PROBES.map((name) => [name, message[name]])) as Probe;
          }
        },
      });
      await child.ended;
      // A datagram that was sent arrives a moment later.
      await new Promise((resolve) => setTimeout(resolve, 50));
      return answer;
    };
    const wrapped = await probe(true);
    if (wrapped === null) return { denied: false, reason: "no_answer" };
    if (wrapped.tcp === "connected" || seen.tcp > 0) return { denied: false, reason: "connected" };
    if (wrapped.udp === "sent" || seen.udp > 0) return { denied: false, reason: "udp_sent" };
    if (wrapped.unix === "connected" || seen.unix > 0) return { denied: false, reason: "unix_connected" };
    if (wrapped.signal === "allowed") return { denied: false, reason: "signal_allowed" };
    if (wrapped.read === "read") return { denied: false, reason: "file_read" };
    if (wrapped.write === "written" || existsSync(writePath)) return { denied: false, reason: "file_written" };
    if (wrapped.spawn === "started") return { denied: false, reason: "process_started" };
    const control = await probe(false);
    if (
      control === null ||
      control.tcp !== "connected" ||
      control.udp !== "sent" ||
      control.unix !== "connected" ||
      control.signal !== "allowed" ||
      control.read !== "read" ||
      control.write !== "written" ||
      control.spawn !== "started" ||
      seen.tcp !== 1 ||
      seen.udp !== 1 ||
      seen.unix !== 1 ||
      !existsSync(writePath)
    ) {
      return { denied: false, reason: "control_failed" };
    }
    return { denied: true, reason: null };
  } catch {
    return { denied: false, reason: "control_failed" };
  } finally {
    await new Promise((resolve) => tcp.close(resolve));
    await new Promise((resolve) => unix.close(resolve));
    await new Promise<void>((resolve) => {
      try {
        udp.close(() => resolve());
      } catch {
        resolve();
      }
    });
    // Only the directory this call made, and only if it is where it was made.
    if (
      directory !== null &&
      dirname(directory).endsWith(realpathSync(tmpdir())) &&
      /\/ar-selftest-[^/]+$/.test(directory)
    ) {
      rmSync(directory, { recursive: true, force: true });
    }
  }
}
