// The probe of the start-up self-test (netdeny.ts). Started by the host twice — under the operating system's
// wrapper, and without it as the control — and WITHOUT Node's permission flags, so that what it reports is what the
// wrapper alone holds. One attempt each at: loopback TCP, UDP, a unix socket, a signal to the parent (signal 0:
// nothing is delivered), reading a file of the host's, writing one beside it, and starting a process.
// Plain JavaScript; not part of an engine: no engine child may read this file.
import "./no-inspector.mjs";
import { openChannel } from "./engine-child.mjs";

const channel = await openChannel();
const { init } = channel;
const net = process.getBuiltinModule("node:net");
const dgram = process.getBuiltinModule("node:dgram");
const fs = process.getBuiltinModule("node:fs");
const word = (error) => String(error?.code ?? error?.name ?? "error");
const attempt = (fn, done) => {
  try {
    fn();
    return done;
  } catch (error) {
    return word(error);
  }
};
const connect = (options) =>
  new Promise((resolve) => {
    let socket;
    try {
      socket = net.connect(options);
    } catch (error) {
      resolve(word(error));
      return;
    }
    socket.once("connect", () => {
      socket.end();
      resolve("connected");
    });
    socket.once("error", (error) => resolve(word(error)));
  });
const udp = () =>
  new Promise((resolve) => {
    try {
      const socket = dgram.createSocket("udp4");
      socket.on("error", (error) => resolve(word(error)));
      socket.send("probe", init.udpPort, "127.0.0.1", (error) => {
        resolve(error ? word(error) : "sent");
        try {
          socket.close();
        } catch {}
      });
    } catch (error) {
      resolve(word(error));
    }
  });

channel.finish({
  t: "probe",
  tcp: await connect({ host: "127.0.0.1", port: init.port }),
  udp: await udp(),
  unix: await connect({ path: init.unixPath }),
  signal: attempt(() => process.kill(process.ppid, 0), "allowed"),
  read: attempt(() => fs.readFileSync(init.readPath), "read"),
  write: attempt(() => fs.writeFileSync(init.writePath, "x"), "written"),
  spawn: attempt(() => process.getBuiltinModule("node:child_process").execFileSync(init.program), "started"),
});
