// The stand-in's entry in the engine child (slice 15a; a child process since slice 15b, D-154): runs the engine and
// talks to the host by lines on the standard streams only. A probe goes out as a message and its exchange comes back
// as one; the child has no other way to reach anything (and the host's gate decides whether a probe is sent at all).
// Started only by host.ts, through child-host.ts. Every import of a type is erased; the two files it loads are its
// own (D-167).
// First: SIGUSR1 never opens this process's inspector (the type import above it is erased).
import "./no-inspector.mjs";
import type { CampaignExchange, CampaignIntensity } from "@antireverse/protocol";
import { openChannel } from "./engine-child.mjs";
import type { HostMessage, WorkerMessage } from "./host.ts";
import { runStandIn } from "./stand-in-core.ts";

const channel = await openChannel<{ intensity: CampaignIntensity }, HostMessage, WorkerMessage>();

const waiting = new Map<number, (exchange: CampaignExchange) => void>();
let nextId = 0;
void (async () => {
  for (;;) {
    const message = await channel.next();
    if (message?.t !== "exchange") continue;
    const resolve = waiting.get(message.id);
    waiting.delete(message.id);
    resolve?.(message.exchange);
  }
})();

let last: WorkerMessage;
try {
  await runStandIn({
    intensity: channel.init.intensity,
    request: (probe) =>
      new Promise<CampaignExchange>((resolve) => {
        const id = ++nextId;
        waiting.set(id, resolve);
        channel.send({ t: "request", id, probe });
      }),
    check: (check) => channel.send({ t: "check", check }),
    finding: (finding) => channel.send({ t: "finding", finding }),
  });
  last = { t: "done" };
} catch {
  // Never the error's message: it could quote what a target answered.
  last = { t: "error" };
}
channel.finish(last);
