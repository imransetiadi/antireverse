// Slice 51: read from standard input by node in the running API container (ci.yml, "Deployment images"), in /app. Does
// the Campaign engine work there, and does it run inside its operating-system sandbox, with a network and a process
// namespace of its own? The probes are answered here: nothing is sent to any host.
import { readFileSync, readlinkSync } from "node:fs";
import { proveEngineSandbox } from "./apps/api/src/campaign/sandbox.ts";
import { runCampaignEngine } from "./packages/prove/src/campaign/host.ts";
import { STAND_IN_CATALOG } from "./packages/prove/src/campaign/stand-in-core.ts";

const failures = [];

// What the API asks at its start, in the same way. The self-test asks in this order: did the wrapped child start,
// TCP, UDP, and only then unix sockets, signals and files. `unshare` alone does not hold those last ones.
const proof = await proveEngineSandbox();
console.log(`sandbox: ${proof.state}${proof.reason === null ? "" : ` (${proof.reason})`}`);
if (["no_wrapper", "no_answer", "control_failed", "connected", "udp_sent"].includes(proof.reason)) {
  failures.push(`there is no sandbox, it does not start, or it has network: ${proof.reason}`);
}

// The self-test starts a child of its own. This looks at the engine itself, while it waits for its first answer.
/** The process that the wrapper started, or the child itself where there is no wrapper. */
function innermost(pid) {
  const [child] = readFileSync(`/proc/${pid}/task/${pid}/children`, "utf8").trim().split(" ");
  return child ? innermost(child) : pid;
}
let started;
let requests = 0;
function lookAtTheEngine() {
  const engine = innermost(started);
  for (const [kind, what] of [
    ["net", "network"],
    ["pid", "processes"],
  ]) {
    const own = readlinkSync(`/proc/${engine}/ns/${kind}`) !== readlinkSync(`/proc/self/ns/${kind}`);
    console.log(`the engine's ${what}: ${own ? "a namespace of its own" : "the API's"}`);
    if (!own) failures.push(`the engine runs outside the sandbox: it shares the API's ${what}`);
  }
}

const results = [];
try {
  await runCampaignEngine({
    intensity: "safe-active",
    request: async () => {
      requests += 1;
      try {
        if (requests === 1) lookAtTheEngine();
      } catch (error) {
        failures.push(`the engine's namespaces could not be read: ${error instanceof Error ? error.message : error}`);
      }
      const answer = { status: 200, headers: {}, body: "", truncated: false, location: null, withheld: false };
      return { ok: true, seq: requests, ...answer };
    },
    onCheck: (check) => {
      results.push(check.result);
    },
    onFinding: () => {},
    onChild: (pid) => {
      started = pid;
    },
    deadlineMs: 20_000,
  });
} catch (error) {
  failures.push(`the engine did not run: ${error instanceof Error ? error.message : String(error)}`);
}
const ran = results.filter((result) => result !== "skipped").length;
console.log(`checks that ran: ${ran} of ${STAND_IN_CATALOG.length}, with ${requests} requests answered here`);
if (ran !== STAND_IN_CATALOG.length) failures.push("the engine did not run every check");

for (const failure of failures) console.error(`FAILED: ${failure}`);
process.exit(failures.length === 0 ? 0 : 1);
