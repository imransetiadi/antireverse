// Slice 51: read from standard input by node in the running API container (ci.yml, "Deployment images"), in /app. Does
// the Campaign engine start there, inside its operating-system sandbox, and is that sandbox without network? The
// probes are answered here: nothing is sent to any host.
import { runCampaignEngine } from "./packages/prove/src/campaign/host.ts";
import { networkDenyWrapper, selfTestNetworkDenied } from "./packages/prove/src/campaign/netdeny.ts";
import { STAND_IN_CATALOG } from "./packages/prove/src/campaign/stand-in-core.ts";

const failures = [];
const wrapper = networkDenyWrapper();
// Without a wrapper the stand-in would run and this check would say nothing about the sandbox.
if (wrapper === null) failures.push("the image has no sandbox wrapper (bwrap or unshare)");

const test = await selfTestNetworkDenied();
console.log(`wrapper: ${wrapper?.command ?? "none"}; self-test: ${test.denied ? "proven" : test.reason}`);
// The self-test asks in this order: did the wrapped child start, TCP, UDP, and only then unix sockets, signals and
// files. `unshare` alone does not hold those last ones, and the model engine stays off for it.
if (["no_wrapper", "no_answer", "control_failed", "connected", "udp_sent"].includes(test.reason)) {
  failures.push(`the sandbox does not start, or has network: ${test.reason}`);
}

let checks = 0;
try {
  await runCampaignEngine({
    intensity: "safe-active",
    request: async () => ({ outcome: "failed", reason: "timeout" }),
    onCheck: () => {
      checks += 1;
    },
    onFinding: () => {},
    deadlineMs: 20_000,
  });
} catch (error) {
  failures.push(`the engine did not run: ${error instanceof Error ? error.message : String(error)}`);
}
console.log(`checks the engine reported: ${checks} of ${STAND_IN_CATALOG.length}`);
if (checks !== STAND_IN_CATALOG.length) failures.push("the engine did not report every check");

for (const failure of failures) console.error(`FAILED: ${failure}`);
process.exit(failures.length === 0 ? 0 : 1);
