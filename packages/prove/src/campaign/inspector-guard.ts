// A Node process opens its inspector — a debugger that runs code in the process — on 127.0.0.1:9229 when it is sent
// SIGUSR1, and any process of the same user may send it (step A review, H-1: an engine child did, then attached).
// Node 22.12 has no option that turns this off. A listener for the signal does: with one installed the signal is
// delivered to it and the inspector is not started. The API and the broker install it first thing; the engine
// children cannot signal anyone where the operating system's wrapper exists, and this holds where it does not.
let installed = false;

/** Makes SIGUSR1 a no-op for this process, from now on. Idempotent. */
export function refuseInspectorSignal(): void {
  if (installed) return;
  installed = true;
  process.on("SIGUSR1", () => {});
}
