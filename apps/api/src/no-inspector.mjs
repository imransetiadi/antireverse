// SIGUSR1 never opens this process's inspector (slice 15b, step A reviews). A Node process opens its inspector — a
// debugger that runs code in the process — on 127.0.0.1:9229 when any process of the same user sends it SIGUSR1;
// Node 22.12 has no option that turns this off. A listener for the signal does, from the moment it is installed.
//
// Loaded as a PRELOAD by the start scripts of this application (`node --import ./src/no-inspector.mjs …`), and
// imported first by its entry point (main.ts) as well: a preload is evaluated before the main module's imports are even read,
// which a first import is not. What stays open is the time between Node installing its own handler for the signal
// and this line — measured on the development machine as a few tens of milliseconds, about 45 to 60 ms after the
// process is spawned. An inspector opened in that window is closed here, at once and again over the next 1.5 s.
// Plain JavaScript; it imports nothing.
process.on("SIGUSR1", () => {});
try {
  const inspector = process.getBuiltinModule("node:inspector");
  const close = () => {
    try {
      if (inspector.url() !== undefined) inspector.close();
    } catch {}
  };
  close();
  // A signal that arrived just before the listener was installed may still be starting the inspector on another
  // thread: looked at again, a few times, without keeping the process alive.
  for (const ms of [5, 25, 100, 400, 1500]) setTimeout(close, ms).unref();
} catch {
  // No inspector in this process (the permission model may refuse the module): nothing to close.
}
