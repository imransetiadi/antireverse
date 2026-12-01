// The line channel of an engine child (slice 15b, D-154). An engine child is a fresh `node` process per Campaign,
// started by child-host.ts under the permission model with an empty environment; standard streams are its only
// channel. The host's first line carries a random token and the engine's start data; every line the child writes
// carries the token, so nothing else printed in this process is taken for a message.
// Plain JavaScript: loaded by `node` itself under the permission model. It imports nothing.

/** Opens the channel: resolves once the first line arrived. `next()` resolves with the host's next message. */
export async function openChannel() {
  let pending = "";
  const lines = [];
  let wake = null;
  let closed = false;
  process.stdin.on("data", (chunk) => {
    pending += chunk.toString("utf8");
    let at = pending.indexOf("\n");
    while (at !== -1) {
      lines.push(pending.slice(0, at));
      pending = pending.slice(at + 1);
      at = pending.indexOf("\n");
    }
    wake?.();
  });
  // The host closed its end: there is nobody to work for.
  process.stdin.on("end", () => {
    closed = true;
    wake?.();
  });
  const next = async () => {
    while (lines.length === 0) {
      if (closed) process.exit(0);
      await new Promise((resolve) => {
        wake = resolve;
      });
    }
    return JSON.parse(lines.shift());
  };
  const first = await next();
  const token = String(first.token);
  const write = process.stdout.write.bind(process.stdout);
  return {
    init: first.init,
    next,
    send: (message) => void write(`${JSON.stringify({ token, m: message })}\n`),
    /** Writes the last message and ends the process once it is flushed. */
    finish: (message) => void write(`${JSON.stringify({ token, m: message })}\n`, () => process.exit(0)),
  };
}
