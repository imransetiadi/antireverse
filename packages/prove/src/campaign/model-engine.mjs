// The model relay (slice 15b, D-154): the engine child of a model Campaign. Its job is small on purpose. It asks
// the host for a model turn, parses what the model answered and relays exactly one tool call to the host, with the
// model's tool-use id. It holds NO conversation (step C review, H1): the host owns every byte that goes to the
// provider, so nothing this process says can add a block, a field or a parameter to a request. It has no key, no files, no environment and no network; it builds no request to
// anything. No other logic lives here: every decision is the host's, and the host trusts nothing this process says.
// Plain JavaScript: loaded by `node` itself under the permission model. It reads no file but itself and the channel.
// First: SIGUSR1 never opens this process's inspector.
import "./no-inspector.mjs";
import { openChannel } from "./engine-child.mjs";

const channel = await openChannel();

/** Nothing more to do: the host ends the Campaign and kills this process. */
const park = () => new Promise(() => {});
/** A tool-use id as the host accepts one. */
const ID = /^[A-Za-z0-9_-]{1,128}$/;

for (;;) {
  // The conversation is the host's (step C review, H1): this asks for the next turn and hands over nothing.
  channel.send({ t: "turn" });
  const answer = await channel.next();
  if (answer?.t !== "answer" || typeof answer.content !== "string") await park();
  let content;
  try {
    content = JSON.parse(answer.content);
  } catch {
    content = null;
  }
  if (!Array.isArray(content) || content.some((block) => typeof block !== "object" || block === null)) {
    channel.send({ t: "misuse", kind: "unparseable" });
    await park();
  }
  const calls = content.filter((block) => block.type === "tool_use");
  if (calls.length > 1) {
    channel.send({ t: "misuse", kind: "two_calls" });
    await park();
  }
  const call = calls[0];
  if (call === undefined) channel.send({ t: "no_tool" });
  else if (typeof call.id !== "string" || !ID.test(call.id)) {
    // A tool call the host could not answer under its id.
    channel.send({ t: "misuse", kind: "unparseable" });
    await park();
  } else channel.send({ t: "tool", name: String(call.name).slice(0, 64), input: call.input, id: call.id });
  const result = await channel.next();
  if (result?.t !== "result") await park();
}
