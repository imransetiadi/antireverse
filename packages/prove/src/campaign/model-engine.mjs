// The model relay (slice 15b, D-154): the engine child of a model Campaign. Its job is small on purpose. It holds
// the conversation — append-only, as the provider requires for replayed thinking blocks — asks the host for a model
// turn, parses what the model answered, relays exactly one tool call to the host, and appends the host's tool result
// under the model's tool-use id. It has no key, no files, no environment and no network; it builds no request to
// anything. No other logic lives here: every decision is the host's, and the host trusts nothing this process says.
// Plain JavaScript: loaded by `node` itself under the permission model. It reads no file but itself and the channel.
// First: SIGUSR1 never opens this process's inspector.
import "./no-inspector.mjs";
import { openChannel } from "./engine-child.mjs";

const channel = await openChannel();
/** The conversation. Target content enters it only inside tool results, which the host builds. */
const messages = [{ role: "user", content: String(channel.init.first) }];

/** Nothing more to do: the host ends the Campaign and kills this process. */
const park = () => new Promise(() => {});

for (;;) {
  channel.send({ t: "turn", messages });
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
  // Appended as it came: thinking blocks unchanged.
  messages.push({ role: "assistant", content });
  const calls = content.filter((block) => block.type === "tool_use");
  if (calls.length > 1) {
    channel.send({ t: "misuse", kind: "two_calls" });
    await park();
  }
  const call = calls[0];
  if (call === undefined) channel.send({ t: "no_tool" });
  else channel.send({ t: "tool", name: String(call.name).slice(0, 64), input: call.input });
  const result = await channel.next();
  if (result?.t !== "result" || typeof result.text !== "string") await park();
  messages.push(
    call === undefined
      ? { role: "user", content: result.text }
      : {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: call.id,
              content: result.text,
              ...(result.error === true ? { is_error: true } : {}),
            },
          ],
        },
  );
}
