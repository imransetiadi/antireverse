// The broker child (slice 15b, D-155, D-157, D-164): the one process that holds the provider key and the only one
// that talks to the model provider. Started once by the API (broker.ts) with an EMPTY environment. Its first line —
// on its standard input, a pipe only the API holds — carries the key and its configuration (step A review, LOW-3:
// a key in the environment is readable by every process of the same user through `ps`).
//
// It fixes every parameter of a call itself, from that configuration: the model, `max_tokens`, the effort, the system
// prompt, the three tools, `tool_choice: auto` with parallel tool use disabled, prompt caching. From the API it
// accepts a Campaign id, a turn number and the messages. It answers with the usage, the stop reason, the model that
// served and the content as one opaque string, or with a fixed error word — never a provider's or an error's text.
// The client is built with explicit options (key, base URL, no retries, a timeout), so no ambient variable or
// credential profile changes where the key goes, and it follows no redirect (step A review, M-2: a redirected call
// would carry the conversation, and on the same origin the key, somewhere the provider chose). It counts what it sent
// and refuses beyond its own ceiling.
// Plain JavaScript: started by `node` itself.
// First: SIGUSR1 never opens this process's inspector.
import "./no-inspector.mjs";
import Anthropic from "@anthropic-ai/sdk";

/** The one host the broker dials. A test may name a loopback address instead; nothing else is accepted. */
const PROVIDER_BASE_URL = "https://api.anthropic.com";
const TIMEOUT_MS = 60_000;

const startEnvironment = Object.keys(process.env).filter((name) => name !== "__CF_USER_TEXT_ENCODING");

let pending = "";
const lines = [];
let wake = null;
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
// The API is gone: so is the reason to hold the key.
process.stdin.on("end", () => process.exit(0));
const next = async () => {
  while (lines.length === 0) {
    await new Promise((resolve) => {
      wake = resolve;
    });
  }
  return JSON.parse(lines.shift());
};

const { token, key, config } = await next();
const send = (m) => void process.stdout.write(`${JSON.stringify({ token, m })}\n`);

function baseUrl() {
  const asked = config.testing?.baseUrl;
  if (asked === undefined) return PROVIDER_BASE_URL;
  const url = new URL(asked);
  if (url.protocol !== "http:" || url.hostname !== "127.0.0.1" || url.pathname !== "/" || url.username !== "") {
    throw new TypeError("The broker dials the provider or a loopback address of a test.");
  }
  return url.origin;
}

if (typeof key !== "string" || key.length === 0) {
  send({ t: "fatal", error: "key_missing" });
  process.exit(1);
}
let client;
try {
  client = new Anthropic({
    apiKey: key,
    authToken: null,
    baseURL: baseUrl(),
    maxRetries: 0,
    timeout: TIMEOUT_MS,
    // A redirect is an error, whatever its status and wherever it points.
    fetchOptions: { redirect: "error" },
  });
} catch {
  send({ t: "fatal", error: "configuration" });
  process.exit(1);
}
send({
  t: "ready",
  ...(config.testing?.reportEnvironment === true ? { environment: startEnvironment } : {}),
});

const inFlight = new Map();
let sent = 0;

async function call(message) {
  const { id } = message;
  if (!Array.isArray(message.messages) || message.messages.length === 0) {
    send({ t: "result", ok: false, id, error: "malformed_request" });
    return;
  }
  // The broker's own ceiling: a counter in step A, priced from the price table in step C.
  if (sent >= config.callsMax) {
    send({ t: "result", ok: false, id, error: "ceiling" });
    return;
  }
  sent += 1;
  const controller = new AbortController();
  inFlight.set(id, controller);
  try {
    const response = await client.messages.create(
      {
        model: config.model,
        max_tokens: config.maxTokens,
        system: [{ type: "text", text: config.system, cache_control: { type: "ephemeral" } }],
        tools: config.tools,
        tool_choice: { type: "auto", disable_parallel_tool_use: true },
        output_config: { effort: config.effort },
        cache_control: { type: "ephemeral" },
        messages: message.messages,
      },
      { signal: controller.signal },
    );
    const usage = response.usage ?? null;
    send({
      t: "result",
      ok: true,
      id,
      stop: typeof response.stop_reason === "string" ? response.stop_reason : null,
      model: typeof response.model === "string" ? response.model : null,
      usage:
        usage === null
          ? null
          : {
              input_tokens: usage.input_tokens ?? null,
              output_tokens: usage.output_tokens ?? null,
              cache_creation_input_tokens: usage.cache_creation_input_tokens ?? null,
              cache_read_input_tokens: usage.cache_read_input_tokens ?? null,
            },
      content: JSON.stringify(response.content ?? []),
    });
  } catch (error) {
    // A fixed word: an error's own text could quote the request or the provider.
    const word =
      controller.signal.aborted || error instanceof Anthropic.APIUserAbortError
        ? "aborted"
        : error instanceof Anthropic.APIConnectionTimeoutError
          ? "timeout"
          : "provider_error";
    send({ t: "result", ok: false, id, error: word });
  } finally {
    inFlight.delete(id);
  }
}

for (;;) {
  const message = await next();
  if (message?.t === "call" && Number.isSafeInteger(message.id)) void call(message);
  else if (message?.t === "abort" && config.testing?.ignoreAborts !== true) inFlight.get(message.id)?.abort();
}
