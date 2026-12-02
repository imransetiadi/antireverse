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

// The broker's own ceiling in money (step C). It prices what it sends as the ledger does (protocol/campaign-spend.ts;
// a test compares the two): before a call its worst case — one token a byte of the messages and the allowance, at
// the dearest input rate, and all of max_tokens at the output rate — and after it the reported cost, when the
// report is four non-negative integers inside that bound. Anything else stays counted at the bound. Integers of
// micro-dollars only, rounded up.
const ceiling = config.ceiling;
const whole = (value) => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const ceilingOk =
  ceiling !== null &&
  typeof ceiling === "object" &&
  [
    ceiling.microUsdMax,
    ceiling.allowanceTokens,
    ceiling.input,
    ceiling.output,
    ceiling.cache_read,
    ceiling.cache_write,
  ].every(whole) &&
  whole(config.maxTokens);
const roundedUp = (numerator) => (whole(numerator) ? Math.ceil(numerator / 1_000_000) : Number.NaN);
let spentMicro = 0;

/** The worst case of a call with these messages: its input bound and its price. NaN where it cannot be counted. */
function boundOf(messages) {
  const input = ceiling.allowanceTokens + Buffer.byteLength(JSON.stringify(messages), "utf8");
  const dearest = Math.max(ceiling.input, ceiling.cache_write, ceiling.cache_read);
  return { input, micro: roundedUp(input * dearest + config.maxTokens * ceiling.output) };
}

/** The cost of a reported usage inside the bound, or null: it stays counted at the bound. */
function costOf(usage, bound) {
  if (usage === null || typeof usage !== "object") return null;
  const input = usage.input_tokens;
  const output = usage.output_tokens;
  const write = usage.cache_creation_input_tokens ?? 0;
  const read = usage.cache_read_input_tokens ?? 0;
  if (![input, output, write, read].every(whole)) return null;
  // A class the table does not price stays counted at the bound.
  if ((usage.cache_creation?.ephemeral_1h_input_tokens ?? 0) !== 0 || unpricedOf(usage).length > 0) return null;
  if (input + write + read > bound.input || output > config.maxTokens) return null;
  const cost = roundedUp(
    input * ceiling.input + write * ceiling.cache_write + read * ceiling.cache_read + output * ceiling.output,
  );
  return whole(cost) && cost <= bound.micro ? cost : null;
}

/** A spend anomaly was reported: nothing more is sent by this process. */
let tripped = false;

const TOOL_USE_ID = /^[A-Za-z0-9_-]{1,128}$/;
const own = (value, keys) =>
  typeof value === "object" &&
  value !== null &&
  !Array.isArray(value) &&
  Object.getPrototypeOf(value) === Object.prototype &&
  Object.keys(value).every((key) => keys.includes(key));

/**
 * The provider's `messages`, built here from the host's closed transcript (step C review, H1) — or null for anything
 * that is not one. A user entry is plain text or one tool result with a text content; an assistant entry is a string
 * this process returned earlier, parsed back into the provider's own blocks. No entry carries another member: no
 * cache_control, no source, no citation.
 */
function assemble(entries) {
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > 200) return null;
  const messages = [];
  for (const [index, entry] of entries.entries()) {
    if (!own(entry, ["role", "content"])) return null;
    // Turns alternate, starting with the user's.
    if (entry.role !== (index % 2 === 0 ? "user" : "assistant")) return null;
    if (entry.role === "assistant") {
      if (typeof entry.content !== "string") return null;
      let blocks;
      try {
        blocks = JSON.parse(entry.content);
      } catch {
        return null;
      }
      if (!Array.isArray(blocks) || blocks.some((block) => typeof block !== "object" || block === null)) return null;
      messages.push({ role: "assistant", content: blocks });
    } else if (typeof entry.content === "string") {
      messages.push({ role: "user", content: entry.content });
    } else {
      const result = Array.isArray(entry.content) && entry.content.length === 1 ? entry.content[0] : null;
      if (!own(result, ["type", "tool_use_id", "content", "is_error"])) return null;
      if (result.type !== "tool_result" || typeof result.content !== "string") return null;
      if (typeof result.tool_use_id !== "string" || !TOOL_USE_ID.test(result.tool_use_id)) return null;
      if (result.is_error !== undefined && result.is_error !== true) return null;
      messages.push({
        role: "user",
        content: [
          {
            type: "tool_result",
            tool_use_id: result.tool_use_id,
            content: result.content,
            ...(result.is_error === true ? { is_error: true } : {}),
          },
        ],
      });
    }
  }
  return messages;
}

/** Usage fields with a priced class (or none: a plain echo). Anything else is named to the host as unpriced. */
const PRICED_USAGE = [
  "input_tokens",
  "output_tokens",
  "cache_creation_input_tokens",
  "cache_read_input_tokens",
  "cache_creation",
];
function unpricedOf(usage) {
  const names = [];
  for (const [name, value] of Object.entries(usage)) {
    if (PRICED_USAGE.includes(name)) continue;
    // Absent, zero and the standard tier cost nothing extra.
    if (value === null || value === undefined || value === 0) continue;
    if (name === "service_tier" && value === "standard") continue;
    if (typeof value === "object" && Object.values(value).every((part) => part === null || part === 0)) continue;
    names.push(/^[a-z0-9_]{1,40}$/.test(name) ? name : "unnamed");
  }
  const lifetimes = usage.cache_creation;
  if (lifetimes !== null && lifetimes !== undefined) {
    if (typeof lifetimes !== "object") names.push("cache_creation");
    else if (
      Object.keys(lifetimes).some((key) => key !== "ephemeral_5m_input_tokens" && key !== "ephemeral_1h_input_tokens")
    )
      names.push("cache_creation");
  }
  return [...new Set(names)].sort().slice(0, 16);
}

async function call(message) {
  const { id } = message;
  if (tripped) {
    send({ t: "result", ok: false, id, error: "tripped" });
    return;
  }
  const messages = assemble(message.messages);
  if (messages === null) {
    send({ t: "result", ok: false, id, error: "malformed_request" });
    return;
  }
  // The broker's own ceiling: a counter in step A, priced from the price table in step C.
  if (sent >= config.callsMax) {
    send({ t: "result", ok: false, id, error: "ceiling" });
    return;
  }
  // And in money: the call whose worst case could pass the ceiling is not sent.
  const bound = ceilingOk ? boundOf(message.messages) : { input: 0, micro: Number.NaN };
  if (!whole(bound.micro) || spentMicro + bound.micro > ceiling.microUsdMax) {
    send({ t: "result", ok: false, id, error: "ceiling" });
    return;
  }
  spentMicro += bound.micro;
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
        messages,
      },
      { signal: controller.signal },
    );
    const usage = response.usage ?? null;
    const cost = costOf(usage, bound);
    if (cost !== null) spentMicro -= bound.micro - cost;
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
              cache_creation_1h_tokens: usage.cache_creation?.ephemeral_1h_input_tokens ?? 0,
              unpriced: unpricedOf(usage),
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
  else if (message?.t === "trip") {
    // A spend anomaly: every call in flight is cut, and none is sent again.
    tripped = true;
    for (const controller of inFlight.values()) controller.abort();
  }
}
