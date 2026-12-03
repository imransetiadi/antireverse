// What the broker accepts of a provider's answer (slice 15b, step C second review). Judged when the answer ARRIVES —
// before it is priced, passed to the host or ever replayed — and again when the host hands an answer back for the
// next request. Two closed tables; whatever is not in them is an anomaly, never something to guess about.
// Plain JavaScript: imported by broker-child.mjs, which `node` starts itself.

const whole = (value) => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const plain = (value) =>
  typeof value === "object" &&
  value !== null &&
  !Array.isArray(value) &&
  Object.getPrototypeOf(value) === Object.prototype;
const only = (value, keys) => plain(value) && Object.keys(value).every((key) => keys.includes(key));

/**
 * Every member of the provider's usage object (the installed SDK's `Usage` type: a test compares the two, so that a
 * member a later SDK adds fails that test until it is classified here).
 * - `priced`: a count of tokens with a rate in the price table.
 * - `neutral`: carries no tokens of its own; accepted only with the exact values below, which name no other price.
 * A member that is not in this table is an anomaly.
 */
export const USAGE_MEMBERS = Object.freeze({
  input_tokens: "priced",
  output_tokens: "priced",
  cache_creation_input_tokens: "priced",
  cache_read_input_tokens: "priced",
  // The cache write by lifetime: the five-minute part is what `cache_write` prices; a one-hour part is passed on
  // and is an anomaly (the broker never asks for it).
  cache_creation: "priced",
  // Where it ran. Only the values that name no region are accepted: a named region may carry a multiplier.
  inference_geo: "neutral",
  // Thinking is billed as output and is part of `output_tokens`: accepted when it is at most that.
  output_tokens_details: "neutral",
  // No server tool is declared: accepted only when every count is 0.
  server_tool_use: "neutral",
  service_tier: "neutral",
  speed: "neutral",
});

const GEO_WITHOUT_REGION = ["global", "not_available"];
const GEO_TOKEN = /^[a-z0-9_-]{1,40}$/;

/**
 * Every word a failed call is described with (pre-flight review, SF2): the class of an HTTP status, or the class of
 * a connection failure. A closed list — an error's own text, or the provider's, is never passed on.
 */
export const FAILURE_KINDS = Object.freeze([
  "connection_refused",
  "dns",
  "tls",
  "connection",
  "bad_request",
  "authentication",
  "permission",
  "not_found",
  "request_too_large",
  "rate_limit",
  "overloaded",
  "server",
  "client",
  "status_other",
]);

/**
 * The failures that PROVE nothing was sent: the connection was never made (refused, no address, no TLS session), so
 * no byte of a request left. The broker makes one attempt a call (no retries). Every other failure may have reached
 * the provider.
 */
export const NOT_SENT_KINDS = Object.freeze(["connection_refused", "dns", "tls"]);

const STATUS_KINDS = new Map([
  [400, "bad_request"],
  [401, "authentication"],
  [403, "permission"],
  [404, "not_found"],
  [413, "request_too_large"],
  [429, "rate_limit"],
  [529, "overloaded"],
]);
const CAUSE_KINDS = new Map([
  ["ECONNREFUSED", "connection_refused"],
  ["ENOTFOUND", "dns"],
  ["EAI_AGAIN", "dns"],
  ["CERT_HAS_EXPIRED", "tls"],
  ["CERT_NOT_YET_VALID", "tls"],
  ["DEPTH_ZERO_SELF_SIGNED_CERT", "tls"],
  ["SELF_SIGNED_CERT_IN_CHAIN", "tls"],
  ["UNABLE_TO_VERIFY_LEAF_SIGNATURE", "tls"],
  ["UNABLE_TO_GET_ISSUER_CERT_LOCALLY", "tls"],
  ["ERR_TLS_CERT_ALTNAME_INVALID", "tls"],
]);

/** What a failed call is: a word of `FAILURE_KINDS` and the HTTP status, when there was one. */
export function failureDetail(error) {
  const status = typeof error === "object" && error !== null ? error.status : undefined;
  if (typeof status === "number" && Number.isInteger(status) && status >= 100 && status <= 599) {
    const kind = STATUS_KINDS.get(status) ?? (status >= 500 ? "server" : status >= 400 ? "client" : "status_other");
    return { kind, status };
  }
  // The runtime's code of the cause, a few causes down (the SDK wraps the fetch error, which wraps the socket's).
  let at = error;
  for (let depth = 0; depth < 6 && typeof at === "object" && at !== null; depth++) {
    const kind = typeof at.code === "string" ? CAUSE_KINDS.get(at.code) : undefined;
    if (kind !== undefined) return { kind, status: null };
    at = at.cause;
  }
  return { kind: "connection", status: null };
}

/** Whether a neutral member has a value that names no price of its own. */
function neutralOk(name, value, usage) {
  if (value === null || value === undefined) return true;
  if (name === "service_tier" || name === "speed") return value === "standard";
  if (name === "inference_geo") return GEO_WITHOUT_REGION.includes(value);
  if (name === "output_tokens_details") {
    return (
      only(value, ["thinking_tokens"]) &&
      whole(value.thinking_tokens) &&
      whole(usage.output_tokens) &&
      value.thinking_tokens <= usage.output_tokens
    );
  }
  if (name === "server_tool_use") {
    return (
      only(value, ["web_fetch_requests", "web_search_requests"]) && Object.values(value).every((count) => count === 0)
    );
  }
  return false;
}

/**
 * The usage as the broker passes it on: the four priced counts as they came (judged by the ledger), the one-hour
 * part of the cache write, and the names of the members it could not accept (`unpriced`: any is an anomaly). Null
 * for a usage that is not an object.
 */
export function classifyUsage(usage) {
  if (!plain(usage)) return null;
  const unpriced = [];
  for (const [name, value] of Object.entries(usage)) {
    const kind = Object.hasOwn(USAGE_MEMBERS, name) ? USAGE_MEMBERS[name] : undefined;
    if (kind === undefined) unpriced.push(/^[a-z0-9_]{1,40}$/.test(name) ? name : "unnamed");
    else if (kind === "neutral" && !neutralOk(name, value, usage)) unpriced.push(name);
  }
  let hour = 0;
  const lifetimes = usage.cache_creation;
  if (lifetimes !== null && lifetimes !== undefined) {
    const write = usage.cache_creation_input_tokens ?? 0;
    if (
      !only(lifetimes, ["ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens"]) ||
      !whole(lifetimes.ephemeral_5m_input_tokens ?? 0) ||
      !whole(lifetimes.ephemeral_1h_input_tokens ?? 0) ||
      // The lifetimes are the cache write, split: they add up to it.
      (lifetimes.ephemeral_5m_input_tokens ?? 0) + (lifetimes.ephemeral_1h_input_tokens ?? 0) !== write
    ) {
      unpriced.push("cache_creation");
    } else hour = lifetimes.ephemeral_1h_input_tokens ?? 0;
  }
  return {
    input_tokens: usage.input_tokens ?? null,
    output_tokens: usage.output_tokens ?? null,
    cache_creation_input_tokens: usage.cache_creation_input_tokens ?? null,
    cache_read_input_tokens: usage.cache_read_input_tokens ?? null,
    cache_creation_1h_tokens: hour,
    unpriced: [...new Set(unpriced)].sort().slice(0, 16),
    // Where it ran, as a short token (pre-flight review): when a region is refused, the operator reads WHICH one.
    geo:
      usage.inference_geo === null || usage.inference_geo === undefined
        ? null
        : typeof usage.inference_geo === "string" && GEO_TOKEN.test(usage.inference_geo)
          ? usage.inference_geo
          : "unnamed",
  };
}

const TOOL_USE_ID = /^[A-Za-z0-9_-]{1,128}$/;
const TOOL_NAME = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * The content blocks an answer may hold, each with exactly these members (a member with `?` may be absent). The
 * request declares three client tools and nothing else, so nothing else can honestly come back: no server tool, no
 * document, no image, no citation — and no block carries `cache_control`.
 */
export const ANSWER_BLOCKS = Object.freeze({
  thinking: ["type", "thinking", "signature"],
  redacted_thinking: ["type", "data"],
  text: ["type", "text", "citations?"],
  tool_use: ["type", "id", "name", "input", "caller?", "toolset_name?"],
});

function blockOk(block, limits) {
  if (!plain(block) || typeof block.type !== "string" || !Object.hasOwn(ANSWER_BLOCKS, block.type)) return false;
  const members = ANSWER_BLOCKS[block.type];
  const allowed = members.map((member) => member.replace("?", ""));
  if (!Object.keys(block).every((key) => allowed.includes(key))) return false;
  if (!members.every((member) => member.endsWith("?") || Object.hasOwn(block, member))) return false;
  if (block.type === "thinking") return typeof block.thinking === "string" && typeof block.signature === "string";
  if (block.type === "redacted_thinking") return typeof block.data === "string";
  if (block.type === "text") return typeof block.text === "string" && (block.citations ?? null) === null;
  // A tool call: an object as input within the bound, called directly by the model.
  if (typeof block.id !== "string" || !TOOL_USE_ID.test(block.id)) return false;
  // A well-formed tool name. WHICH tool is the host's to judge: a model that calls a tool that does not exist — a
  // page may talk it into that (fixture I5) — ends its own Campaign as tool_misuse. It is not an anomaly of the
  // provider's, and must not trip the engine for every Campaign: a target's page could otherwise switch the service
  // off.
  if (typeof block.name !== "string" || !TOOL_NAME.test(block.name)) return false;
  if (!plain(block.input)) return false;
  if (Buffer.byteLength(JSON.stringify(block.input), "utf8") > limits.inputBytesMax) return false;
  if (block.caller !== undefined && !(only(block.caller, ["type"]) && block.caller.type === "direct")) return false;
  return (block.toolset_name ?? null) === null;
}

/**
 * Judges an answer's content. Ok: how many tool calls it holds and the first one (id, name, input) — read HERE, from
 * the provider's own answer, so that nothing an engine child says can stand in for it. Not ok: an anomaly.
 */
export function validateAnswer(content, limits) {
  if (!Array.isArray(content) || content.length > 64) return { ok: false };
  if (!content.every((block) => blockOk(block, limits))) return { ok: false };
  const calls = content.filter((block) => block.type === "tool_use");
  const first = calls[0];
  return {
    ok: true,
    tools: calls.length,
    tool: first === undefined ? null : { id: first.id, name: first.name, input: first.input },
  };
}
