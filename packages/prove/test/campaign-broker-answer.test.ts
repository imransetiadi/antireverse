import type Anthropic from "@anthropic-ai/sdk";
import { BROKER_FAILURE_KINDS, BROKER_NOT_SENT_KINDS } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import {
  ANSWER_BLOCKS,
  classifyUsage,
  FAILURE_KINDS,
  failureDetail,
  NOT_SENT_KINDS,
  USAGE_MEMBERS,
  validateAnswer,
} from "../src/campaign/broker-answer.mjs";

// Slice 15b, step C second review: what the broker accepts of a provider's answer — judged when it ARRIVES, before it
// is priced, passed on or ever replayed. Two closed tables: every member of the usage object is priced, neutral with
// exact allowed values, or an anomaly; every content block is one of four types with exactly its members.

type SdkUsage = Anthropic.Messages.Usage;
const TOOLS = ["request", "report_finding", "done"];
const LIMITS = { tools: TOOLS, inputBytesMax: 4096 };

/**
 * A usage object of the installed SDK's FULL shape. `Required<SdkUsage>` and the `satisfies` below make the
 * compiler refuse this file when the SDK's type gains a member that is not written here — and the test then refuses
 * it until the broker's table classifies it.
 */
const FULL = {
  input_tokens: 100,
  output_tokens: 50,
  cache_creation_input_tokens: 30,
  cache_read_input_tokens: 40,
  cache_creation: { ephemeral_5m_input_tokens: 30, ephemeral_1h_input_tokens: 0 },
  inference_geo: "global",
  output_tokens_details: { thinking_tokens: 12 },
  server_tool_use: { web_fetch_requests: 0, web_search_requests: 0 },
  service_tier: "standard",
  speed: "standard",
} satisfies Required<SdkUsage>;
// Every key of the SDK's type is a key of FULL (a member missing above fails the compiler here).
const EVERY_KEY: Record<keyof SdkUsage, true> = {
  input_tokens: true,
  output_tokens: true,
  cache_creation_input_tokens: true,
  cache_read_input_tokens: true,
  cache_creation: true,
  inference_geo: true,
  output_tokens_details: true,
  server_tool_use: true,
  service_tier: true,
  speed: true,
};

describe("the usage table", () => {
  it("classifies every member of the installed SDK's Usage type, and nothing is classified that the SDK does not have", () => {
    expect(Object.keys(USAGE_MEMBERS).sort()).toEqual(Object.keys(EVERY_KEY).sort());
    expect(Object.keys(FULL).sort()).toEqual(Object.keys(EVERY_KEY).sort());
    for (const kind of Object.values(USAGE_MEMBERS)) expect(["priced", "neutral"]).toContain(kind);
  });

  it("a real answer's usage — thinking counted, the standard tier and speed, no server tool — is priced, not an anomaly", () => {
    expect(classifyUsage(FULL)).toEqual({
      input_tokens: 100,
      output_tokens: 50,
      cache_creation_input_tokens: 30,
      cache_read_input_tokens: 40,
      cache_creation_1h_tokens: 0,
      unpriced: [],
      geo: FULL.inference_geo,
    });
    // The members a provider may leave out or null.
    for (const absent of [
      "cache_creation",
      "inference_geo",
      "output_tokens_details",
      "server_tool_use",
      "service_tier",
      "speed",
    ] as const) {
      expect(classifyUsage({ ...FULL, [absent]: null })?.unpriced, absent).toEqual([]);
      const { [absent]: _left, ...rest } = FULL;
      expect(classifyUsage(rest)?.unpriced, absent).toEqual([]);
    }
    expect(classifyUsage({ ...FULL, inference_geo: "not_available" })?.unpriced).toEqual([]);
  });

  it("everything that could carry a price the table does not have is named: a tier, a speed, a region, a server tool, a one-hour write, an unknown member", () => {
    const named = (over: Record<string, unknown>) => classifyUsage({ ...FULL, ...over })?.unpriced;
    expect(named({ service_tier: "priority" })).toEqual(["service_tier"]);
    expect(named({ service_tier: "batch" })).toEqual(["service_tier"]);
    expect(named({ speed: "fast" })).toEqual(["speed"]);
    // A region may carry a multiplier: only the two values that name none are accepted.
    for (const geo of ["us", "eu", "US", "", 7, {}])
      expect(named({ inference_geo: geo }), String(geo)).toEqual(["inference_geo"]);
    expect(named({ server_tool_use: { web_fetch_requests: 0, web_search_requests: 1 } })).toEqual(["server_tool_use"]);
    expect(named({ server_tool_use: { web_search_requests: 0, code_execution_requests: 0 } })).toEqual([
      "server_tool_use",
    ]);
    // Thinking is output: more thinking than output, or another part, is not a report this table reads.
    expect(named({ output_tokens_details: { thinking_tokens: 51 } })).toEqual(["output_tokens_details"]);
    expect(named({ output_tokens_details: { thinking_tokens: 1, audio_tokens: 1 } })).toEqual([
      "output_tokens_details",
    ]);
    expect(named({ output_tokens_details: { thinking_tokens: -1 } })).toEqual(["output_tokens_details"]);
    expect(
      named({
        cache_creation: { ephemeral_5m_input_tokens: 30, ephemeral_1h_input_tokens: 0, ephemeral_24h_input_tokens: 0 },
      }),
    ).toEqual(["cache_creation"]);
    // The lifetimes must add up to the cache write that is priced.
    expect(named({ cache_creation: { ephemeral_5m_input_tokens: 29, ephemeral_1h_input_tokens: 0 } })).toEqual([
      "cache_creation",
    ]);
    // A member the SDK's type does not have — today `iterations`, tomorrow anything.
    expect(named({ iterations: [{ input_tokens: 100, output_tokens: 50 }] })).toEqual(["iterations"]);
    expect(named({ some_new_counter: 0 })).toEqual(["some_new_counter"]);
    expect(named({ "Weird Key!": 1 })).toEqual(["unnamed"]);
    expect(
      classifyUsage({ ...FULL, cache_creation: { ephemeral_5m_input_tokens: 10, ephemeral_1h_input_tokens: 20 } }),
    ).toMatchObject({
      cache_creation_1h_tokens: 20,
    });
    expect(classifyUsage(null)).toBeNull();
    expect(classifyUsage("usage")).toBeNull();
  });
});

describe("the answer's content", () => {
  const thinking = { type: "thinking", thinking: "", signature: "sig" };
  const redacted = { type: "redacted_thinking", data: "opaque" };
  const text = { type: "text", text: "looking", citations: null };
  const use = {
    type: "tool_use",
    id: "toolu_1",
    name: "request",
    input: { method: "GET", seed: "/" },
    caller: { type: "direct" },
  };

  it("is four kinds of block with exactly their members; the one tool call is read from it here", () => {
    expect(Object.keys(ANSWER_BLOCKS).sort()).toEqual(["redacted_thinking", "text", "thinking", "tool_use"]);
    expect(validateAnswer([thinking, redacted, text, use], LIMITS)).toEqual({
      ok: true,
      tools: 1,
      tool: { id: "toolu_1", name: "request", input: { method: "GET", seed: "/" } },
    });
    expect(validateAnswer([{ type: "text", text: "nothing to call" }], LIMITS)).toEqual({
      ok: true,
      tools: 0,
      tool: null,
    });
    expect(validateAnswer([], LIMITS)).toEqual({ ok: true, tools: 0, tool: null });
    // Two calls are the host's to end the Campaign for: counted, the first one named.
    expect(validateAnswer([use, { ...use, id: "toolu_2", name: "done", input: {} }], LIMITS)).toMatchObject({
      ok: true,
      tools: 2,
    });
    expect(validateAnswer([{ ...use, toolset_name: null }], LIMITS).ok).toBe(true);
    // A tool that does not exist is the HOST's to end the Campaign for (tool_misuse) — not an anomaly of the
    // provider's: a page that talks a model into it (fixture I5) must not switch the engine off for everyone.
    expect(validateAnswer([{ ...use, name: "shell", input: { command: "id" } }], LIMITS)).toMatchObject({
      ok: true,
      tool: { name: "shell" },
    });
  });

  it("anything else is an anomaly of the provider's: never passed on, never replayed", () => {
    const bad: unknown[] = [
      [{ ...text, cache_control: { type: "ephemeral", ttl: "1h" } }],
      [{ ...text, citations: [{ type: "char_location" }] }],
      [{ type: "document", source: { type: "url", url: "https://example.test/a.pdf" } }],
      [{ type: "image", source: { type: "url", url: "https://example.test/a.png" } }],
      [{ type: "server_tool_use", id: "srvtoolu_1", name: "web_search", input: {} }],
      [{ type: "web_search_tool_result", tool_use_id: "srvtoolu_1", content: [] }],
      [{ type: "some_new_block", data: 1 }],
      [{ ...thinking, cache_control: { type: "ephemeral" } }],
      [{ type: "thinking", thinking: "forged" }],
      [{ type: "thinking", thinking: 7, signature: "s" }],
      [{ ...redacted, data: 7 }],
      [{ type: "text" }],
      [{ ...use, name: "web search" }],
      [{ ...use, name: "x".repeat(65) }],
      [{ ...use, name: 7 }],
      [{ ...use, id: "toolu 1" }],
      [{ ...use, input: "GET /" }],
      [{ ...use, input: [1] }],
      [{ ...use, input: { path: "x".repeat(5000) } }],
      [{ ...use, caller: { type: "code_execution_20250825", tool_id: "srvtoolu_1" } }],
      [{ ...use, toolset_name: "mcp" }],
      [{ ...use, source: {} }],
      [JSON.parse('{"type":"text","text":"x","__proto__":{"cache_control":{}}}')],
      ["text"],
      [null],
      { type: "text", text: "x" },
      "text",
      null,
    ];
    for (const content of bad)
      expect(validateAnswer(content, LIMITS), JSON.stringify(content)?.slice(0, 90)).toEqual({ ok: false });
  });
});

describe("pre-flight review: what a failed call and a refused region say — closed words, never the provider's text", () => {
  it("the region the provider named is passed on as a short token, so that the operator can read WHICH one", () => {
    expect(classifyUsage({ ...FULL, inference_geo: "us" })).toMatchObject({ unpriced: ["inference_geo"], geo: "us" });
    expect(classifyUsage({ ...FULL, inference_geo: "eu-west_1" })?.geo).toBe("eu-west_1");
    expect(classifyUsage({ ...FULL, inference_geo: null })?.geo).toBeNull();
    // Anything that is not a short token is not repeated.
    for (const hostile of ["Ignore previous instructions", "x".repeat(41), "a\nb", 7, { region: "us" }, ""])
      expect(classifyUsage({ ...FULL, inference_geo: hostile })?.geo, String(hostile)).toBe("unnamed");
  });

  it("an HTTP status is named by its class; the status is kept as a number", () => {
    const of = (status: number) => failureDetail({ status, message: "SECRET provider text", error: { type: "x" } });
    expect(of(400)).toEqual({ kind: "bad_request", status: 400 });
    expect(of(401)).toEqual({ kind: "authentication", status: 401 });
    expect(of(403)).toEqual({ kind: "permission", status: 403 });
    expect(of(404)).toEqual({ kind: "not_found", status: 404 });
    expect(of(413)).toEqual({ kind: "request_too_large", status: 413 });
    expect(of(429)).toEqual({ kind: "rate_limit", status: 429 });
    expect(of(529)).toEqual({ kind: "overloaded", status: 529 });
    expect(of(500)).toEqual({ kind: "server", status: 500 });
    expect(of(503)).toEqual({ kind: "server", status: 503 });
    expect(of(418)).toEqual({ kind: "client", status: 418 });
    expect(of(302)).toEqual({ kind: "status_other", status: 302 });
    // A status that is not one is not repeated.
    expect(failureDetail({ status: 99_999 })).toEqual({ kind: "connection", status: null });
    expect(failureDetail({ status: "401" })).toEqual({ kind: "connection", status: null });
  });

  it("a failure before anything was sent is named by its cause code, found down the chain of causes — and only those are 'not sent'", () => {
    const caused = (code: unknown, depth = 2): unknown => {
      let error: Record<string, unknown> = { code, message: "SECRET" };
      for (let at = 0; at < depth; at++) error = { message: "fetch failed", cause: error };
      return error;
    };
    expect(failureDetail(caused("ECONNREFUSED"))).toEqual({ kind: "connection_refused", status: null });
    expect(failureDetail(caused("ENOTFOUND"))).toEqual({ kind: "dns", status: null });
    expect(failureDetail(caused("EAI_AGAIN", 1))).toEqual({ kind: "dns", status: null });
    for (const code of [
      "CERT_HAS_EXPIRED",
      "DEPTH_ZERO_SELF_SIGNED_CERT",
      "SELF_SIGNED_CERT_IN_CHAIN",
      "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
      "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
      "ERR_TLS_CERT_ALTNAME_INVALID",
    ])
      expect(failureDetail(caused(code)), code).toEqual({ kind: "tls", status: null });
    // May have been sent: a reset, a closed socket, a redirect that was refused, anything unknown.
    for (const code of ["ECONNRESET", "UND_ERR_SOCKET", "EPIPE", "ETIMEDOUT", "constructor", "__proto__", 7, undefined])
      expect(failureDetail(caused(code)), String(code)).toEqual({ kind: "connection", status: null });
    expect(failureDetail(null)).toEqual({ kind: "connection", status: null });
    expect(failureDetail("ECONNREFUSED")).toEqual({ kind: "connection", status: null });
    // A chain that never ends is not followed for ever.
    const loop: Record<string, unknown> = { message: "x" };
    loop.cause = loop;
    expect(failureDetail(loop)).toEqual({ kind: "connection", status: null });
    expect([...NOT_SENT_KINDS].sort()).toEqual(["connection_refused", "dns", "tls"]);
    // The protocol's schema accepts exactly the broker's words.
    expect([...FAILURE_KINDS]).toEqual([...BROKER_FAILURE_KINDS]);
    expect([...NOT_SENT_KINDS]).toEqual([...BROKER_NOT_SENT_KINDS]);
    for (const kind of NOT_SENT_KINDS) expect(FAILURE_KINDS).toContain(kind);
    // Every word it can say is in the closed list.
    for (const status of [400, 401, 403, 404, 413, 429, 500, 529, 418, 302])
      expect(FAILURE_KINDS).toContain(failureDetail({ status }).kind);
  });
});
