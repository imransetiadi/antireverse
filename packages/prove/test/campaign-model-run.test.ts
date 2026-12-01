import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { type RunModelEngineOptions, runModelEngine } from "../src/campaign/model-run.ts";
import { networkDenyWrapper } from "../src/campaign/netdeny.ts";
import { toolUse } from "../src/testing/index.ts";

// Slice 15b, step A (D-154): the model relay in its engine child, and the host's side of it. The "model" here is the
// test: `turn` answers with content blocks. No provider, no broker, no socket.

const HOSTILE = fileURLToPath(new URL("./fixtures/hostile-child.mjs", import.meta.url));
const blocks = (...content: unknown[]): { content: string } => ({ content: JSON.stringify(content) });
const noop: Pick<RunModelEngineOptions, "misuse"> = { misuse() {} };

describe("runModelEngine never starts a child without network denial", () => {
  it("rejects where no wrapper exists, and asks for nothing", async () => {
    let asked = 0;
    const pids: (number | undefined)[] = [];
    await expect(
      runModelEngine({
        first: "start",
        wrapper: null,
        turn: async () => {
          asked += 1;
          return { end: true };
        },
        tool: async () => ({ end: true }),
        onChild: (pid) => void pids.push(pid),
        ...noop,
      }),
    ).rejects.toThrow(/wrapper/);
    expect(asked).toBe(0);
    expect(pids).toEqual([undefined]);
  });

  it("rejects at once when already stopped", async () => {
    await expect(
      runModelEngine({
        first: "x",
        signal: AbortSignal.abort(),
        turn: async () => ({ end: true }),
        tool: async () => ({ end: true }),
        ...noop,
      }),
    ).rejects.toMatchObject({ name: "AbortError" });
  });
});

// The rest runs the real child under the wrapper: registered only where this platform has one (the gate fails on a
// skipped test; a host without a wrapper is the case above).
if (networkDenyWrapper() !== null) {
  describe("the relay", () => {
    it("holds the conversation append-only: one tool call a turn, its result under the model's tool-use id", async () => {
      const turns: unknown[][] = [];
      const calls: unknown[] = [];
      const thinking = { type: "thinking", thinking: "", signature: "sig-1" };
      const script = [
        blocks(
          thinking,
          { type: "text", text: "looking" },
          toolUse("request", { method: "GET", seed: "/" }, "toolu_a"),
        ),
        blocks({ type: "text", text: "nothing to call" }),
        blocks(toolUse("done", {}, "toolu_b")),
      ];
      await runModelEngine({
        first: "Host: target.example.",
        async turn(messages, bytes) {
          expect(bytes).toBe(Buffer.byteLength(JSON.stringify(messages)));
          turns.push(structuredClone(messages));
          return script[turns.length - 1] ?? { end: true };
        },
        async tool(call) {
          calls.push(call);
          if (call?.name === "done") return { end: true };
          return call === null
            ? { text: "Refused (no_tool_call).", error: true }
            : { text: "request 2: status 200", error: false };
        },
        ...noop,
      });
      expect(calls).toEqual([
        { name: "request", input: { method: "GET", seed: "/" } },
        null,
        { name: "done", input: {} },
      ]);
      expect(turns[0]).toEqual([{ role: "user", content: "Host: target.example." }]);
      expect(turns[2]).toEqual([
        { role: "user", content: "Host: target.example." },
        // The assistant's content as it came, thinking block unchanged.
        { role: "assistant", content: JSON.parse(script[0]?.content as string) },
        { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_a", content: "request 2: status 200" }] },
        { role: "assistant", content: [{ type: "text", text: "nothing to call" }] },
        { role: "user", content: "Refused (no_tool_call)." },
      ]);
      // Each turn's conversation extends the one before: nothing earlier is changed.
      expect(turns[1]).toEqual(turns[2]?.slice(0, 3));
    });

    it("an error result is marked as one", async () => {
      const turns: unknown[][] = [];
      await runModelEngine({
        first: "x",
        async turn(messages) {
          turns.push(structuredClone(messages));
          return turns.length === 1 ? blocks(toolUse("request", { method: "POST" }, "toolu_x")) : { end: true };
        },
        tool: async () => ({ text: "Refused (method_not_allowed).", error: true }),
        ...noop,
      });
      expect(turns[1]?.[2]).toEqual({
        role: "user",
        content: [
          { type: "tool_result", tool_use_id: "toolu_x", content: "Refused (method_not_allowed).", is_error: true },
        ],
      });
    });

    it("two calls in one turn, and content that cannot be parsed, are told to the host as misuse; no call is relayed", async () => {
      for (const [content, kind] of [
        [blocks(toolUse("request", { method: "GET", seed: "/" }), toolUse("done", {})).content, "two_calls"],
        ["not json", "unparseable"],
        ['{"type":"tool_use"}', "unparseable"],
        ['["text"]', "unparseable"],
      ] as const) {
        const misuse: string[] = [];
        let relayed = 0;
        await runModelEngine({
          first: "x",
          turn: async () => ({ content }),
          tool: async () => {
            relayed += 1;
            return { end: true };
          },
          misuse: (seen) => void misuse.push(seen),
        });
        expect(misuse).toEqual([kind]);
        expect(relayed).toBe(0);
      }
    });

    it("a stop kills the child: gone within 2 s, and nothing more is asked", async () => {
      const controller = new AbortController();
      let pid: number | undefined;
      let turns = 0;
      const running = runModelEngine({
        first: "x",
        signal: controller.signal,
        onChild: (seen) => {
          pid = seen;
        },
        async turn() {
          turns += 1;
          // The model call is in flight when the stop comes.
          setTimeout(() => controller.abort(), 20);
          return new Promise(() => {});
        },
        tool: async () => ({ end: true }),
        ...noop,
      });
      const at = performance.now();
      await expect(running).rejects.toMatchObject({ name: "AbortError" });
      expect(performance.now() - at).toBeLessThan(2_000);
      expect(() => process.kill(pid as number, 0)).toThrow();
      expect(turns).toBe(1);
    });

    it("rejects with a TimeoutError at its deadline", async () => {
      await expect(
        runModelEngine({
          first: "x",
          deadlineMs: 300,
          turn: () => new Promise(() => {}),
          tool: async () => ({ end: true }),
          ...noop,
        }),
      ).rejects.toMatchObject({ name: "TimeoutError" });
    });
  });

  describe("a hostile engine child of a model Campaign", () => {
    const hostile = async (act: string, idleMs = 10_000) => {
      let turns = 0;
      let tools = 0;
      let pid: number | undefined;
      const run = runModelEngine({
        first: act,
        entry: { script: HOSTILE },
        idleMs,
        deadlineMs: 10_000,
        onChild: (seen) => {
          pid = seen;
        },
        async turn() {
          turns += 1;
          return blocks(toolUse("done", {}));
        },
        async tool() {
          tools += 1;
          return { end: true };
        },
        ...noop,
      });
      await expect(run).rejects.toThrow(Error);
      expect(() => process.kill(pid as number, 0)).toThrow();
      return { turns, tools };
    };

    it("is killed when it speaks out of turn: a tool call before any turn is never answered", async () => {
      expect(await hostile("hostile:out-of-turn")).toEqual({ turns: 0, tools: 0 });
    });
    it("is killed for a message that is not the relay's, and for one with another member", async () => {
      expect(await hostile("hostile:unknown-message")).toEqual({ turns: 0, tools: 0 });
      // It tried to name another model: nothing of a message but its schema's members is accepted.
      expect(await hostile("hostile:extra-member")).toEqual({ turns: 0, tools: 0 });
    });
    it("is killed for a conversation over its bound, before any model call", async () => {
      expect(await hostile("hostile:huge-transcript")).toEqual({ turns: 0, tools: 0 });
    });
    it("gets one model call for two turns asked at once, and is killed", async () => {
      expect(await hostile("hostile:two-turns")).toEqual({ turns: 1, tools: 0 });
    });
    it("is killed when it floods: one model call at most", async () => {
      expect((await hostile("hostile:flood")).turns).toBeLessThanOrEqual(1);
    });
    it("review LOW-7: cannot hand over text the host never gave it — a conversation padded with its own is refused before a second model call", async () => {
      let turns = 0;
      const run = runModelEngine({
        first: "Host: target.example.",
        entry: { script: HOSTILE, argv: ["hostile:padded-turn"] },
        deadlineMs: 10_000,
        async turn() {
          turns += 1;
          return blocks({ type: "text", text: "thinking aloud" });
        },
        tool: async () => ({ text: "Refused: no_tool_call. Nothing was sent.", error: true }),
        ...noop,
      });
      await expect(run).rejects.toThrow(/never gave/);
      expect(turns).toBe(1);
    });

    it("review M-1: is killed when it holds too much memory, and the failure says so", async () => {
      const run = runModelEngine({
        first: "hostile:allocate",
        entry: { script: HOSTILE },
        deadlineMs: 30_000,
        idleMs: 30_000,
        turn: async () => ({ end: true }),
        tool: async () => ({ end: true }),
        ...noop,
      });
      await expect(run).rejects.toMatchObject({ name: "EngineMemoryError" });
    });

    it("is killed when it never speaks, and when it never answers the host", async () => {
      expect(await hostile("hostile:silent", 300)).toEqual({ turns: 0, tools: 0 });
      expect(await hostile("hostile:silent-after-answer", 300)).toEqual({ turns: 1, tools: 0 });
    });
  });
}
