import type { NetworkDenial } from "@antireverse/prove";
import { describe, expect, it } from "vitest";
import { engineChildrenState, proveEngineSandbox } from "../src/campaign/sandbox.ts";

// Slice 15b, step B review (M4): what the start-up self-test of the sandbox comes to. Three states, and they are
// different things: no wrapper on this host (children run unsandboxed: D-175); a wrapper that is not proven (children
// are still wrapped, the model engine stays off); a proven one. A self-test that could not run is tried again — a
// bounded number of times.

const scripted = (answers: NetworkDenial[]) => {
  let calls = 0;
  return {
    calls: () => calls,
    selfTest: async (): Promise<NetworkDenial> => answers[Math.min(calls++, answers.length - 1)] as NetworkDenial,
  };
};
const pause = async () => {};

describe("the sandbox self-test at the start", () => {
  it("a self-test that could not run is tried again, three times at most", async () => {
    for (const reason of ["no_answer", "control_failed"] as const) {
      const later = scripted([
        { denied: false, reason },
        { denied: false, reason },
        { denied: true, reason: null },
      ]);
      expect(await proveEngineSandbox({ selfTest: later.selfTest, pause })).toEqual({
        state: "proven",
        sandboxed: true,
        reason: null,
        attempts: 3,
      });
      const never = scripted([{ denied: false, reason }]);
      expect(await proveEngineSandbox({ selfTest: never.selfTest, pause })).toEqual({
        state: "wrapper_unproven",
        sandboxed: false,
        reason,
        attempts: 3,
      });
      expect(never.calls()).toBe(3);
    }
  });

  it("a wrapper that was shown not to deny is not tried again; neither is a host without one, nor a proof", async () => {
    const weak = scripted([
      { denied: false, reason: "connected" },
      { denied: true, reason: null },
    ]);
    expect(await proveEngineSandbox({ selfTest: weak.selfTest, pause })).toEqual({
      state: "wrapper_unproven",
      sandboxed: false,
      reason: "connected",
      attempts: 1,
    });
    const none = scripted([{ denied: false, reason: "no_wrapper" }]);
    expect(await proveEngineSandbox({ selfTest: none.selfTest, pause })).toEqual({
      state: "no_wrapper",
      sandboxed: false,
      reason: "no_wrapper",
      attempts: 1,
    });
    const proven = scripted([{ denied: true, reason: null }]);
    expect(await proveEngineSandbox({ selfTest: proven.selfTest, pause })).toMatchObject({
      state: "proven",
      attempts: 1,
    });
    expect(proven.calls()).toBe(1);
  });

  it("the state is `proven` only for a proof", () => {
    expect(engineChildrenState({ denied: true, reason: null })).toBe("proven");
    expect(engineChildrenState({ denied: false, reason: "no_wrapper" })).toBe("no_wrapper");
    expect(engineChildrenState({ denied: false, reason: "file_read" })).toBe("wrapper_unproven");
    expect(engineChildrenState({ denied: false, reason: null })).toBe("wrapper_unproven");
    expect(engineChildrenState(null)).toBe("not_tested");
  });
});
