import { describe, expect, it } from "vitest";
import { PROVIDER_VARIABLES } from "../../../vitest.provider-guard.ts";
import { startBroker } from "../src/campaign/broker.ts";
import { testKey } from "../src/testing/index.ts";

// No test of this repository may reach a real model provider (slice 15b). Two guards: every test worker starts with
// the provider's own variables removed from its environment (a developer's shell may hold a real key for other
// tools), and a broker refuses to start without a loopback provider while a test run is on.

describe("the test run cannot reach a real provider", () => {
  it("starts every test worker without the provider's variables", () => {
    expect(PROVIDER_VARIABLES).toEqual(
      expect.arrayContaining(["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "AR_PROVE_MODEL_KEY"]),
    );
    // Only whether each is set is looked at, never a value.
    for (const name of PROVIDER_VARIABLES) expect(name in process.env, name).toBe(false);
  });

  it("a broker that would dial the provider's own host is refused inside a test run", () => {
    expect(process.env.VITEST).toBeDefined();
    expect(() =>
      startBroker({
        key: testKey(),
        config: {
          model: "claude-opus-5-5",
          effort: "medium",
          system: "x",
          callsMax: 1,
          ceiling: { microUsdMax: 0, price: { input: 1, output: 1, cache_read: 1, cache_write: 1 } },
        },
      }),
    ).toThrow(/test run/);
  });
});
