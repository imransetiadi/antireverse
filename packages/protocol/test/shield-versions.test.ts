import { describe, expect, it } from "vitest";
import {
  AppSetupResponseSchema,
  EXAMPLE_APP_SHIELD_VERSIONS,
  reportedShieldVersion,
  runningVersions,
  SHIELD_VERSION_LIMITS,
} from "../src/index.ts";

// Slice 56 (D-421, D-427, D-428): the Shield versions that an App Environment reports, and which of them run now.

const T0 = Date.parse("2026-12-24T08:00:00.000Z");
const MINUTE = 60_000;
const seen = (version: string, lastMs: number, firstMs = lastMs) => ({
  version,
  first_seen_at: new Date(firstMs).toISOString(),
  last_seen_at: new Date(lastMs).toISOString(),
});

describe("the Shield version of a batch", () => {
  it("is what shield-node says when that is a version as Shield is published", () => {
    for (const version of ["0.2.0", "0.0.0", "12.34.56", "9999.9999.9999"]) {
      expect(reportedShieldVersion({ name: "shield-node", version })).toBe(version);
    }
  });

  it("is nothing for another sender or for a text that is no version", () => {
    expect(reportedShieldVersion({ name: "shield-python", version: "0.3.0" })).toBeNull();
    for (const version of ["", "v0.3.0", "0.3", "latest", "0.3.0 <b>", "0.3.0\n", "01.2.3", "10000.0.0", "0.3.0.1"]) {
      expect(reportedShieldVersion({ name: "shield-node", version }), JSON.stringify(version)).toBeNull();
    }
  });

  it("holds no word of the sender: the Console names the version in a warning", () => {
    for (const version of [
      "0.0.9-call-support.evil.example",
      "0.3.0-support",
      "0.3.0-rc.1",
      "1.0.0+build.5",
      "1.0.0-0",
    ]) {
      expect(reportedShieldVersion({ name: "shield-node", version }), version).toBeNull();
    }
  });
});

describe("runningVersions", () => {
  const hour = SHIELD_VERSION_LIMITS.runningMs;
  const running = (now: number, ...versions: ReturnType<typeof seen>[]) =>
    runningVersions(versions, now).map((entry) => entry.version);

  it("takes what was seen within the last hour", () => {
    const versions = [seen("0.3.0", T0), seen("0.2.0", T0 - hour), seen("0.1.0", T0 - hour - 1)];
    expect(running(T0, ...versions)).toEqual(["0.3.0", "0.2.0"]);
    // In any order.
    expect(running(T0, ...versions.toReversed())).toEqual(["0.2.0", "0.3.0"]);
  });

  it("keeps the version seen last of an App without visitors", () => {
    const old = seen("0.2.0", T0 - 90 * 24 * hour);
    expect(running(T0, old)).toEqual(["0.2.0"]);
    expect(running(T0, seen("0.1.0", T0 - 91 * 24 * hour), old)).toEqual(["0.2.0"]);
  });

  it("lets the old version go an hour after its last report, also when nobody comes after the upgrade", () => {
    const versions = [seen("0.3.0", T0 + 50 * MINUTE, T0 + 15 * MINUTE), seen("0.2.0", T0)];
    expect(running(T0 + hour, ...versions)).toEqual(["0.3.0", "0.2.0"]);
    expect(running(T0 + hour + 1, ...versions)).toEqual(["0.3.0"]);
    expect(running(T0 + 72 * hour, ...versions)).toEqual(["0.3.0"]);
  });

  it("hides no version behind a report from an API process whose clock is ahead", () => {
    const versions = [seen("0.3.0", T0 + 90 * MINUTE), seen("0.2.0", T0)];
    expect(running(T0 + MINUTE, ...versions)).toEqual(["0.3.0", "0.2.0"]);
  });

  it("has nothing to say about nothing", () => {
    expect(running(T0)).toEqual([]);
  });

  it("allows for a last time that is written again only every ten minutes", () => {
    // A version that reports all the time is never older in the table than the time after which it is renewed.
    expect(hour).toBeGreaterThanOrEqual(3 * SHIELD_VERSION_LIMITS.renewMs);
  });
});

describe("the answer of the set-up route", () => {
  const step = { done_at: null };
  const setup = { environment: "production", shield: step, guard: step, harden: step };

  it("carries the versions of each Environment", () => {
    const answer = { setup, shield_versions: EXAMPLE_APP_SHIELD_VERSIONS };
    expect(AppSetupResponseSchema.parse(answer)).toEqual(answer);
  });

  it("is read without them too, as an API from before the slice answers", () => {
    expect(AppSetupResponseSchema.parse({ setup })).toEqual({ setup });
  });

  it("refuses a text that is no version", () => {
    const [first] = EXAMPLE_APP_SHIELD_VERSIONS;
    for (const version of ["latest", "0.0.9-call-support.evil.example"]) {
      const answer = { setup, shield_versions: [{ ...first, versions: [seen(version, T0)] }] };
      expect(AppSetupResponseSchema.safeParse(answer).success, version).toBe(false);
    }
  });
});
