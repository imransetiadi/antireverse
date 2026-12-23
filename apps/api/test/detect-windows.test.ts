import { describe, expect, it } from "vitest";
import { createWindows } from "../src/detect/windows.ts";

// The Detector's windows in memory (slice 34): what gives way when there are too many.

const keep = (inAll: number, perOrganization: number) =>
  createWindows<string>({ inAll, perOrganization }, { groupOf: (window) => window });

describe("the Detector's windows", () => {
  it("evicts what was set least recently, in its own Organization", () => {
    const windows = createWindows<number>({ inAll: 100, perOrganization: 2 });
    windows.set("b", "x", 0);
    windows.set("a", "1", 1);
    windows.set("a", "2", 2);
    windows.set("a", "1", 3);
    windows.set("a", "3", 4);
    expect(["1", "2", "3"].map((key) => windows.get("a", key))).toEqual([3, undefined, 4]);
    expect([windows.get("b", "x"), windows.size()]).toEqual([0, 3]);
    windows.forget("a");
    windows.remove("b", "y");
    windows.remove("a", "3");
    expect(windows.size()).toBe(1);
    windows.clear();
    expect([windows.get("b", "x"), windows.size()]).toEqual([undefined, 0]);
  });

  it("with a weight, evicts the lightest of the eight that were set least recently", () => {
    const windows = createWindows<number>({ inAll: 100, perOrganization: 10 }, { weigh: (weight) => weight });
    for (const [n, weight] of [5, 4, 3, 9, 9, 9, 9, 9, 1, 1].entries()) windows.set("a", String(n), weight);
    windows.set("a", "new", 1);
    expect(windows.get("a", "2")).toBeUndefined();
    windows.set("a", "newer", 1);
    // The ninth is one of the eight now.
    expect(windows.get("a", "8")).toBeUndefined();
    expect(["0", "1", "9", "new", "newer"].map((key) => windows.get("a", key))).toEqual([5, 4, 1, 1, 1]);
    // Of equal ones the one that waits longest.
    const equal = createWindows<number>({ inAll: 100, perOrganization: 2 }, { weigh: () => 1 });
    for (const key of ["x", "y", "z"]) equal.set("a", key, 1);
    expect([equal.get("a", "x"), equal.size()]).toEqual([undefined, 2]);
  });

  it("with a size, keeps what all windows hold within its bounds", () => {
    const size = { of: (held: number) => held, inAll: 100, perOrganization: 60 };
    const windows = createWindows<number>({ inAll: 100, perOrganization: 100 }, { weigh: (held) => held, size });
    const kept = (organizationId: string, ...keys: string[]) => keys.map((key) => windows.get(organizationId, key));
    windows.set("a", "1", 30);
    windows.set("a", "2", 5);
    windows.set("a", "3", 25);
    expect(windows.size()).toBe(3);
    // A window that grew counts as what it holds now. The lightest gives way, until it fits.
    windows.set("a", "2", 6);
    expect(kept("a", "1", "2", "3")).toEqual([30, undefined, 25]);
    // Over the bound for all, from whoever holds the most.
    windows.set("b", "1", 44);
    expect(windows.size()).toBe(3);
    windows.set("c", "1", 2);
    expect([...kept("a", "1", "3"), ...kept("b", "1"), ...kept("c", "1")]).toEqual([30, undefined, 44, 2]);
    windows.forget("b");
    windows.remove("a", "1");
    windows.set("d", "1", 59);
    windows.set("e", "1", 39);
    expect(windows.size()).toBe(3);
    windows.clear();
    windows.set("a", "1", 60);
    expect(windows.size()).toBe(1);
    // The most is what they hold, not how many they are.
    windows.clear();
    for (const key of ["1", "2", "3"]) windows.set("a", key, 1);
    windows.set("b", "1", 59);
    windows.set("c", "1", 39);
    expect([...kept("a", "1", "2", "3"), ...kept("b", "1"), ...kept("c", "1")]).toEqual([1, 1, 1, undefined, 39]);
  });

  it("over the bound for all, takes from the Organization that holds the most", () => {
    const windows = createWindows<number>({ inAll: 3, perOrganization: 3 });
    windows.set("a", "1", 1);
    windows.set("b", "1", 1);
    windows.set("b", "2", 2);
    windows.set("c", "1", 1);
    expect([windows.get("a", "1"), windows.get("b", "1"), windows.get("b", "2"), windows.get("c", "1")]).toEqual([
      1,
      undefined,
      2,
      1,
    ]);
  });

  it("lets a group that holds more than a tenth give way first, by its own oldest", () => {
    const windows = keep(1_000, 20);
    windows.set("a", "old", "quiet");
    for (let n = 0; n < 40; n++) windows.set("a", `flood-${n}`, "loud");
    expect(windows.get("a", "old")).toBe("quiet");
    expect([windows.get("a", "flood-20"), windows.get("a", "flood-21"), windows.size()]).toEqual([
      undefined,
      "loud",
      20,
    ]);
  });

  it("does not take a group for a flood that has two windows where the others have one", () => {
    const windows = keep(1_000, 20);
    windows.set("a", "first", "someone");
    windows.set("a", "walk-1", "walker");
    windows.set("a", "walk-2", "walker");
    for (let n = 0; n < 18; n++) windows.set("a", `visitor-${n}`, `visitor-${n}`);
    expect([windows.get("a", "first"), windows.get("a", "walk-1")]).toEqual([undefined, "walker"]);
  });
});
