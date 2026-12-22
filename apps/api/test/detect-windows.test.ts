import { describe, expect, it } from "vitest";
import { createWindows } from "../src/detect/windows.ts";

// The Detector's windows in memory (slice 34): what gives way when there are too many.

const keep = (inAll: number, perOrganization: number) =>
  createWindows<string>({ inAll, perOrganization }, (window) => window);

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
