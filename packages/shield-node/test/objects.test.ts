// Slice 34: which objects a client asked for a short time ago, in a table of fixed size.
import { describe, expect, it } from "vitest";
import { createObjectMemory, hasParameter, OBJECT_PLACES, OBJECT_WINDOW_MS } from "../src/objects.ts";

const T0 = 1_800_000_000_000;
const memory = () => createObjectMemory({ secret: new Uint8Array(32) });

describe("a route with a parameter", () => {
  it("is told by its template", () => {
    for (const route of [
      "/orders/:id",
      "/files/*path",
      "(mount)/:id",
      "/a{/:b}",
      "[/a|/b/:id]",
      String(/^\/o\/(\d+)$/),
    ]) {
      expect(hasParameter(route), route).toBe(true);
    }
    for (const route of ["/", "/orders", "/api/v1/session", "(unmatched)", "(mount)/me", "[/a|/b]"]) {
      expect(hasParameter(route), route).toBe(false);
    }
  });
});

describe("the memory of recent objects", () => {
  it("calls an object new once per client, method and answer", () => {
    const seen = memory();
    expect(seen.isNew("a", "GET", "/orders/1", 403, T0)).toBe(true);
    expect(seen.isNew("a", "GET", "/orders/1", 403, T0 + 1)).toBe(false);
    expect(seen.isNew("a", "GET", "/orders/2", 403, T0)).toBe(true);
    expect(seen.isNew("b", "GET", "/orders/1", 403, T0)).toBe(true);
    expect(seen.isNew("a", "DELETE", "/orders/1", 403, T0)).toBe(true);
    // Another answer is news as well: a request answered with 400 does not hide the refusal after it.
    expect(seen.isNew("a", "GET", "/orders/1", 404, T0)).toBe(true);
  });

  it("knows an object again in another spelling that the router takes for the same", () => {
    const seen = memory();
    const isNew = (path: string) => seen.isNew("a", "GET", path, 200, T0);
    expect(isNew("/api/orders/1000")).toBe(true);
    for (const path of ["/API/Orders/1000", "/api/orders/%31000", "/%61pi/orders/%31%30%30%30", "/api/orders/1000/"]) {
      expect(isNew(path), path).toBe(false);
    }
    expect(isNew("/api/orders/1001")).toBe(true);
    // Two slashes are another path to the router, and a path that cannot be decoded is itself.
    expect(isNew("/api/orders/1000//")).toBe(true);
    expect(isNew("/api/orders/%zz")).toBe(true);
    expect(isNew("/api/orders/%ZZ")).toBe(false);
    expect(isNew("/api/orders/%")).toBe(true);
    expect(isNew("/")).toBe(true);
    expect(isNew("/")).toBe(false);
  });

  it("does not mix up its parts", () => {
    const seen = memory();
    expect(seen.isNew("a", "GET", "/b", 403, T0)).toBe(true);
    expect(seen.isNew("a\nGET", "", "/b", 403, T0)).toBe(true);
    expect(seen.isNew("a", "GE", "T/b", 403, T0)).toBe(true);
  });

  it("forgets an object five minutes after its last use", () => {
    const seen = memory();
    seen.isNew("a", "GET", "/jobs/1", 404, T0);
    expect(seen.isNew("a", "GET", "/jobs/1", 404, T0 + OBJECT_WINDOW_MS - 1_000)).toBe(false);
    expect(seen.isNew("a", "GET", "/jobs/1", 404, T0 + 2 * OBJECT_WINDOW_MS - 2_000)).toBe(false);
    expect(seen.isNew("a", "GET", "/jobs/1", 404, T0 + 3 * OBJECT_WINDOW_MS)).toBe(true);
  });

  it("lives with a clock that steps back or says nothing", () => {
    const seen = memory();
    seen.isNew("a", "GET", "/jobs/1", 404, T0);
    expect(seen.isNew("a", "GET", "/jobs/1", 404, T0 - 3_600_000)).toBe(false);
    // From the new time on.
    expect(seen.isNew("a", "GET", "/jobs/1", 404, T0 - 3_600_000 + 2 * OBJECT_WINDOW_MS)).toBe(true);
    for (const clock of [Number.NaN, Number.POSITIVE_INFINITY, -1, 0]) {
      expect(() => seen.isNew("a", "GET", "/jobs/2", 404, clock)).not.toThrow();
    }
  });

  it("keeps what is repeated often, while many times its size passes through", () => {
    const seen = memory();
    let again = 0;
    // A page asks for one deleted job every two seconds; a thousand other objects a second pass meanwhile.
    for (let second = 0; second < 300; second++) {
      const at = T0 + second * 1_000;
      if (second % 2 === 0 && seen.isNew("page", "GET", "/jobs/1", 404, at)) again++;
      for (let n = 0; n < 1_000; n++) seen.isNew("others", "GET", `/orders/${second * 1_000 + n}`, 200, at);
    }
    expect(300 * 1_000).toBeGreaterThan(4 * OBJECT_PLACES);
    expect(again).toBe(1);
  });

  it("remembers nearly all of as many objects as a busy process sees", () => {
    const seen = memory();
    const objects = OBJECT_PLACES / 4;
    for (let n = 0; n < objects; n++) expect(seen.isNew("a", "GET", `/orders/${n}`, 200, T0)).toBe(true);
    let forgotten = 0;
    for (let n = 0; n < objects; n++) if (seen.isNew("a", "GET", `/orders/${n}`, 200, T0 + 1_000)) forgotten++;
    expect(forgotten / objects).toBeLessThan(0.01);
  });
});
