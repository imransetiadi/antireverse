// Slice 31c: text is trimmed from its end in one pass. The regular expressions it was done with (`/\/+$/`,
// `/[?#].*$/`, `/[. ]+$/`) take time quadratic in the length: 0.2 to 0.6 s for 16,000 characters and 3 to 10 s for
// 64,000, on the event loop. The long inputs below take most of a minute
// with them, over the time limit of a test, and no measurable time now.
import { describe, expect, it } from "vitest";
import { exclusionMatchPath, isPathExcluded, withoutQuery, withoutTrailingSlashes } from "../src/index.ts";

const LONG = 200_000;

/** Every text of up to five characters over `alphabet`. */
function texts(alphabet: string): string[] {
  let all = [""];
  for (let length = 0; length < 5; length++) all = ["", ...all.flatMap((text) => [...alphabet].map((c) => text + c))];
  return [...new Set(all)];
}

describe("withoutTrailingSlashes", () => {
  it("drops every slash at the end, and no other", () => {
    expect(withoutTrailingSlashes("https://api.example.test//")).toBe("https://api.example.test");
    for (const text of texts("/a.")) expect(withoutTrailingSlashes(text)).toBe(text.replace(/\/+$/, ""));
  });

  it("reads a long text once", () => {
    expect(withoutTrailingSlashes(`${"/".repeat(LONG)}x`)).toHaveLength(LONG + 1);
    expect(withoutTrailingSlashes("/".repeat(LONG))).toBe("");
  });
});

describe("withoutQuery", () => {
  it("cuts at the first ? or #", () => {
    expect(withoutQuery("/a/b?c=/d#e")).toBe("/a/b");
    for (const text of texts("/a?#")) expect(withoutQuery(text)).toBe(text.replace(/[?#].*$/, ""));
  });

  it("cuts there also when a line break follows, and reads a long text once", () => {
    expect(withoutQuery("/a?b\nc")).toBe("/a");
    expect(withoutQuery(`/a${"#".repeat(LONG)}\n`)).toBe("/a");
  });
});

describe("the form an exclusion is matched in", () => {
  it("drops the dots and spaces at the end of a segment as before", () => {
    const before = (segment: string) => {
      if (/^[. ]+$/.test(segment)) return segment.includes("..") ? "/" : "/a/";
      return `/a/${segment.replace(/[. ]+$/, "")}`;
    };
    for (const text of texts("b. ")) expect(exclusionMatchPath(`/a/${text}`)).toBe(before(text));
  });

  it("keeps the place of a segment that is empty once its suffix is gone", () => {
    // `..` takes that segment away and not `admin`: read otherwise, the path would be `/users` and not excluded.
    for (const suffix of [";x", ":x", ";", ":", ""]) {
      expect(exclusionMatchPath(`/admin/b${suffix}/../users`)).toBe("/admin/users");
    }
    for (const path of ["/admin/;x/../users", "/admin/:x/../users"]) {
      expect(exclusionMatchPath(path)).toBe("/admin/users");
      expect(isPathExcluded(path, ["/admin"])).toBe(true);
    }
  });

  it("reads a long segment once", () => {
    expect(isPathExcluded(`/${".".repeat(LONG)}x`, ["/admin"])).toBe(false);
    expect(isPathExcluded(`/admin${" .".repeat(LONG / 2)}`, ["/admin"])).toBe(true);
  });
});
