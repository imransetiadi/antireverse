// Slice 33d: `object_path` and `form_key` in Shield decide as the protocol's reference does, on bodies and queries made
// of the pieces that matter to them, and parse a body only when it can hold what they look for. What the reference
// itself must decide is in the protocol's test/object-path.test.ts.
import { type PatchRequest as ProtocolRequest, matchPatch as protocolMatch } from "@antireverse/protocol";
import { describe, expect, it, vi } from "vitest";
import {
  type Condition,
  type MatchablePatch,
  matchPatch,
  type PatchRequest,
  preparePatch,
  RequestView,
} from "../src/patches.ts";

const CONDITIONS: readonly Condition[] = [
  { target: "body", op: "object_path", value: "__proto__" },
  { target: "body", op: "object_path", value: "constructor.prototype" },
  { target: "query", op: "object_path", value: "__proto__" },
  { target: "query", op: "object_path", value: "constructor.prototype" },
  { target: "body", op: "form_key", value: "[__proto__]" },
  { target: "body", op: "form_key", value: "a b" },
];
const PATCHES = CONDITIONS.map((condition) => preparePatch({ conditions: [condition] }));

const TYPES = [
  undefined,
  "application/json",
  "Application/JSON ; charset=utf-8",
  "application/problem+json",
  "application/x-www-form-urlencoded",
  "text/plain",
  "application/json; charset=utf-16le",
  "text/plain; charset=utf-7",
];

const requestOf = (body: string, type: string | undefined, query = ""): PatchRequest => ({
  method: "POST",
  path: "/x",
  rawPath: "/x",
  query,
  headers: type === undefined ? {} : { "content-type": type },
  body: new Uint8Array(Buffer.from(body, type?.includes("utf-16le") ? "utf16le" : "utf8")),
});

/** A small deterministic PRNG. */
function random(seed: number): (below: number) => number {
  let state = seed;
  return (below) => {
    state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
    return Math.floor((state / 2 ** 32) * below);
  };
}

describe("object_path and form_key decide as the protocol does", () => {
  it("on 12,000 generated bodies and queries", () => {
    const next = random(33);
    const pick = <T>(items: readonly T[]): T => items[next(items.length)] as T;
    const PIECES = [
      "__proto__",
      "__proto__",
      "constructor",
      "prototype",
      "x",
      ".",
      ".",
      "[",
      "]",
      "['",
      "']",
      '["',
      '"]',
    ];
    PIECES.push(" ", "\\", "\n", "a b", "0", ")", '"', "é", "__PROTO__", "constructor.prototype.", "__pro\\to__");
    PIECES.push("\\u005f_proto__", "'", "\r\n", "<b>", "(", "*", "&", "=", "\u2028", '\\"', "{");
    const text = () => Array.from({ length: 1 + next(6) }, () => pick(PIECES)).join("");
    const value = (depth: number): unknown => {
      const kind = next(depth > 3 ? 2 : 5);
      if (kind === 0) return pick([1, null, true, "__proto__", "constructor", "prototype", "x"]);
      if (kind <= 2) return text();
      const members = Array.from({ length: next(4) }, () => value(depth + 1));
      return kind === 3 ? members : Object.fromEntries(members.map((member) => [text(), member]));
    };
    const encode = (part: string) => (next(3) === 0 ? part : encodeURIComponent(part));
    const fields = () =>
      Array.from({ length: 1 + next(4) }, () => {
        const key = pick([
          "path",
          "path[]",
          "path[1]",
          "a[path][]",
          "[path]",
          "path[]z",
          "[a][path]",
          "a[__proto__]",
          "a+b",
          text(),
        ]);
        const mark = pick(["=", "=", "=", "[x]=", "=__proto__[x]="]);
        return `${encode(key)}${mark}${encode(pick([text(), "__proto__", "constructor", "prototype", "x"]))}`;
      }).join("&");
    const json = () => {
      const written = JSON.stringify(value(0));
      return next(4) === 0 ? written.replaceAll("_", "\\u005f") : written;
    };
    const multipart = () => {
      const header = pick(["Content-Disposition", "content-disposition", "Content-Type"]);
      const name = pick(["a[__proto__]", "a%5B__proto__%5D", "path", "a b"]);
      const fold = pick(["", "\r\n ", "\n\t", "\r\n"]);
      return `--b\r\n${header}: form-data;${fold} name="${name}"\r\n\r\n${text()}\r\n--b--`;
    };
    const bodies = [
      json,
      json,
      fields,
      () => `${json()}\n${json()}`,
      () => `path: ${text()}`,
      multipart,
      () => `\ufeff${json()}`,
    ];
    const held = CONDITIONS.map(() => 0);
    for (let n = 0; n < 12_000; n++) {
      const request = requestOf(pick(bodies)(), pick(TYPES), fields());
      const view = new RequestView(request);
      for (const [index, condition] of CONDITIONS.entries()) {
        const expected = protocolMatch({ conditions: [condition] }, request as ProtocolRequest);
        const actual = matchPatch(PATCHES[index] as MatchablePatch, view, request.body);
        if (actual.matched !== expected.matched || actual.undecodable !== expected.undecodable) {
          const body = Buffer.from(request.body as Uint8Array).toString();
          expect.fail(`${JSON.stringify({ condition, body, query: request.query, headers: request.headers })}`);
        }
        if (actual.matched) held[index] = (held[index] ?? 0) + 1;
      }
    }
    // Each condition held often, and failed often.
    for (const count of held) {
      expect(count).toBeGreaterThan(200);
      expect(count).toBeLessThan(11_000);
    }
  });
});

describe("the cost of reading a body", () => {
  // Without the condition that looks for a space: a form writes it as `+`, which no search finds, so it always parses.
  const SEARCHED = PATCHES.slice(0, -1);
  const parses = (body: string, type: string): number => {
    const request = requestOf(body, type);
    const parse = vi.spyOn(JSON, "parse");
    try {
      const view = new RequestView(request);
      for (const patch of SEARCHED) matchPatch(patch, view, request.body);
      return parse.mock.calls.length;
    } finally {
      parse.mockRestore();
    }
  };

  it("parses nothing unless the body holds the word, or a quotation and a backslash that can hide it", () => {
    expect(parses(JSON.stringify({ path: "C:\\dir", list: ["a"], text: "it's [1]" }), "application/json")).toBe(0);
    expect(parses("path=C%3A%5Cdir&list[]=%22a%22", "application/x-www-form-urlencoded")).toBe(0);
    expect(parses(JSON.stringify({ text: 'a "quoted"\nline', list: ["a", "b"] }), "application/json")).toBe(0);
    expect(parses("text=a%20b&rating=5", "application/x-www-form-urlencoded")).toBe(0);
    expect(parses("plain text", "text/plain")).toBe(0);
  });

  it("parses it once for all patches of a request", () => {
    expect(parses('{"text":"__proto__ and constructor"}', "application/json")).toBe(1);
    expect(parses('{"path":"[\'__pro\\\\to__\'].x"}', "application/json")).toBe(1);
    expect(parses("path=['__pro\\to__'].x", "application/x-www-form-urlencoded")).toBe(1);
  });
});
