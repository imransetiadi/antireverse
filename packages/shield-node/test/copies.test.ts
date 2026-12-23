import type { ServerResponse } from "node:http";
import { SIGNATURE_LIMITS } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { COPIES_MAX, closeCopy, wasAnswered } from "../src/copies.ts";

// Slice 41: what the Event of a replayed request says of the others with its signature. Over real connections in
// `signature-express.test.ts`.

describe("the numbers of a copy", () => {
  it("stay within what the API takes, however many were sent", () => {
    expect(COPIES_MAX).toBe(SIGNATURE_LIMITS.copiesMax);
    const of = { sent: COPIES_MAX + 5, standing: COPIES_MAX + 5 };
    expect(closeCopy({ status: "replayed", copy: { of, number: COPIES_MAX + 5 } }, true)).toEqual({
      copy: COPIES_MAX,
      others_answered: COPIES_MAX,
    });
  });

  it("belong to a replayed request alone, but the end of every one is noted", () => {
    const of = { sent: 2, standing: 2 };
    expect(closeCopy({ status: "invalid", copy: { of, number: 1 } }, false)).toBeNull();
    expect(of.standing).toBe(1);
    expect(closeCopy({ status: "replayed", copy: { of, number: 2 } }, true)).toEqual({ copy: 2, others_answered: 0 });
    expect(closeCopy({ status: "valid", copy: null }, true)).toBeNull();
  });
});

describe("what an answer is", () => {
  const ended = (statusCode: number, location?: string) =>
    ({ statusCode, writableFinished: true, getHeader: () => location }) as unknown as ServerResponse;

  it("not what makes a browser or a proxy send the request again", () => {
    const answered = [200, 204, 206, 300, 304, 400, 403, 404, 409, 422, 425, 429];
    const not = [401, 407, 408, 421, 500, 502, 503, 504];
    for (const status of [...answered, ...not])
      expect(wasAnswered("GET", "/orders", ended(status)), String(status)).toBe(answered.includes(status));
  });

  it("a redirect, unless the same request comes of it", () => {
    const back = (method: string) =>
      [301, 302, 303, 307, 308].filter((status) => !wasAnswered(method, "/a?b=1", ended(status, "?b=1")));
    expect(back("GET")).toEqual([301, 302, 303, 307, 308]);
    expect(back("HEAD")).toEqual([301, 302, 303, 307, 308]);
    expect(back("POST")).toEqual([307, 308]);
    expect(back("PUT")).toEqual([301, 302, 307, 308]);
    for (const elsewhere of ["/a", "/a?b=2", "/a/?b=1", "//other.example/c"])
      expect(wasAnswered("GET", "/a?b=1", ended(302, elsewhere)), elsewhere).toBe(true);
    // It cannot be read, or not be understood.
    for (const unknown of [undefined, "http://["])
      expect(wasAnswered("GET", "/a?b=1", ended(302, unknown))).toBe(false);
    expect(wasAnswered("GET", undefined, ended(302, "/a"))).toBe(true);
  });
});
