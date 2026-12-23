import { SIGNATURE_LIMITS } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { COPIES_MAX, closeCopy } from "../src/copies.ts";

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
