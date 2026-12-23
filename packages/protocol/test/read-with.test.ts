import { describe, expect, it } from "vitest";
import { z } from "zod";
import { readWith } from "../src/read-with.ts";

// Slice 43: zod compares the length of a text or a list without asking what the length is, and throws on one that
// cannot be compared. A body from anywhere can hold one.
const HOSTILE = JSON.parse('{"length":{"toString":null}}') as unknown;

describe("readWith", () => {
  it("reads what fits, and says what does not, as safeParse does", () => {
    const schema = z.object({ name: z.string().max(3), many: z.array(z.string()).max(2).optional() });
    for (const value of [{ name: "abc" }, { name: "abcd" }, { name: 1 }, null, { name: "a", many: ["a", "b", "c"] }]) {
      const expected = schema.safeParse(value);
      const read = readWith(schema, value);
      expect(read.success).toBe(expected.success);
      expect(read.data).toEqual(expected.data);
      expect(read.error?.issues).toEqual(expected.error?.issues);
    }
  });

  it("gives one issue where the schema itself throws a TypeError, and keeps the error as its cause", () => {
    for (const schema of [z.string().max(3), z.array(z.string()).max(3), z.object({ a: z.string().trim().min(1) })]) {
      const value = schema instanceof z.ZodObject ? { a: HOSTILE } : HOSTILE;
      // The day this no longer throws, zod asks: then this helper has done its work.
      expect(() => schema.safeParse(value)).toThrow(TypeError);
      const read = readWith(schema, value);
      expect(read.success).toBe(false);
      expect(read.error?.issues).toEqual([expect.objectContaining({ path: [], message: "Cannot be read." })]);
      expect(read.error?.cause).toBeInstanceOf(TypeError);
    }
  });

  it("lets every other error through: that is a mistake of ours", () => {
    const schema = z.string().refine(() => {
      throw new RangeError("ours");
    });
    expect(() => readWith(schema, "a")).toThrow(RangeError);
  });
});
