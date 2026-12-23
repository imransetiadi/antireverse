// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
import { z } from "zod";

/**
 * `schema.safeParse(value)` for a value that anybody can have written (slice 43). zod compares the length of a text or
 * a list without asking what the length is: `{"length":{"toString":null}}` makes `safeParse` itself throw a TypeError
 * (zod 4.6.7), and a stranger's body would be answered 500. Here such a value does not fit, as any other: one issue,
 * with the error as its `cause`, so that whoever reads for a service can tell its operator. Another kind of error is
 * not the value's doing and goes through.
 */
export function readWith<S extends z.ZodType>(schema: S, value: unknown): z.ZodSafeParseResult<z.output<S>> {
  try {
    return schema.safeParse(value);
  } catch (cause) {
    if (!(cause instanceof TypeError)) throw cause;
    const error = new z.ZodError([{ code: "custom", path: [], message: "Cannot be read.", input: undefined }]);
    error.cause = cause;
    return { success: false, error: error as z.ZodError<z.output<S>> };
  }
}
