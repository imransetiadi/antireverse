import { readWith, toProblemErrors, type ZodErrorLike } from "@antireverse/protocol";
import { zValidator } from "@hono/zod-validator";
import type { Context } from "hono";
import type { ZodType } from "zod";
import { problem } from "./problem.ts";

/** The 400 for what does not fit a schema. Where the schema itself threw, the request's log line says so (slice 43). */
export function doesNotFit(c: Context, error: ZodErrorLike & { cause?: unknown }): Response {
  if (error.cause instanceof Error) c.set("schemaThrew", error.cause.name);
  return problem(c, "validation", toProblemErrors(error));
}

/** `readWith` in place of the validator's own reading; its type names each schema's own result, which TypeScript cannot follow. */
const options = { validationFunction: readWith as never };

/** Validates the JSON body against `schema`; a body that does not fit is a 400 problem naming each path. */
export function validateJson<S extends ZodType>(schema: S) {
  return zValidator("json", schema, (result, c) => (result.success ? undefined : doesNotFit(c, result.error)), options);
}

/** Validates the query string against `schema`; a value that does not fit is a 400 problem naming each path. */
export function validateQuery<S extends ZodType>(schema: S) {
  return zValidator(
    "query",
    schema,
    (result, c) => (result.success ? undefined : doesNotFit(c, result.error)),
    options,
  );
}
