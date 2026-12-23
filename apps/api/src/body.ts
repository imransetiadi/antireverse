import { LIMITS } from "@antireverse/protocol";
import type { MiddlewareHandler } from "hono";
import type { AppEnv } from "./auth/authenticate.ts";
import { problem } from "./problem.ts";

/**
 * How much of a body that is too large is still read and thrown away, so that the client receives the
 * 413 on an intact connection: an answer sent while the client is still writing surfaces there as a
 * reset socket instead of a status code. Past this bound the connection is closed instead.
 * (A body no handler touched, for example after a refused key, is drained by @hono/node-server itself.)
 */
export const DRAIN_CAP_BYTES = 4 * LIMITS.bodyBytesMax;

/**
 * How many lists and objects a body may hold one in the other (slice 43). What the API reads is no ten levels deep; the
 * values of a logic file are the customer's own. A body of thousands of levels fits in a few kilobytes, and overflows
 * the stack of whatever reads it level by level: a schema of any JSON, `JSON.stringify`, `canonicalJson`.
 */
export const BODY_LEVELS_MAX = 100;

const QUOTE = 0x22;
const BACKSLASH = 0x5c;

/** Whether the JSON text in `bytes` nests more than `max` levels. For a text that is no JSON the answer says nothing. */
export function nestsDeeper(bytes: Uint8Array, max: number): boolean {
  let level = 0;
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i] as number;
    if (byte === QUOTE) {
      // To the quote that ends the text; a backslash takes the character behind it along.
      for (i++; i < bytes.length && bytes[i] !== QUOTE; i++) if (bytes[i] === BACKSLASH) i++;
    } else if ((byte | 0x20) === 0x7b) {
      // `[` and `{`, which differ in that one bit.
      if (++level > max) return true;
    } else if ((byte | 0x20) === 0x7d) level--;
  }
  return false;
}

/** Reads and discards the rest of a body. False when more than `cap` bytes were left: the rest is cancelled. */
export async function discard(reader: ReadableStreamDefaultReader<Uint8Array>, cap: number): Promise<boolean> {
  let discarded = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return true;
      discarded += value.byteLength;
      if (discarded > cap) {
        void reader.cancel().catch(() => {});
        return false;
      }
    }
  } catch {
    // The client went away while sending; there is nothing left to drain and nobody to answer.
    return false;
  }
}

/**
 * Refuses a request body larger than `maxBytes` with a 413 problem, whether or not the client declared
 * its length. An accepted body is buffered (it is bounded) and handed on unchanged. A body whose upload fails (the
 * client aborted or reset it) is the client's doing: a 400 `malformed-json` (an incomplete body is no valid JSON),
 * never a 500 (slice 18d review H1). One that nests more than `BODY_LEVELS_MAX` levels is a 400 (slice 43). Once the body is read, the SLO middleware is told (`bodyRead`), and an
 * administrative caller is asked for again (`stillAllowed`, slice 26j): access that ended meanwhile is refused.
 */
export function limitBody(
  maxBytes: number = LIMITS.bodyBytesMax,
  kind:
    | "payload-too-large"
    | "attestation-payload-too-large"
    | "inventory-payload-too-large"
    | "build-payload-too-large"
    | "assessment-payload-too-large" = "payload-too-large",
): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const raw = c.req.raw;
    if (raw.body === null) return next();

    const declared = raw.headers.has("transfer-encoding") ? Number.NaN : Number(raw.headers.get("content-length"));
    const reader = raw.body.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    let tooLarge = declared > maxBytes;
    try {
      while (!tooLarge) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > maxBytes) tooLarge = true;
        else chunks.push(value);
      }
    } catch {
      // The upload failed: the client went away or reset the stream.
      c.header("Connection", "close");
      return problem(c, "malformed-json");
    }
    c.get("bodyRead")?.();

    if (tooLarge) {
      if (!(await discard(reader, DRAIN_CAP_BYTES))) c.header("Connection", "close");
      return problem(c, kind);
    }
    // Slice 26j: the caller was let in before the body arrived, and decided how long that took. Asked again now.
    const refused = await c.get("stillAllowed")?.();
    if (refused) return problem(c, refused);
    const body = Buffer.concat(chunks);
    if (nestsDeeper(body, BODY_LEVELS_MAX)) {
      return problem(c, "validation", [{ path: "", message: `The body nests more than ${BODY_LEVELS_MAX} levels.` }]);
    }
    c.req.raw = new Request(raw, { body });
    return next();
  };
}
