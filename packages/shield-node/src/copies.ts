// The copies of one signed request (slice 41). A browser sends a request again by itself when the connection breaks before
// the first byte of the answer, once for each connection it has open: Chromium made seven of one signed POST. A proxy
// does it after a broken connection or a timeout, and after a 5xx where so set. And some answers ask for it
// (`wasAnswered`). After any other answer none of them does it, unless the answer got lost on the way. So the Event of a
// replayed request says how many others with its signature had one: the API tells of those.
import type { ServerResponse } from "node:http";
import type { SignatureStatus } from "./signature.ts";

/** Equal to `SIGNATURE_LIMITS.copiesMax` of the protocol. */
export const COPIES_MAX = 1_000_000;

/** What is remembered of the requests with one signature. */
export interface Copies {
  /** How many came, the first one included. */
  sent: number;
  /** How many of them were answered (`wasAnswered`), or are still being answered. */
  standing: number;
}

/** One of them: the first has number 1. */
export interface Copy {
  readonly of: Copies;
  readonly number: number;
}

/** Answers after which a browser sends the very request again: who are you, too late, another connection. */
const ASKS_AGAIN: ReadonlySet<number> = new Set([401, 407, 408, 421]);

/** Whether a browser follows a redirect with the method of the request. Else it asks with a GET: that is no copy. */
function keepsMethod(method: string | undefined, status: number): boolean {
  if (status === 307 || status === 308) return true;
  if (status === 303) return method === "GET" || method === "HEAD";
  return (status === 301 || status === 302) && method !== "POST";
}

/** Whether a redirect leads to the target of its own request: with a cookie set, the browser is to ask once more. */
function leadsBack(target: unknown, response: ServerResponse): boolean {
  try {
    const here = new URL(String(target), "http://shield");
    // One that the App wrote past the response's own headers cannot be read: then it may.
    const there = new URL(String(response.getHeader("location") ?? target), here);
    return there.pathname === here.pathname && there.search === here.search;
  } catch {
    return true;
  }
}

/**
 * Whether the response of a request for `target` is an answer after which neither a browser nor a proxy sends the request
 * again by itself: the App handed over its end, and it neither failed (5xx) nor asked for the same request once more. Asked
 * when the response closed.
 */
export function wasAnswered(method: string | undefined, target: unknown, response: ServerResponse): boolean {
  const { statusCode } = response;
  if (!response.writableFinished || statusCode >= 500 || ASKS_AGAIN.has(statusCode)) return false;
  return !keepsMethod(method, statusCode) || !leadsBack(target, response);
}

/**
 * Notes how the response of a request ended: `answered` as `wasAnswered` says. For a replayed request it returns the
 * numbers that its Event records, else null. Called once, when the response closed: by then the end of an older
 * connection has been noticed too, even where the copy that followed it was read first.
 */
export function closeCopy(
  { status, copy }: { status: SignatureStatus; copy: Copy | null },
  answered: boolean,
): { copy: number; others_answered: number } | null {
  if (copy === null) return null;
  if (!answered) copy.of.standing--;
  if (status !== "replayed") return null;
  const others = copy.of.standing - (answered ? 1 : 0);
  return { copy: Math.min(copy.number, COPIES_MAX), others_answered: Math.min(others, COPIES_MAX) };
}
