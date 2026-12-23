// The copies of one signed request (slice 41). A browser sends a request again by itself when the connection breaks before
// the first byte of the answer, once for each connection it has open: Chromium made seven of one signed POST. A proxy
// does it after a broken connection or a timeout, and after a 5xx where so set. None of them does it once there was an
// answer. So the Event of a replayed request says how many others with its signature had one: the API tells of those.
import type { SignatureStatus } from "./signature.ts";

/** Equal to `SIGNATURE_LIMITS.copiesMax` of the protocol. */
export const COPIES_MAX = 1_000_000;

/** What is remembered of the requests with one signature. */
export interface Copies {
  /** How many came, the first one included. */
  sent: number;
  /** How many of them were answered below 500, or are still being answered. */
  standing: number;
}

/** One of them: the first has number 1. */
export interface Copy {
  readonly of: Copies;
  readonly number: number;
}

/**
 * Notes how the response of a request ended: `answered` when all of it was handed over, with a status below 500. For a
 * replayed request it returns the numbers that its Event records, else null. Called once, when the response closed: by
 * then the end of an older connection has been noticed too, even where the copy that followed it was read first.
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
