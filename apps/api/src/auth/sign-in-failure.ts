import { createHmac, randomBytes } from "node:crypto";
import type { Logger } from "../log.ts";

// Slice 24i: a refused sign-in leaves one log line, so that an operator can see a run of them from one network. The
// network is a short keyed hash of its prefix (the key is made at start and never leaves the process), so the line
// carries neither the address nor its prefix. Equal values mean the same network within one run of the API.
const key = randomBytes(32);

/** The log line of a refused sign-in: the kind (`code` or `passkey`) and the hash of the client network. */
export function logSignInRefused(logger: Logger, kind: "code" | "passkey", client: string): void {
  const hash = createHmac("sha256", key).update(client).digest("hex").slice(0, 8);
  logger.warn(`sign-in refused kind=${kind} client=${hash}`);
}
