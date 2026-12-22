// Reads a file that must be a plain one of an expected size (the release gate's key, the SDK's manifests, tarballs and
// bills of materials). It is opened once and looked at through the opened file: what was checked is what is read.
import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";

export type RegularFile =
  | { state: "read"; bytes: Buffer }
  | { state: "size"; size: number }
  | { state: "missing" }
  | { state: "not-regular" };

/** A link is not followed, and a pipe is not waited for (0 where the system has no such flag). */
const FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
/** A symbolic link (two spellings), and a socket. */
const NOT_REGULAR = ["ELOOP", "EMLINK", "ENXIO"];

export function readRegular(path: string, accepts: (size: number) => boolean = () => true): RegularFile {
  let descriptor: number;
  try {
    descriptor = openSync(path, FLAGS);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? "";
    if (code === "ENOENT") return { state: "missing" };
    if (NOT_REGULAR.includes(code)) return { state: "not-regular" };
    throw error;
  }
  try {
    const stat = fstatSync(descriptor);
    if (!stat.isFile()) return { state: "not-regular" };
    if (!accepts(stat.size)) return { state: "size", size: stat.size };
    return { state: "read", bytes: readFileSync(descriptor) };
  } finally {
    closeSync(descriptor);
  }
}
