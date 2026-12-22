// Reads a file that must be a plain one of an expected size (the SDK's manifests, tarballs and bills of materials). It is
// opened once and looked at through the opened file: what was checked is what is read. Never throws for the file's
// sake: each way it can be wrong is a state, for the caller to report.
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync } from "node:fs";

export type RegularFile =
  | { state: "read"; bytes: Buffer }
  | { state: "size"; size: number }
  | { state: "missing" }
  | { state: "not-regular" }
  | { state: "unreadable"; code: string };

/** A link is not followed, and a pipe is not waited for (0 where the system has no such flag). */
const FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
/** A symbolic link (two spellings), and a socket. */
const NOT_REGULAR = ["ELOOP", "EMLINK", "ENXIO"];

export function readRegular(path: string, accepts: (size: number) => boolean = () => true): RegularFile {
  let descriptor: number | undefined;
  try {
    // Windows has no flag against links: there the name is looked at first.
    if (constants.O_NOFOLLOW === undefined && !lstatSync(path).isFile()) return { state: "not-regular" };
    descriptor = openSync(path, FLAGS);
    const stat = fstatSync(descriptor);
    if (!stat.isFile()) return { state: "not-regular" };
    if (!accepts(stat.size)) return { state: "size", size: stat.size };
    return { state: "read", bytes: readFileSync(descriptor) };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? "unknown error";
    if (code === "ENOENT") return { state: "missing" };
    return NOT_REGULAR.includes(code) ? { state: "not-regular" } : { state: "unreadable", code };
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}
