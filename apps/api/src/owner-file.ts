import { closeSync, fchmodSync, fstatSync, openSync, readFileSync } from "node:fs";

/** Read and write for the owner, nothing for anyone else. */
export const OWNER_ONLY = 0o600;

/**
 * The text of a file that holds a secret of the API. A file that its group or everyone could read is closed to them
 * before it is used. It is opened once: the file whose permissions are looked at and changed is the file that is read,
 * whatever happens to the name meanwhile. Throws the system's error (ENOENT when there is no file).
 */
export function readOwnerOnly(file: string): string {
  const descriptor = openSync(file, "r");
  try {
    const stat = fstatSync(descriptor);
    if (stat.isFile() && (stat.mode & 0o077) !== 0) fchmodSync(descriptor, OWNER_ONLY);
    return readFileSync(descriptor, "utf8");
  } finally {
    closeSync(descriptor);
  }
}
