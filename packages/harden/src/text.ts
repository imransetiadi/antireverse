// Text as people and their tools write it (slice 44). Windows PowerShell 5.1 writes UTF-16 with a byte order mark
// unless told otherwise, and puts a byte order mark before UTF-8 when told so; both are text to whoever wrote them.
import { readFileSync } from "node:fs";

const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** The text of `bytes`, a byte order mark kept, so that it can be written back as it was; null when not UTF-8. */
export function utf8OrNull(bytes: Uint8Array): string | null {
  try {
    return strictUtf8.decode(bytes);
  } catch {
    return null;
  }
}

/**
 * The text of `bytes` when they are UTF-16 with a byte order mark, without the mark; else null. The mark alone does not
 * tell: single-byte text may begin with the same two letters (`ÿþ`), and UTF-32 begins with them too. In UTF-16 a line
 * end or any ASCII letter brings a NUL.
 */
export function utf16OrNull(bytes: Uint8Array): string | null {
  if (!bytes.includes(0) || (bytes[2] === 0 && bytes[3] === 0)) return null;
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder("utf-16le").decode(bytes);
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder("utf-16be").decode(bytes);
  return null;
}

/** The text of a JSON file given on the command line (a path or an open file): UTF-8 or UTF-16, without its mark. */
export function readJsonText(file: string | number): string {
  const bytes = readFileSync(file);
  return utf16OrNull(bytes) ?? new TextDecoder("utf-8").decode(bytes);
}
