import { mkdtempSync, openSync, rmSync, write } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { ZIP_LIMITS } from "./zip.ts";

/** The OSV archive of every npm advisory. Public data; nothing is sent with the request but the URL. */
export const OSV_NPM_ARCHIVE_URL = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip";

const writeAt = promisify(write);

/**
 * A new, empty file, open for reading and writing, that has no name any more: it goes when it is closed, also when the
 * process is killed (a container that restarts in the middle of an import would else keep 226 MB each time).
 */
export function openTemporaryFile(): number {
  const directory = mkdtempSync(join(tmpdir(), "ar-osv-"));
  const remove = () => rmSync(directory, { recursive: true, force: true });
  try {
    return openSync(join(directory, "archive"), "wx+", 0o600);
  } finally {
    try {
      remove();
    } catch {
      // A system that does not let go of the name of an open file: at the end then.
      process.once("exit", remove);
    }
  }
}

/**
 * Downloads `url` (https only, no redirect to another scheme) into the open file, refusing more than `maxBytes`
 * (default: the archive limit) and an answer shorter than it announced. It ends when nothing arrives for `stallMs`:
 * the archive grows, so a limit on the whole time would stop slow lines one day. Used by the `vulns:sync` command
 * only: never at request time, never in tests. Returns the bytes written.
 */
export async function downloadTo(
  url: string,
  descriptor: number,
  options: { maxBytes?: number; stallMs?: number; fetch?: typeof fetch | undefined } = {},
): Promise<number> {
  const maxBytes = options.maxBytes ?? ZIP_LIMITS.archiveBytesMax;
  const stallMs = options.stallMs ?? 60_000;
  if (new URL(url).protocol !== "https:") throw new Error("Only https downloads are allowed.");

  const stalled = new AbortController();
  const giveUp = () => stalled.abort(new Error(`The download stopped: nothing arrived for ${stallMs / 1000} s.`));
  let timer = setTimeout(giveUp, stallMs);
  try {
    const response = await (options.fetch ?? fetch)(url, {
      signal: stalled.signal,
      headers: { "user-agent": "Airverse-VulnSync/1" },
    });
    if (new URL(response.url).protocol !== "https:") throw new Error("The download was redirected away from https.");
    if (!response.ok || response.body === null) throw new Error(`The download failed with status ${response.status}.`);
    const announced = response.headers.get("content-length");
    if (Number(announced) > maxBytes) throw new Error("The archive is larger than the limit.");

    let written = 0;
    for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
      clearTimeout(timer);
      if (written + chunk.byteLength > maxBytes) throw new Error("The archive is larger than the limit.");
      for (let from = 0; from < chunk.byteLength; ) {
        const { bytesWritten } = await writeAt(descriptor, chunk, from, chunk.byteLength - from, written + from);
        from += bytesWritten;
      }
      written += chunk.byteLength;
      timer = setTimeout(giveUp, stallMs);
    }
    const asSent = response.headers.get("content-encoding") === null;
    if (asSent && announced !== null && written !== Number(announced)) throw new Error("The download is incomplete.");
    return written;
  } finally {
    clearTimeout(timer);
  }
}
