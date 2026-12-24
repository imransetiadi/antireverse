import { fstatSync, readSync } from "node:fs";
import { crc32, inflateRawSync } from "node:zlib";

// A minimal, defensive ZIP reader for the OSV archive (no dependency, D-059). It reads only what the archive's
// central directory declares, checks every bound before it allocates, and refuses anything unusual instead of
// guessing: encryption, methods other than stored and deflate, multi-disk archives, names that could leave a
// directory, and data whose size or CRC-32 does not match. It never writes a file: entries are handed to the caller
// as buffers. The archive is read piece by piece, so memory grows with the number of its entries, not with its size.
//
// The real archive was beyond every limit of its first version and nobody noticed (slice 65). So the limits below are
// far above what it is (226 MB, 234,846 entries, 402 MB inflated on 2026-12-24), and one file beyond a limit of its
// own is left out, not the whole archive (D-535).

export const ZIP_LIMITS = {
  /** Bytes of the whole archive. */
  archiveBytesMax: 2 * 1024 ** 3,
  /** Uncompressed bytes of all entries together, without those that are left out. */
  inflatedBytesMax: 8 * 1024 ** 3,
  /** Uncompressed bytes of one entry. A larger one is left out. */
  entryBytesMax: 4 * 1024 * 1024,
  /** Entries in the central directory. */
  entriesMax: 5_000_000,
  /** Uncompressed to compressed bytes, at most, for an entry larger than `ratioFloorBytes`. Beyond, it is left out. */
  ratioMax: 200,
  /** Entries at most this large are never left out by ratio (small JSON files compress unpredictably). */
  ratioFloorBytes: 4096,
} as const;

export type ZipLimits = { -readonly [K in keyof typeof ZIP_LIMITS]: number };

export class ZipError extends Error {
  override name = "ZipError";
}

export interface ZipEntry {
  name: string;
  /** Null for an entry that is left out: larger than `entryBytesMax`, or beyond `ratioMax`. It was not inflated. */
  data: Buffer | null;
}

/** The bytes of an archive, read by position: an open file, or a buffer. */
export interface ZipBytes {
  readonly size: number;
  /** Exactly `length` bytes at `at`; the reader never asks for bytes outside `size`. */
  read(at: number, length: number): Buffer;
}

const EOCD_SIGNATURE = 0x06054b50;
const EOCD64_SIGNATURE = 0x06064b50;
const EOCD64_LOCATOR_SIGNATURE = 0x07064b50;
const CENTRAL_SIGNATURE = 0x02014b50;
const LOCAL_SIGNATURE = 0x04034b50;
const EOCD_SIZE = 22;
const EOCD64_SIZE = 56;
const EOCD64_LOCATOR_SIZE = 20;
const CENTRAL_SIZE = 46;
const LOCAL_SIZE = 30;
const COMMENT_MAX = 0xffff;
const ZIP64_FIELD = 0x0001;
const WIDE_16 = 0xffff;
const WIDE_32 = 0xffffffff;
/** Read at once from an open file: entries lie one after another, so most reads need no call of the system. */
const WINDOW_BYTES = 1024 * 1024;

/** An open file as `ZipBytes`. The caller closes it. */
export function openedZip(descriptor: number): ZipBytes {
  return {
    size: fstatSync(descriptor).size,
    read(at, length) {
      const bytes = Buffer.allocUnsafe(length);
      let have = 0;
      while (have < length) {
        const got = readSync(descriptor, bytes, have, length - have, at + have);
        if (got === 0) throw new ZipError("The archive ended while it was read.");
        have += got;
      }
      return bytes;
    },
  };
}

/** Small reads out of one larger piece. A piece is never written again: what was handed out stays as it is. */
function windowed(source: ZipBytes): ZipBytes {
  let start = 0;
  let piece: Buffer = Buffer.alloc(0);
  return {
    size: source.size,
    read(at, length) {
      if (at < 0 || length < 0 || at + length > source.size) throw new ZipError("The archive points outside itself.");
      if (at < start || at + length > start + piece.length) {
        if (length >= WINDOW_BYTES) return source.read(at, length);
        start = at;
        piece = source.read(at, Math.min(WINDOW_BYTES, source.size - at));
      }
      return piece.subarray(at - start, at - start + length);
    },
  };
}

/** A name that stays inside the directory it is extracted to: relative, no `.`/`..`/empty segment, no `\`, no NUL. */
function safeName(name: string): boolean {
  if (name.length === 0 || name.length > 1024) return false;
  if (name.includes("\\") || name.includes("\u0000") || name.startsWith("/") || /^[A-Za-z]:/.test(name)) return false;
  const segments = name.endsWith("/") ? name.slice(0, -1).split("/") : name.split("/");
  return segments.every((segment) => segment !== "" && segment !== "." && segment !== "..");
}

function findEndRecord(archive: ZipBytes): number {
  const lowest = Math.max(0, archive.size - EOCD_SIZE - COMMENT_MAX);
  const tail = archive.read(lowest, archive.size - lowest);
  for (let at = tail.length - EOCD_SIZE; at >= 0; at--) {
    // The comment length must reach exactly to the end of the archive: a signature inside data does not count.
    if (tail.readUInt32LE(at) === EOCD_SIGNATURE && at + EOCD_SIZE + tail.readUInt16LE(at + 20) === tail.length) {
      return lowest + at;
    }
  }
  throw new ZipError("Not a ZIP archive, or truncated: no end of central directory record.");
}

/** A 64-bit number that a file position or a count can be. */
function wide(bytes: Buffer, at: number): number {
  const value = bytes.readBigUInt64LE(at);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new ZipError("A ZIP64 number is too large.");
  return Number(value);
}

interface Directory {
  entries: number;
  offset: number;
  size: number;
}

/** Where the central directory is: from the end record, or from the ZIP64 records before it when it points there. */
function findDirectory(archive: ZipBytes): Directory {
  const endAt = findEndRecord(archive);
  const end = archive.read(endAt, EOCD_SIZE);
  const small: Directory = {
    entries: end.readUInt16LE(10),
    size: end.readUInt32LE(12),
    offset: end.readUInt32LE(16),
  };
  const multiDisk = () => new ZipError("Multi-disk archives are not supported.");
  if (end.readUInt16LE(4) !== 0 || end.readUInt16LE(6) !== 0 || end.readUInt16LE(8) !== small.entries) {
    throw multiDisk();
  }
  let found = small;
  let limit = endAt;
  if (small.entries === WIDE_16 || small.size === WIDE_32 || small.offset === WIDE_32) {
    const locatorAt = endAt - EOCD64_LOCATOR_SIZE;
    const noRecords = () => new ZipError("The ZIP64 records that the archive points to are missing.");
    if (locatorAt < EOCD64_SIZE) throw noRecords();
    const locator = archive.read(locatorAt, EOCD64_LOCATOR_SIZE);
    if (locator.readUInt32LE(0) !== EOCD64_LOCATOR_SIGNATURE) throw noRecords();
    if (locator.readUInt32LE(4) !== 0 || locator.readUInt32LE(16) > 1) throw multiDisk();
    const recordAt = wide(locator, 8);
    if (recordAt + EOCD64_SIZE > locatorAt) throw noRecords();
    const record = archive.read(recordAt, EOCD64_SIZE);
    // The record says how long it is, and it ends where the locator begins.
    if (record.readUInt32LE(0) !== EOCD64_SIGNATURE || recordAt + 12 + wide(record, 4) !== locatorAt) {
      throw noRecords();
    }
    found = { entries: wide(record, 32), size: wide(record, 40), offset: wide(record, 48) };
    if (record.readUInt32LE(16) !== 0 || record.readUInt32LE(20) !== 0 || wide(record, 24) !== found.entries) {
      throw multiDisk();
    }
    // Two records that say different things would let two readers see two archives.
    if (
      (small.entries !== WIDE_16 && small.entries !== found.entries) ||
      (small.size !== WIDE_32 && small.size !== found.size) ||
      (small.offset !== WIDE_32 && small.offset !== found.offset)
    ) {
      throw new ZipError("The two end records of the archive differ.");
    }
    limit = recordAt;
  }
  if (found.offset + found.size > limit) throw new ZipError("The central directory lies outside the archive.");
  return found;
}

/** The values of an entry that did not fit its record, from the ZIP64 field: in this order, only those that are marked. */
function widened(
  extra: Buffer,
  values: { size: number; compressedSize: number; localOffset: number },
): { size: number; compressedSize: number; localOffset: number } {
  const marked = (["size", "compressedSize", "localOffset"] as const).filter((key) => values[key] === WIDE_32);
  if (marked.length === 0) return values;
  for (let at = 0; at + 4 <= extra.length; ) {
    const length = extra.readUInt16LE(at + 2);
    if (at + 4 + length > extra.length) break;
    if (extra.readUInt16LE(at) === ZIP64_FIELD) {
      if (length < 8 * marked.length) break;
      const out = { ...values };
      for (const [index, key] of marked.entries()) out[key] = wide(extra, at + 4 + 8 * index);
      return out;
    }
    at += 4 + length;
  }
  throw new ZipError("The ZIP64 values of an entry are missing.");
}

interface Located {
  name: string;
  method: number;
  crc: number;
  size: number;
  compressedSize: number;
  /** Where the entry's local header starts and where its data ends: the bytes no other entry may share. */
  localOffset: number;
  dataStart: number;
  dataEnd: number;
  leftOut: boolean;
}

/** Inflates (or copies) one entry and checks its size and CRC-32. */
function extract(archive: ZipBytes, entry: Located): Buffer {
  const raw = archive.read(entry.dataStart, entry.dataEnd - entry.dataStart);
  let data: Buffer;
  if (entry.method === 0) {
    data = Buffer.from(raw);
  } else {
    try {
      // Never more than it declared, which was checked against the limit.
      data = inflateRawSync(raw, { maxOutputLength: Math.max(entry.size, 1) });
    } catch {
      throw new ZipError("An entry does not inflate to the size it declares.");
    }
  }
  if (data.length !== entry.size) throw new ZipError("An entry's size differs from its header.");
  if (crc32(data) >>> 0 !== entry.crc) throw new ZipError("An entry's CRC-32 does not match its data.");
  return data;
}

/**
 * The file entries of an archive, in central directory order; directory entries are skipped, and an entry beyond a
 * limit of its own comes without data. The whole archive is checked before the first entry is yielded (plan A7,
 * M3/L1): the central directory and every local header, unique names, local ranges that neither overlap nor repeat,
 * and every entry inflated and CRC-checked (then dropped, so memory stays one entry). Any problem throws a `ZipError`
 * and nothing is yielded.
 */
export function* readZip(source: Buffer | ZipBytes, limits: Partial<ZipLimits> = {}): Generator<ZipEntry> {
  const bound: ZipLimits = { ...ZIP_LIMITS, ...limits };
  const archive = windowed(
    Buffer.isBuffer(source) ? { size: source.length, read: (at, length) => source.subarray(at, at + length) } : source,
  );
  if (archive.size > bound.archiveBytesMax) throw new ZipError("The archive is larger than the limit.");
  if (archive.size < EOCD_SIZE) throw new ZipError("Not a ZIP archive, or truncated: too short.");

  const directory = findDirectory(archive);
  const directoryEnd = directory.offset + directory.size;
  if (directory.entries > bound.entriesMax) throw new ZipError("The archive has more entries than the limit.");
  // Before a list of that length is made: each entry needs a record.
  if (directory.entries * CENTRAL_SIZE > directory.size) throw new ZipError("Malformed central directory.");

  const located: Located[] = [];
  const names = new Set<string>();
  let inflated = 0;
  let at = directory.offset;
  for (let index = 0; index < directory.entries; index++) {
    if (at + CENTRAL_SIZE > directoryEnd) throw new ZipError("Malformed central directory.");
    const record = archive.read(at, CENTRAL_SIZE);
    if (record.readUInt32LE(0) !== CENTRAL_SIGNATURE) throw new ZipError("Malformed central directory.");
    const flags = record.readUInt16LE(8);
    const method = record.readUInt16LE(10);
    const crc = record.readUInt32LE(16);
    const nameLength = record.readUInt16LE(28);
    const extraLength = record.readUInt16LE(30);
    const commentLength = record.readUInt16LE(32);
    const next = at + CENTRAL_SIZE + nameLength + extraLength + commentLength;
    if (next > directoryEnd) throw new ZipError("Malformed central directory.");
    if (record.readUInt16LE(34) !== 0) throw new ZipError("Multi-disk archives are not supported.");
    const { size, compressedSize, localOffset } = widened(archive.read(at + CENTRAL_SIZE + nameLength, extraLength), {
      size: record.readUInt32LE(24),
      compressedSize: record.readUInt32LE(20),
      localOffset: record.readUInt32LE(42),
    });
    const name = archive.read(at + CENTRAL_SIZE, nameLength).toString("utf8");
    at = next;

    if (!safeName(name)) throw new ZipError("An entry has an unsafe name.");
    if (names.has(name)) throw new ZipError("Two entries have the same name.");
    names.add(name);
    if ((flags & 0x0001) !== 0 || (flags & 0x0040) !== 0) throw new ZipError("An entry is encrypted: not supported.");
    if (method !== 0 && method !== 8) throw new ZipError("An entry uses an unsupported compression method.");
    if (method === 0 && compressedSize !== size) throw new ZipError("A stored entry's sizes differ.");
    if (name.endsWith("/") && size !== 0) throw new ZipError("A directory entry has data.");
    const leftOut =
      size > bound.entryBytesMax ||
      (size > bound.ratioFloorBytes && size > bound.ratioMax * Math.max(compressedSize, 1));
    if (!leftOut) inflated += size;
    if (inflated > bound.inflatedBytesMax) throw new ZipError("The archive inflates to more than the limit.");
    located.push({ name, method, crc, size, compressedSize, localOffset, dataStart: 0, dataEnd: 0, leftOut });
  }
  if (at !== directoryEnd) throw new ZipError("Malformed central directory.");

  // Every byte of entry data belongs to one entry only: no repeated or overlapping local ranges (a zip bomb that
  // points many central records at one compressed entry is refused here, before anything is inflated).
  let free = 0;
  for (const entry of [...located].sort((a, b) => a.localOffset - b.localOffset)) {
    if (entry.localOffset + LOCAL_SIZE > directory.offset) throw new ZipError("Malformed local header.");
    if (entry.localOffset < free) throw new ZipError("Two entries overlap in the archive.");
    // The local header repeats the name and may carry its own extra field; only its lengths are used.
    const header = archive.read(entry.localOffset, LOCAL_SIZE);
    if (header.readUInt32LE(0) !== LOCAL_SIGNATURE) throw new ZipError("Malformed local header.");
    entry.dataStart = entry.localOffset + LOCAL_SIZE + header.readUInt16LE(26) + header.readUInt16LE(28);
    entry.dataEnd = entry.dataStart + entry.compressedSize;
    if (entry.dataEnd > directory.offset) throw new ZipError("An entry's data runs past its bounds.");
    free = entry.dataEnd;
  }

  const files = located.filter((entry) => !entry.name.endsWith("/"));
  for (const entry of files) if (!entry.leftOut) extract(archive, entry);
  for (const entry of files) yield { name: entry.name, data: entry.leftOut ? null : extract(archive, entry) };
}
