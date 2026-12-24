import { crc32, deflateRawSync } from "node:zlib";

/** One entry of a test archive. Every field after `data` lets a test forge a malformed entry. */
export interface TestEntry {
  name: string;
  data: Buffer | string;
  /** 0 stored, 8 deflate (default), anything else unsupported. */
  method?: number;
  /** Replaces the computed CRC-32 in both headers. */
  crc?: number;
  /** Replaces the uncompressed size in both headers. */
  uncompressedSize?: number;
  /** Replaces the compressed size in both headers (the bytes written stay the real ones). */
  compressedSize?: number;
  /** General-purpose flags (bit 0: encrypted). */
  flags?: number;
  /**
   * ZIP64: the central record holds 0xffffffff for these fields, and their real values stand in its extra field
   * (`missing`: the extra field is left out; `short`: it lacks its last value).
   */
  zip64?: { fields: readonly ("uncompressed" | "compressed" | "offset")[]; missing?: boolean; short?: boolean };
  /** The disk that the central record names. */
  disk?: number;
}

export interface TestArchiveOptions {
  /** Replaces the entry counts of the end record. */
  entryCount?: number;
  /** The central directory lists the entries from the last to the first. */
  reversed?: boolean;
  /** Replaces the central directory offset of the end record. */
  centralOffset?: number;
  /**
   * ZIP64 end records, as every archive of more than 65,535 entries has. Fields given replace the true ones; `small`
   * goes into the end record of 32 bits, which else only points to these.
   */
  zip64?: {
    entryCount?: number;
    directorySize?: number;
    centralOffset?: number;
    endOffset?: number;
    disks?: number;
    recordSize?: number;
    recordDisk?: number;
    directoryDisk?: number;
    entriesOnDisk?: number;
    small?: { entries?: number; size?: number; offset?: number };
  };
}

/** Builds a ZIP archive in memory: local headers and data, the central directory, the end record. */
export function buildZip(entries: TestEntry[], options: TestArchiveOptions = {}): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const entry of entries) {
    const raw = typeof entry.data === "string" ? Buffer.from(entry.data, "utf8") : entry.data;
    const method = entry.method ?? 8;
    const body = method === 8 ? deflateRawSync(raw) : raw;
    const name = Buffer.from(entry.name, "utf8");
    const crc = entry.crc ?? crc32(raw);
    const compressed = entry.compressedSize ?? body.length;
    const uncompressed = entry.uncompressedSize ?? raw.length;
    const flags = entry.flags ?? 0x0800;

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc >>> 0, 14);
    local.writeUInt32LE(compressed >>> 0, 18);
    local.writeUInt32LE(uncompressed >>> 0, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, name, body);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(flags, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc >>> 0, 16);
    central.writeUInt32LE(compressed >>> 0, 20);
    central.writeUInt32LE(uncompressed >>> 0, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(entry.disk ?? 0, 34);
    central.writeUInt32LE(offset >>> 0, 42);
    if (entry.zip64 === undefined) {
      centrals.push(Buffer.concat([central, name]));
    } else {
      const wide = entry.zip64.fields;
      const values: bigint[] = [];
      // The order of the extra field is fixed: uncompressed size, compressed size, offset.
      if (wide.includes("uncompressed")) values.push(BigInt(uncompressed));
      if (wide.includes("compressed")) values.push(BigInt(compressed));
      if (wide.includes("offset")) values.push(BigInt(offset));
      if (entry.zip64.short === true) values.pop();
      if (wide.includes("uncompressed")) central.writeUInt32LE(0xffffffff, 24);
      if (wide.includes("compressed")) central.writeUInt32LE(0xffffffff, 20);
      if (wide.includes("offset")) central.writeUInt32LE(0xffffffff, 42);
      // Another field first: a reader must walk the extra fields to the one it needs.
      const other = Buffer.from([0x55, 0x54, 0x01, 0x00, 0x07]);
      const field = Buffer.alloc(4 + 8 * values.length);
      field.writeUInt16LE(0x0001, 0);
      field.writeUInt16LE(8 * values.length, 2);
      for (const [index, value] of values.entries()) field.writeBigUInt64LE(value, 4 + 8 * index);
      const extra = entry.zip64.missing === true ? other : Buffer.concat([other, field]);
      central.writeUInt16LE(extra.length, 30);
      centrals.push(Buffer.concat([central, name, extra]));
    }

    offset += local.length + name.length + body.length;
  }
  if (options.reversed === true) centrals.reverse();
  const directory = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  const counted = Math.min(options.entryCount ?? entries.length, 0xffff);
  end.writeUInt16LE(counted, 8);
  end.writeUInt16LE(counted, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(options.centralOffset ?? offset, 16);
  if (options.zip64 === undefined) return Buffer.concat([...locals, directory, end]);

  const forged = options.zip64;
  const count = BigInt(forged.entryCount ?? entries.length);
  const record = Buffer.alloc(56);
  record.writeUInt32LE(0x06064b50, 0);
  record.writeBigUInt64LE(BigInt(forged.recordSize ?? 44), 4);
  record.writeUInt16LE(45, 12);
  record.writeUInt16LE(45, 14);
  record.writeUInt32LE(forged.recordDisk ?? 0, 16);
  record.writeUInt32LE(forged.directoryDisk ?? 0, 20);
  record.writeBigUInt64LE(BigInt(forged.entriesOnDisk ?? count), 24);
  record.writeBigUInt64LE(count, 32);
  record.writeBigUInt64LE(BigInt(forged.directorySize ?? directory.length), 40);
  record.writeBigUInt64LE(BigInt(forged.centralOffset ?? offset), 48);
  const locator = Buffer.alloc(20);
  locator.writeUInt32LE(0x07064b50, 0);
  locator.writeBigUInt64LE(BigInt(forged.endOffset ?? offset + directory.length), 8);
  locator.writeUInt32LE(forged.disks ?? 1, 16);
  end.writeUInt16LE(forged.small?.entries ?? 0xffff, 8);
  end.writeUInt16LE(forged.small?.entries ?? 0xffff, 10);
  end.writeUInt32LE(forged.small?.size ?? 0xffffffff, 12);
  end.writeUInt32LE(forged.small?.offset ?? 0xffffffff, 16);
  return Buffer.concat([...locals, directory, record, locator, end]);
}
