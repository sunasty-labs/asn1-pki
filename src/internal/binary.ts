/**
 * binary.ts — Pure byte-slice reading helpers shared across binary format parsers.
 */

/**
 * Decodes `length` single-byte ASCII characters starting at `offset` in `bytes`.
 */
export function readAsciiSlice(bytes: Uint8Array, offset: number, length: number): string {
  let out = '';
  for (let i = 0; i < length; i += 1) {
    out += String.fromCharCode(bytes[offset + i]!);
  }
  return out;
}

/** Concatenates multiple Uint8Array chunks into a single new Uint8Array. */
export function concatBytes(chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) total += chunk.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

/** Reads an unsigned 16-bit big-endian integer from `bytes` at `offset`. */
export function readUint16BE(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset]! << 8) | bytes[offset + 1]!) >>> 0;
}

/** Reads an unsigned 16-bit little-endian integer from `bytes` at `offset`. */
export function readUint16LE(bytes: Uint8Array, offset: number): number {
  return (bytes[offset]! | (bytes[offset + 1]! << 8)) >>> 0;
}

/** Reads an unsigned 32-bit big-endian integer from `bytes` at `offset`. */
export function readUint32BE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset]! << 24) |
      (bytes[offset + 1]! << 16) |
      (bytes[offset + 2]! << 8) |
      bytes[offset + 3]!) >>>
    0
  );
}

/** Reads an unsigned 32-bit little-endian integer from `bytes` at `offset`. */
export function readUint32LE(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset]! |
      (bytes[offset + 1]! << 8) |
      (bytes[offset + 2]! << 16) |
      (bytes[offset + 3]! << 24)) >>>
    0
  );
}

/** Writes an unsigned 32-bit little-endian integer into `bytes` at `offset`. */
export function writeUint32LE(bytes: Uint8Array, offset: number, value: number): void {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >>> 8) & 0xff;
  bytes[offset + 2] = (value >>> 16) & 0xff;
  bytes[offset + 3] = (value >>> 24) & 0xff;
}

/** Returns true when `bytes` contains `pattern` starting at `offset`. */
export function matchesBytesAt(
  bytes: Uint8Array,
  pattern: readonly number[] | Uint8Array,
  offset = 0,
): boolean {
  if (offset < 0 || bytes.byteLength < offset + pattern.length) return false;
  for (let i = 0; i < pattern.length; i += 1) {
    if (bytes[offset + i] !== pattern[i]) return false;
  }
  return true;
}

/** Alias of {@link matchesBytesAt} for magic-byte sniffing callers. */
export function matchesBytes(
  buf: Uint8Array,
  magic: readonly number[] | Uint8Array,
  offset = 0,
): boolean {
  return matchesBytesAt(buf, magic, offset);
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let bit = 0; bit < 8; bit++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

/** Computes the IEEE 802.3 CRC-32 checksum of `bytes`. */
export function crc32Bytes(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]!) & 0xff]! ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/** Builds a length-prefixed, CRC-32-checksummed PNG chunk (`typeAscii` + `payload`). */
export function makePngChunk(typeAscii: string, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + payload.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, payload.length, false);
  for (let i = 0; i < 4; i++) {
    out[4 + i] = typeAscii.charCodeAt(i);
  }
  out.set(payload, 8);
  view.setUint32(8 + payload.length, crc32Bytes(out.subarray(4, 8 + payload.length)), false);
  return out;
}
