/**
 * binary.ts — Pure byte-slice reading helpers shared across binary format parsers.
 */
/**
 * Decodes `length` single-byte ASCII characters starting at `offset` in `bytes`.
 */
export declare function readAsciiSlice(bytes: Uint8Array, offset: number, length: number): string;
/** Concatenates multiple Uint8Array chunks into a single new Uint8Array. */
export declare function concatBytes(chunks: readonly Uint8Array[]): Uint8Array;
/** Reads an unsigned 16-bit big-endian integer from `bytes` at `offset`. */
export declare function readUint16BE(bytes: Uint8Array, offset: number): number;
/** Reads an unsigned 16-bit little-endian integer from `bytes` at `offset`. */
export declare function readUint16LE(bytes: Uint8Array, offset: number): number;
/** Reads an unsigned 32-bit big-endian integer from `bytes` at `offset`. */
export declare function readUint32BE(bytes: Uint8Array, offset: number): number;
/** Reads an unsigned 32-bit little-endian integer from `bytes` at `offset`. */
export declare function readUint32LE(bytes: Uint8Array, offset: number): number;
/** Writes an unsigned 32-bit little-endian integer into `bytes` at `offset`. */
export declare function writeUint32LE(bytes: Uint8Array, offset: number, value: number): void;
/** Returns true when `bytes` contains `pattern` starting at `offset`. */
export declare function matchesBytesAt(bytes: Uint8Array, pattern: readonly number[] | Uint8Array, offset?: number): boolean;
/** Alias of {@link matchesBytesAt} for magic-byte sniffing callers. */
export declare function matchesBytes(buf: Uint8Array, magic: readonly number[] | Uint8Array, offset?: number): boolean;
/** Computes the IEEE 802.3 CRC-32 checksum of `bytes`. */
export declare function crc32Bytes(bytes: Uint8Array): number;
/** Builds a length-prefixed, CRC-32-checksummed PNG chunk (`typeAscii` + `payload`). */
export declare function makePngChunk(typeAscii: string, payload: Uint8Array): Uint8Array;
