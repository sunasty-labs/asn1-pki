/**
 * base64url.ts — Shared Base64, URL-safe Base64 (RFC 4648 §5), UTF-8 Base64,
 * and Hexadecimal byte codecs.
 *
 * NO side effects. 100% unit-testable.
 */
export interface BytesToHexOptions {
    readonly uppercase?: boolean;
    readonly separator?: string;
}
/**
 * Encodes a Uint8Array into standard Base64 using `0x8000`-byte chunks so
 * large buffers avoid both O(N^2) concatenation and call-stack overflow.
 */
export declare function bytesToBase64(bytes: Uint8Array): string;
/**
 * Decodes a standard Base64 string into a Uint8Array.
 * Throws if `b64` is not valid Base64.
 */
export declare function base64ToBytes(b64: string): Uint8Array;
/** Encodes a UTF-8 string into standard Base64. */
export declare function utf8ToBase64(text: string): string;
/** Decodes a standard Base64 string into UTF-8 text. */
export declare function base64ToUtf8(b64: string): string;
/**
 * Encodes a Uint8Array into a URL-safe Base64 string with NO padding
 * (`+`→`-`, `/`→`_`, trailing `=` stripped).
 *
 * @param bytes - Binary data.
 */
export declare function bytesToBase64Url(bytes: Uint8Array): string;
/**
 * Decodes a URL-safe Base64 string (with or without padding) to a Uint8Array.
 * Throws if the input is not valid Base64 (atob rejects it).
 *
 * @param b64url - URL-safe Base64 string.
 */
export declare function base64UrlToBytes(b64url: string): Uint8Array;
/**
 * Encodes a Uint8Array to hexadecimal via a precomputed 256-entry lookup table.
 */
export declare function bytesToHex(bytes: Uint8Array, options?: BytesToHexOptions): string;
/**
 * Decodes an even-length hexadecimal string (ignoring whitespace and optional `0x`
 * prefix) into a Uint8Array, or returns `null` when invalid or empty.
 */
export declare function hexToBytes(hex: string): Uint8Array | null;
