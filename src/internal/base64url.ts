/**
 * base64url.ts — Shared Base64, URL-safe Base64 (RFC 4648 §5), UTF-8 Base64,
 * and Hexadecimal byte codecs.
 *
 * NO side effects. 100% unit-testable.
 */

const BASE64_CHUNK_BYTES = 0x8000;
const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder();

const HEX_LOWER_TABLE: readonly string[] = Array.from({ length: 256 }, (_, i) =>
  i.toString(16).padStart(2, '0'),
);

export interface BytesToHexOptions {
  readonly uppercase?: boolean;
  readonly separator?: string;
}

/**
 * Encodes a Uint8Array into standard Base64 using `0x8000`-byte chunks so
 * large buffers avoid both O(N^2) concatenation and call-stack overflow.
 */
export function bytesToBase64(bytes: Uint8Array): string {
  if (bytes.length === 0) return '';
  const chunks: string[] = [];
  for (let i = 0; i < bytes.length; i += BASE64_CHUNK_BYTES) {
    chunks.push(String.fromCharCode(...bytes.subarray(i, i + BASE64_CHUNK_BYTES)));
  }
  return btoa(chunks.join(''));
}

/**
 * Decodes a standard Base64 string into a Uint8Array.
 * Throws if `b64` is not valid Base64.
 */
export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** Encodes a UTF-8 string into standard Base64. */
export function utf8ToBase64(text: string): string {
  return bytesToBase64(UTF8_ENCODER.encode(text));
}

/** Decodes a standard Base64 string into UTF-8 text. */
export function base64ToUtf8(b64: string): string {
  return UTF8_DECODER.decode(base64ToBytes(b64));
}

/**
 * Encodes a Uint8Array into a URL-safe Base64 string with NO padding
 * (`+`→`-`, `/`→`_`, trailing `=` stripped).
 *
 * @param bytes - Binary data.
 */
export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Decodes a URL-safe Base64 string (with or without padding) to a Uint8Array.
 * Throws if the input is not valid Base64 (atob rejects it).
 *
 * @param b64url - URL-safe Base64 string.
 */
export function base64UrlToBytes(b64url: string): Uint8Array {
  // Normalise the URL-safe alphabet (-_) back to standard (+/).
  const standard = b64url.replace(/-/g, '+').replace(/_/g, '/');
  // Restore '=' padding to a multiple of 4 so atob accepts it.
  const padded = standard + '='.repeat((4 - (standard.length % 4)) % 4);
  return base64ToBytes(padded);
}

/**
 * Encodes a Uint8Array to hexadecimal via a precomputed 256-entry lookup table.
 */
export function bytesToHex(bytes: Uint8Array, options: BytesToHexOptions = {}): string {
  if (bytes.length === 0) return '';
  const parts = new Array<string>(bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    parts[i] = HEX_LOWER_TABLE[bytes[i]!]!;
  }
  const joined = parts.join(options.separator ?? '');
  return options.uppercase ? joined.toUpperCase() : joined;
}

/**
 * Decodes an even-length hexadecimal string (ignoring whitespace and optional `0x`
 * prefix) into a Uint8Array, or returns `null` when invalid or empty.
 */
export function hexToBytes(hex: string): Uint8Array | null {
  const clean = hex.trim().replace(/^0x/i, '').replace(/\s+/g, '');
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    return null;
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
