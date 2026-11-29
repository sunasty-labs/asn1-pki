/**
 * asn1-parser.ts — Pure TypeScript ASN.1 DER decoder, encoder, OID dictionary,
 * and PEM/DER converter for `/csr-decoder`.
 *
 * Supports Universal tags (INTEGER, BIT STRING, OCTET STRING, NULL,
 * OBJECT IDENTIFIER, UTF8String, PrintableString, IA5String, UTCTime,
 * GeneralizedTime, SEQUENCE, SET) and Context-specific tags ([0]..[3]).
 *
 * Zero external dependencies — 100% unit-tested in Vitest.
 */

import {
  base64ToBytes as coreBase64ToBytes,
  bytesToBase64,
  bytesToHex as coreBytesToHex,
} from './internal/base64url.js';
import { concatBytes } from './internal/binary.js';

export type Asn1TagClass = 'universal' | 'application' | 'context' | 'private';

export interface Asn1Node {
  readonly tag: number;
  readonly tagClass: Asn1TagClass;
  readonly constructed: boolean;
  readonly tagNumber: number;
  readonly tagName: string;
  readonly offset: number;
  readonly headerLength: number;
  readonly length: number;
  readonly valueBytes: Uint8Array;
  readonly rawBytes: Uint8Array;
  readonly children: readonly Asn1Node[];
  readonly decodedText: string;
}

export interface PemBlock {
  readonly label: string;
  readonly derBytes: Uint8Array;
  readonly pem: string;
}

export const OID_DICTIONARY: Readonly<Record<string, string>> = {
  '2.5.4.3': 'CN',
  '2.5.4.6': 'C',
  '2.5.4.7': 'L',
  '2.5.4.8': 'ST',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
  '1.2.840.113549.1.9.1': 'emailAddress',
  '1.2.840.113549.1.1.1': 'rsaEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.10045.2.1': 'ecPublicKey',
  '1.2.840.10045.3.1.7': 'P-256 (secp256r1)',
  '1.3.132.0.34': 'P-384 (secp384r1)',
  '1.3.132.0.35': 'P-521 (secp521r1)',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.3.101.112': 'Ed25519',
  '1.2.840.113549.1.9.14': 'extensionRequest',
  '2.5.29.14': 'subjectKeyIdentifier',
  '2.5.29.15': 'keyUsage',
  '2.5.29.17': 'subjectAltName',
  '2.5.29.19': 'basicConstraints',
  '2.5.29.35': 'authorityKeyIdentifier',
  '2.5.29.37': 'extKeyUsage',
  '1.3.6.1.5.5.7.3.1': 'serverAuth',
  '1.3.6.1.5.5.7.3.2': 'clientAuth',
  '1.3.6.1.5.5.7.3.3': 'codeSigning',
  '1.3.6.1.5.5.7.3.4': 'emailProtection',
};

const UNIVERSAL_TAG_NAMES: Readonly<Record<number, string>> = {
  1: 'BOOLEAN',
  2: 'INTEGER',
  3: 'BIT STRING',
  4: 'OCTET STRING',
  5: 'NULL',
  6: 'OBJECT IDENTIFIER',
  12: 'UTF8String',
  16: 'SEQUENCE',
  17: 'SET',
  19: 'PrintableString',
  20: 'TeletexString',
  22: 'IA5String',
  23: 'UTCTime',
  24: 'GeneralizedTime',
  30: 'BMPString',
};

const TAG_CLASS_BY_BITS: readonly Asn1TagClass[] = [
  'universal',
  'application',
  'context',
  'private',
];

/** Converts a byte array into an uppercase hex string with optional separator. */
export function bytesToHex(bytes: Uint8Array, separator = ''): string {
  return coreBytesToHex(bytes, { uppercase: true, separator });
}

export { concatBytes };

/** Resolves a human-readable OID name or returns the numeric OID string if unknown. */
export function resolveOidName(oid: string): string {
  return OID_DICTIONARY[oid] ?? oid;
}

function readOidSubidentifiers(bytes: Uint8Array): bigint[] {
  const subs: bigint[] = [];
  let current = 0n;
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i];
    current = (current << 7n) | BigInt(byte & 0x7f);
    if ((byte & 0x80) === 0) {
      subs.push(current);
      current = 0n;
    }
  }
  return subs;
}

function splitFirstOidSubidentifier(first: bigint): [bigint, bigint] {
  if (first < 40n) return [0n, first];
  if (first < 80n) return [1n, first - 40n];
  return [2n, first - 80n];
}

/** Decodes DER OBJECT IDENTIFIER content bytes into dotted decimal string (e.g. '2.5.4.3'). */
export function decodeOid(bytes: Uint8Array): string {
  const subs = readOidSubidentifiers(bytes);
  if (subs.length === 0) return '';
  const [arc0, arc1] = splitFirstOidSubidentifier(subs[0]);
  const arcs: string[] = [arc0.toString(), arc1.toString()];
  for (let i = 1; i < subs.length; i++) {
    arcs.push(subs[i].toString());
  }
  return arcs.join('.');
}

function encodeBase128Arc(arc: bigint): number[] {
  if (arc === 0n) return [0];
  const bytes: number[] = [];
  let rem = arc;
  while (rem > 0n) {
    bytes.unshift(Number(rem & 0x7fn));
    rem >>= 7n;
  }
  for (let i = 0; i < bytes.length - 1; i++) {
    bytes[i] |= 0x80;
  }
  return bytes;
}

function isValidRootOidArcs(arc0: bigint, arc1: bigint): boolean {
  if (arc0 > 2n) return false;
  return arc0 === 2n || arc1 < 40n;
}

/** Encodes a dotted decimal OID string (e.g. '2.5.4.3') into raw DER OID content bytes. */
export function encodeOid(oid: string): Uint8Array {
  if (!/^\d+(?:\.\d+)+$/.test(oid)) {
    throw new Error(`Invalid OID: ${oid}`);
  }
  const parts = oid.split('.').map((p) => BigInt(p));
  if (!isValidRootOidArcs(parts[0], parts[1])) {
    throw new Error(`Invalid OID: ${oid}`);
  }
  const out: number[] = [...encodeBase128Arc(parts[0] * 40n + parts[1])];
  for (let i = 2; i < parts.length; i++) {
    out.push(...encodeBase128Arc(parts[i]));
  }
  return new Uint8Array(out);
}

/** Decodes an ASN.1 UTCTime (tag 23) or GeneralizedTime (tag 24) string to ISO-8601 UTC. */
export function decodeAsn1Time(tagNumber: number, rawText: string): string {
  const clean = rawText.trim();
  if (tagNumber === 23 && clean.length >= 12) {
    const yy = Number.parseInt(clean.slice(0, 2), 10);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return `${year}-${clean.slice(2, 4)}-${clean.slice(4, 6)}T${clean.slice(6, 8)}:${clean.slice(8, 10)}:${clean.slice(10, 12)}Z`;
  }
  if (tagNumber === 24 && clean.length >= 14) {
    return `${clean.slice(0, 4)}-${clean.slice(4, 6)}-${clean.slice(6, 8)}T${clean.slice(8, 10)}:${clean.slice(10, 12)}:${clean.slice(12, 14)}Z`;
  }
  return clean;
}

function readMultiByteLength(
  bytes: Uint8Array,
  lenOffset: number,
  numOctets: number,
): { length: number; lengthBytesCount: number } {
  if (numOctets === 0 || numOctets > 4 || lenOffset + numOctets >= bytes.length) {
    throw new Error('Invalid or unsupported ASN.1 DER length encoding.');
  }
  let length = 0;
  for (let i = 1; i <= numOctets; i++) {
    length = length * 256 + bytes[lenOffset + i];
  }
  return { length, lengthBytesCount: 1 + numOctets };
}

function readDerLength(
  bytes: Uint8Array,
  lenOffset: number,
): { length: number; lengthBytesCount: number } {
  if (lenOffset >= bytes.length) {
    throw new Error('Unexpected end of ASN.1 DER buffer while reading length.');
  }
  const first = bytes[lenOffset];
  if ((first & 0x80) === 0) {
    return { length: first, lengthBytesCount: 1 };
  }
  return readMultiByteLength(bytes, lenOffset, first & 0x7f);
}

function resolveTagName(tagClass: Asn1TagClass, tagNumber: number): string {
  if (tagClass === 'context') {
    return `[${tagNumber}]`;
  }
  if (tagClass === 'universal') {
    return UNIVERSAL_TAG_NAMES[tagNumber] ?? `UNIVERSAL_${tagNumber}`;
  }
  return `${tagClass.toUpperCase()}_${tagNumber}`;
}

const UTF8_TEXT_TAGS = new Set<number>([12, 19, 22]);
const TIME_TAGS = new Set<number>([23, 24]);

function formatOidValueText(valueBytes: Uint8Array): string {
  const oid = decodeOid(valueBytes);
  const label = OID_DICTIONARY[oid];
  return label ? `${oid} (${label})` : oid;
}

function decodeBmpString(valueBytes: Uint8Array): string {
  return new TextDecoder('utf-16be').decode(valueBytes);
}

function decodePrimitiveValueText(
  tagClass: Asn1TagClass,
  tagNumber: number,
  valueBytes: Uint8Array,
): string {
  if (tagClass !== 'universal') return '';
  if (tagNumber === 6) return formatOidValueText(valueBytes);
  if (UTF8_TEXT_TAGS.has(tagNumber)) return new TextDecoder('utf-8').decode(valueBytes);
  if (tagNumber === 20) return new TextDecoder('iso-8859-1').decode(valueBytes);
  if (tagNumber === 30) return decodeBmpString(valueBytes);
  if (TIME_TAGS.has(tagNumber)) {
    return decodeAsn1Time(tagNumber, new TextDecoder('ascii').decode(valueBytes));
  }
  return tagNumber === 2 ? bytesToHex(valueBytes) : '';
}

function readTagNumber(
  bytes: Uint8Array,
  offset: number,
  firstTag: number,
): { tagNumber: number; tagBytesCount: number } {
  const low5 = firstTag & 0x1f;
  if (low5 !== 0x1f) {
    return { tagNumber: low5, tagBytesCount: 1 };
  }
  let cursor = offset + 1;
  let tagNumber = 0;
  while (cursor < bytes.length) {
    const b = bytes[cursor];
    tagNumber = tagNumber * 128 + (b & 0x7f);
    cursor++;
    if ((b & 0x80) === 0) {
      return { tagNumber, tagBytesCount: cursor - offset };
    }
  }
  throw new Error('Unexpected end of ASN.1 DER buffer while reading multi-byte tag.');
}

/** Parses a single ASN.1 DER TLV node starting at `offset`. */
export function parseDerNode(
  bytes: Uint8Array,
  offset = 0,
): { node: Asn1Node; nextOffset: number } {
  if (offset >= bytes.length) {
    throw new Error('ASN.1 offset out of bounds.');
  }
  const tag = bytes[offset];
  const tagClass = TAG_CLASS_BY_BITS[(tag >> 6) & 0x03];
  const constructed = (tag & 0x20) !== 0;
  const { tagNumber, tagBytesCount } = readTagNumber(bytes, offset, tag);
  const { length, lengthBytesCount } = readDerLength(bytes, offset + tagBytesCount);
  const headerLength = tagBytesCount + lengthBytesCount;
  const valueStart = offset + headerLength;
  const nextOffset = valueStart + length;

  if (nextOffset > bytes.length) {
    throw new Error('ASN.1 DER value exceeds buffer bounds.');
  }

  const valueBytes = bytes.subarray(valueStart, nextOffset);
  const rawBytes = bytes.subarray(offset, nextOffset);
  const children: Asn1Node[] = [];

  if (constructed) {
    const parentBounds = bytes.subarray(0, nextOffset);
    let childCursor = valueStart;
    while (childCursor < nextOffset) {
      const parsed = parseDerNode(parentBounds, childCursor);
      children.push(parsed.node);
      childCursor = parsed.nextOffset;
    }
  }

  const tagName = resolveTagName(tagClass, tagNumber);
  const decodedText = constructed
    ? ''
    : decodePrimitiveValueText(tagClass, tagNumber, valueBytes);

  return {
    node: {
      tag,
      tagClass,
      constructed,
      tagNumber,
      tagName,
      offset,
      headerLength,
      length,
      valueBytes,
      rawBytes,
      children,
      decodedText,
    },
    nextOffset,
  };
}

/** Parses the root ASN.1 DER tree from a buffer. */
export function parseDerTree(bytes: Uint8Array): Asn1Node {
  return parseDerNode(bytes, 0).node;
}

/** Encodes a byte length into ASN.1 DER definite length bytes. */
export function encodeDerLength(length: number): Uint8Array {
  if (length < 128) {
    return new Uint8Array([length]);
  }
  const octets: number[] = [];
  let rem = length;
  while (rem > 0) {
    octets.unshift(rem & 0xff);
    rem = Math.floor(rem / 256);
  }
  return new Uint8Array([0x80 | octets.length, ...octets]);
}

/** Encodes a DER TLV from a tag byte and content payload. */
export function encodeDerTlv(tag: number, content: Uint8Array): Uint8Array {
  return concatBytes([new Uint8Array([tag]), encodeDerLength(content.length), content]);
}

/** Encodes a DER SEQUENCE (0x30) from child byte arrays. */
export function encodeDerSequence(items: readonly Uint8Array[]): Uint8Array {
  return encodeDerTlv(0x30, concatBytes(items));
}

/** Encodes a DER SET (0x31) from child byte arrays. */
export function encodeDerSet(items: readonly Uint8Array[]): Uint8Array {
  return encodeDerTlv(0x31, concatBytes(items));
}

/** Encodes a positive DER INTEGER (0x02), prepending 0x00 if the high bit is set. */
export function encodeDerInteger(bytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) {
    start++;
  }
  const stripped = bytes.subarray(start);
  const needsLeadingZero = stripped.length > 0 && (stripped[0] & 0x80) !== 0;
  const content = needsLeadingZero
    ? concatBytes([new Uint8Array([0x00]), stripped])
    : stripped;
  return encodeDerTlv(0x02, content);
}

/** Encodes a DER BIT STRING (0x03) with a leading unused-bits octet. */
export function encodeDerBitString(bytes: Uint8Array, unusedBits = 0): Uint8Array {
  return encodeDerTlv(0x03, concatBytes([new Uint8Array([unusedBits & 0x07]), bytes]));
}

/** Encodes a DER OCTET STRING (0x04). */
export function encodeDerOctetString(bytes: Uint8Array): Uint8Array {
  return encodeDerTlv(0x04, bytes);
}

/** Encodes a DER NULL (0x05 0x00). */
export function encodeDerNull(): Uint8Array {
  return new Uint8Array([0x05, 0x00]);
}

/** Encodes a DER OBJECT IDENTIFIER (0x06) from a dotted OID string. */
export function encodeDerOid(oid: string): Uint8Array {
  return encodeDerTlv(0x06, encodeOid(oid));
}

/** Encodes a DER UTF8String (0x0C). */
export function encodeDerUtf8String(text: string): Uint8Array {
  return encodeDerTlv(0x0c, new TextEncoder().encode(text));
}

/** Encodes a DER PrintableString (0x13). */
export function encodeDerPrintableString(text: string): Uint8Array {
  return encodeDerTlv(0x13, new TextEncoder().encode(text));
}

/** Encodes a DER IA5String (0x16). */
export function encodeDerIa5String(text: string): Uint8Array {
  return encodeDerTlv(0x16, new TextEncoder().encode(text));
}

/** Encodes a DER UTCTime (0x17) from a YYMMDDHHMMSSZ string. */
export function encodeDerUtcTime(utcText: string): Uint8Array {
  return encodeDerTlv(0x17, new TextEncoder().encode(utcText));
}

/** Encodes a Context-Specific tag `[tagNumber]` (constructed or primitive). */
export function encodeDerContextTag(
  tagNumber: number,
  content: Uint8Array,
  constructed = true,
): Uint8Array {
  const tagByte = 0x80 | (constructed ? 0x20 : 0x00) | (tagNumber & 0x1f);
  return encodeDerTlv(tagByte, content);
}

/** Encodes a Uint8Array to standard Base64 string. */
export { bytesToBase64 };

/** Decodes a standard Base64 string (ignoring whitespace) into a Uint8Array. */
export function base64ToBytes(base64: string): Uint8Array {
  return coreBase64ToBytes(base64.replace(/[\r\n\s]/g, ''));
}

/** Formats DER bytes as a 64-column PEM block (`-----BEGIN <label>-----`). */
export function encodePemBlock(label: string, derBytes: Uint8Array): string {
  const b64 = bytesToBase64(derBytes);
  const lines: string[] = [`-----BEGIN ${label}-----`];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  lines.push(`-----END ${label}-----`);
  return lines.join('\n');
}

/** Extracts one or more PEM blocks from a text input. */
export function extractPemBlocks(input: string): PemBlock[] {
  const regex = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
  const blocks: PemBlock[] = [];
  let match: RegExpExecArray | null = regex.exec(input);
  while (match !== null) {
    const label = match[1].trim();
    const derBytes = base64ToBytes(match[2]);
    blocks.push({
      label,
      derBytes,
      pem: encodePemBlock(label, derBytes),
    });
    match = regex.exec(input);
  }
  return blocks;
}

/** Automatically detects PEM text vs raw Base64 vs binary DER bytes. */
export function autoDetectPemOrDer(input: string | Uint8Array): PemBlock[] {
  if (input instanceof Uint8Array) {
    const asText = new TextDecoder('utf-8', { fatal: false }).decode(input);
    if (asText.includes('-----BEGIN ')) {
      return extractPemBlocks(asText);
    }
    return [
      {
        label: 'DER OBJECT',
        derBytes: input,
        pem: encodePemBlock('CERTIFICATE', input),
      },
    ];
  }

  const trimmed = input.trim();
  if (trimmed.includes('-----BEGIN ')) {
    return extractPemBlocks(trimmed);
  }
  const derBytes = base64ToBytes(trimmed);
  return [
    {
      label: 'BASE64 DER',
      derBytes,
      pem: encodePemBlock('CERTIFICATE', derBytes),
    },
  ];
}
