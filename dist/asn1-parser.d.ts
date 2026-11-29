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
import { bytesToBase64 } from './internal/base64url.js';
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
export declare const OID_DICTIONARY: Readonly<Record<string, string>>;
/** Converts a byte array into an uppercase hex string with optional separator. */
export declare function bytesToHex(bytes: Uint8Array, separator?: string): string;
export { concatBytes };
/** Resolves a human-readable OID name or returns the numeric OID string if unknown. */
export declare function resolveOidName(oid: string): string;
/** Decodes DER OBJECT IDENTIFIER content bytes into dotted decimal string (e.g. '2.5.4.3'). */
export declare function decodeOid(bytes: Uint8Array): string;
/** Encodes a dotted decimal OID string (e.g. '2.5.4.3') into raw DER OID content bytes. */
export declare function encodeOid(oid: string): Uint8Array;
/** Decodes an ASN.1 UTCTime (tag 23) or GeneralizedTime (tag 24) string to ISO-8601 UTC. */
export declare function decodeAsn1Time(tagNumber: number, rawText: string): string;
/** Parses a single ASN.1 DER TLV node starting at `offset`. */
export declare function parseDerNode(bytes: Uint8Array, offset?: number): {
    node: Asn1Node;
    nextOffset: number;
};
/** Parses the root ASN.1 DER tree from a buffer. */
export declare function parseDerTree(bytes: Uint8Array): Asn1Node;
/** Encodes a byte length into ASN.1 DER definite length bytes. */
export declare function encodeDerLength(length: number): Uint8Array;
/** Encodes a DER TLV from a tag byte and content payload. */
export declare function encodeDerTlv(tag: number, content: Uint8Array): Uint8Array;
/** Encodes a DER SEQUENCE (0x30) from child byte arrays. */
export declare function encodeDerSequence(items: readonly Uint8Array[]): Uint8Array;
/** Encodes a DER SET (0x31) from child byte arrays. */
export declare function encodeDerSet(items: readonly Uint8Array[]): Uint8Array;
/** Encodes a positive DER INTEGER (0x02), prepending 0x00 if the high bit is set. */
export declare function encodeDerInteger(bytes: Uint8Array): Uint8Array;
/** Encodes a DER BIT STRING (0x03) with a leading unused-bits octet. */
export declare function encodeDerBitString(bytes: Uint8Array, unusedBits?: number): Uint8Array;
/** Encodes a DER OCTET STRING (0x04). */
export declare function encodeDerOctetString(bytes: Uint8Array): Uint8Array;
/** Encodes a DER NULL (0x05 0x00). */
export declare function encodeDerNull(): Uint8Array;
/** Encodes a DER OBJECT IDENTIFIER (0x06) from a dotted OID string. */
export declare function encodeDerOid(oid: string): Uint8Array;
/** Encodes a DER UTF8String (0x0C). */
export declare function encodeDerUtf8String(text: string): Uint8Array;
/** Encodes a DER PrintableString (0x13). */
export declare function encodeDerPrintableString(text: string): Uint8Array;
/** Encodes a DER IA5String (0x16). */
export declare function encodeDerIa5String(text: string): Uint8Array;
/** Encodes a DER UTCTime (0x17) from a YYMMDDHHMMSSZ string. */
export declare function encodeDerUtcTime(utcText: string): Uint8Array;
/** Encodes a Context-Specific tag `[tagNumber]` (constructed or primitive). */
export declare function encodeDerContextTag(tagNumber: number, content: Uint8Array, constructed?: boolean): Uint8Array;
/** Encodes a Uint8Array to standard Base64 string. */
export { bytesToBase64 };
/** Decodes a standard Base64 string (ignoring whitespace) into a Uint8Array. */
export declare function base64ToBytes(base64: string): Uint8Array;
/** Formats DER bytes as a 64-column PEM block (`-----BEGIN <label>-----`). */
export declare function encodePemBlock(label: string, derBytes: Uint8Array): string;
/** Extracts one or more PEM blocks from a text input. */
export declare function extractPemBlocks(input: string): PemBlock[];
/** Automatically detects PEM text vs raw Base64 vs binary DER bytes. */
export declare function autoDetectPemOrDer(input: string | Uint8Array): PemBlock[];
