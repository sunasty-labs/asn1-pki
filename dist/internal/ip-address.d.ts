/**
 * ip-address.ts — Pure IPv4 CIDR scope classification and RFC 5952 canonical
 * IPv6 address formatting.
 *
 * Zero DOM dependencies — 100% unit-tested in Node.
 */
export type Ipv4Scope = 'PRIVATE_RFC1918' | 'LOOPBACK' | 'LINK_LOCAL' | 'CGNAT' | 'MULTICAST' | 'DOCUMENTATION' | 'PUBLIC' | 'INVALID';
/**
 * Parses a dotted-decimal IPv4 string (optionally bracketed or `::ffff:` mapped)
 * into a 32-bit unsigned integer, or returns `null` when invalid.
 */
export declare function parseIpv4ToUint32(input: string): number | null;
/**
 * Classifies an IPv4 address (dotted string or unsigned 32-bit integer) into its
 * IANA / RFC special-use scope (`PRIVATE_RFC1918`, `LOOPBACK`, `LINK_LOCAL`,
 * `CGNAT`, `MULTICAST`, `DOCUMENTATION`, `PUBLIC`, or `INVALID`).
 */
export declare function classifyIpv4Scope(ipOrUint32: string | number): Ipv4Scope;
/**
 * Formats an IPv6 address (128-bit bigint, 16-byte buffer, or 8 hextets) in
 * canonical RFC 5952 compressed lowercase hexadecimal notation.
 */
export declare function formatIpv6Rfc5952(input: bigint | Uint8Array | readonly number[]): string;
