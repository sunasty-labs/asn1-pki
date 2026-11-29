/**
 * ip-address.ts — Pure IPv4 CIDR scope classification and RFC 5952 canonical
 * IPv6 address formatting.
 *
 * Zero DOM dependencies — 100% unit-tested in Node.
 */

export type Ipv4Scope =
  | 'PRIVATE_RFC1918'
  | 'LOOPBACK'
  | 'LINK_LOCAL'
  | 'CGNAT'
  | 'MULTICAST'
  | 'DOCUMENTATION'
  | 'PUBLIC'
  | 'INVALID';

/**
 * Parses a dotted-decimal IPv4 string (optionally bracketed or `::ffff:` mapped)
 * into a 32-bit unsigned integer, or returns `null` when invalid.
 */
export function parseIpv4ToUint32(input: string): number | null {
  const clean = input.trim().replace(/^\[|\]$/g, '').replace(/^::ffff:/i, '');
  const parts = clean.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    value = value * 256 + n;
  }
  return value >>> 0;
}

const IPV4_SCOPE_BLOCKS: ReadonlyArray<{
  readonly base: number;
  readonly mask: number;
  readonly scope: Exclude<Ipv4Scope, 'PUBLIC' | 'INVALID'>;
}> = [
  { base: 0x0a000000, mask: 0xff000000, scope: 'PRIVATE_RFC1918' }, // 10.0.0.0/8
  { base: 0xac100000, mask: 0xfff00000, scope: 'PRIVATE_RFC1918' }, // 172.16.0.0/12
  { base: 0xc0a80000, mask: 0xffff0000, scope: 'PRIVATE_RFC1918' }, // 192.168.0.0/16
  { base: 0x7f000000, mask: 0xff000000, scope: 'LOOPBACK' }, // 127.0.0.0/8
  { base: 0xa9fe0000, mask: 0xffff0000, scope: 'LINK_LOCAL' }, // 169.254.0.0/16
  { base: 0x64400000, mask: 0xffc00000, scope: 'CGNAT' }, // 100.64.0.0/10
  { base: 0xe0000000, mask: 0xf0000000, scope: 'MULTICAST' }, // 224.0.0.0/4
  { base: 0xc0000200, mask: 0xffffff00, scope: 'DOCUMENTATION' }, // 192.0.2.0/24
  { base: 0xc6336400, mask: 0xffffff00, scope: 'DOCUMENTATION' }, // 198.51.100.0/24
  { base: 0xcb007100, mask: 0xffffff00, scope: 'DOCUMENTATION' }, // 203.0.113.0/24
];

/**
 * Classifies an IPv4 address (dotted string or unsigned 32-bit integer) into its
 * IANA / RFC special-use scope (`PRIVATE_RFC1918`, `LOOPBACK`, `LINK_LOCAL`,
 * `CGNAT`, `MULTICAST`, `DOCUMENTATION`, `PUBLIC`, or `INVALID`).
 */
export function classifyIpv4Scope(ipOrUint32: string | number): Ipv4Scope {
  const addr =
    typeof ipOrUint32 === 'number'
      ? Number.isInteger(ipOrUint32) && ipOrUint32 >= 0 && ipOrUint32 <= 0xffffffff
        ? ipOrUint32 >>> 0
        : null
      : parseIpv4ToUint32(ipOrUint32);
  if (addr === null) return 'INVALID';

  for (const block of IPV4_SCOPE_BLOCKS) {
    if (((addr & block.mask) >>> 0) === block.base) {
      return block.scope;
    }
  }
  return 'PUBLIC';
}

function toIpv6Hextets(input: bigint | Uint8Array | readonly number[]): number[] {
  if (typeof input === 'bigint') {
    const groups: number[] = [];
    for (let i = 7; i >= 0; i -= 1) {
      groups.push(Number((input >> BigInt(i * 16)) & 0xffffn));
    }
    return groups;
  }
  if (input.length === 16) {
    const groups: number[] = [];
    for (let i = 0; i < 16; i += 2) {
      groups.push(((input[i]! & 0xff) << 8) | (input[i + 1]! & 0xff));
    }
    return groups;
  }
  if (input.length === 8) {
    return Array.from(input, (h) => h & 0xffff);
  }
  throw new RangeError('Expected 128-bit bigint, 16-byte buffer, or 8 hextets for IPv6.');
}

function findLongestZeroHextetRun(hextets: readonly number[]): {
  readonly start: number;
  readonly len: number;
} {
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < hextets.length; i += 1) {
    if (hextets[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen += 1;
      if (curLen > bestLen && curLen >= 2) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  return { start: bestStart, len: bestLen };
}

/**
 * Formats an IPv6 address (128-bit bigint, 16-byte buffer, or 8 hextets) in
 * canonical RFC 5952 compressed lowercase hexadecimal notation.
 */
export function formatIpv6Rfc5952(
  input: bigint | Uint8Array | readonly number[],
): string {
  const groups = toIpv6Hextets(input);
  const { start, len } = findLongestZeroHextetRun(groups);
  if (start === -1) {
    return groups.map((h) => h.toString(16)).join(':');
  }
  const head = groups.slice(0, start).map((h) => h.toString(16)).join(':');
  const tail = groups.slice(start + len).map((h) => h.toString(16)).join(':');
  return `${head}::${tail}`;
}
