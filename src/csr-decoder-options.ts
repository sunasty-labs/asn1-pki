/**
 * csr-decoder-options.ts — Pure X.509 SSL Certificate & PKCS#10 CSR inspector,
 * CA/Browser Forum linter, PKCS#10 CSR builder, OpenSSL CLI generator, and
 * SPKI Key Matcher.
 *
 * Zero external dependencies — pure runtime-agnostic TypeScript.
 */

import { formatIpv6Rfc5952 } from './internal/ip-address.js';
import {
  autoDetectPemOrDer,
  bytesToHex,
  decodeOid,
  encodeDerBitString,
  encodeDerContextTag,
  encodeDerInteger,
  encodeDerNull,
  encodeDerOctetString,
  encodeDerOid,
  encodeDerPrintableString,
  encodeDerSequence,
  encodeDerSet,
  encodeDerTlv,
  encodeDerUtcTime,
  encodeDerUtf8String,
  encodePemBlock,
  parseDerTree,
  resolveOidName,
  type Asn1Node,
} from './asn1-parser.js';

export type CsrDecoderTab = 'decode' | 'generate' | 'match';

/** Maximum CSR / X.509 / DER file size inspected in browser memory (5 MB). */
export const CSR_MAX_FILE_BYTES = 5 * 1024 * 1024;

export type CsrKeyAlgorithm = 'RSA-2048' | 'RSA-4096' | 'ECDSA-P256' | 'ECDSA-P384';

export interface DistinguishedNameInfo {
  readonly CN: string;
  readonly O: string;
  readonly OU: string;
  readonly L: string;
  readonly ST: string;
  readonly C: string;
  readonly emailAddress: string;
  readonly formatted: string;
}

export type SanType =
  | 'dNSName'
  | 'iPAddress'
  | 'rfc822Name'
  | 'uniformResourceIdentifier';

export interface SanEntry {
  readonly type: SanType;
  readonly value: string;
}

export interface PublicKeySummary {
  readonly algorithm: string;
  readonly keySizeBits: number;
  readonly curveOrExponent: string;
  readonly spkiDerBytes: Uint8Array;
}

export interface CabLintWarning {
  readonly code:
    | 'RSA_KEY_TOO_SMALL'
    | 'DEPRECATED_SHA1'
    | 'CN_MISSING_FROM_SAN'
    | 'VALIDITY_TOO_LONG';
  readonly severity: 'error' | 'warning';
  readonly message: string;
}

export interface DecodedPkiArtifact {
  readonly kind: 'csr' | 'certificate';
  readonly subject: DistinguishedNameInfo;
  readonly issuer: DistinguishedNameInfo | null;
  readonly serialNumberHex: string;
  readonly notBeforeIso: string;
  readonly notAfterIso: string;
  readonly daysRemaining: number | null;
  readonly validityDaysTotal: number | null;
  readonly sans: readonly SanEntry[];
  readonly publicKey: PublicKeySummary;
  readonly signatureAlgorithm: string;
  readonly basicConstraints: { readonly isCa: boolean; readonly pathLen: number | null } | null;
  readonly keyUsage: readonly string[];
  readonly extKeyUsage: readonly string[];
  readonly warnings: readonly CabLintWarning[];
  readonly asn1Root: Asn1Node;
  readonly derBytes: Uint8Array;
  readonly pem: string;
}

export interface CsrGenerateInput {
  readonly commonName: string;
  readonly sans: readonly string[];
  readonly organization: string;
  readonly organizationalUnit: string;
  readonly locality: string;
  readonly state: string;
  readonly country: string;
  readonly algorithm: CsrKeyAlgorithm;
}

export interface PkiFingerprints {
  readonly sha256Hex: string;
  readonly sha1Hex: string;
  readonly spkiSha256Hex: string;
}

const KEY_USAGE_NAMES = [
  'digitalSignature',
  'nonRepudiation',
  'keyEncipherment',
  'dataEncipherment',
  'keyAgreement',
  'keyCertSign',
  'cRLSign',
  'encipherOnly',
  'decipherOnly',
] as const;

const SAN_TAG_TYPES: Readonly<Record<number, SanType>> = {
  1: 'rfc822Name',
  2: 'dNSName',
  6: 'uniformResourceIdentifier',
  7: 'iPAddress',
};

const EMPTY_DN: DistinguishedNameInfo = {
  CN: '',
  O: '',
  OU: '',
  L: '',
  ST: '',
  C: '',
  emailAddress: '',
  formatted: '',
};

function readAtvIntoFields(atvSeq: Asn1Node, fields: Record<string, string>): void {
  const oidNode = atvSeq.children[0];
  const valNode = atvSeq.children[1];
  const shortName = resolveOidName(decodeOid(oidNode.valueBytes));
  if (shortName in fields) {
    fields[shortName] = valNode.decodedText;
  }
}

/** Extracts a DistinguishedNameInfo from an X.501 Name SEQUENCE node. */
export function extractDistinguishedName(nameNode: Asn1Node | undefined): DistinguishedNameInfo {
  if (!nameNode) return EMPTY_DN;
  const fields: Record<string, string> = {
    CN: '',
    O: '',
    OU: '',
    L: '',
    ST: '',
    C: '',
    emailAddress: '',
  };

  for (const rdnSet of nameNode.children) {
    for (const atvSeq of rdnSet.children) {
      readAtvIntoFields(atvSeq, fields);
    }
  }

  const formatted = Object.entries(fields)
    .filter(([, v]) => v.length > 0)
    .map(([k, v]) => `${k}=${v}`)
    .join(', ');

  return {
    CN: fields.CN,
    O: fields.O,
    OU: fields.OU,
    L: fields.L,
    ST: fields.ST,
    C: fields.C,
    emailAddress: fields.emailAddress,
    formatted,
  };
}

function parseRsaBitStringKey(bitStringBytes: Uint8Array): {
  keySizeBits: number;
  curveOrExponent: string;
} {
  const seq = parseDerTree(bitStringBytes.subarray(1));
  const rawMod = seq.children[0].valueBytes;
  const strippedLen = rawMod[0] === 0 ? rawMod.length - 1 : rawMod.length;
  const expHex = bytesToHex(seq.children[1].valueBytes);
  return {
    keySizeBits: strippedLen * 8,
    curveOrExponent: `0x${expHex}`,
  };
}

function resolveEcKeyBits(curveLabel: string): number {
  if (curveLabel.includes('384')) return 384;
  if (curveLabel.includes('521')) return 521;
  return 256;
}

/** Extracts PublicKeySummary from a SubjectPublicKeyInfo ASN.1 node. */
export function extractPublicKeySummary(spkiNode: Asn1Node): PublicKeySummary {
  const algSeq = spkiNode.children[0];
  const bitStringNode = spkiNode.children[1];
  const algName = resolveOidName(decodeOid(algSeq.children[0].valueBytes));

  if (algName === 'rsaEncryption') {
    const rsaInfo = parseRsaBitStringKey(bitStringNode.valueBytes);
    return {
      algorithm: 'RSA',
      keySizeBits: rsaInfo.keySizeBits,
      curveOrExponent: rsaInfo.curveOrExponent,
      spkiDerBytes: spkiNode.rawBytes,
    };
  }

  if (algName === 'ecPublicKey') {
    const curveLabel = resolveOidName(decodeOid(algSeq.children[1].valueBytes));
    return {
      algorithm: 'ECDSA',
      keySizeBits: resolveEcKeyBits(curveLabel),
      curveOrExponent: curveLabel,
      spkiDerBytes: spkiNode.rawBytes,
    };
  }

  return {
    algorithm: algName,
    keySizeBits: 256,
    curveOrExponent: algName,
    spkiDerBytes: spkiNode.rawBytes,
  };
}

/** Formats a 16-byte IPv6 address per RFC 5952 (lowercase hex + longest `::` compression). */
export function formatIpv6BytesRfc5952(bytes: Uint8Array): string {
  return formatIpv6Rfc5952(bytes);
}

function decodeSanNodeValue(type: SanType, valueBytes: Uint8Array): string {
  if (type === 'iPAddress' && valueBytes.length === 4) {
    return `${valueBytes[0]}.${valueBytes[1]}.${valueBytes[2]}.${valueBytes[3]}`;
  }
  if (type === 'iPAddress' && valueBytes.length === 16) {
    return formatIpv6BytesRfc5952(valueBytes);
  }
  if (type === 'iPAddress') {
    return bytesToHex(valueBytes, ':');
  }
  return new TextDecoder('utf-8').decode(valueBytes);
}

function parseSanExtensionValue(extOctetBytes: Uint8Array): SanEntry[] {
  const seq = parseDerTree(extOctetBytes);
  const sans: SanEntry[] = [];
  for (const child of seq.children) {
    const sanType = SAN_TAG_TYPES[child.tagNumber];
    if (sanType) {
      sans.push({
        type: sanType,
        value: decodeSanNodeValue(sanType, child.valueBytes),
      });
    }
  }
  return sans;
}

function parseKeyUsageBits(extOctetBytes: Uint8Array): string[] {
  const bitNode = parseDerTree(extOctetBytes);
  if (bitNode.valueBytes.length < 2) return [];
  const flags = (bitNode.valueBytes[1] << 8) | (bitNode.valueBytes[2] ?? 0);
  const usages: string[] = [];
  for (let i = 0; i < KEY_USAGE_NAMES.length; i++) {
    if ((flags & (0x8000 >> i)) !== 0) {
      usages.push(KEY_USAGE_NAMES[i]);
    }
  }
  return usages;
}

function parseExtKeyUsageOids(extOctetBytes: Uint8Array): string[] {
  const seq = parseDerTree(extOctetBytes);
  return seq.children.map((c) => resolveOidName(decodeOid(c.valueBytes)));
}

function parseBasicConstraintsExt(extOctetBytes: Uint8Array): {
  isCa: boolean;
  pathLen: number | null;
} {
  const seq = parseDerTree(extOctetBytes);
  const first = seq.children[0];
  const isCa = first !== undefined && first.tagNumber === 1 && first.valueBytes[0] !== 0;
  const second = seq.children[1];
  const pathLen = second !== undefined && second.tagNumber === 2 ? second.valueBytes[0] : null;
  return { isCa, pathLen };
}

interface ParsedExtensionsBundle {
  sans: SanEntry[];
  basicConstraints: { isCa: boolean; pathLen: number | null } | null;
  keyUsage: string[];
  extKeyUsage: string[];
}

function applySingleExtension(
  oid: string,
  octetBytes: Uint8Array,
  bundle: ParsedExtensionsBundle,
): void {
  if (oid === '2.5.29.17') {
    bundle.sans.push(...parseSanExtensionValue(octetBytes));
  } else if (oid === '2.5.29.19') {
    bundle.basicConstraints = parseBasicConstraintsExt(octetBytes);
  } else if (oid === '2.5.29.15') {
    bundle.keyUsage.push(...parseKeyUsageBits(octetBytes));
  } else if (oid === '2.5.29.37') {
    bundle.extKeyUsage.push(...parseExtKeyUsageOids(octetBytes));
  }
}

function extractExtensionsFromSequence(extSeqNode: Asn1Node | undefined): ParsedExtensionsBundle {
  const bundle: ParsedExtensionsBundle = {
    sans: [],
    basicConstraints: null,
    keyUsage: [],
    extKeyUsage: [],
  };
  if (!extSeqNode) return bundle;

  for (const ext of extSeqNode.children) {
    const oid = decodeOid(ext.children[0].valueBytes);
    const octetNode = ext.children[ext.children.length - 1];
    applySingleExtension(oid, octetNode.valueBytes, bundle);
  }
  return bundle;
}

function findCsrExtensionsSequence(attrsContextNode: Asn1Node | undefined): Asn1Node | undefined {
  if (!attrsContextNode) return undefined;
  for (const attrSeq of attrsContextNode.children) {
    const oid = decodeOid(attrSeq.children[0].valueBytes);
    if (oid === '1.2.840.113549.1.9.14') {
      return attrSeq.children[1].children[0];
    }
  }
  return undefined;
}

function checkRsaAndHashWarnings(
  publicKey: PublicKeySummary,
  signatureAlgorithm: string,
  warnings: CabLintWarning[],
): void {
  if (publicKey.algorithm === 'RSA' && publicKey.keySizeBits < 2048) {
    warnings.push({
      code: 'RSA_KEY_TOO_SMALL',
      severity: 'error',
      message: `RSA key size (${publicKey.keySizeBits} bits) is below the 2048-bit CA/Browser Forum minimum.`,
    });
  }
  if (signatureAlgorithm.toLowerCase().includes('sha1')) {
    warnings.push({
      code: 'DEPRECATED_SHA1',
      severity: 'error',
      message: `Signature algorithm (${signatureAlgorithm}) uses deprecated SHA-1 hashing.`,
    });
  }
}

/** Runs CA/Browser Forum baseline requirements linting on a decoded CSR or Certificate. */
export function lintPkiArtifact(
  kind: 'csr' | 'certificate',
  subject: DistinguishedNameInfo,
  sans: readonly SanEntry[],
  publicKey: PublicKeySummary,
  signatureAlgorithm: string,
  validityDaysTotal: number | null,
): CabLintWarning[] {
  const warnings: CabLintWarning[] = [];
  checkRsaAndHashWarnings(publicKey, signatureAlgorithm, warnings);

  const sanValues = new Set(sans.map((s) => s.value.toLowerCase()));
  if (subject.CN && !sanValues.has(subject.CN.toLowerCase())) {
    warnings.push({
      code: 'CN_MISSING_FROM_SAN',
      severity: 'warning',
      message: `Subject Common Name (${subject.CN}) is missing from the Subject Alternative Name (SAN) extension.`,
    });
  }

  if (kind === 'certificate' && validityDaysTotal !== null && validityDaysTotal > 398) {
    warnings.push({
      code: 'VALIDITY_TOO_LONG',
      severity: 'warning',
      message: `Certificate validity period (${validityDaysTotal} days) exceeds the 398-day CA/Browser Forum maximum.`,
    });
  }

  return warnings;
}

function decodeCsrNode(
  root: Asn1Node,
  derBytes: Uint8Array,
  pem: string,
  sigAlgName: string,
): DecodedPkiArtifact {
  const reqInfo = root.children[0];
  const subject = extractDistinguishedName(reqInfo.children[1]);
  const publicKey = extractPublicKeySummary(reqInfo.children[2]);
  const extSeq = findCsrExtensionsSequence(reqInfo.children[3]);
  const extBundle = extractExtensionsFromSequence(extSeq);
  const warnings = lintPkiArtifact('csr', subject, extBundle.sans, publicKey, sigAlgName, null);

  return {
    kind: 'csr',
    subject,
    issuer: null,
    serialNumberHex: '',
    notBeforeIso: '',
    notAfterIso: '',
    daysRemaining: null,
    validityDaysTotal: null,
    sans: extBundle.sans,
    publicKey,
    signatureAlgorithm: sigAlgName,
    basicConstraints: extBundle.basicConstraints,
    keyUsage: extBundle.keyUsage,
    extKeyUsage: extBundle.extKeyUsage,
    warnings,
    asn1Root: root,
    derBytes,
    pem,
  };
}

function computeValiditySpan(
  validityNode: Asn1Node,
  nowMs: number,
): {
  notBeforeIso: string;
  notAfterIso: string;
  daysRemaining: number;
  validityDaysTotal: number;
} {
  const notBeforeIso = validityNode.children[0].decodedText;
  const notAfterIso = validityNode.children[1].decodedText;
  const startMs = Date.parse(notBeforeIso);
  const endMs = Date.parse(notAfterIso);
  return {
    notBeforeIso,
    notAfterIso,
    daysRemaining: Math.ceil((endMs - nowMs) / 86_400_000),
    validityDaysTotal: Math.round((endMs - startMs) / 86_400_000),
  };
}

function decodeCertificateNode(
  root: Asn1Node,
  derBytes: Uint8Array,
  pem: string,
  sigAlgName: string,
  nowMs: number,
): DecodedPkiArtifact {
  const tbs = root.children[0];
  const baseIdx = tbs.children[0].tagClass === 'context' ? 1 : 0;

  const serialNode = tbs.children[baseIdx];
  const issuerNode = tbs.children[baseIdx + 2];
  const validityNode = tbs.children[baseIdx + 3];
  const subjectNode = tbs.children[baseIdx + 4];
  const spkiNode = tbs.children[baseIdx + 5];
  const extWrapper = tbs.children.find(
    (c) => c.tagClass === 'context' && c.tagNumber === 3,
  );

  const validity = computeValiditySpan(validityNode, nowMs);
  const subject = extractDistinguishedName(subjectNode);
  const issuer = extractDistinguishedName(issuerNode);
  const publicKey = extractPublicKeySummary(spkiNode);
  const extBundle = extractExtensionsFromSequence(extWrapper?.children[0]);
  const warnings = lintPkiArtifact(
    'certificate',
    subject,
    extBundle.sans,
    publicKey,
    sigAlgName,
    validity.validityDaysTotal,
  );

  return {
    kind: 'certificate',
    subject,
    issuer,
    serialNumberHex: bytesToHex(serialNode.valueBytes, ':'),
    notBeforeIso: validity.notBeforeIso,
    notAfterIso: validity.notAfterIso,
    daysRemaining: validity.daysRemaining,
    validityDaysTotal: validity.validityDaysTotal,
    sans: extBundle.sans,
    publicKey,
    signatureAlgorithm: sigAlgName,
    basicConstraints: extBundle.basicConstraints,
    keyUsage: extBundle.keyUsage,
    extKeyUsage: extBundle.extKeyUsage,
    warnings,
    asn1Root: root,
    derBytes,
    pem,
  };
}

/**
 * Decodes one or more PEM or DER CSR / X.509 Certificate inputs into structured
 * `DecodedPkiArtifact` records.
 */
export function decodePkiInput(
  input: string | Uint8Array,
  nowMs: number = Date.now(),
): DecodedPkiArtifact[] {
  const blocks = autoDetectPemOrDer(input);
  const results: DecodedPkiArtifact[] = [];

  for (const block of blocks) {
    const root = parseDerTree(block.derBytes);
    const infoSeq = root.children[0];
    const sigAlgSeq = root.children[1];
    const sigAlgName = resolveOidName(decodeOid(sigAlgSeq.children[0].valueBytes));
    const isCsr = block.label.includes('REQUEST') || infoSeq.children.length <= 4;

    if (isCsr) {
      results.push(decodeCsrNode(root, block.derBytes, block.pem, sigAlgName));
    } else {
      results.push(decodeCertificateNode(root, block.derBytes, block.pem, sigAlgName, nowMs));
    }
  }

  return results;
}

function encodeRdnPair(oid: string, value: string, usePrintable = false): Uint8Array {
  const strTlv = usePrintable
    ? encodeDerPrintableString(value)
    : encodeDerUtf8String(value);
  return encodeDerSet([encodeDerSequence([encodeDerOid(oid), strTlv])]);
}

/** Encodes a Distinguished Name SEQUENCE from CSR generation form fields. */
export function buildDistinguishedNameDer(
  input: Pick<
    CsrGenerateInput,
    'country' | 'state' | 'locality' | 'organization' | 'organizationalUnit' | 'commonName'
  >,
): Uint8Array {
  const rdns: Uint8Array[] = [];
  const pairs: Array<[string, string, boolean]> = [
    ['2.5.4.6', input.country.trim().toUpperCase(), true],
    ['2.5.4.8', input.state.trim(), false],
    ['2.5.4.7', input.locality.trim(), false],
    ['2.5.4.10', input.organization.trim(), false],
    ['2.5.4.11', input.organizationalUnit.trim(), false],
    ['2.5.4.3', input.commonName.trim(), false],
  ];
  for (const [oid, val, printable] of pairs) {
    if (val) {
      rdns.push(encodeRdnPair(oid, val, printable));
    }
  }
  return encodeDerSequence(rdns);
}

function encodeSanGeneralName(entry: string): Uint8Array {
  const clean = entry.trim();
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(clean);
  if (ipv4Match) {
    const octets = new Uint8Array([
      Number(ipv4Match[1]),
      Number(ipv4Match[2]),
      Number(ipv4Match[3]),
      Number(ipv4Match[4]),
    ]);
    return encodeDerContextTag(7, octets, false);
  }
  return encodeDerContextTag(2, new TextEncoder().encode(clean), false);
}

/** Builds the ASN.1 DER `CertificationRequestInfo` structure for PKCS#10 signing. */
export function buildCertificationRequestInfoDer(
  input: CsrGenerateInput,
  spkiDerBytes: Uint8Array,
): Uint8Array {
  const versionDer = encodeDerInteger(new Uint8Array([0]));
  const subjectDer = buildDistinguishedNameDer(input);
  const allSans = Array.from(
    new Set([input.commonName.trim(), ...input.sans.map((s) => s.trim())].filter(Boolean)),
  );

  const generalNames = allSans.map(encodeSanGeneralName);
  const sanExtValue = encodeDerOctetString(encodeDerSequence(generalNames));
  const sanExtSeq = encodeDerSequence([encodeDerOid('2.5.29.17'), sanExtValue]);
  const extReqAttr = encodeDerSequence([
    encodeDerOid('1.2.840.113549.1.9.14'),
    encodeDerSet([encodeDerSequence([sanExtSeq])]),
  ]);
  const attrsContext0 = encodeDerContextTag(0, extReqAttr, true);

  return encodeDerSequence([versionDer, subjectDer, spkiDerBytes, attrsContext0]);
}

/** Converts a raw WebCrypto ECDSA (r || s) signature into ASN.1 DER SEQUENCE { r, s }. */
export function rawEcdsaSignatureToDer(rawSig: Uint8Array): Uint8Array {
  const half = Math.floor(rawSig.length / 2);
  const r = rawSig.subarray(0, half);
  const s = rawSig.subarray(half);
  return encodeDerSequence([encodeDerInteger(r), encodeDerInteger(s)]);
}

function signatureAlgorithmDerFor(algorithm: CsrKeyAlgorithm): Uint8Array {
  if (algorithm === 'ECDSA-P384') {
    return encodeDerSequence([encodeDerOid('1.2.840.10045.4.3.3')]);
  }
  if (algorithm === 'ECDSA-P256') {
    return encodeDerSequence([encodeDerOid('1.2.840.10045.4.3.2')]);
  }
  return encodeDerSequence([encodeDerOid('1.2.840.113549.1.1.11'), encodeDerNull()]);
}

/** Wraps a `CertificationRequestInfo` and signature bytes into a complete PKCS#10 CSR DER. */
export function wrapSignedCsrDer(
  certReqInfoDer: Uint8Array,
  algorithm: CsrKeyAlgorithm,
  signatureBytes: Uint8Array,
): Uint8Array {
  const sigAlgDer = signatureAlgorithmDerFor(algorithm);
  const finalSig = algorithm.startsWith('ECDSA')
    ? rawEcdsaSignatureToDer(signatureBytes)
    : signatureBytes;
  return encodeDerSequence([
    certReqInfoDer,
    sigAlgDer,
    encodeDerBitString(finalSig, 0),
  ]);
}

const OPENSSL_KEY_FLAGS: Readonly<Record<CsrKeyAlgorithm, string>> = {
  'RSA-2048': '-newkey rsa:2048',
  'RSA-4096': '-newkey rsa:4096',
  'ECDSA-P256': '-newkey ec -pkeyopt ec_paramgen_curve:prime256v1',
  'ECDSA-P384': '-newkey ec -pkeyopt ec_paramgen_curve:secp384r1',
};

function formatOpenSslSubject(input: CsrGenerateInput): string {
  const pairs: Array<[string, string]> = [
    ['C', input.country.trim().toUpperCase()],
    ['ST', input.state.trim()],
    ['L', input.locality.trim()],
    ['O', input.organization.trim()],
    ['OU', input.organizationalUnit.trim()],
    ['CN', input.commonName.trim()],
  ];
  return pairs
    .filter(([, v]) => v.length > 0)
    .map(([k, v]) => `/${k}=${v}`)
    .join('');
}

/** Generates the equivalent OpenSSL CLI command for a CSR configuration. */
export function buildOpenSslReqCommand(input: CsrGenerateInput): string {
  const subj = formatOpenSslSubject(input);
  const allSans = Array.from(
    new Set([input.commonName.trim(), ...input.sans.map((s) => s.trim())].filter(Boolean)),
  );
  const sanTokens = allSans.map((s) =>
    /^\d{1,3}(\.\d{1,3}){3}$/.test(s) ? `IP:${s}` : `DNS:${s}`,
  );
  const keyFlag = OPENSSL_KEY_FLAGS[input.algorithm];
  const sanArg =
    sanTokens.length > 0 ? ` -addext "subjectAltName = ${sanTokens.join(', ')}"` : '';

  return `openssl req -new ${keyFlag} -nodes -keyout domain.key -out domain.csr -subj "${subj}"${sanArg}`;
}

export function buildWebCryptoKeyParams(
  algorithm: CsrKeyAlgorithm,
): {
  keyGenParams: RsaHashedKeyGenParams | EcKeyGenParams;
  signParams: AlgorithmIdentifier | EcdsaParams;
} {
  if (algorithm.startsWith('ECDSA')) {
    const is384 = algorithm === 'ECDSA-P384';
    return {
      keyGenParams: { name: 'ECDSA', namedCurve: is384 ? 'P-384' : 'P-256' },
      signParams: { name: 'ECDSA', hash: is384 ? 'SHA-384' : 'SHA-256' },
    };
  }
  return {
    keyGenParams: {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: algorithm === 'RSA-4096' ? 4096 : 2048,
      publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
      hash: 'SHA-256',
    },
    signParams: { name: 'RSASSA-PKCS1-v1_5' },
  };
}

/** Generates a real signed PKCS#10 CSR and PKCS#8 Private Key using WebCrypto. */
export async function generateCsrWithWebCrypto(
  input: CsrGenerateInput,
  subtle: SubtleCrypto = globalThis.crypto.subtle,
): Promise<{
  csrPem: string;
  csrDer: Uint8Array;
  privateKeyPem: string;
  publicKeySpkiDer: Uint8Array;
  openSslCommand: string;
}> {
  const { keyGenParams, signParams } = buildWebCryptoKeyParams(input.algorithm);
  const keyPair = (await subtle.generateKey(keyGenParams, true, ['sign', 'verify'])) as CryptoKeyPair;
  const spkiBuf = await subtle.exportKey('spki', keyPair.publicKey);
  const pkcs8Buf = await subtle.exportKey('pkcs8', keyPair.privateKey);
  const spkiDer = new Uint8Array(spkiBuf);
  const pkcs8Der = new Uint8Array(pkcs8Buf);

  const certReqInfoDer = buildCertificationRequestInfoDer(input, spkiDer);
  const sigBuf = await subtle.sign(signParams, keyPair.privateKey, certReqInfoDer as BufferSource);
  const csrDer = wrapSignedCsrDer(certReqInfoDer, input.algorithm, new Uint8Array(sigBuf));

  return {
    csrPem: encodePemBlock('CERTIFICATE REQUEST', csrDer),
    csrDer,
    privateKeyPem: encodePemBlock('PRIVATE KEY', pkcs8Der),
    publicKeySpkiDer: spkiDer,
    openSslCommand: buildOpenSslReqCommand(input),
  };
}

/** Computes SHA-256, SHA-1, and SPKI SHA-256 hex fingerprints using WebCrypto. */
export async function computeFingerprints(
  derBytes: Uint8Array,
  spkiDerBytes: Uint8Array,
  subtle: SubtleCrypto = globalThis.crypto.subtle,
): Promise<PkiFingerprints> {
  const [sha256Buf, sha1Buf, spkiBuf] = await Promise.all([
    subtle.digest('SHA-256', derBytes as BufferSource),
    subtle.digest('SHA-1', derBytes as BufferSource),
    subtle.digest('SHA-256', spkiDerBytes as BufferSource),
  ]);
  return {
    sha256Hex: bytesToHex(new Uint8Array(sha256Buf), ':'),
    sha1Hex: bytesToHex(new Uint8Array(sha1Buf), ':'),
    spkiSha256Hex: bytesToHex(new Uint8Array(spkiBuf)),
  };
}

function extractSpkiFromPkcs1RsaNode(rsaPrivSeq: Asn1Node): Uint8Array {
  const rsaPubSeq = encodeDerSequence([
    rsaPrivSeq.children[1].rawBytes,
    rsaPrivSeq.children[2].rawBytes,
  ]);
  const algSeq = encodeDerSequence([
    encodeDerOid('1.2.840.113549.1.1.1'),
    encodeDerNull(),
  ]);
  return encodeDerSequence([algSeq, encodeDerBitString(rsaPubSeq, 0)]);
}

function findContextNestedRaw(seq: Asn1Node, tagNumber: number): Uint8Array | undefined {
  const ctx = seq.children.find((c) => c.tagClass === 'context' && c.tagNumber === tagNumber);
  return ctx?.children[0]?.rawBytes;
}

function extractSpkiFromSec1EcNode(ecPrivSeq: Asn1Node, explicitCurveOidRaw?: Uint8Array): Uint8Array {
  const curveRaw = explicitCurveOidRaw ?? findContextNestedRaw(ecPrivSeq, 0);
  const pubBitStringRaw = findContextNestedRaw(ecPrivSeq, 1);
  if (!curveRaw || !pubBitStringRaw) {
    return ecPrivSeq.rawBytes;
  }
  const algSeq = encodeDerSequence([encodeDerOid('1.2.840.10045.2.1'), curveRaw]);
  return encodeDerSequence([algSeq, pubBitStringRaw]);
}

function extractSpkiFromPkcs8Node(root: Asn1Node): Uint8Array {
  const algSeq = root.children[1];
  const privOctet = root.children[2];
  const algOid = decodeOid(algSeq.children[0].valueBytes);

  if (algOid === '1.2.840.113549.1.1.1') {
    return extractSpkiFromPkcs1RsaNode(parseDerTree(privOctet.valueBytes));
  }
  if (algOid === '1.2.840.10045.2.1') {
    const ecPrivSeq = parseDerTree(privOctet.valueBytes);
    const spki = extractSpkiFromSec1EcNode(ecPrivSeq, algSeq.children[1]?.rawBytes);
    return spki === ecPrivSeq.rawBytes ? root.rawBytes : spki;
  }
  return root.rawBytes;
}

/**
 * Extracts the SubjectPublicKeyInfo (SPKI) DER bytes from a CSR, Certificate,
 * SPKI Public Key, PKCS#1 Public Key, PKCS#8 Private Key, PKCS#1 RSA Private Key,
 * or SEC1 EC Private Key.
 */
export function extractSpkiBytesFromPemOrDer(input: string | Uint8Array): Uint8Array {
  const blocks = autoDetectPemOrDer(input);
  if (blocks.length === 0) {
    throw new Error('No valid PEM or DER structure found.');
  }
  const block = blocks[0];
  const root = parseDerTree(block.derBytes);

  if (block.label === 'RSA PUBLIC KEY') {
    const algSeq = encodeDerSequence([
      encodeDerOid('1.2.840.113549.1.1.1'),
      encodeDerNull(),
    ]);
    return encodeDerSequence([algSeq, encodeDerBitString(root.rawBytes, 0)]);
  }
  if (block.label.includes('PUBLIC KEY')) {
    return root.rawBytes;
  }
  if (block.label === 'RSA PRIVATE KEY') {
    return extractSpkiFromPkcs1RsaNode(root);
  }
  if (block.label === 'EC PRIVATE KEY') {
    return extractSpkiFromSec1EcNode(root);
  }
  if (block.label.includes('PRIVATE KEY')) {
    return extractSpkiFromPkcs8Node(root);
  }
  return decodePkiInput(input)[0].publicKey.spkiDerBytes;
}

/** Compares multiple PEM/DER items (Cert, CSR, Key) by their SPKI SHA-256 digest. */
export async function matchPkiArtifacts(
  items: ReadonlyArray<{ label: string; pemOrDer: string | Uint8Array }>,
  subtle: SubtleCrypto = globalThis.crypto.subtle,
): Promise<{
  allMatch: boolean;
  entries: Array<{ label: string; spkiSha256Hex: string }>;
}> {
  const entries: Array<{ label: string; spkiSha256Hex: string }> = [];
  for (const item of items) {
    const spkiBytes = extractSpkiBytesFromPemOrDer(item.pemOrDer);
    const digestBuf = await subtle.digest('SHA-256', spkiBytes as BufferSource);
    entries.push({
      label: item.label,
      spkiSha256Hex: bytesToHex(new Uint8Array(digestBuf)),
    });
  }
  const uniqueHashes = new Set(entries.map((e) => e.spkiSha256Hex));
  return {
    allMatch: entries.length >= 2 && uniqueHashes.size === 1,
    entries,
  };
}

function buildDeterministicRsaSpkiDer(bits = 2048): Uint8Array {
  const byteLen = bits / 8;
  const modulus = new Uint8Array(byteLen);
  modulus[0] = 0xba;
  for (let i = 1; i < byteLen - 1; i++) {
    modulus[i] = (i * 37 + 19) & 0xff;
  }
  modulus[byteLen - 1] = 0x89;
  const rsaPubSeq = encodeDerSequence([
    encodeDerInteger(modulus),
    encodeDerInteger(new Uint8Array([0x01, 0x00, 0x01])),
  ]);
  const algId = encodeDerSequence([
    encodeDerOid('1.2.840.113549.1.1.1'),
    encodeDerNull(),
  ]);
  return encodeDerSequence([algId, encodeDerBitString(rsaPubSeq, 0)]);
}

function buildSampleCsrPem(): string {
  const spki = buildDeterministicRsaSpkiDer(2048);
  const reqInfo = buildCertificationRequestInfoDer(
    {
      commonName: 'app.example.com',
      sans: ['app.example.com', 'api.example.com', '192.0.2.10'],
      organization: 'Example Cloud Inc.',
      organizationalUnit: 'Platform Security',
      locality: 'Paris',
      state: 'Ile-de-France',
      country: 'FR',
      algorithm: 'RSA-2048',
    },
    spki,
  );
  const fakeSig = new Uint8Array(256).fill(0x4a);
  const csrDer = wrapSignedCsrDer(reqInfo, 'RSA-2048', fakeSig);
  return encodePemBlock('CERTIFICATE REQUEST', csrDer);
}

function buildSampleCertificatePem(): string {
  const versionExplicit0 = encodeDerContextTag(0, encodeDerInteger(new Uint8Array([2])), true);
  const serialDer = encodeDerInteger(new Uint8Array([0x04, 0x91, 0xa2, 0xc3, 0xe4, 0xf5]));
  const sigAlgDer = encodeDerSequence([encodeDerOid('1.2.840.10045.4.3.2')]);
  const issuerDer = buildDistinguishedNameDer({
    country: 'US',
    state: 'California',
    locality: 'San Francisco',
    organization: 'Example Trust CA',
    organizationalUnit: 'Public TLS PKI',
    commonName: 'Example Trust TLS CA G3',
  });
  const validityDer = encodeDerSequence([
    encodeDerUtcTime('250101000000Z'),
    encodeDerUtcTime('260115235959Z'),
  ]);
  const subjectDer = buildDistinguishedNameDer({
    country: 'FR',
    state: 'Ile-de-France',
    locality: 'Paris',
    organization: 'Example Cloud Inc.',
    organizationalUnit: 'Edge Security',
    commonName: 'app.example.com',
  });
  const ecAlgId = encodeDerSequence([
    encodeDerOid('1.2.840.10045.2.1'),
    encodeDerOid('1.2.840.10045.3.1.7'),
  ]);
  const ecPoint = new Uint8Array(65);
  ecPoint[0] = 0x04;
  for (let i = 1; i < 65; i++) ecPoint[i] = (i * 13) & 0xff;
  const spkiDer = encodeDerSequence([ecAlgId, encodeDerBitString(ecPoint, 0)]);

  const sanExt = encodeDerSequence([
    encodeDerOid('2.5.29.17'),
    encodeDerOctetString(
      encodeDerSequence([
        encodeDerContextTag(2, new TextEncoder().encode('app.example.com'), false),
        encodeDerContextTag(2, new TextEncoder().encode('*.example.com'), false),
        encodeDerContextTag(6, new TextEncoder().encode('https://example.com/ca'), false),
      ]),
    ),
  ]);
  const bcExt = encodeDerSequence([
    encodeDerOid('2.5.29.19'),
    encodeDerOctetString(
      encodeDerSequence([
        encodeDerTlv(0x01, new Uint8Array([0xff])),
        encodeDerInteger(new Uint8Array([0])),
      ]),
    ),
  ]);
  const kuExt = encodeDerSequence([
    encodeDerOid('2.5.29.15'),
    encodeDerOctetString(encodeDerBitString(new Uint8Array([0xa0]), 5)),
  ]);
  const ekuExt = encodeDerSequence([
    encodeDerOid('2.5.29.37'),
    encodeDerOctetString(
      encodeDerSequence([
        encodeDerOid('1.3.6.1.5.5.7.3.1'),
        encodeDerOid('1.3.6.1.5.5.7.3.2'),
      ]),
    ),
  ]);
  const extsContext3 = encodeDerContextTag(
    3,
    encodeDerSequence([sanExt, bcExt, kuExt, ekuExt]),
    true,
  );

  const tbsDer = encodeDerSequence([
    versionExplicit0,
    serialDer,
    sigAlgDer,
    issuerDer,
    validityDer,
    subjectDer,
    spkiDer,
    extsContext3,
  ]);
  const sigBits = encodeDerBitString(
    rawEcdsaSignatureToDer(new Uint8Array(64).fill(0x3c)),
    0,
  );
  const certDer = encodeDerSequence([
    tbsDer,
    sigAlgDer,
    sigBits,
  ]);
  return encodePemBlock('CERTIFICATE', certDer);
}

export const SAMPLE_CSR_PEM: string = buildSampleCsrPem();
export const SAMPLE_CERT_PEM: string = buildSampleCertificatePem();

const VALID_TABS = new Set<string>(['decode', 'generate', 'match']);

/** Parses the `?tab=decode|generate|match` query parameter from a URL search string. */
export function parseCsrDecoderUrlTab(search: string): CsrDecoderTab {
  const params = new URLSearchParams(search);
  const raw = (params.get('tab') ?? '').toLowerCase();
  return VALID_TABS.has(raw) ? (raw as CsrDecoderTab) : 'decode';
}
