/**
 * csr-decoder-options.ts — Pure X.509 SSL Certificate & PKCS#10 CSR inspector,
 * CA/Browser Forum linter, PKCS#10 CSR builder, OpenSSL CLI generator, and
 * SPKI Key Matcher for `/csr-decoder`.
 *
 * Zero external dependencies — 100% unit-tested in Vitest.
 */
import { type Asn1Node } from './asn1-parser.js';
export type CsrDecoderTab = 'decode' | 'generate' | 'match';
/** Maximum CSR / X.509 / DER file size inspected in browser memory (5 MB). */
export declare const CSR_MAX_FILE_BYTES: number;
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
export type SanType = 'dNSName' | 'iPAddress' | 'rfc822Name' | 'uniformResourceIdentifier';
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
    readonly code: 'RSA_KEY_TOO_SMALL' | 'DEPRECATED_SHA1' | 'CN_MISSING_FROM_SAN' | 'VALIDITY_TOO_LONG';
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
    readonly basicConstraints: {
        readonly isCa: boolean;
        readonly pathLen: number | null;
    } | null;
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
/** Extracts a DistinguishedNameInfo from an X.501 Name SEQUENCE node. */
export declare function extractDistinguishedName(nameNode: Asn1Node | undefined): DistinguishedNameInfo;
/** Extracts PublicKeySummary from a SubjectPublicKeyInfo ASN.1 node. */
export declare function extractPublicKeySummary(spkiNode: Asn1Node): PublicKeySummary;
/** Formats a 16-byte IPv6 address per RFC 5952 (lowercase hex + longest `::` compression). */
export declare function formatIpv6BytesRfc5952(bytes: Uint8Array): string;
/** Runs CA/Browser Forum baseline requirements linting on a decoded CSR or Certificate. */
export declare function lintPkiArtifact(kind: 'csr' | 'certificate', subject: DistinguishedNameInfo, sans: readonly SanEntry[], publicKey: PublicKeySummary, signatureAlgorithm: string, validityDaysTotal: number | null): CabLintWarning[];
/**
 * Decodes one or more PEM or DER CSR / X.509 Certificate inputs into structured
 * `DecodedPkiArtifact` records.
 */
export declare function decodePkiInput(input: string | Uint8Array, nowMs?: number): DecodedPkiArtifact[];
/** Encodes a Distinguished Name SEQUENCE from CSR generation form fields. */
export declare function buildDistinguishedNameDer(input: Pick<CsrGenerateInput, 'country' | 'state' | 'locality' | 'organization' | 'organizationalUnit' | 'commonName'>): Uint8Array;
/** Builds the ASN.1 DER `CertificationRequestInfo` structure for PKCS#10 signing. */
export declare function buildCertificationRequestInfoDer(input: CsrGenerateInput, spkiDerBytes: Uint8Array): Uint8Array;
/** Converts a raw WebCrypto ECDSA (r || s) signature into ASN.1 DER SEQUENCE { r, s }. */
export declare function rawEcdsaSignatureToDer(rawSig: Uint8Array): Uint8Array;
/** Wraps a `CertificationRequestInfo` and signature bytes into a complete PKCS#10 CSR DER. */
export declare function wrapSignedCsrDer(certReqInfoDer: Uint8Array, algorithm: CsrKeyAlgorithm, signatureBytes: Uint8Array): Uint8Array;
/** Generates the equivalent OpenSSL CLI command for a CSR configuration. */
export declare function buildOpenSslReqCommand(input: CsrGenerateInput): string;
export declare function buildWebCryptoKeyParams(algorithm: CsrKeyAlgorithm): {
    keyGenParams: RsaHashedKeyGenParams | EcKeyGenParams;
    signParams: AlgorithmIdentifier | EcdsaParams;
};
/** Generates a real signed PKCS#10 CSR and PKCS#8 Private Key using WebCrypto. */
export declare function generateCsrWithWebCrypto(input: CsrGenerateInput, subtle?: SubtleCrypto): Promise<{
    csrPem: string;
    csrDer: Uint8Array;
    privateKeyPem: string;
    publicKeySpkiDer: Uint8Array;
    openSslCommand: string;
}>;
/** Computes SHA-256, SHA-1, and SPKI SHA-256 hex fingerprints using WebCrypto. */
export declare function computeFingerprints(derBytes: Uint8Array, spkiDerBytes: Uint8Array, subtle?: SubtleCrypto): Promise<PkiFingerprints>;
/**
 * Extracts the SubjectPublicKeyInfo (SPKI) DER bytes from a CSR, Certificate,
 * SPKI Public Key, PKCS#1 Public Key, PKCS#8 Private Key, PKCS#1 RSA Private Key,
 * or SEC1 EC Private Key.
 */
export declare function extractSpkiBytesFromPemOrDer(input: string | Uint8Array): Uint8Array;
/** Compares multiple PEM/DER items (Cert, CSR, Key) by their SPKI SHA-256 digest. */
export declare function matchPkiArtifacts(items: ReadonlyArray<{
    label: string;
    pemOrDer: string;
}>, subtle?: SubtleCrypto): Promise<{
    allMatch: boolean;
    entries: Array<{
        label: string;
        spkiSha256Hex: string;
    }>;
}>;
export declare const SAMPLE_CSR_PEM: string;
export declare const SAMPLE_CERT_PEM: string;
/** Parses the `?tab=decode|generate|match` query parameter from a URL search string. */
export declare function parseCsrDecoderUrlTab(search: string): CsrDecoderTab;
