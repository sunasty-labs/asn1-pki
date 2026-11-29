# asn1-pki

[![npm version](https://img.shields.io/npm/v/asn1-pki.svg)](https://www.npmjs.com/package/asn1-pki)
[![JSR](https://jsr.io/badges/@sunasty/asn1-pki)](https://jsr.io/@sunasty/asn1-pki)
[![CI](https://github.com/sunasty-labs/asn1-pki/actions/workflows/ci.yml/badge.svg)](https://github.com/sunasty-labs/asn1-pki/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)

Zero-dependency TypeScript/ESM library and CLI for decoding and encoding **ASN.1 DER**, inspecting **X.509 certificates** and **PKCS#10 CSRs** (PEM/DER), running **CA/Browser Forum** baseline lint checks, matching SPKI keys, and generating CSRs via standard **WebCrypto** (`SubtleCrypto`).

- **Documentation**: [asn1-pki Reference](https://sunasty-docs.readthedocs.io/en/latest/packages/javascript-asn1-pki/)
- **Live Browser Demo**: [sunasty.com/csr-decoder/](https://sunasty.com/csr-decoder/) (runs locally without uploading keys)
- **Agent Skill (`agentskills.io`)**: `npx skills add sunasty-labs/skills --skill asn1-pki`

## Installation

```bash
# npm (Node.js / bundlers)
npm install asn1-pki

# JSR (@sunasty/asn1-pki for Deno / Bun / Node)
npx jsr add @sunasty/asn1-pki
deno add jsr:@sunasty/asn1-pki
```

## Programmatic Usage

```ts
import {
  SAMPLE_CSR_PEM,
  decodePkiInput,
  computeFingerprints,
  generateCsrWithWebCrypto,
  matchPkiArtifacts,
} from 'asn1-pki'; // or '@sunasty/asn1-pki' on JSR

const [artifact] = decodePkiInput(SAMPLE_CSR_PEM);
const fingerprints = await computeFingerprints(
  artifact.derBytes,
  artifact.publicKey.spkiDerBytes,
);

console.log(artifact.subject.CN, artifact.sans, artifact.warnings, fingerprints.sha256Hex);

const generated = await generateCsrWithWebCrypto({
  commonName: 'api.example.com',
  sans: ['api.example.com', '*.example.com'],
  organization: 'Example Corp',
  organizationalUnit: 'Platform',
  locality: 'Paris',
  state: 'IDF',
  country: 'FR',
  algorithm: 'ECDSA-P256',
});

const match = await matchPkiArtifacts([
  { label: 'CSR', pemOrDer: generated.csrPem },
  { label: 'Private Key', pemOrDer: generated.privateKeyPem },
]);
console.log(match.allMatch, match.entries);
```

## CLI Usage

```bash
npx asn1-pki server.csr.pem
npx asn1-pki certificate.pem --json
npx asn1-pki --sample cert --json
cat request.csr | npx asn1-pki --stdin --json
cat request.csr | npx asn1-pki - --json
```

## Exported API

| Export | Description |
| :--- | :--- |
| `decodePkiInput(input, nowMs?)` | Parses one or more PEM blocks or DER `Uint8Array` bytes into `DecodedPkiArtifact[]` (`'csr'` or `'certificate'`) with `warnings`. |
| `lintPkiArtifact(...)` | Checks `RSA_KEY_TOO_SMALL`, `DEPRECATED_SHA1`, `CN_MISSING_FROM_SAN`, and `VALIDITY_TOO_LONG`. |
| `generateCsrWithWebCrypto(input, subtle?)` | Generates a PKCS#8 private key and signed PKCS#10 CSR (`RSA-2048/4096`, `ECDSA-P256/P384`). |
| `computeFingerprints(derBytes, spkiDerBytes, subtle?)` | Computes `sha256Hex`, `sha1Hex`, and `spkiSha256Hex`. |
| `matchPkiArtifacts(items, subtle?)` | Compares SPKI SHA-256 hashes across `{ label: string; pemOrDer: string \| Uint8Array }` certificates, CSRs, public keys, and unencrypted private keys. |
| `extractSpkiBytesFromPemOrDer`, `autoDetectPemOrDer`, `extractPemBlocks`, `encodePemBlock` | PEM/DER normalization and SPKI extraction helpers. |
| `parseDerTree`, `parseDerNode`, `decodeOid`, `encodeOid`, `decodeAsn1Time`, `resolveOidName`, `OID_DICTIONARY` | Low-level ASN.1 DER TLV parser, OID codec, and time utilities. |
| `encodeDerSequence`, `encodeDerSet`, `encodeDerInteger`, `encodeDerBitString`, `encodeDerOctetString`, `encodeDerOid`, `encodeDerUtf8String`, `encodeDerPrintableString`, `encodeDerUtcTime`, `encodeDerNull`, `encodeDerContextTag`, `encodeDerTlv` | Zero-dependency DER encoding primitives. |
| `buildOpenSslReqCommand`, `SAMPLE_CSR_PEM`, `SAMPLE_CERT_PEM` | OpenSSL CLI command builder and built-in CSR/certificate samples. |

## Scope and Limitations

- **Zero network / no trust-store validation**: Does not perform OCSP/CRL fetches or validate chain signatures against OS/browser root CAs.
- **Unencrypted keys**: Does not decrypt passphrase-protected `ENCRYPTED PRIVATE KEY` PKCS#8 PEM blocks.

## Security & Governance

- Zero network calls, telemetry, or lifecycle install scripts.
- Governed by [Sunasty Labs Contributing Guidelines](https://github.com/sunasty-labs/.github/blob/main/CONTRIBUTING.md) and [Security Policy](https://github.com/sunasty-labs/.github/blob/main/SECURITY.md).
- Licensed under the [MIT License](./LICENSE).
