# asn1-pki

[![CI](https://github.com/sunasty-labs/asn1-pki/actions/workflows/ci.yml/badge.svg)](https://github.com/sunasty-labs/asn1-pki/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)

Zero-dependency TypeScript/ESM **ASN.1/DER** decoder & encoder, **X.509** certificate & **PKCS#10 CSR** inspector, **CA/Browser Forum** linter, SPKI key matcher, and **WebCrypto CSR generator**.

> **Live zero-upload browser demo**: [sunasty.com/csr-decoder/](https://sunasty.com/csr-decoder/) (runs 100% locally in your browser without ever uploading private keys).

## Features

- **ASN.1 DER tree engine**: Strict length/bounds checking, universal and context-specific tags, OID dictionary resolution (`resolveOidName`), and full DER TLV/SEQUENCE/SET/Integer/UTF8/UTCTime encoding.
- **X.509 & PKCS#10 CSR inspection**: Extracts Subject/Issuer DNs, SANs (DNS, IPv4/IPv6 RFC 5952, email, URI), RSA/ECDSA/Ed25519 public keys, Basic Constraints, Key Usage, and Extended Key Usage.
- **CA/Browser Forum linting**: Flags SHA-1 signatures, undersized RSA keys (`< 2048` bits), missing SANs, wildcard issues, and excessive validity periods (`lintPkiArtifact`).
- **WebCrypto CSR generation & key matching**: Generate signed RSA-2048/4096 or ECDSA-P256/P384 CSRs (`generateCsrWithWebCrypto`) and match certificates/CSRs/private keys by SPKI SHA-256 fingerprint (`matchPkiArtifacts`).
- **Zero runtime dependencies**: Works in Node.js 18+, Deno, Bun, Web Workers, and browsers.

## Installation

```bash
npm install asn1-pki
```

Or via JSR:

```bash
npx jsr add @sunasty/asn1-pki
```

## Programmatic Usage

```ts
import {
  SAMPLE_CSR_PEM,
  decodePkiInput,
  computeFingerprints,
} from 'asn1-pki';

const [artifact] = decodePkiInput(SAMPLE_CSR_PEM);
const fingerprints = await computeFingerprints(
  artifact.derBytes,
  artifact.publicKey.spkiDerBytes,
);

console.log(artifact.subject.CN, artifact.sans, artifact.warnings, fingerprints.sha256Hex);
```

## CLI Usage

```bash
npx asn1-pki server.csr.pem
npx asn1-pki certificate.pem --json
npx asn1-pki --sample cert
cat request.csr | npx asn1-pki --stdin --json
```

## Security & Governance

- Zero network access, private keys never leave memory.
- Governed by [Sunasty Labs Contributing Guidelines](https://github.com/sunasty-labs/.github/blob/main/CONTRIBUTING.md) and [Security Policy](https://github.com/sunasty-labs/.github/blob/main/SECURITY.md).
- Licensed under the [MIT License](./LICENSE).
