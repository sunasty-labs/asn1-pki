#!/usr/bin/env node
import fs from 'node:fs';
import {
  SAMPLE_CERT_PEM,
  SAMPLE_CSR_PEM,
  decodePkiInput,
} from '../dist/index.js';

function printHelp() {
  process.stdout.write(`asn1-pki - Zero-dependency ASN.1/DER, X.509 & PKCS#10 CSR inspector CLI

Usage:
  asn1-pki <cert-or-csr.pem|der> [--json]
  asn1-pki --sample [csr|cert] [--json]
  cat cert.pem | asn1-pki --stdin [--json]

Options:
  --sample [k]  Inspect built-in PEM sample (csr or cert, default csr)
  --stdin       Read PEM or DER bytes from standard input
  --json        Output decoded artifact(s) and CA/B Forum lint warnings as JSON
  -h, --help    Show this help message
`);
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
  printHelp();
  process.exit(0);
}

let input;
const sampleIdx = args.indexOf('--sample');
if (sampleIdx !== -1) {
  const kind = args[sampleIdx + 1]?.toLowerCase();
  input = kind === 'cert' ? SAMPLE_CERT_PEM : SAMPLE_CSR_PEM;
} else if (args.includes('--stdin') || args.includes('-')) {
  input = new Uint8Array(fs.readFileSync(0));
} else {
  const fileArg = args.find((a) => !a.startsWith('-'));
  if (!fileArg) {
    printHelp();
    process.exit(1);
  }
  input = new Uint8Array(fs.readFileSync(fileArg));
}

const decodedList = decodePkiInput(input);
const serializable = decodedList.map((decoded) => ({
  kind: decoded.kind,
  subject: decoded.subject,
  issuer: decoded.issuer,
  serialNumberHex: decoded.serialNumberHex,
  notBeforeIso: decoded.notBeforeIso,
  notAfterIso: decoded.notAfterIso,
  daysRemaining: decoded.daysRemaining,
  validityDaysTotal: decoded.validityDaysTotal,
  signatureAlgorithm: decoded.signatureAlgorithm,
  publicKey: {
    algorithm: decoded.publicKey.algorithm,
    keySizeBits: decoded.publicKey.keySizeBits,
    curveOrExponent: decoded.publicKey.curveOrExponent,
  },
  sans: decoded.sans,
  basicConstraints: decoded.basicConstraints,
  keyUsage: decoded.keyUsage,
  extKeyUsage: decoded.extKeyUsage,
  derByteLength: decoded.derBytes.length,
  warnings: decoded.warnings,
}));

if (args.includes('--json')) {
  process.stdout.write(JSON.stringify(serializable.length === 1 ? serializable[0] : serializable, null, 2) + '\n');
} else {
  for (const item of serializable) {
    const sanList = item.sans.map((s) => `${s.type}:${s.value}`).join(', ') || 'none';
    const lines = [
      `Artifact: ${item.kind}`,
      `Subject:  CN=${item.subject.CN || '-'} | O=${item.subject.O || '-'} | C=${item.subject.C || '-'}`,
      ...(item.issuer ? [`Issuer:   CN=${item.issuer.CN || '-'} | O=${item.issuer.O || '-'}`] : []),
      `PubKey:   ${item.publicKey.algorithm}${item.publicKey.keySizeBits ? ` (${item.publicKey.keySizeBits} bits)` : ''}`,
      `SigAlg:   ${item.signatureAlgorithm}`,
      `SANs:     ${sanList}`,
      `Lint:     ${item.warnings.length} warning(s)`,
    ];
    process.stdout.write(lines.join('\n') + '\n');
  }
}
