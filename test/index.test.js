import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { webcrypto } from 'node:crypto';
import {
  SAMPLE_CERT_PEM,
  SAMPLE_CSR_PEM,
  computeFingerprints,
  decodeOid,
  decodePkiInput,
  encodeDerOid,
  encodeDerSequence,
  encodeDerUtf8String,
  encodeOid,
  generateCsrWithWebCrypto,
  matchPkiArtifacts,
  parseDerTree,
  resolveOidName,
} from '../dist/index.js';

test('encodes and decodes ASN.1 DER nodes and OIDs', () => {
  const oidBytes = encodeOid('1.2.840.113549.1.1.11');
  assert.equal(decodeOid(oidBytes), '1.2.840.113549.1.1.11');
  assert.equal(resolveOidName('1.2.840.113549.1.1.11'), 'sha256WithRSAEncryption');

  const seq = encodeDerSequence([encodeDerOid('2.5.4.3'), encodeDerUtf8String('sunasty.com')]);
  const tree = parseDerTree(seq);
  assert.equal(tree.tagName, 'SEQUENCE');
  assert.equal(tree.children.length, 2);
  assert.equal(tree.children[1].decodedText, 'sunasty.com');

  assert.throws(() => parseDerTree(new Uint8Array([0x30, 0x84, 0xff, 0xff])), /truncated|bounds|length|exceeds/i);
});

test('decodes built-in CSR & X.509 PEM samples and includes CA/B Forum lint warnings', () => {
  const [csr] = decodePkiInput(SAMPLE_CSR_PEM);
  assert.equal(csr.kind, 'csr');
  assert.ok(csr.subject.CN.length > 0);
  assert.ok(Array.isArray(csr.warnings));

  const [cert] = decodePkiInput(SAMPLE_CERT_PEM);
  assert.equal(cert.kind, 'certificate');
  assert.ok(cert.issuer);
});

test('generates WebCrypto ECDSA-P256 CSR, computes fingerprints, and matches SPKI', async () => {
  const subtle = globalThis.crypto?.subtle || webcrypto.subtle;
  const generated = await generateCsrWithWebCrypto(
    {
      algorithm: 'ECDSA-P256',
      commonName: 'test.sunasty.com',
      organization: 'Sunasty Labs',
      organizationalUnit: '',
      locality: 'Strasbourg',
      state: '',
      country: 'FR',
      sans: ['test.sunasty.com', '2001:db8::1'],
    },
    subtle,
  );
  assert.match(generated.csrPem, /BEGIN CERTIFICATE REQUEST/);

  const [decoded] = decodePkiInput(generated.csrPem);
  assert.equal(decoded.subject.CN, 'test.sunasty.com');
  assert.equal(decoded.sans.some((s) => s.value === 'test.sunasty.com'), true);

  const fp = await computeFingerprints(decoded.derBytes, decoded.publicKey.spkiDerBytes, subtle);
  assert.equal(fp.sha256Hex.replace(/:/g, '').length, 64);

  const match = await matchPkiArtifacts(
    [
      { label: 'CSR-PEM', pemOrDer: generated.csrPem },
      { label: 'CSR-DER', pemOrDer: decoded.derBytes },
      { label: 'Key', pemOrDer: generated.privateKeyPem },
    ],
    subtle,
  );
  assert.equal(match.allMatch, true);
  assert.equal(match.entries.length, 3);
});

test('CLI inspects built-in CSR and Certificate samples in JSON mode', () => {
  const out = execFileSync(process.execPath, ['bin/cli.js', '--sample', 'cert', '--json'], {
    encoding: 'utf8',
  });
  const parsed = JSON.parse(out);
  assert.equal(parsed.kind, 'certificate');
  assert.ok(parsed.derByteLength > 0);
});
