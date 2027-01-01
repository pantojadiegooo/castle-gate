/**
 * Castle Gate — Adversarial verification suite (audit 2026-12-28, findings 10–14)
 *
 * Every test reproduces an attack that used to produce VALID / PASSED and asserts that it
 * now fails closed (INVALID, non-zero exit, or BLOCKED). Positive controls make sure the
 * legitimate path still works, so the suite cannot pass by rejecting everything.
 */

'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

const gate = require('../castle-gate/index');
const evidenceHelpers = require('./helpers/complete-evidence.cjs');
const { verifyAssuranceArtifact } = require('../castle-gate/verifier/castle-verify');
const { verifyReleaseCertificate } = require('../castle-gate/engine/release-authorizer');
const { createDsseEnvelope, createInTotoStatement } = require('../castle-gate/crypto/dsse');
const { TrustAnchorStore } = require('../castle-gate/crypto/trust-anchor');
const { createRevocationManifest, checkKeyRevocationStatus } = require('../castle-gate/crypto/key-revocation');
const { createWaiver, validateWaiver, applyWaivers } = require('../castle-gate/policy/waiver-manager');
const { ApproverTrustRing } = require('../castle-gate/policy/approver-trust-ring');

const ROOT = path.resolve(__dirname, '..');
const VERIFY_BIN = path.join(ROOT, 'bin', 'castle-verify.js');
const COMMIT = '0123456789abcdef0123456789abcdef01234567';
const DAY = 24 * 60 * 60 * 1000;

let workDir;
let official;   // the operator's real release key
let attacker;   // a key the attacker controls
let revAuthority;

function write(name, obj) {
  const p = path.join(workDir, name);
  fs.writeFileSync(p, typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2), 'utf8');
  return p;
}

function writeKey(name, pem) {
  return write(name, pem);
}

function digestOf(obj) {
  return crypto.createHash('sha256').update(gate.canonicalize(obj), 'utf8').digest('hex');
}

/** Builds a certificate payload the way the release authorizer does. */
function certPayload(overrides = {}) {
  const issued = overrides.issued_at || new Date().toISOString();
  return {
    schema_version: '2.0.0-assurance',
    certificate_id: `REL-CERT-C4-${Math.random().toString(16).slice(2)}`,
    authorization_status: 'AUTHORIZED_FOR_RELEASE',
    issued_at: issued,
    expires_at: new Date(Date.parse(issued) + 30 * DAY).toISOString(),
    nonce: crypto.randomBytes(8).toString('hex'),
    target_system: { name: 'owner/repo', environment: 'production', commit_sha: COMMIT },
    governance: { gate_level: 'C4', policy_reference: { policy_id: 'POL-C4', policy_sha256: 'p'.repeat(64) } },
    metrics_summary: { gate_breakers_status: 'CLEARED' },
    ...overrides
  };
}

/** Signs a payload with `keys` and attaches an integrity block (optionally lying about key id / key). */
function signCert(payload, keys, extra = {}) {
  const sig = gate.signPayload(payload, keys.privateKeyPem);
  return {
    ...payload,
    integrity: {
      canonical_algorithm: 'RFC-8785-JCS',
      digest_algorithm: 'SHA-256',
      certificate_digest: sig.canonical_sha256,
      signature_mode: 'ED25519_ASYMMETRIC_SIGNED',
      pki_signature_extension: {
        enabled: true,
        algorithm: 'ed25519',
        key_id: extra.claimKeyId || sig.key_id,
        signature_base64: sig.signature_base64,
        public_key_pem: extra.embedPublicKey || null
      }
    }
  };
}

function runCli(args) {
  return spawnSync(process.execPath, [VERIFY_BIN, ...args], { encoding: 'utf8', env: {} });
}

describe('Castle Gate — Adversarial verification (findings 10–14)', () => {
  before(() => {
    workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-adversarial-'));
    official = gate.generateKeyPair();
    attacker = gate.generateKeyPair();
    revAuthority = gate.generateKeyPair();
  });

  after(() => {
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  // ---------------------------------------------------------------------------
  // Positive control
  // ---------------------------------------------------------------------------
  it('control: a correctly signed, authorized, fresh, commit-bound certificate is VALID (CLI exit 0)', () => {
    const certPath = write('good.json', signCert(certPayload(), official));
    const keyPath = writeKey('official.pub.pem', official.publicKeyPem);

    const res = verifyAssuranceArtifact({ artifactPath: certPath, publicKeyPath: keyPath, expectedCommit: COMMIT, expectedPolicyHash: 'p'.repeat(64) });
    assert.strictEqual(res.status, 'VALID', res.details.join('\n'));
    assert.strictEqual(res.metadata.release_authorized, true);
    assert.strictEqual(res.metadata.trust_chain.signing_key_id, official.keyId);

    const cli = runCli(['--cert', certPath, '--key', keyPath, '--commit', COMMIT]);
    assert.strictEqual(cli.status, 0, cli.stdout + cli.stderr);
  });

  it('control: the real engine certificate (scan with key) verifies with --key and --commit', () => {
    // Complete evidence: since the fail-closed engine hardening an empty directory earns no certificate.
    const passDir = evidenceHelpers.makeCleanSourceDir('castle-verify-pass-');
    const scan = evidenceHelpers.cleanCompleteScan(passDir);
    const exec = gate.executeCastleGate({
      target_system: { name: 'owner/repo', environment: 'production', source_dir: passDir },
      gate_level: 'C1',
      commit_sha: COMMIT,
      raw_evidence: scan.raw_evidence,
      gate_evidence: scan.gate_evidence,
      detailed_findings: scan.detailed_findings,
      private_key_pem: official.privateKeyPem,
      public_key_pem: official.publicKeyPem
    });
    assert.ok(exec.release_certificate, 'engine must issue a certificate for this control');
    assert.ok(exec.release_certificate.expires_at, 'signer must now emit a signed expires_at');
    const certPath = write('engine-cert.json', exec.release_certificate);
    const cli = runCli(['--cert', certPath, '--key', writeKey('official2.pub.pem', official.publicKeyPem), '--commit', COMMIT]);
    assert.strictEqual(cli.status, 0, cli.stdout + cli.stderr);
  });

  // ---------------------------------------------------------------------------
  // Finding 10 — forged certificates
  // ---------------------------------------------------------------------------
  it('attack: forged digest-only (unsigned) certificate is INVALID, with and without --key', () => {
    const payload = certPayload();
    const forged = { ...payload, integrity: { certificate_digest: digestOf(payload) } };
    const certPath = write('forged-digest-only.json', forged);

    const noKey = verifyAssuranceArtifact({ artifactPath: certPath, expectedCommit: COMMIT });
    assert.strictEqual(noKey.status, 'INVALID');
    assert.ok(noKey.details.some(d => /UNSIGNED/.test(d)));

    const withKey = verifyAssuranceArtifact({ artifactPath: certPath, publicKeyPem: official.publicKeyPem, expectedCommit: COMMIT });
    assert.strictEqual(withKey.status, 'INVALID');

    assert.strictEqual(runCli(['--cert', certPath, '--commit', COMMIT]).status, 1);
    assert.strictEqual(runCli(['--cert', certPath, '--key', writeKey('k1.pem', official.publicKeyPem), '--commit', COMMIT]).status, 1);
  });

  it('attack: certificate signed by attacker with the attacker key embedded and no --key is INVALID (exit 1)', () => {
    const forged = signCert(certPayload(), attacker, { embedPublicKey: attacker.publicKeyPem });
    const certPath = write('embedded-key.json', forged);

    const res = verifyAssuranceArtifact({ artifactPath: certPath, expectedCommit: COMMIT });
    assert.strictEqual(res.status, 'INVALID');
    assert.ok(res.details.some(d => /no operator-supplied verification key/.test(d)));

    const cli = runCli(['--cert', certPath, '--commit', COMMIT]);
    assert.strictEqual(cli.status, 1, 'signed certificate with no operator key must exit 1, not warn');

    const withOfficial = verifyAssuranceArtifact({ artifactPath: certPath, publicKeyPem: official.publicKeyPem });
    assert.strictEqual(withOfficial.status, 'INVALID');
  });

  it('attack: correctly signed BLOCKED certificate is INVALID with a distinct message', () => {
    const blocked = signCert(certPayload({ authorization_status: 'BLOCKED' }), official);
    const certPath = write('signed-blocked.json', blocked);
    const res = verifyAssuranceArtifact({ artifactPath: certPath, publicKeyPem: official.publicKeyPem, expectedCommit: COMMIT });
    assert.strictEqual(res.status, 'INVALID');
    assert.ok(res.details.some(d => /NOT a release authorization/.test(d)));
    assert.strictEqual(res.metadata.release_authorized, false);
    assert.strictEqual(runCli(['--cert', certPath, '--key', writeKey('k2.pem', official.publicKeyPem)]).status, 1);
  });

  it('attack: signed BLOCKED evidence.json passed as a certificate is INVALID', () => {
    const evidencePayload = {
      schema_version: '2.0.0-assurance',
      evaluation_id: 'EVAL-1',
      timestamp: new Date().toISOString(),
      target_system: { name: 'owner/repo', environment: 'production', commit_sha: COMMIT },
      assessment: { gate_decision: 'BLOCKED' }
    };
    const evidence = { ...evidencePayload, integrity: { payload_sha256: digestOf(evidencePayload), signed: true, signature: gate.signPayload(evidencePayload, official.privateKeyPem) } };
    const p = write('evidence-as-cert.json', evidence);
    const asCert = verifyAssuranceArtifact({ artifactPath: p, publicKeyPem: official.publicKeyPem, expectedCommit: COMMIT });
    assert.strictEqual(asCert.status, 'INVALID');
    const asEvidence = verifyAssuranceArtifact({ artifactPath: p, artifactType: 'evidence', publicKeyPem: official.publicKeyPem, expectedCommit: COMMIT });
    assert.strictEqual(asEvidence.status, 'VALID', 'authentic evidence still verifies when explicitly requested');
    assert.strictEqual(asEvidence.metadata.release_authorized, false);
  });

  it('attack: expired certificate is INVALID; future-dated and stale legacy certificates too', () => {
    const issued = new Date(Date.now() - 40 * DAY).toISOString();
    const expired = signCert(certPayload({ issued_at: issued, expires_at: new Date(Date.now() - 10 * DAY).toISOString() }), official);
    const r1 = verifyAssuranceArtifact({ artifactPath: write('expired.json', expired), publicKeyPem: official.publicKeyPem });
    assert.strictEqual(r1.status, 'INVALID');
    assert.ok(r1.details.some(d => /EXPIRED/.test(d)));

    const future = signCert(certPayload({ issued_at: new Date(Date.now() + 60 * 60 * 1000).toISOString() }), official);
    const r2 = verifyAssuranceArtifact({ artifactPath: write('future.json', future), publicKeyPem: official.publicKeyPem });
    assert.strictEqual(r2.status, 'INVALID');
    assert.ok(r2.details.some(d => /future/.test(d)));

    const legacyPayload = certPayload({ issued_at: new Date(Date.now() - 31 * DAY).toISOString() });
    delete legacyPayload.expires_at;
    const r3 = verifyAssuranceArtifact({ artifactPath: write('legacy-stale.json', signCert(legacyPayload, official)), publicKeyPem: official.publicKeyPem });
    assert.strictEqual(r3.status, 'INVALID', 'legacy certificate without expires_at expires 30 days after issuance');

    const neverExpires = signCert(certPayload({ expires_at: 'never' }), official);
    const r4 = verifyAssuranceArtifact({ artifactPath: write('never.json', neverExpires), publicKeyPem: official.publicKeyPem });
    assert.strictEqual(r4.status, 'INVALID');
  });

  // ---------------------------------------------------------------------------
  // Finding 11 — trust anchor bypass
  // ---------------------------------------------------------------------------
  it('attack: attacker-signed certificate claiming the official key_id with --require-trust-anchor is INVALID', () => {
    const anchors = new TrustAnchorStore([{ public_key_pem: official.publicKeyPem }], { authority: 'Test Root' });
    const anchorPath = write('anchors.json', anchors.toJSON());
    const forged = signCert(certPayload(), attacker, { claimKeyId: official.keyId, embedPublicKey: attacker.publicKeyPem });
    const certPath = write('claims-official-keyid.json', forged);

    // Anchors only (no --key): the official anchored key does not verify the attacker signature.
    const r1 = verifyAssuranceArtifact({ artifactPath: certPath, trustAnchorPath: anchorPath, requireTrustAnchor: true });
    assert.strictEqual(r1.status, 'INVALID');

    // Attacker passes their own key: it verifies, but is not anchored -> INVALID.
    const r2 = verifyAssuranceArtifact({ artifactPath: certPath, publicKeyPem: attacker.publicKeyPem, trustAnchorPath: anchorPath, requireTrustAnchor: true });
    assert.strictEqual(r2.status, 'INVALID');
    assert.strictEqual(r2.metadata.trust_chain.signing_key_id, attacker.keyId, 'key id is derived from the verifying key, not the claim');

    const cli = runCli(['--cert', certPath, '--trust-anchor', anchorPath, '--require-trust-anchor']);
    assert.strictEqual(cli.status, 1);

    // --require-trust-anchor with no store at all
    const r3 = verifyAssuranceArtifact({ artifactPath: certPath, publicKeyPem: attacker.publicKeyPem, requireTrustAnchor: true });
    assert.strictEqual(r3.status, 'INVALID');

    // Control: the official certificate verifies against the anchor store alone.
    const good = write('anchored-good.json', signCert(certPayload(), official));
    const r4 = verifyAssuranceArtifact({ artifactPath: good, trustAnchorPath: anchorPath, requireTrustAnchor: true });
    assert.strictEqual(r4.status, 'VALID', r4.details.join('\n'));
  });

  it('attack: trust anchor entry whose key_id does not match its key is rejected', () => {
    assert.throws(() => new TrustAnchorStore([{ key_id: official.keyId, public_key_pem: attacker.publicKeyPem }]));
  });

  it('attack: DSSE envelope keyid is advisory — attacker envelope claiming the official keyid is INVALID', () => {
    const stmt = createInTotoStatement({ subjectName: 'app', predicate: { target_system: { commit_sha: COMMIT } } });
    const env = createDsseEnvelope(stmt, attacker.privateKeyPem, { keyId: official.keyId });
    const envPath = write('dsse-forged.json', env);
    const r = verifyAssuranceArtifact({ artifactPath: envPath, artifactType: 'attestation', publicKeyPem: official.publicKeyPem });
    assert.strictEqual(r.status, 'INVALID');
    // A DSSE envelope is never accepted as a release certificate.
    const asCert = verifyAssuranceArtifact({ artifactPath: write('dsse-good.json', createDsseEnvelope(stmt, official.privateKeyPem)), publicKeyPem: official.publicKeyPem });
    assert.strictEqual(asCert.status, 'INVALID');
    const res = gate.verifyDsseEnvelope(createDsseEnvelope(stmt, official.privateKeyPem, { keyId: 'ed25519:deadbeefdeadbeef' }), official.publicKeyPem);
    assert.strictEqual(res.valid, true);
    assert.strictEqual(res.keyid, official.keyId, 'returned keyid is derived from the verifying key');
  });

  // ---------------------------------------------------------------------------
  // Finding 12 — revocation
  // ---------------------------------------------------------------------------
  it('attack: key revoked for compromise + backdated issued_at is still INVALID', () => {
    const compromised = gate.generateKeyPair();
    const manifest = createRevocationManifest([{
      key_id: compromised.keyId,
      revocation_reason: 'KEY_COMPROMISE',
      revoked_at: new Date(Date.now() - 1 * DAY).toISOString(),
      scope: { invalidates_prior_certificates: false }
    }], revAuthority.privateKeyPem);
    const manifestPath = write('revocations.json', manifest);
    const backdated = new Date(Date.now() - 5 * DAY).toISOString();
    const certPath = write('backdated.json', signCert(certPayload({ issued_at: backdated }), compromised));

    const r = verifyAssuranceArtifact({
      artifactPath: certPath,
      publicKeyPem: compromised.publicKeyPem,
      revocationManifestPath: manifestPath,
      revocationAuthorityPublicKeyPem: revAuthority.publicKeyPem,
      requireRevocationCheck: true
    });
    assert.strictEqual(r.status, 'INVALID');
    assert.strictEqual(r.metadata.trust_chain.key_revocation.status, 'REVOKED');

    const cli = runCli(['--cert', certPath, '--key', writeKey('comp.pem', compromised.publicKeyPem),
      '--revocations', manifestPath, '--revocation-key', writeKey('rev.pem', revAuthority.publicKeyPem), '--require-revocation-check']);
    assert.strictEqual(cli.status, 1);

    // Control: routine rotation keeps historical validity for a (signed) pre-revocation certificate.
    const rotated = gate.generateKeyPair();
    const rotationManifest = createRevocationManifest([{
      key_id: rotated.keyId, revocation_reason: 'ROUTINE_ROTATION', revoked_at: new Date(Date.now() - 1 * DAY).toISOString()
    }], revAuthority.privateKeyPem);
    const ok = verifyAssuranceArtifact({
      artifactPath: write('rotated.json', signCert(certPayload({ issued_at: backdated }), rotated)),
      publicKeyPem: rotated.publicKeyPem,
      revocationManifest: rotationManifest,
      revocationAuthorityPublicKeyPem: revAuthority.publicKeyPem,
      requireRevocationCheck: true
    });
    assert.strictEqual(ok.status, 'VALID', ok.details.join('\n'));
    assert.strictEqual(ok.metadata.trust_chain.key_revocation.status, 'HISTORICAL_VALID_RETIRED');

    // Library level: unverified issued_at never earns historical validity.
    const lib = checkKeyRevocationStatus(rotated.keyId, backdated, rotationManifest, { authorityPublicKeyPem: revAuthority.publicKeyPem });
    assert.strictEqual(lib.valid, false);
  });

  it('attack: --require-revocation-check fails closed on missing/unsigned/forged manifest, missing authority key and unsigned cert', () => {
    const certPath = write('rev-target.json', signCert(certPayload(), official));
    const base = { artifactPath: certPath, publicKeyPem: official.publicKeyPem, requireRevocationCheck: true };

    const missing = verifyAssuranceArtifact({ ...base, revocationAuthorityPublicKeyPem: revAuthority.publicKeyPem });
    assert.strictEqual(missing.status, 'INVALID');

    const unsigned = createRevocationManifest([], null);
    const r2 = verifyAssuranceArtifact({ ...base, revocationManifest: unsigned, revocationAuthorityPublicKeyPem: revAuthority.publicKeyPem });
    assert.strictEqual(r2.status, 'INVALID');
    assert.ok(r2.details.some(d => /UNSIGNED/.test(d)));

    const forgedByAttacker = createRevocationManifest([], attacker.privateKeyPem);
    const r3 = verifyAssuranceArtifact({ ...base, revocationManifest: forgedByAttacker, revocationAuthorityPublicKeyPem: revAuthority.publicKeyPem });
    assert.strictEqual(r3.status, 'INVALID');

    const good = createRevocationManifest([], revAuthority.privateKeyPem);
    const r4 = verifyAssuranceArtifact({ ...base, revocationManifest: good });
    assert.strictEqual(r4.status, 'INVALID', 'no authority key supplied');

    const selfSigned = createRevocationManifest([], official.privateKeyPem);
    const r5 = verifyAssuranceArtifact({ ...base, revocationManifest: selfSigned, revocationAuthorityPublicKeyPem: official.publicKeyPem });
    assert.strictEqual(r5.status, 'INVALID', 'signer cannot vouch for its own non-revocation');

    const payload = certPayload();
    const unsignedCert = write('rev-unsigned.json', { ...payload, integrity: { certificate_digest: digestOf(payload) } });
    const r6 = verifyAssuranceArtifact({ artifactPath: unsignedCert, requireRevocationCheck: true, revocationManifest: good, revocationAuthorityPublicKeyPem: revAuthority.publicKeyPem });
    assert.strictEqual(r6.status, 'INVALID', 'no verified key id = INVALID, revocation never skipped');

    const r7 = verifyAssuranceArtifact({ ...base, revocationManifest: good, revocationAuthorityPublicKeyPem: revAuthority.publicKeyPem });
    assert.strictEqual(r7.status, 'VALID', r7.details.join('\n'));
  });

  // ---------------------------------------------------------------------------
  // Finding 13 — commit / policy binding & release authorizer
  // ---------------------------------------------------------------------------
  it('attack: certificate without commit verified with --commit is INVALID (also for policy hash)', () => {
    const payload = certPayload({ target_system: { name: 'owner/repo', environment: 'production' } });
    const certPath = write('no-commit.json', signCert(payload, official));
    const r = verifyAssuranceArtifact({ artifactPath: certPath, publicKeyPem: official.publicKeyPem, expectedCommit: COMMIT });
    assert.strictEqual(r.status, 'INVALID');
    assert.ok(r.details.some(d => /contains no commit/.test(d)));
    assert.strictEqual(runCli(['--cert', certPath, '--key', writeKey('k3.pem', official.publicKeyPem), '--commit', COMMIT]).status, 1);

    const noPolicy = signCert(certPayload({ governance: { gate_level: 'C4' } }), official);
    const r2 = verifyAssuranceArtifact({ artifactPath: write('no-policy.json', noPolicy), publicKeyPem: official.publicKeyPem, expectedPolicyHash: 'p'.repeat(64) });
    assert.strictEqual(r2.status, 'INVALID');

    // Conflicting commit fields: every commit recorded in the payload must match.
    const conflicting = signCert(certPayload({ provenance: { commit_sha: 'f'.repeat(40) } }), official);
    const r3 = verifyAssuranceArtifact({ artifactPath: write('conflict.json', conflicting), publicKeyPem: official.publicKeyPem, expectedCommit: COMMIT });
    assert.strictEqual(r3.status, 'INVALID');
  });

  it('attack: release-authorizer rejects legacy JSON.stringify digests and never uses the embedded key', () => {
    const payload = certPayload();
    const legacy = { ...payload, integrity: { certificate_digest: crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex') } };
    assert.strictEqual(verifyReleaseCertificate(legacy, official.publicKeyPem).valid, false);

    const embedded = signCert(payload, attacker, { embedPublicKey: attacker.publicKeyPem });
    assert.strictEqual(verifyReleaseCertificate(embedded).valid, false, 'no operator key = invalid, embedded key ignored');
    assert.strictEqual(verifyReleaseCertificate(embedded, official.publicKeyPem).valid, false);

    const good = signCert(payload, official);
    assert.strictEqual(verifyReleaseCertificate(good, official.publicKeyPem, { expectedCommit: COMMIT }).valid, true);
    assert.strictEqual(verifyReleaseCertificate(good, official.publicKeyPem, { expectedCommit: 'e'.repeat(40) }).valid, false);
  });

  // ---------------------------------------------------------------------------
  // Finding 14 — waivers
  // ---------------------------------------------------------------------------
  it('attack: unsigned, never-expiring waiver cannot turn BLOCKED into PASSED', () => {
    const projectDir = path.join(workDir, 'waiver-project');
    fs.mkdirSync(projectDir, { recursive: true });
    const scan = gate.runNativeScan(projectDir);
    const failing = { ...scan.raw_evidence, 'SEC-04.1': { ...(scan.raw_evidence['SEC-04.1'] || {}), status: 'FAIL' } };
    const runGate = (waivers, trustRing) => gate.executeCastleGate({
      target_system: { name: 'waiver-app', environment: 'production', source_dir: projectDir },
      gate_level: 'C1',
      commit_sha: COMMIT,
      raw_evidence: failing,
      gate_evidence: scan.gate_evidence,
      detailed_findings: scan.detailed_findings,
      waivers,
      trust_ring: trustRing
    });

    assert.strictEqual(runGate([]).gate_decision.gate_state, 'BLOCKED', 'precondition: the failing control blocks');

    // Forged waiver: no signature, expires_at not a date ("never expires"), self-computed SHA-256.
    const rawWaiver = {
      schema_version: '2.0.0-assurance',
      waiver_id: 'WAIVER-FORGED',
      control_id: 'SEC-04.1',
      reason: 'trust me',
      scope: { environment: 'production', path: '*' },
      approver: { name: 'Nobody', role: 'CISO' },
      approved_at: new Date().toISOString(),
      expires_at: 'never',
      compensating_controls: 'none',
      policy_id: 'POL-C1'
    };
    const forged = { ...rawWaiver, integrity: { canonical_algorithm: 'RFC-8785-JCS', waiver_sha256: digestOf(rawWaiver), signature: null } };

    const noRing = runGate([forged]);
    assert.strictEqual(noRing.gate_decision.gate_state, 'BLOCKED');
    assert.strictEqual(noRing.applied_waivers.rejectedWaivers.length, 1);
    assert.strictEqual(noRing.release_certificate, null);

    // Even a properly signed waiver is rejected when no trust ring is configured.
    const officer = gate.generateKeyPair();
    const signedWaiver = createWaiver({ controlId: 'SEC-04.1', reason: 'compensated', privateKeyPem: officer.privateKeyPem, expiresInDays: 7 });
    const signedNoRing = runGate([signedWaiver]);
    assert.strictEqual(signedNoRing.gate_decision.gate_state, 'BLOCKED');

    const ring = new ApproverTrustRing([{
      public_key_pem: officer.publicKeyPem,
      identity: { name: 'Officer', role: 'SECURITY_OFFICER' },
      validity: { valid_from: new Date(Date.now() - DAY).toISOString(), valid_until: new Date(Date.now() + 90 * DAY).toISOString() }
    }]);
    // Forged waiver with a ring configured: still rejected (bad date, unsigned).
    assert.strictEqual(validateWaiver(forged, new Date(), ring).valid, false);
    const forgedWithRing = runGate([forged], ring);
    assert.strictEqual(forgedWithRing.gate_decision.gate_state, 'BLOCKED');

    // Waiver signed by a key outside the ring, claiming the officer's key_id: rejected.
    const outsider = createWaiver({ controlId: 'SEC-04.1', reason: 'x', privateKeyPem: attacker.privateKeyPem });
    outsider.integrity.signature.key_id = ring.approvers[0].key_id;
    assert.strictEqual(validateWaiver(outsider, new Date(), ring).valid, false);

    // Bare public key is not a trust ring.
    assert.strictEqual(validateWaiver(signedWaiver, new Date(), officer.publicKeyPem).valid, false);

    // Invalid / missing expiry with a valid signature is rejected, not "never expires".
    const badDate = createWaiver({ controlId: 'SEC-04.1', reason: 'x', privateKeyPem: officer.privateKeyPem });
    const { integrity: _i, ...badRaw } = { ...badDate, expires_at: '2026-02-31T00:00:00Z' };
    const badSigned = { ...badRaw, integrity: { canonical_algorithm: 'RFC-8785-JCS', waiver_sha256: digestOf(badRaw), signature: gate.signPayload(badRaw, officer.privateKeyPem) } };
    assert.strictEqual(validateWaiver(badSigned, new Date(), ring).valid, false);

    const applied = applyWaivers({ 'SEC-04.1': { status: 'FAIL' } }, [forged, signedWaiver], new Date(), null);
    assert.strictEqual(applied.waivedControls.length, 0);
    assert.strictEqual(applied.rejectedWaivers.length, 2);

    // Control: a waiver signed by a ring approver with sufficient role is honored.
    const honored = validateWaiver(signedWaiver, new Date(), ring);
    assert.strictEqual(honored.valid && honored.active, true, honored.reason);
    const withRing = runGate([signedWaiver], ring);
    assert.deepStrictEqual(withRing.applied_waivers.waivedControls, ['SEC-04.1']);
  });
});
