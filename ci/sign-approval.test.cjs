'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const { signApproval } = require('./sign-approval.cjs');
const { approved } = require('./authorization.cjs');

test('owner-signed approval verifies with the bridge rules and only for the exact commit', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const site = 'a'.repeat(40), core = 'b'.repeat(40), manifest = 'c'.repeat(64);
  const now = Date.parse('2026-12-30T12:00:00Z');
  const proof = signApproval({ keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }), siteSha: site, coreSha: core, manifest, minutes: 30, now });
  const env = { GITHUB_REPOSITORY: 'pantojadiegooo/castle-gate', GITHUB_REF: 'refs/heads/main', GITHUB_EVENT_NAME: 'workflow_dispatch',
    GITHUB_ACTOR_ID: '238069192', GITHUB_RUN_ATTEMPT: '1', APPROVED_SHA: site, APPROVAL_PROOF: proof,
    APPROVER_PUBLIC_KEY: publicKey.export({ type: 'spki', format: 'pem' }) };
  assert.ok(approved(site, core, manifest, env, now));
  assert.strictEqual(approved(site, core, 'd'.repeat(64), env, now), null);
  assert.strictEqual(approved(site, 'e'.repeat(40), manifest, env, now), null);
  assert.strictEqual(approved(site, core, manifest, env, now + 31 * 60 * 1000), null);
  assert.throws(() => signApproval({ keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }), siteSha: site, coreSha: core, manifest, minutes: 90 }));
});
