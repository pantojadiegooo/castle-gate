'use strict';
// Owner-side helper: signs a C4 production approval for one exact site commit.
// Run it on YOUR computer with YOUR private key; never in CI, never paste the key anywhere.
//   node ci/sign-approval.cjs --key approver-private.pem --site-sha <40 hex> --core-sha <40 hex> --manifest <64 hex> [--minutes 50]
// Prints the value for the `approval_proof` input of "Castle Gate Central — producción C4".
const fs = require('node:fs');
const crypto = require('node:crypto');
const { approvalMessage } = require('./authorization.cjs');

function parse(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 2) {
    const k = argv[i], v = argv[i + 1];
    if (!['--key', '--site-sha', '--core-sha', '--manifest', '--minutes'].includes(k) || v === undefined) throw new Error('Unknown or incomplete argument: ' + k);
    out[k.slice(2)] = v;
  }
  return out;
}

function signApproval({ keyPem, siteSha, coreSha, manifest, minutes = 50, now = Date.now(), nonce = crypto.randomBytes(16).toString('hex') }) {
  if (!/^[a-f0-9]{40}$/.test(siteSha) || !/^[a-f0-9]{40}$/.test(coreSha)) throw new Error('SHAs must be full 40-hex lowercase');
  if (!/^[a-f0-9]{64}$/.test(manifest)) throw new Error('Manifest digest must be 64-hex SHA-256');
  const m = Number(minutes);
  if (!Number.isInteger(m) || m < 1 || m > 59) throw new Error('--minutes must be 1..59 (the gate accepts at most one hour)');
  const key = crypto.createPrivateKey(keyPem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('Approver key must be Ed25519');
  const expires = Math.floor(now / 1000) + m * 60;
  const signature = crypto.sign(null, approvalMessage(siteSha, coreSha, manifest, expires, nonce), key).toString('base64url');
  return `${expires}.${nonce}.${manifest}.${signature}`;
}

module.exports = { signApproval };

if (require.main === module) {
  try {
    const a = parse(process.argv.slice(2));
    if (!a.key || !a['site-sha'] || !a['core-sha'] || !a.manifest) throw new Error('Required: --key --site-sha --core-sha --manifest');
    process.stdout.write(signApproval({ keyPem: fs.readFileSync(a.key, 'utf8'), siteSha: a['site-sha'], coreSha: a['core-sha'], manifest: a.manifest, minutes: a.minutes || 50 }) + '\n');
  } catch (e) { console.error(e.message); process.exitCode = 3; }
}
