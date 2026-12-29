'use strict';
const crypto = require('node:crypto');
const ownerId = '238069192';
const day = 86400000;
const repository = 'pantojadiegooo/servicios-castillo';
const maxApprovalSeconds = 3600;
// A failure caused only by missing evidence (e.g. the Vercel deployment was not READY yet) is
// re-evaluated after this window instead of after a day. It can only cause more evaluations.
const PENDING_SUMMARY = 'Evidence pending: re-evaluated on the next scheduled run.';
const pendingRecheckMs = 20 * 60000;

function ownerDispatch(sha, env) {
  return typeof sha === 'string' && /^[a-f0-9]{40}$/.test(sha) &&
    env.GITHUB_REPOSITORY === 'pantojadiegooo/castle-gate' &&
    env.GITHUB_REF === 'refs/heads/main' &&
    env.GITHUB_EVENT_NAME === 'workflow_dispatch' &&
    env.GITHUB_ACTOR_ID === ownerId && env.GITHUB_RUN_ATTEMPT === '1' &&
    env.APPROVED_SHA === sha;
}

function approvalMessage(sha, core, manifest, expires, nonce) {
  return Buffer.from(JSON.stringify([
    'castle-gate/production-approval/v1', repository, 'production', 'C4',
    sha, core, manifest, expires, nonce
  ]));
}

function approved(sha, core, manifest, env, now = Date.now()) {
  if (!ownerDispatch(sha, env) || !/^[a-f0-9]{40}$/.test(core) ||
    !/^[a-f0-9]{64}$/.test(manifest) || !Number.isFinite(now)) return null;
  const proof = /^([1-9]\d{9})\.([a-f0-9]{32})\.([a-f0-9]{64})\.([A-Za-z0-9_-]{86})$/.exec(env.APPROVAL_PROOF);
  if (!proof || proof[3] !== manifest || !env.APPROVER_PUBLIC_KEY) return null;
  const [, expiry, nonce, , encodedSignature] = proof;
  const expires = Number(expiry);
  const seconds = Math.floor(now / 1000);
  if (expires <= seconds || expires - seconds > maxApprovalSeconds) return null;

  try {
    const key = crypto.createPublicKey(env.APPROVER_PUBLIC_KEY);
    const signature = Buffer.from(encodedSignature, 'base64url');
    if (key.asymmetricKeyType !== 'ed25519' || signature.toString('base64url') !== encodedSignature ||
      !crypto.verify(null, approvalMessage(sha, core, manifest, expires, nonce), key, signature)) return null;
    const keyId = crypto.createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');
    return { expires, nonce, manifest, signature:encodedSignature, keyId };
  } catch {
    return null;
  }
}

function current(check, sha, core, appId, now = Date.now()) {
  const completed = Date.parse(check?.completed_at);
  const age = now - completed;
  const recorded = /\bApproval expires: ([1-9]\d{9})\. KMS receipt SHA-256: [a-f0-9]{64}\b/.exec(check?.output?.summary);
  const expiry = recorded ? Number(recorded[1]) * 1000 : 0;
  return check?.head_sha === sha && check.name === 'Castle Gate Central / C4' &&
    String(check.app?.id) === appId && check.external_id === core + ':' + sha &&
    check.status === 'completed' && ['success','failure'].includes(check.conclusion) &&
    age >= 0 && age < (check.conclusion === 'failure' && String(check.output?.summary || '').includes(PENDING_SUMMARY) ? pendingRecheckMs : day) &&
    (check.conclusion === 'failure' || (expiry > now && expiry <= completed + maxApprovalSeconds * 1000));
}

module.exports = {ownerDispatch, approvalMessage, approved, current, PENDING_SUMMARY};
