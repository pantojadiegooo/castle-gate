/**
 * Castle Security & Quality Gate — Governed Waivers Engine
 * 
 * Manages auditable, time-bounded, cryptographically signed exception waivers.
 * Strict Invariant: No ad-hoc `ignore=true`. Expired waivers automatically become invalid.
 */

'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { canonicalize, canonicalHash } = require('../crypto/canonicalizer');
const { signPayload, verifySignature } = require('../crypto/signer');
const { deriveKeyId } = require('../crypto/signing-key');
const { parseStrictIsoTimestamp, MAX_CLOCK_SKEW_MS, DAY_MS } = require('../crypto/timestamps');

const WAIVER_SCHEMA_VERSION = '2.0.0-assurance';
/** Hard upper bound for a waiver's lifetime (approved_at -> expires_at). */
const MAX_WAIVER_VALIDITY_DAYS = 365;

/**
 * Creates a structured, signed Governance Waiver.
 * 
 * @param {Object} params {
 *   controlId: string,
 *   reason: string,
 *   scope: Object,
 *   approver: Object,
 *   expiresInDays: number,
 *   compensatingControls: string,
 *   policyId: string,
 *   privateKeyPem?: string
 * }
 * @returns {Object} Governed Waiver Object
 */
function createWaiver(params) {
  const {
    controlId,
    reason,
    scope = { environment: 'production', path: '*' },
    approver = { name: 'Security Lead', role: 'SECURITY_OFFICER' },
    expiresInDays = 14,
    compensatingControls = 'Manual compensating review performed',
    policyId = 'POL-C2-v1.0.0',
    privateKeyPem = null
  } = params;

  if (!controlId) throw new Error('[Waiver Manager] Missing controlId for waiver.');
  if (!reason) throw new Error('[Waiver Manager] Missing justification reason for waiver.');
  if (!Number.isFinite(expiresInDays) || expiresInDays <= 0 || expiresInDays > MAX_WAIVER_VALIDITY_DAYS) {
    throw new Error(`[Waiver Manager] expiresInDays must be in (0, ${MAX_WAIVER_VALIDITY_DAYS}] (got "${expiresInDays}").`);
  }

  const now = new Date();
  const approvedAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + expiresInDays * 24 * 60 * 60 * 1000).toISOString();
  const waiverId = `WAIVER-${controlId.replace(/[^a-zA-Z0-9]/g, '_')}-${Date.now()}`;

  const rawWaiver = {
    schema_version: WAIVER_SCHEMA_VERSION,
    waiver_id: waiverId,
    control_id: controlId,
    reason: reason,
    scope: scope,
    approver: approver,
    approved_at: approvedAt,
    expires_at: expiresAt,
    compensating_controls: compensatingControls,
    policy_id: policyId
  };

  const canonicalString = canonicalize(rawWaiver);
  const waiverHash = crypto.createHash('sha256').update(canonicalString, 'utf8').digest('hex');

  let signature = null;
  if (privateKeyPem) {
    signature = signPayload(rawWaiver, privateKeyPem);
  }

  return {
    ...rawWaiver,
    integrity: {
      canonical_algorithm: 'RFC-8785-JCS',
      waiver_sha256: waiverHash,
      signature: signature
    }
  };
}

function isTrustRing(candidate) {
  return Boolean(candidate && typeof candidate === 'object' &&
    typeof candidate.findApprover === 'function' && Array.isArray(candidate.approvers));
}

/**
 * Validates whether a waiver is currently active, non-expired, and cryptographically valid
 * against the Approver Trust Ring. Fail-closed rules:
 *  - An ApproverTrustRing is REQUIRED. Without one (null, a bare public key, anything else)
 *    every waiver is rejected: a self-computed SHA-256 is not an approval.
 *  - expires_at and approved_at must be strict ISO-8601 timestamps; approved_at must not be
 *    in the future, expires_at must be after approved_at and within MAX_WAIVER_VALIDITY_DAYS.
 *  - The waiver must carry an Ed25519 signature that verifies against the public key of an
 *    approver registered in the ring. The signature's claimed key_id is ignored: the approver
 *    is identified by the key that actually verifies.
 *  - The approver's registration must be within its validity window and its role must be
 *    sufficient for the waived control.
 *
 * @param {Object} waiver
 * @param {Date|string} [currentTimestamp]
 * @param {Object} [trustRing] ApproverTrustRing instance (required)
 * @returns {Object} { valid: boolean, active: boolean, reason?: string, approver_verified?: boolean }
 */
function validateWaiver(waiver, currentTimestamp = new Date(), trustRingOrPublicKey = null) {
  if (!waiver || typeof waiver !== 'object' || Array.isArray(waiver)) {
    return { valid: false, active: false, reason: 'Invalid waiver object' };
  }

  const { getRequiredRoleForControl, isRoleSufficient } = require('./approver-trust-ring');

  const checkTime = new Date(currentTimestamp);
  const nowMs = checkTime.getTime();
  if (!Number.isFinite(nowMs)) {
    return { valid: false, active: false, reason: 'Invalid waiver evaluation clock (fail-closed)' };
  }

  if (!isTrustRing(trustRingOrPublicKey)) {
    return {
      valid: false,
      active: false,
      reason: 'No Approver Trust Ring configured: waivers cannot be honored without a trust ring of authorized approver keys (fail-closed).'
    };
  }
  const trustRing = trustRingOrPublicKey;

  if (!waiver.control_id || typeof waiver.control_id !== 'string') {
    return { valid: false, active: false, reason: 'Waiver missing control_id' };
  }

  const expiresMs = parseStrictIsoTimestamp(waiver.expires_at);
  if (expiresMs === null) {
    return { valid: false, active: false, reason: `Waiver expires_at is missing or not a valid ISO-8601 timestamp ("${waiver.expires_at}") (fail-closed).` };
  }
  const approvedMs = parseStrictIsoTimestamp(waiver.approved_at);
  if (approvedMs === null) {
    return { valid: false, active: false, reason: `Waiver approved_at is missing or not a valid ISO-8601 timestamp ("${waiver.approved_at}") (fail-closed).` };
  }
  if (approvedMs - nowMs > MAX_CLOCK_SKEW_MS) {
    return { valid: false, active: false, reason: `Waiver approved_at (${waiver.approved_at}) is in the future.` };
  }
  if (expiresMs <= approvedMs) {
    return { valid: false, active: false, reason: `Waiver expires_at (${waiver.expires_at}) is not after approved_at (${waiver.approved_at}).` };
  }
  if (expiresMs - approvedMs > MAX_WAIVER_VALIDITY_DAYS * DAY_MS) {
    return { valid: false, active: false, reason: `Waiver lifetime exceeds the maximum of ${MAX_WAIVER_VALIDITY_DAYS} days.` };
  }

  // Expiration check
  if (nowMs >= expiresMs) {
    return {
      valid: true,
      active: false,
      reason: `Waiver expired on ${waiver.expires_at} (current check time: ${checkTime.toISOString()})`
    };
  }

  const { integrity, ...rawWaiver } = waiver;
  if (!integrity || !integrity.waiver_sha256) {
    return { valid: false, active: false, reason: 'Missing waiver integrity digest' };
  }

  const calculatedHash = crypto.createHash('sha256').update(canonicalize(rawWaiver), 'utf8').digest('hex');
  if (calculatedHash !== integrity.waiver_sha256) {
    return { valid: false, active: false, reason: 'Waiver payload has been tampered with or modified' };
  }

  const signature = integrity.signature;
  const sigBase64 = signature && signature.signature_base64;
  if (!sigBase64) {
    return { valid: false, active: false, reason: 'Waiver lacks cryptographic digital signature required by Trust Ring' };
  }

  // Identify the approver by the key that actually verifies (claimed key_id is advisory only).
  let approverEntry = null;
  for (const a of trustRing.approvers) {
    if (!a || !a.public_key_pem) continue;
    const sigTest = verifySignature(rawWaiver, sigBase64, a.public_key_pem);
    if (sigTest.valid) {
      approverEntry = a;
      break;
    }
  }

  if (!approverEntry) {
    return {
      valid: false,
      active: false,
      reason: 'Waiver signature does not verify against any approver key registered in the Approver Trust Ring'
    };
  }

  const validFromMs = parseStrictIsoTimestamp(approverEntry.validity && approverEntry.validity.valid_from);
  const validUntilMs = parseStrictIsoTimestamp(approverEntry.validity && approverEntry.validity.valid_until);
  if (validFromMs === null || validUntilMs === null) {
    return { valid: false, active: false, reason: 'Approver registration has an invalid validity window (fail-closed)' };
  }
  if (nowMs < validFromMs || approvedMs < validFromMs) {
    return { valid: false, active: false, reason: `Approver key registration is not active until ${approverEntry.validity.valid_from}` };
  }
  if (nowMs >= validUntilMs) {
    return {
      valid: false,
      active: false,
      reason: `Approver key registration expired on ${approverEntry.validity.valid_until}`
    };
  }

  // Check role sufficiency against required control role
  const requiredRole = getRequiredRoleForControl(waiver.control_id);
  if (!isRoleSufficient(approverEntry.identity.role, requiredRole)) {
    return {
      valid: false,
      active: false,
      reason: `Approver role "${approverEntry.identity.role}" is insufficient to waive control "${waiver.control_id}" (Requires: "${requiredRole}")`
    };
  }

  let verifiedKeyId = approverEntry.key_id;
  try { verifiedKeyId = deriveKeyId(approverEntry.public_key_pem); } catch (e) { /* keep registered id */ }

  return {
    valid: true,
    active: true,
    waiver_id: waiver.waiver_id,
    control_id: waiver.control_id,
    expires_at: waiver.expires_at,
    approver_verified: true,
    approver_key_id: verifiedKeyId,
    verified_identity: approverEntry.identity
  };
}

/**
 * Applies a list of active waivers to a set of evaluated controls or raw evidence.
 * 
 * @param {Object} controls 
 * @param {Array<Object>} waivers 
 * @param {Date} [currentTimestamp] 
 * @param {Object|string} [trustRingOrPublicKey] 
 * @returns {Object} { updatedControls, waivedControls, expiredWaivers, rejectedWaivers }
 */
function applyWaivers(controls, waivers = [], currentTimestamp = new Date(), trustRingOrPublicKey = null) {
  const updatedControls = { ...controls };
  const waivedControls = [];
  const expiredWaivers = [];
  const rejectedWaivers = [];
  const waiverList = Array.isArray(waivers) ? waivers : [];

  if (waiverList.length > 0 && !isTrustRing(trustRingOrPublicKey)) {
    const reason = 'No Approver Trust Ring configured: all waivers rejected (fail-closed).';
    console.warn(`[Waiver Manager] ${reason} ${waiverList.length} waiver(s) ignored.`);
    for (const waiver of waiverList) {
      rejectedWaivers.push({
        waiver_id: waiver && waiver.waiver_id,
        control_id: waiver && waiver.control_id,
        reason
      });
    }
    return { updatedControls, waivedControls, expiredWaivers, rejectedWaivers };
  }

  for (const waiver of waiverList) {
    const validation = validateWaiver(waiver, currentTimestamp, trustRingOrPublicKey);
    if (!validation.valid) {
      console.warn(`[Waiver Manager] Waiver ${waiver && waiver.waiver_id} rejected: ${validation.reason}`);
      rejectedWaivers.push({
        waiver_id: waiver.waiver_id,
        control_id: waiver.control_id,
        reason: validation.reason
      });
      continue;
    }

    if (!validation.active) {
      expiredWaivers.push({
        waiver_id: waiver.waiver_id,
        control_id: waiver.control_id,
        reason: validation.reason
      });
      continue;
    }

    const controlId = waiver.control_id;
    if (Object.prototype.hasOwnProperty.call(updatedControls, controlId) && updatedControls[controlId]) {
      updatedControls[controlId] = {
        ...updatedControls[controlId],
        status: 'PASS',
        waived: true,
        waiver_metadata: {
          waiver_id: waiver.waiver_id,
          approver: waiver.approver,
          expires_at: waiver.expires_at,
          reason: waiver.reason,
          approver_verified: validation.approver_verified === true,
          approver_key_id: validation.approver_key_id || null
        }
      };
      waivedControls.push(controlId);
    }
  }

  return {
    updatedControls,
    waivedControls,
    expiredWaivers,
    rejectedWaivers
  };
}

module.exports = {
  WAIVER_SCHEMA_VERSION,
  MAX_WAIVER_VALIDITY_DAYS,
  createWaiver,
  validateWaiver,
  applyWaivers
};
