/**
 * Castle Gate Seal — strict single-signer DSSE envelopes over RFC 8785 canonical JSON.
 *
 * The payload bytes are exactly canonicalize(document) and the Ed25519 signature covers the
 * DSSE pre-authentication encoding PAE(payloadType, payload). The payloadType is part of what is
 * signed, so a signature made for one document kind (e.g. a transparency-log head or a monthly
 * report) can never be replayed as a seal statement, and vice versa.
 *
 * Verification is deliberately stricter than the generic DSSE verifier: exact envelope keys,
 * exactly one signature, strict base64, pinned payloadType, operator-supplied key only, and the
 * payload must already be in canonical form (no duplicate keys / alternative encodings).
 */

'use strict';

const crypto = require('crypto');
const { canonicalize } = require('../crypto/canonicalizer');
const { createDsseEnvelope, createPAE } = require('../crypto/dsse');
const { deriveKeyId } = require('../crypto/signing-key');
const { strictBase64Decode, sha256Hex, isPlainObject } = require('./common');

function signEnvelope(document, privateKeyPem, payloadType) {
  return createDsseEnvelope(document, privateKeyPem, { payloadType });
}

/**
 * @returns {{ valid: boolean, error: string|null, document?: Object, payload_sha256?: string, key_id?: string }}
 */
function verifyEnvelope(envelope, publicKeyPem, payloadType) {
  const bad = (error) => ({ valid: false, error });
  if (!isPlainObject(envelope)) return bad('Envelope is not a JSON object.');
  const keys = Object.keys(envelope).sort().join(',');
  if (keys !== 'payload,payloadType,signatures') return bad(`Unexpected envelope fields (${keys}).`);
  if (envelope.payloadType !== payloadType) return bad(`Wrong payloadType "${envelope.payloadType}" (expected "${payloadType}").`);
  if (!Array.isArray(envelope.signatures) || envelope.signatures.length !== 1) return bad('Envelope must carry exactly one signature.');
  const sigEntry = envelope.signatures[0];
  if (!isPlainObject(sigEntry) || typeof sigEntry.sig !== 'string') return bad('Malformed signature entry.');
  const payload = strictBase64Decode(envelope.payload);
  if (!payload) return bad('Payload is not strict base64.');
  if (payload.length > 1024 * 1024) return bad('Payload too large.');
  const sig = strictBase64Decode(sigEntry.sig);
  if (!sig || sig.length !== 64) return bad('Signature is not a 64-byte Ed25519 signature.');
  if (!publicKeyPem) return bad('No operator-supplied verification key.');

  let pub;
  try { pub = crypto.createPublicKey(publicKeyPem); } catch (e) { return bad(`Unusable verification key: ${e.message}`); }
  if (pub.asymmetricKeyType !== 'ed25519') return bad('Verification key is not Ed25519.');

  let ok = false;
  try { ok = crypto.verify(null, createPAE(payloadType, payload), pub, sig); } catch (e) { ok = false; }
  if (!ok) return bad('Ed25519 signature does not verify with the pinned authority key (tampered or wrong key).');

  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(payload); } catch (e) { return bad('Payload is not valid UTF-8.'); }
  let document;
  try { document = JSON.parse(text); } catch (e) { return bad('Payload is not JSON.'); }
  if (!isPlainObject(document)) return bad('Payload is not a JSON object.');
  if (canonicalize(document) !== text) return bad('Payload is not RFC 8785 canonical JSON.');

  return {
    valid: true,
    error: null,
    document,
    payload_sha256: sha256Hex(payload),
    key_id: deriveKeyId(pub)
  };
}

/** SHA-256 of the exact signed payload bytes of an envelope (no verification). */
function envelopePayloadSha256(envelope) {
  const payload = envelope && strictBase64Decode(envelope.payload);
  return payload ? sha256Hex(payload) : null;
}

module.exports = { signEnvelope, verifyEnvelope, envelopePayloadSha256 };
