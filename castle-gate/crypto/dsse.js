/**
 * Castle Security & Quality Gate — Dead Simple Signing Envelope (DSSE) & in-toto
 * 
 * Implements standard DSSE (Dead Simple Signing Envelope) protocol:
 * https://github.com/secure-systems-lab/dsse
 * Paves direct compatibility with in-toto, Sigstore, Cosign, and SLSA attestations.
 */

'use strict';

const crypto = require('crypto');
const { canonicalize } = require('./canonicalizer');
const { deriveKeyId } = require('./signing-key');

/**
 * Pre-Authentication Encoding (PAE) according to DSSE specification.
 * PAE(type, body) = "DSSEv1 " + len(type) + " " + type + " " + len(body) + " " + body
 * 
 * @param {string} payloadType MIME or URI type of payload
 * @param {Buffer} payloadBuffer Raw payload buffer
 * @returns {Buffer} Encoded PAE buffer
 */
function createPAE(payloadType, payloadBuffer) {
  const typeBuf = Buffer.from(payloadType, 'utf8');
  const header = `DSSEv1 ${typeBuf.length} `;
  const separator = ` ${payloadBuffer.length} `;
  return Buffer.concat([
    Buffer.from(header, 'utf8'),
    typeBuf,
    Buffer.from(separator, 'utf8'),
    payloadBuffer
  ]);
}

/**
 * Creates and signs a DSSE Envelope over an arbitrary JSON statement (e.g. in-toto Statement).
 * 
 * @param {Object} statement Object payload to encapsulate
 * @param {string|crypto.KeyObject} privateKeyPem Ed25519 private key
 * @param {Object} [options] { payloadType, keyId }
 * @returns {Object} DSSE Envelope
 */
function createDsseEnvelope(statement, privateKeyPem, options = {}) {
  const payloadType = options.payloadType || 'application/vnd.in-toto+json';
  const canonicalStatement = canonicalize(statement);
  const payloadBuffer = Buffer.from(canonicalStatement, 'utf8');
  const paeBuffer = createPAE(payloadType, payloadBuffer);

  let privKeyObj = typeof privateKeyPem === 'string' ? crypto.createPrivateKey(privateKeyPem) : privateKeyPem;
  const pubKeyObj = crypto.createPublicKey(privKeyObj);
  const keyId = options.keyId || deriveKeyId(pubKeyObj);

  const sigBuffer = crypto.sign(null, paeBuffer, privKeyObj);

  return {
    payloadType: payloadType,
    payload: payloadBuffer.toString('base64'),
    signatures: [
      {
        keyid: keyId,
        sig: sigBuffer.toString('base64')
      }
    ]
  };
}

/**
 * Verifies a DSSE Envelope with a public key and returns the unpacked, authenticated statement.
 *
 * Security model: the `keyid` carried inside the envelope is attacker-controlled and purely
 * advisory. Verification is bound exclusively to the caller-supplied (operator) public key:
 * every signature entry is tried against that key and the returned `keyid` is always the
 * fingerprint derived from the key that actually verified, never the envelope's claim.
 *
 * @param {Object} envelope DSSE Envelope object
 * @param {string|crypto.KeyObject} publicKeyPem Ed25519 public key (operator-supplied)
 * @returns {Object} { valid: boolean, statement?: Object, error?: string, keyid?: string, claimed_keyid?: string|null }
 */
function verifyDsseEnvelope(envelope, publicKeyPem) {
  if (!envelope || typeof envelope !== 'object') {
    return { valid: false, error: 'Invalid DSSE envelope format.' };
  }
  if (typeof envelope.payloadType !== 'string' || typeof envelope.payload !== 'string' || !envelope.payload ||
      !Array.isArray(envelope.signatures) || envelope.signatures.length === 0) {
    return { valid: false, error: 'Malformed DSSE envelope: missing payloadType, payload, or signatures.' };
  }
  if (!publicKeyPem) {
    return { valid: false, error: 'Missing public key for DSSE verification.' };
  }

  try {
    const payloadBuffer = Buffer.from(envelope.payload, 'base64');
    const paeBuffer = createPAE(envelope.payloadType, payloadBuffer);

    const pubKeyObj = typeof publicKeyPem === 'string' ? crypto.createPublicKey(publicKeyPem) : publicKeyPem;
    if (pubKeyObj.asymmetricKeyType !== 'ed25519') {
      return { valid: false, error: `Unsupported DSSE verification key type "${pubKeyObj.asymmetricKeyType}" (only ed25519 is accepted).` };
    }
    const verifiedKeyId = deriveKeyId(pubKeyObj);

    let matchedSignature = null;
    for (const sigEntry of envelope.signatures) {
      if (!sigEntry || typeof sigEntry.sig !== 'string') continue;
      const sigBuffer = Buffer.from(sigEntry.sig, 'base64');
      if (sigBuffer.length !== 64) continue;
      if (crypto.verify(null, paeBuffer, pubKeyObj, sigBuffer)) {
        matchedSignature = sigEntry;
        break;
      }
    }

    if (!matchedSignature) {
      return {
        valid: false,
        error: 'DSSE signature verification failed (envelope payload tampered or incorrect public key).'
      };
    }

    const statementJson = JSON.parse(payloadBuffer.toString('utf8'));

    return {
      valid: true,
      error: null,
      keyid: verifiedKeyId,
      claimed_keyid: matchedSignature.keyid || null,
      payloadType: envelope.payloadType,
      statement: statementJson
    };
  } catch (err) {
    return {
      valid: false,
      error: `DSSE verification failed: ${err.message}`
    };
  }
}

/**
 * Builds an in-toto v1 Statement object wrapping Castle Gate Evidence or Provenance.
 * 
 * @param {Object} params { subjectName, commitSha, subject, subjects, predicateType, predicate }
 * @returns {Object} in-toto Statement v1
 */
function createInTotoStatement(params = {}) {
  const {
    subjectName,
    commitSha,
    subject,
    subjects,
    predicateType = 'https://castlegate.grupocastillo.com/assurance/v1',
    predicate = {}
  } = params;

  let resolvedSubjects = [];

  if (Array.isArray(subjects) && subjects.length > 0) {
    resolvedSubjects = subjects;
  } else if (subject && typeof subject === 'object') {
    resolvedSubjects = Array.isArray(subject) ? subject : [subject];
  } else {
    resolvedSubjects = [
      {
        name: subjectName || 'repository',
        digest: {
          sha256: commitSha || 'unspecified'
        }
      }
    ];
  }

  return {
    _type: 'https://in-toto.io/Statement/v1',
    subject: resolvedSubjects,
    predicateType: predicateType,
    predicate: predicate || {}
  };
}

module.exports = {
  createPAE,
  createDsseEnvelope,
  verifyDsseEnvelope,
  createInTotoStatement
};
