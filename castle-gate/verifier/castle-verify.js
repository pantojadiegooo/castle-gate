/**
 * Castle Security & Quality Gate — Independent Verifier (`castle-verify`)
 *
 * Standalone, offline cryptographic verifier for Castle Gate Evidence & Certificates.
 * Requires ZERO reliance on Grupo Castillo servers, APIs, or internet connectivity.
 *
 * Trust model (fail-closed — every rule below must hold for a VALID verdict):
 * 1. Authenticity: the artifact carries an Ed25519 signature over its RFC 8785 canonical
 *    payload, and that signature verifies against a key supplied by the OPERATOR
 *    (`publicKeyPem`/`publicKeyPath` or an independent trust-anchor store). Keys, key ids
 *    or verifier URLs embedded in the artifact itself are never trusted. Digest-only
 *    (unsigned) artifacts are INVALID: anyone can recompute a SHA-256.
 * 2. Identity: the signing key id is derived from the key that actually verified the
 *    signature (SHA-256 of its SPKI DER), never read from the artifact's claim.
 * 3. Authorization: by default the artifact must be a release certificate whose signed
 *    authorization_status is AUTHORIZED_FOR_RELEASE. Signed BLOCKED certificates are INVALID.
 *    Other artifact kinds (evidence, runtime snapshot, DSSE attestation) must be requested
 *    explicitly via `artifactType` and are never reported as release authorizations.
 * 4. Freshness: certificates must have a valid issued_at (not in the future beyond 5 min of
 *    clock skew) and must not be expired (expires_at, or issued_at + 30 days for legacy
 *    certificates without expires_at).
 * 5. Binding: when an expected commit / policy hash is requested, the signed payload must
 *    contain it and match exactly. Missing binding = INVALID.
 * 6. Revocation: when requested (or when a manifest is supplied), the manifest must be signed
 *    by an operator-supplied revocation authority key distinct from the signing key. Keys
 *    revoked for KEY_COMPROMISE invalidate every certificate they signed.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { canonicalize } = require('../crypto/canonicalizer');
const { verifySignature } = require('../crypto/signer');
const { verifyDsseEnvelope } = require('../crypto/dsse');
const { loadKey, deriveKeyId } = require('../crypto/signing-key');
const { TrustAnchorStore } = require('../crypto/trust-anchor');
const { checkKeyRevocationStatus } = require('../crypto/key-revocation');
const {
  DEFAULT_CERTIFICATE_VALIDITY_DAYS,
  MAX_CLOCK_SKEW_MS,
  parseStrictIsoTimestamp,
  resolveNow,
  evaluateCertificateValidityWindow
} = require('../crypto/timestamps');

const AUTHORIZED_STATUS = 'AUTHORIZED_FOR_RELEASE';

const ARTIFACT_TYPES = Object.freeze({
  RELEASE_CERTIFICATE: 'release-certificate',
  EVIDENCE: 'evidence',
  RUNTIME_SNAPSHOT: 'runtime-snapshot',
  ATTESTATION: 'attestation'
});

const TYPE_ALIASES = Object.freeze({
  'release-certificate': ARTIFACT_TYPES.RELEASE_CERTIFICATE,
  certificate: ARTIFACT_TYPES.RELEASE_CERTIFICATE,
  cert: ARTIFACT_TYPES.RELEASE_CERTIFICATE,
  evidence: ARTIFACT_TYPES.EVIDENCE,
  'runtime-snapshot': ARTIFACT_TYPES.RUNTIME_SNAPSHOT,
  snapshot: ARTIFACT_TYPES.RUNTIME_SNAPSHOT,
  attestation: ARTIFACT_TYPES.ATTESTATION,
  dsse: ARTIFACT_TYPES.ATTESTATION
});

/** Expected integrity digest field for each non-DSSE artifact type. */
const DIGEST_FIELD_BY_TYPE = Object.freeze({
  [ARTIFACT_TYPES.RELEASE_CERTIFICATE]: 'certificate_digest',
  [ARTIFACT_TYPES.EVIDENCE]: 'payload_sha256',
  [ARTIFACT_TYPES.RUNTIME_SNAPSHOT]: 'snapshot_digest'
});

function normalizeArtifactType(value) {
  if (value === undefined || value === null || value === '') return ARTIFACT_TYPES.RELEASE_CERTIFICATE;
  return Object.prototype.hasOwnProperty.call(TYPE_ALIASES, String(value).toLowerCase())
    ? TYPE_ALIASES[String(value).toLowerCase()]
    : null;
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function getPath(obj, keys) {
  let cur = obj;
  for (const k of keys) {
    if (!cur || typeof cur !== 'object') return undefined;
    cur = cur[k];
  }
  return cur;
}

/** Collects every value present at the given paths (non-empty strings only). */
function collectStrings(obj, pathList) {
  const out = [];
  for (const p of pathList) {
    const v = getPath(obj, p);
    if (typeof v === 'string' && v.length > 0) out.push(v);
  }
  return out;
}

/** Normalizes an operator-supplied public key into { pem, keyId, source }. Ed25519 only. */
function normalizeOperatorKey(pem, source) {
  const keyObj = crypto.createPublicKey(pem);
  if (keyObj.asymmetricKeyType !== 'ed25519') {
    throw new Error(`key from ${source} is "${keyObj.asymmetricKeyType}", only ed25519 is accepted`);
  }
  const spkiPem = keyObj.export({ type: 'spki', format: 'pem' });
  return { pem: spkiPem, keyId: deriveKeyId(keyObj), source };
}

function loadPublicKeyFromPath(keyPath) {
  return loadKey(keyPath).publicKeyPem;
}

function readJsonFile(filePath, label) {
  if (!filePath || !fs.existsSync(filePath)) {
    return { error: `${label} file not found: "${filePath}" (fail-closed).` };
  }
  try {
    return { value: JSON.parse(fs.readFileSync(filePath, 'utf8')) };
  } catch (err) {
    return { error: `Malformed JSON in ${label} "${filePath}": ${err.message}` };
  }
}

/**
 * Verifies a Castle Gate Release Certificate (default), Evidence Artifact, Runtime Snapshot,
 * or DSSE attestation envelope.
 *
 * @param {Object} params {
 *   artifactPath: string,
 *   artifactType?: 'release-certificate'|'evidence'|'runtime-snapshot'|'attestation' (default 'release-certificate'),
 *   publicKeyPath?: string,          Operator-supplied Ed25519 verification key (PEM file)
 *   publicKeyPem?: string,           Operator-supplied Ed25519 verification key (PEM text)
 *   trustAnchorPath?: string,        Independent trust-anchor store (also usable as key source)
 *   trustAnchorStore?: Object,
 *   requireTrustAnchor?: boolean,
 *   revocationManifestPath?: string,
 *   revocationManifest?: Object,
 *   revocationAuthorityKeyPath?: string,   Operator-supplied revocation authority key (PEM file)
 *   revocationAuthorityPublicKeyPem?: string,
 *   requireRevocationCheck?: boolean,
 *   expectedCommit?: string,
 *   expectedPolicyHash?: string,
 *   maxCertificateValidityDays?: number,   Default validity for certificates without expires_at (30)
 *   now?: Date|string|number,              Verification clock (tests)
 *   reportHtmlPath?, sarifPath?, sbomPath?, subjectPath?, transparencyReceiptPath?, baselinePath?
 * }
 * @returns {Object} { status: 'VALID'|'INVALID', details: Array<string>, metadata: Object }
 */
function verifyAssuranceArtifact(params = {}) {
  const {
    artifactPath,
    publicKeyPath,
    publicKeyPem,
    trustAnchorPath,
    trustAnchorStore,
    revocationManifestPath,
    revocationManifest,
    revocationAuthorityKeyPath,
    revocationAuthorityPublicKeyPem,
    requireTrustAnchor,
    requireRevocationCheck,
    expectedCommit,
    expectedPolicyHash,
    reportHtmlPath,
    sarifPath,
    sbomPath,
    subjectPath,
    transparencyReceiptPath,
    baselinePath
  } = params;

  const diagnostics = [];
  let status = 'VALID';
  const fail = (msg) => {
    status = 'INVALID';
    diagnostics.push(msg);
  };

  const requestedType = params.artifactType || params.expectedType;
  const artifactType = normalizeArtifactType(requestedType);
  if (!artifactType) {
    return {
      status: 'INVALID',
      details: [`Unknown artifact type "${requestedType}". Expected one of: ${Object.values(ARTIFACT_TYPES).join(', ')}.`],
      metadata: null
    };
  }

  const nowMs = resolveNow(params.now);
  if (nowMs === null) {
    return { status: 'INVALID', details: ['Verification clock ("now") is invalid (fail-closed).'], metadata: null };
  }

  // Step 1: Read artifact file
  if (!artifactPath || !fs.existsSync(artifactPath)) {
    return {
      status: 'INVALID',
      details: [`Artifact file not found: "${artifactPath}"`],
      metadata: null
    };
  }

  let artifact;
  try {
    artifact = JSON.parse(fs.readFileSync(artifactPath, 'utf8'));
  } catch (err) {
    return {
      status: 'INVALID',
      details: [`Malformed JSON in artifact file: ${err.message}`],
      metadata: null
    };
  }
  if (!artifact || typeof artifact !== 'object' || Array.isArray(artifact)) {
    return { status: 'INVALID', details: ['Artifact is not a JSON object.'], metadata: null };
  }

  // Step 2: Assemble OPERATOR-supplied verification keys (never from the artifact)
  const operatorKeys = [];
  const explicitKeyPems = [];
  if (publicKeyPem) explicitKeyPems.push({ pem: publicKeyPem, source: 'publicKeyPem' });
  if (publicKeyPath) {
    try {
      explicitKeyPems.push({ pem: loadPublicKeyFromPath(publicKeyPath), source: publicKeyPath });
    } catch (err) {
      return {
        status: 'INVALID',
        details: [`Failed to load public key from "${publicKeyPath}": ${err.message}`],
        metadata: null
      };
    }
  }
  for (const k of explicitKeyPems) {
    try {
      operatorKeys.push(normalizeOperatorKey(k.pem, k.source));
    } catch (err) {
      return { status: 'INVALID', details: [`Invalid operator verification key: ${err.message}`], metadata: null };
    }
  }

  // Independent trust anchor store (operator-supplied root of trust)
  let trustAnchorStoreInstance = trustAnchorStore || null;
  if (!trustAnchorStoreInstance && trustAnchorPath) {
    if (!fs.existsSync(trustAnchorPath)) {
      fail(`Trust anchor file not found: "${trustAnchorPath}" (fail-closed).`);
    } else {
      try {
        trustAnchorStoreInstance = TrustAnchorStore.loadFromFile(trustAnchorPath);
      } catch (err) {
        fail(`Failed to load independent trust anchor from "${trustAnchorPath}": ${err.message}`);
      }
    }
  }
  const trustAnchorRequested = Boolean(trustAnchorStoreInstance || requireTrustAnchor || trustAnchorPath);

  // With no explicit key, the anchored keys are the operator's verification candidates.
  if (operatorKeys.length === 0 && trustAnchorStoreInstance && typeof trustAnchorStoreInstance.getAnchorKeys === 'function') {
    for (const a of trustAnchorStoreInstance.getAnchorKeys()) {
      try {
        operatorKeys.push(normalizeOperatorKey(a.public_key_pem, `trust anchor ${a.key_id}`));
      } catch (err) {
        diagnostics.push(`Skipping unusable trust anchor key ${a.key_id}: ${err.message}`);
      }
    }
  }

  // Step 3: Unpack payload & verify the signature against operator keys
  const isDsse = typeof artifact.payloadType === 'string' && typeof artifact.payload === 'string' && Array.isArray(artifact.signatures);
  let payload = null;            // the signed content (certificate fields / in-toto predicate)
  let verifiedStatement = null;  // DSSE only
  let verifiedKey = null;        // { pem, keyId, source }
  let signatureInfo = null;
  let claimedKeyId = null;

  if (artifactType === ARTIFACT_TYPES.ATTESTATION && !isDsse) {
    return { status: 'INVALID', details: ['Artifact type "attestation" requires a DSSE envelope (payloadType, payload, signatures).'], metadata: null };
  }
  if (artifactType !== ARTIFACT_TYPES.ATTESTATION && isDsse) {
    return {
      status: 'INVALID',
      details: [`Artifact is a DSSE envelope, not a ${artifactType}. Use --type attestation to verify DSSE envelopes (an attestation is never a release authorization).`],
      metadata: null
    };
  }

  if (isDsse) {
    claimedKeyId = (artifact.signatures[0] && artifact.signatures[0].keyid) || null;
    if (operatorKeys.length === 0) {
      fail('DSSE Envelope requires an operator-supplied Ed25519 public key (--key) or trust anchor store for verification.');
    } else {
      let lastError = null;
      for (const key of operatorKeys) {
        const res = verifyDsseEnvelope(artifact, key.pem);
        if (res.valid) {
          verifiedKey = key;
          verifiedStatement = res.statement;
          claimedKeyId = res.claimed_keyid || null;
          signatureInfo = {
            type: 'DSSE_IN_TOTO',
            keyid: key.keyId,
            claimed_keyid: res.claimed_keyid || null,
            payloadType: res.payloadType,
            predicateType: (res.statement && res.statement.predicateType) || 'unspecified'
          };
          break;
        }
        lastError = res.error;
      }
      if (!verifiedKey) {
        fail(`DSSE envelope signature verification failed: ${lastError || 'no operator key verified the envelope'}`);
      } else {
        diagnostics.push(`DSSE envelope signature verified against operator key (Key ID: ${verifiedKey.keyId}).`);
        if (verifiedStatement && verifiedStatement.predicateType) {
          diagnostics.push(`in-toto Statement v1 unpacked (Predicate Type: ${verifiedStatement.predicateType}).`);
        }
        payload = (verifiedStatement && verifiedStatement.predicate && typeof verifiedStatement.predicate === 'object')
          ? verifiedStatement.predicate
          : verifiedStatement;
      }
    }
  } else {
    const integrity = artifact.integrity;
    const { integrity: _omit, ...rawPayload } = artifact;
    payload = rawPayload;

    if (!integrity || typeof integrity !== 'object') {
      fail('Artifact missing "integrity" metadata block.');
    } else {
      // Canonical digest (defence in depth — the signature is what establishes authenticity)
      const digestField = DIGEST_FIELD_BY_TYPE[artifactType];
      const expectedDigest = integrity[digestField];
      const calculatedHash = sha256Hex(Buffer.from(canonicalize(rawPayload), 'utf8'));
      if (!expectedDigest) {
        const looksLike = Object.keys(DIGEST_FIELD_BY_TYPE).find(t => integrity[DIGEST_FIELD_BY_TYPE[t]]);
        fail(`Integrity block missing "${digestField}" required for a ${artifactType}.` +
          (looksLike && looksLike !== artifactType ? ` The artifact looks like a ${looksLike}; it can never authorize a release (use --type ${looksLike} to check its authenticity).` : ''));
      } else if (calculatedHash !== expectedDigest) {
        fail(`Digest mismatch: calculated RFC 8785 SHA-256 (${calculatedHash}) does not match recorded digest (${expectedDigest}). Artifact payload has been modified!`);
      } else {
        diagnostics.push(`Canonical RFC 8785 digest verified (${calculatedHash.substring(0, 16)}...).`);
      }

      // Signature: pki_signature_extension (certificates) or signature (evidence/snapshots)
      const pki = (integrity.pki_signature_extension && integrity.pki_signature_extension.signature_base64)
        ? integrity.pki_signature_extension
        : integrity.signature;
      const sigBase64 = pki && typeof pki === 'object' ? (pki.signature_base64 || pki.sig) : null;
      claimedKeyId = (pki && typeof pki === 'object' && pki.key_id) || null;

      if (!sigBase64) {
        fail('Artifact is UNSIGNED (digest-only). A digest can be recomputed by anyone and proves nothing; an Ed25519 signature verifiable with an operator-supplied key is required.');
      } else if (operatorKeys.length === 0) {
        fail('Artifact is signed, but no operator-supplied verification key was provided (--key or --trust-anchor). Keys embedded in the artifact are never trusted (fail-closed).');
      } else {
        let lastError = null;
        for (const key of operatorKeys) {
          const res = verifySignature(rawPayload, sigBase64, key.pem);
          if (res.valid) {
            verifiedKey = key;
            break;
          }
          lastError = res.error;
        }
        if (!verifiedKey) {
          fail(`Ed25519 digital signature invalid against every operator-supplied key: ${lastError || 'verification failed'}. Signature verification failed.`);
        } else {
          signatureInfo = { type: 'ED25519_DIRECT', keyid: verifiedKey.keyId, claimed_keyid: claimedKeyId };
          diagnostics.push(`Ed25519 digital signature verified against operator key (Key ID: ${verifiedKey.keyId}).`);
        }
      }
    }
  }

  const signatureValid = Boolean(verifiedKey);
  const signingKeyId = verifiedKey ? verifiedKey.keyId : null;
  if (signatureValid && claimedKeyId && claimedKeyId !== signingKeyId) {
    diagnostics.push(`Note: artifact claims key id "${claimedKeyId}", but the verifying key's fingerprint is "${signingKeyId}". The claim is ignored.`);
  }

  if (!payload || typeof payload !== 'object') {
    return {
      status: 'INVALID',
      details: [...diagnostics, 'Payload could not be authenticated or is not a valid JSON object.'],
      metadata: null
    };
  }

  // Step 4: Type-specific authorization & freshness rules
  let validityWindow = null;
  if (artifactType === ARTIFACT_TYPES.RELEASE_CERTIFICATE) {
    if (payload.authorization_status !== AUTHORIZED_STATUS) {
      fail(`Certificate is NOT a release authorization: authorization_status is "${payload.authorization_status}" (required "${AUTHORIZED_STATUS}"). A correctly signed BLOCKED/unauthorized certificate never authorizes a release.`);
    } else {
      diagnostics.push(`Authorization status verified: ${AUTHORIZED_STATUS}.`);
    }

    validityWindow = evaluateCertificateValidityWindow(payload, {
      now: nowMs,
      defaultValidityDays: Number.isFinite(params.maxCertificateValidityDays) ? params.maxCertificateValidityDays : DEFAULT_CERTIFICATE_VALIDITY_DAYS
    });
    if (!validityWindow.valid) {
      fail(`Certificate validity window check FAILED: ${validityWindow.reason}`);
    } else {
      diagnostics.push(`Certificate validity window verified (expires ${new Date(validityWindow.expires_at_ms).toISOString()}; source: ${validityWindow.expiry_source}).`);
    }
  } else {
    // Non-certificate artifacts: reject timestamps from the future (clock-skew sanity)
    const tsField = artifactType === ARTIFACT_TYPES.EVIDENCE ? 'timestamp'
      : artifactType === ARTIFACT_TYPES.RUNTIME_SNAPSHOT ? 'observed_at' : 'issued_at';
    const tsValue = payload[tsField];
    if (tsValue !== undefined) {
      const tsMs = parseStrictIsoTimestamp(tsValue);
      if (tsMs === null) {
        fail(`Artifact ${tsField} is not a strict ISO-8601 timestamp ("${tsValue}").`);
      } else if (tsMs - nowMs > MAX_CLOCK_SKEW_MS) {
        fail(`Artifact ${tsField} (${tsValue}) is in the future beyond the clock-skew tolerance.`);
      }
    } else if (artifactType !== ARTIFACT_TYPES.ATTESTATION) {
      fail(`Artifact missing "${tsField}" timestamp.`);
    }
    diagnostics.push(`Artifact checked as ${artifactType}; it is NOT a release authorization.`);
  }

  // Step 5: Physical subject artifact (in-toto subject digest)
  if (subjectPath) {
    if (!fs.existsSync(subjectPath)) {
      fail(`Physical subject artifact not found: "${subjectPath}".`);
    } else {
      const calculatedSubjectSha = sha256Hex(fs.readFileSync(subjectPath));
      const subjectBaseName = path.basename(subjectPath);

      // Only statements covered by the verified signature are considered.
      const statementList = [];
      if (isDsse) {
        if (verifiedStatement && Array.isArray(verifiedStatement.subject)) statementList.push(verifiedStatement);
      } else if (Array.isArray(payload.statements)) {
        statementList.push(...payload.statements);
      }

      let matched = false;
      let nameMismatch = null;
      for (const st of statementList) {
        const subjects = Array.isArray(st && st.subject) ? st.subject : [];
        for (const sub of subjects) {
          const recordedSha = sub && sub.digest && sub.digest.sha256;
          if (recordedSha && recordedSha === calculatedSubjectSha) {
            matched = true;
            break;
          }
          if (sub && sub.name === subjectBaseName) nameMismatch = recordedSha || '(no sha256 digest)';
        }
        if (matched) break;
      }

      if (matched) {
        diagnostics.push(`Subject physical artifact integrity verified: "${subjectBaseName}" (${calculatedSubjectSha.substring(0, 16)}...).`);
      } else if (nameMismatch) {
        fail(`Subject digest mismatch for "${subjectBaseName}": physical file SHA-256 (${calculatedSubjectSha}) does not match in-toto statement digest (${nameMismatch}).`);
      } else {
        fail(`Subject "${subjectBaseName}" (SHA-256 ${calculatedSubjectSha.substring(0, 16)}...) not found in any signed in-toto Statement subject list.`);
      }
    }
  }

  // Step 6: Runtime snapshot vs authorized baseline (baseline must itself verify as a release certificate)
  if (baselinePath) {
    const baselineResult = verifyAssuranceArtifact({
      artifactPath: baselinePath,
      artifactType: ARTIFACT_TYPES.RELEASE_CERTIFICATE,
      publicKeyPath,
      publicKeyPem,
      trustAnchorPath,
      trustAnchorStore,
      requireTrustAnchor,
      revocationManifestPath,
      revocationManifest,
      revocationAuthorityKeyPath,
      revocationAuthorityPublicKeyPem,
      requireRevocationCheck,
      maxCertificateValidityDays: params.maxCertificateValidityDays,
      now: nowMs
    });
    if (baselineResult.status !== 'VALID') {
      fail(`Baseline certificate verification FAILED: ${baselineResult.details.filter(Boolean).slice(-3).join(' | ')}`);
    }
    let baselineContent = null;
    try {
      baselineContent = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
    } catch (e) {
      fail(`Failed to parse baseline certificate: ${e.message}`);
    }
    if (baselineContent) {
      const authorizedSha = baselineContent.target_release_sha || getPath(baselineContent, ['target_system', 'commit_sha']);
      const observedSha = getPath(payload, ['observations', 'artifact', 'sha256']);
      if (!authorizedSha || !observedSha) {
        fail('Runtime artifact digest binding cannot be evaluated: baseline or snapshot lacks the artifact digest (fail-closed).');
      } else if (String(authorizedSha).toLowerCase() !== String(observedSha).toLowerCase()) {
        fail(`Runtime artifact digest mismatch: observed SHA-256 (${String(observedSha).substring(0, 16)}...) does not match authorized release SHA (${String(authorizedSha).substring(0, 16)}...).`);
      } else {
        diagnostics.push(`Runtime artifact digest verified matching authorized baseline (${String(observedSha).substring(0, 16)}...).`);
      }

      const workloadBinding = getPath(payload, ['observations', 'artifact', 'workload_binding']);
      if (workloadBinding && workloadBinding.status === 'WORKLOAD_PATH_MISMATCH') {
        fail(`Runtime workload execution path mismatch: running workload (${workloadBinding.running_binary || 'unknown'}) does not execute authorized target artifact (${getPath(payload, ['observations', 'artifact', 'path']) || 'unknown'}).`);
      }

      const authorizedPolicy = getPath(baselineContent, ['governance', 'policy_reference', 'policy_sha256']);
      const observedPolicy = getPath(payload, ['bindings', 'policy_sha256']) || payload.policy_sha256;
      if (authorizedPolicy && observedPolicy && String(authorizedPolicy).toLowerCase() !== String(observedPolicy).toLowerCase()) {
        fail(`Runtime policy drift detected: active policy hash (${String(observedPolicy).substring(0, 16)}...) differs from authorized release policy (${String(authorizedPolicy).substring(0, 16)}...).`);
      }
    }
  }

  // Step 7: Independent Trust Anchor validation — bound to the key that VERIFIED the signature
  let trustAnchorResult = { checked: false, trusted: false, reason: 'NOT_REQUESTED' };
  if (trustAnchorRequested) {
    if (!trustAnchorStoreInstance) {
      fail('Independent trust anchor is required by policy, but no trust anchor store was loaded (fail-closed).');
      trustAnchorResult = { checked: true, trusted: false, reason: 'TRUST_ANCHOR_MISSING' };
    } else if (!verifiedKey) {
      fail('Independent Trust Anchor Verification FAILED: no signature was verified, so no key can be anchored (fail-closed).');
      trustAnchorResult = { checked: true, trusted: false, reason: 'NO_VERIFIED_KEY' };
    } else {
      const anchorCheck = trustAnchorStoreInstance.isKeyTrusted(verifiedKey.pem);
      trustAnchorResult = { checked: true, trusted: Boolean(anchorCheck.trusted), reason: anchorCheck.reason, anchor: anchorCheck.anchor };
      if (!anchorCheck.trusted) {
        fail(`Independent Trust Anchor Verification FAILED: ${anchorCheck.reason} (Site compromise or rogue key substitution detected).`);
      } else {
        diagnostics.push(`Independent Trust Anchor Verified: Key "${signingKeyId}" is anchored in "${trustAnchorStoreInstance.authority}".`);
      }
    }
  }

  // Step 8: Key revocation (signed manifest from an operator-supplied revocation authority)
  let revocationResult = { checked: false, status: 'UNCHECKED' };
  const revocationRequested = Boolean(requireRevocationCheck || revocationManifestPath || revocationManifest);
  if (revocationRequested) {
    let manifestObj = revocationManifest || null;
    if (!manifestObj && revocationManifestPath) {
      const r = readJsonFile(revocationManifestPath, 'Revocation manifest');
      if (r.error) fail(r.error); else manifestObj = r.value;
    }

    let authorityKey = null;
    let authorityKeyError = false;
    try {
      if (revocationAuthorityPublicKeyPem) {
        authorityKey = normalizeOperatorKey(revocationAuthorityPublicKeyPem, 'revocationAuthorityPublicKeyPem');
      } else if (revocationAuthorityKeyPath) {
        authorityKey = normalizeOperatorKey(loadPublicKeyFromPath(revocationAuthorityKeyPath), revocationAuthorityKeyPath);
      }
    } catch (err) {
      authorityKeyError = true;
      fail(`Failed to load revocation authority key: ${err.message}`);
    }

    if (!signingKeyId) {
      fail('Key Revocation Check FAILED: no verified signing key id; revocation status cannot be established (fail-closed).');
      revocationResult = { checked: true, status: 'NO_VERIFIED_KEY', valid: false };
    } else if (!manifestObj) {
      fail('Key Revocation Check FAILED: a revocation check was required, but no revocation manifest was provided (fail-closed).');
      revocationResult = { checked: true, status: 'MANIFEST_REQUIRED_MISSING', valid: false };
    } else if (!authorityKey) {
      if (!authorityKeyError) {
        fail('Key Revocation Check FAILED: the revocation manifest cannot be authenticated because no revocation authority key was supplied (--revocation-key) (fail-closed).');
      }
      revocationResult = { checked: true, status: 'AUTHORITY_KEY_MISSING', valid: false };
    } else if (authorityKey.keyId === signingKeyId) {
      fail('Key Revocation Check FAILED: the revocation authority key must differ from the artifact signing key (a key cannot vouch for its own non-revocation).');
      revocationResult = { checked: true, status: 'AUTHORITY_KEY_IS_SIGNER', valid: false };
    } else {
      const certIssuedAt = payload.issued_at || payload.timestamp || payload.observed_at || null;
      const revCheck = checkKeyRevocationStatus(signingKeyId, certIssuedAt, manifestObj, {
        requireManifest: true,
        requireSignedManifest: true,
        authorityPublicKeyPem: authorityKey.pem,
        issuedAtVerified: signatureValid
      });
      revocationResult = { checked: true, ...revCheck };
      if (!revCheck.valid) {
        fail(`Key Revocation Check FAILED: ${revCheck.details}`);
      } else if (revCheck.status === 'HISTORICAL_VALID_RETIRED') {
        diagnostics.push(`Key Revocation Advisory: ${revCheck.details}`);
      } else {
        diagnostics.push(`Key Revocation Check: ${revCheck.details}`);
      }
    }
  }

  // Step 9: Commit binding — every commit field in the signed payload must equal the expected commit
  const commitPaths = artifactType === ARTIFACT_TYPES.RUNTIME_SNAPSHOT
    ? [['bindings', 'commit_sha'], ['target_system', 'commit_sha']]
    : [['target_system', 'commit_sha'], ['provenance', 'commit_sha'], ['commit_sha']];
  const commitValues = collectStrings(payload, commitPaths);
  if (isDsse && verifiedStatement && Array.isArray(verifiedStatement.subject)) {
    for (const sub of verifiedStatement.subject) {
      const gc = sub && sub.digest && (sub.digest.gitCommit || sub.digest.sha1);
      if (typeof gc === 'string' && gc) commitValues.push(gc);
    }
  }
  const targetCommit = commitValues[0] || null;
  if (expectedCommit !== undefined && expectedCommit !== null && expectedCommit !== '') {
    if (commitValues.length === 0) {
      fail(`Commit binding FAILED: expected commit "${expectedCommit}", but the signed artifact contains no commit SHA (fail-closed).`);
    } else {
      const mismatched = commitValues.filter(c => c !== expectedCommit);
      if (mismatched.length > 0) {
        fail(`Commit SHA mismatch: Evidence evaluated commit "${mismatched[0]}", but expected commit is "${expectedCommit}".`);
      } else {
        diagnostics.push(`Commit SHA binding verified: "${expectedCommit}".`);
      }
    }
  }

  // Step 10: Policy binding
  const policyValues = collectStrings(payload, [
    ['governance', 'policy_reference', 'policy_sha256'],
    ['governance', 'policy_hash'],
    ['bindings', 'policy_sha256'],
    ['policy_sha256']
  ]);
  const recordedPolicyHash = policyValues[0] || null;
  if (expectedPolicyHash !== undefined && expectedPolicyHash !== null && expectedPolicyHash !== '') {
    if (policyValues.length === 0) {
      fail(`Policy binding FAILED: expected policy hash "${expectedPolicyHash}", but the signed artifact records no policy hash (fail-closed).`);
    } else {
      const mismatched = policyValues.filter(p => p !== expectedPolicyHash);
      if (mismatched.length > 0) {
        fail(`Policy hash mismatch: Evidence evaluated policy hash "${mismatched[0]}", expected "${expectedPolicyHash}".`);
      } else {
        diagnostics.push(`Policy hash binding verified: "${String(expectedPolicyHash).substring(0, 16)}...".`);
      }
    }
  }

  // Step 11: Report artifacts (HTML report, SARIF, SBOM) — requested files must exist and be bound
  const artifactsMeta = (payload.artifacts && typeof payload.artifacts === 'object') ? payload.artifacts : {};
  const checkBoundFile = (filePath, label, recorded, canonicalJson) => {
    if (!filePath) return;
    if (!fs.existsSync(filePath)) {
      fail(`${label} not found: "${filePath}" (fail-closed).`);
      return;
    }
    if (!recorded) {
      fail(`${label} integrity cannot be verified: the signed artifact records no digest for it (fail-closed).`);
      return;
    }
    let calculated;
    if (canonicalJson) {
      const raw = fs.readFileSync(filePath, 'utf8');
      try {
        calculated = sha256Hex(Buffer.from(canonicalize(JSON.parse(raw)), 'utf8'));
      } catch (e) {
        calculated = sha256Hex(Buffer.from(raw, 'utf8'));
      }
    } else {
      calculated = sha256Hex(fs.readFileSync(filePath));
    }
    if (calculated !== recorded) {
      fail(`${label} has been modified! SHA-256 (${calculated}) !== Recorded (${recorded})`);
    } else {
      diagnostics.push(`${label} integrity verified (${calculated.substring(0, 16)}...).`);
    }
  };
  checkBoundFile(reportHtmlPath, 'HTML compliance report', artifactsMeta.compliance_report_html_sha256, false);
  checkBoundFile(sarifPath, 'SARIF report', artifactsMeta.sarif_sha256, true);
  checkBoundFile(sbomPath, 'SBOM artifact', artifactsMeta.sbom_cyclonedx_sha256, true);

  // Step 12: Transparency log receipt (online Rekor or offline local Merkle ledger)
  let transparencyReceipt = null;
  if (transparencyReceiptPath) {
    const r = readJsonFile(transparencyReceiptPath, 'Transparency receipt');
    if (r.error) fail(`Failed to parse transparency receipt: ${r.error}`); else transparencyReceipt = r.value;
  } else if (payload.transparency_receipt || payload.transparency) {
    transparencyReceipt = payload.transparency_receipt || payload.transparency;
  }

  let transCheck = null;
  if (transparencyReceipt) {
    const { verifyTransparencyReceipt } = require('../transparency/rekor-client');
    transCheck = verifyTransparencyReceipt(transparencyReceipt, artifact);
    if (!transCheck.valid) {
      fail(`Transparency verification FAILED: ${transCheck.details}`);
    } else {
      diagnostics.push(`Transparency verification PASSED: [Mode: ${transCheck.mode}, Depth: ${transCheck.verification_depth}] ${transCheck.details}`);
    }
  }

  // Final invariant: nothing is VALID without an operator-verified signature.
  if (!signatureValid && status === 'VALID') {
    fail('No operator-verified signature (fail-closed).');
  }

  const metadata = {
    artifact_type: artifactType,
    evaluation_id: payload.evaluation_id || (payload.evaluation_reference && payload.evaluation_reference.evaluation_id),
    target_project: payload.target_system ? payload.target_system.name : 'Unknown',
    environment: payload.target_system ? payload.target_system.environment : 'Unknown',
    commit_sha: targetCommit,
    policy_sha256: recordedPolicyHash,
    gate_level: (payload.assessment && payload.assessment.gate_level) || (payload.governance && payload.governance.gate_level),
    gate_decision: (payload.assessment && payload.assessment.gate_decision) || payload.authorization_status || payload.gate_state,
    authorization_status: payload.authorization_status || null,
    release_authorized: artifactType === ARTIFACT_TYPES.RELEASE_CERTIFICATE && status === 'VALID',
    issued_at: payload.issued_at || null,
    expires_at: validityWindow && validityWindow.expires_at_ms ? new Date(validityWindow.expires_at_ms).toISOString() : (payload.expires_at || null),
    cqs_score: (payload.assessment && payload.assessment.cqs_display_score) || (payload.metrics_summary && payload.metrics_summary.cqs_display_score),
    cqs_verdict: (payload.assessment && payload.assessment.cqs_verdict) || (payload.metrics_summary && payload.metrics_summary.final_verdict),
    signature: signatureInfo,
    transparency: transCheck ? {
      valid: transCheck.valid,
      mode: transCheck.mode,
      verification_depth: transCheck.verification_depth,
      details: transCheck.details
    } : null,
    trust_chain: {
      certificate_id: payload.certificate_id,
      digest_algorithm: 'RFC-8785-JCS / SHA-256',
      signature_verified: signatureValid,
      signing_key_id: signingKeyId,
      claimed_key_id: claimedKeyId,
      trust_anchor: trustAnchorResult,
      key_revocation: revocationResult,
      chain_status: status === 'VALID' ? 'TRUSTED_AND_VALID' : 'UNTRUSTED_OR_REVOKED'
    }
  };

  return {
    status,
    details: diagnostics,
    metadata
  };
}

module.exports = {
  verifyAssuranceArtifact,
  normalizeArtifactType,
  ARTIFACT_TYPES,
  AUTHORIZED_STATUS
};
