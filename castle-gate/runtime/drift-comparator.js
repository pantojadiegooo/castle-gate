/**
 * Castle Security & Quality Gate — Drift Comparison Engine
 * 
 * Pure, deterministic comparison function:
 * Authorized Baseline + Observed Runtime Snapshot -> DriftComparisonResult
 * 
 * Evaluates:
 * - Artifact digest bit-by-bit equality
 * - Container image digest pinning and match
 * - Configuration fingerprint alignment
 * - Environment and workload boundary preservation
 * - Binding between release certificate and runtime observation
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { canonicalize, canonicalHash } = require('../crypto/canonicalizer');
const { verifySignature } = require('../crypto/signer');
const { TrustAnchorStore } = require('../crypto/trust-anchor');
const { checkKeyRevocationStatus } = require('../crypto/key-revocation');
const { deriveKeyId } = require('../crypto/signing-key');

const DRIFT_SEVERITY_LEVELS = Object.freeze({
  NONE: 'NONE',
  INFO: 'INFO',
  LOW: 'LOW',
  MEDIUM: 'MEDIUM',
  HIGH: 'HIGH',
  CRITICAL: 'CRITICAL'
});

const SEVERITY_WEIGHT = {
  NONE: 0,
  INFO: 1,
  LOW: 2,
  MEDIUM: 3,
  HIGH: 4,
  CRITICAL: 5
};

/**
 * Resolves and cryptographically authenticates an Authorized Baseline state from
 * a Release Certificate, Evidence Package, or bound evidence file.
 * 
 * Strict trust boundary:
 * Enforces Trusted Signer validation via TrustAnchorStore, Key Revocation check,
 * validity window verification, and Release/Artifact/Evaluation binding.
 * 
 * @param {Object|string} baselineSource Release Certificate or Evidence Package (file path or object)
 * @param {Object} [options] Verification options (e.g. publicKeyPem, trustAnchorStore, revocationManifest)
 * @returns {Object} Authenticated AuthorizedState with trust_level
 */
function resolveAuthorizedBaseline(baselineSource, options = {}) {
  if (!baselineSource) {
    return {
      valid: false,
      status: 'AUTHORIZED_BASELINE_MISSING',
      trust_level: 'UNAVAILABLE',
      error: 'No baseline artifact provided'
    };
  }

  let artifact = baselineSource;
  if (typeof baselineSource === 'string') {
    const resolvedPath = path.resolve(baselineSource);
    if (!fs.existsSync(resolvedPath)) {
      return {
        valid: false,
        status: 'AUTHORIZED_BASELINE_MISSING',
        trust_level: 'UNAVAILABLE',
        error: `Authorized baseline file not found: "${baselineSource}"`
      };
    }
    try {
      artifact = JSON.parse(fs.readFileSync(resolvedPath, 'utf8'));
    } catch (e) {
      return {
        valid: false,
        status: 'BASELINE_INVALID',
        trust_level: 'UNTRUSTED',
        error: `Malformed baseline JSON file: ${e.message}`
      };
    }
  }

  if (!artifact || typeof artifact !== 'object') {
    return {
      valid: false,
      status: 'BASELINE_INVALID',
      trust_level: 'UNTRUSTED',
      error: 'Authorized baseline must be a non-null JSON object'
    };
  }

  // 1. Verify cryptographic integrity block
  const integrity = artifact.integrity;
  if (!integrity) {
    if (options.allow_unverified_caller === true) {
      return {
        valid: true,
        status: 'AUTHORIZED_BASELINE_CLAIMED',
        trust_level: 'CLAIMED',
        certificate_id: artifact.certificate_id || null,
        target_release_sha: artifact.target_release_sha || (artifact.target_system && artifact.target_system.commit_sha) || artifact.artifact_sha256 || null,
        artifact_sha256: artifact.target_release_sha || (artifact.target_system && artifact.target_system.commit_sha) || artifact.artifact_sha256 || null,
        image_digest: artifact.image_digest || artifact.container_image_digest || null,
        config_fingerprint: artifact.config_fingerprint || null,
        environment: artifact.environment || (artifact.target_system && artifact.target_system.environment) || null,
        policy_sha256: artifact.policy_sha256 || null
      };
    }
    return {
      valid: false,
      status: 'BASELINE_UNAUTHENTICATED',
      trust_level: 'UNTRUSTED',
      integrity_verified: false,
      error: 'Authorized baseline lacks cryptographic integrity block (unauthenticated caller dictionary)'
    };
  }

  // 2. Recompute canonical RFC 8785 digest
  const { integrity: _, ...rawArtifact } = artifact;
  const canonicalString = canonicalize(rawArtifact);
  const calculatedDigest = crypto.createHash('sha256').update(canonicalString, 'utf8').digest('hex');
  const expectedDigest = integrity.certificate_digest || integrity.payload_sha256 || integrity.snapshot_digest;

  if (!expectedDigest || calculatedDigest !== expectedDigest) {
    return {
      valid: false,
      status: 'BASELINE_INVALID',
      trust_level: 'UNTRUSTED',
      integrity_verified: false,
      error: `Cryptographic digest mismatch: calculated RFC 8785 hash (${calculatedDigest.substring(0, 16)}...) does not match recorded digest (${String(expectedDigest).substring(0, 16)}...). Baseline artifact has been manipulated!`
    };
  }

  // 3. Digital signature and Trusted Signer validation
  const pki = integrity.pki_signature_extension || integrity.signature;
  const sigBase64 = options.signatureBase64 || (pki && (pki.signature_base64 || pki.sig));
  let pubKey = options.publicKeyPem || (pki && pki.public_key_pem);
  let keyId = options.keyId || (pki && pki.key_id) || (pubKey ? deriveKeyId(pubKey) : null);

  const signaturePresent = Boolean(sigBase64);
  const requireTrustedSigner = options.require_trusted_signer === true || options.require_signature === true;

  if (requireTrustedSigner && !signaturePresent) {
    return {
      valid: false,
      status: 'BASELINE_UNAUTHENTICATED',
      trust_level: 'UNTRUSTED',
      integrity_verified: true,
      error: 'Authorized baseline requires trusted digital signature, but none was provided'
    };
  }

  if (signaturePresent) {
    if (!pubKey && !keyId) {
      return {
        valid: false,
        status: 'BASELINE_SIGNATURE_VALID_UNTRUSTED',
        trust_level: 'UNTRUSTED',
        integrity_verified: true,
        error: 'Signature present but public key and key ID missing'
      };
    }

    // Mathematical verification of Ed25519 signature
    if (pubKey) {
      const sigCheck = verifySignature(rawArtifact, sigBase64, pubKey);
      if (!sigCheck.valid) {
        return {
          valid: false,
          status: 'BASELINE_INVALID',
          trust_level: 'UNTRUSTED',
          integrity_verified: false,
          error: `Ed25519 signature verification failed: ${sigCheck.error}`
        };
      }
    }

    // Trusted Signer Verification against TrustAnchorStore
    const trustStore = options.trustAnchorStore || TrustAnchorStore.loadDefault();
    const trustResult = trustStore.isKeyTrusted(pubKey, keyId);
    if (!trustResult.trusted) {
      return {
        valid: false,
        status: 'BASELINE_SIGNATURE_VALID_UNTRUSTED',
        trust_level: 'UNTRUSTED',
        integrity_verified: true,
        error: `Signer key "${keyId || 'unspecified'}" is not trusted by TrustAnchorStore: ${trustResult.reason || 'Untrusted signer key'}`
      };
    }

    // Key Revocation Verification
    const issuedAt = artifact.issued_at || (artifact.governance && artifact.governance.issued_at) || options.issued_at || null;
    const revocationManifest = options.revocationManifest || null;
    const effectiveKeyId = keyId || (trustResult.anchor && trustResult.anchor.key_id);
    const revocationResult = checkKeyRevocationStatus(effectiveKeyId, issuedAt, revocationManifest, {
      requireManifest: options.requireRevocationManifest === true
    });

    if (!revocationResult.valid || revocationResult.status === 'REVOKED') {
      return {
        valid: false,
        status: 'BASELINE_REVOKED',
        trust_level: 'UNTRUSTED',
        integrity_verified: true,
        error: `Signer key "${effectiveKeyId}" is REVOKED: ${revocationResult.details || 'Key has been revoked'}`
      };
    }
  }

  // 4. Extract verified properties
  const targetReleaseSha = artifact.target_release_sha || 
                           (artifact.target_system && artifact.target_system.commit_sha) || 
                           (artifact.provenance && artifact.provenance.payload_sha256) || 
                           artifact.artifact_sha256 || null;

  const policySha256 = (artifact.governance && artifact.governance.policy_reference && artifact.governance.policy_reference.policy_sha256) || 
                       artifact.policy_sha256 || null;

  const configFingerprint = (artifact.configuration_baseline && artifact.configuration_baseline.config_fingerprint) || 
                            (artifact.governance && artifact.governance.configuration_fingerprint) || 
                            artifact.config_fingerprint || null;

  const configKeyId = (artifact.configuration_baseline && artifact.configuration_baseline.key_id) || 
                      artifact.config_key_id || null;

  const imageDigest = artifact.container_image_digest || 
                      (artifact.target_system && artifact.target_system.image_digest) || 
                      artifact.image_digest || null;

  const environment = (artifact.target_system && artifact.target_system.environment) || 
                      artifact.environment || null;

  const certificateId = artifact.certificate_id || null;
  const evaluationId = (artifact.evaluation_reference && artifact.evaluation_reference.evaluation_id) || artifact.evaluation_id || null;
  const schemaVersion = artifact.schema_version || null;

  // 5. Binding validations
  if (options.expected_certificate_id && certificateId !== options.expected_certificate_id) {
    return {
      valid: false,
      status: 'BASELINE_BINDING_MISMATCH',
      trust_level: 'UNTRUSTED',
      integrity_verified: true,
      error: `Baseline certificate ID "${certificateId}" does not match expected certificate "${options.expected_certificate_id}"`
    };
  }

  if (options.expected_artifact_sha256 && targetReleaseSha !== options.expected_artifact_sha256) {
    return {
      valid: false,
      status: 'BASELINE_BINDING_MISMATCH',
      trust_level: 'UNTRUSTED',
      integrity_verified: true,
      error: `Baseline artifact digest "${targetReleaseSha}" does not match expected artifact "${options.expected_artifact_sha256}"`
    };
  }

  if (options.expected_evaluation_id && evaluationId !== options.expected_evaluation_id) {
    return {
      valid: false,
      status: 'BASELINE_BINDING_MISMATCH',
      trust_level: 'UNTRUSTED',
      integrity_verified: true,
      error: `Baseline evaluation ID "${evaluationId}" does not match expected evaluation "${options.expected_evaluation_id}"`
    };
  }

  if (options.expected_schema && schemaVersion !== options.expected_schema) {
    return {
      valid: false,
      status: 'BASELINE_BINDING_MISMATCH',
      trust_level: 'UNTRUSTED',
      integrity_verified: true,
      error: `Baseline schema version "${schemaVersion}" does not match expected schema "${options.expected_schema}"`
    };
  }

  return {
    valid: true,
    status: 'AUTHORIZED_BASELINE_VERIFIED',
    trust_level: 'VERIFIED',
    integrity_verified: true,
    certificate_id: certificateId,
    evaluation_id: evaluationId,
    target_release_sha: targetReleaseSha,
    artifact_sha256: targetReleaseSha,
    image_digest: imageDigest,
    config_fingerprint: configFingerprint,
    config_key_id: configKeyId,
    environment: environment,
    policy_sha256: policySha256,
    baseline_artifact: artifact,
    baseline: artifact
  };
}

/**
 * Pure function comparing Authorized Baseline against Observed Runtime Snapshot.
 * 
 * @param {Object} authorizedState Authorized state derived from Release Certificate / Evidence Package
 * @param {Object} observedSnapshot Observed runtime snapshot artifact
 * @param {Object} [options] Evaluation options
 * @returns {Object} Deterministic DriftComparisonResult
 */
function compareRuntimeState(authorizedState, observedSnapshot, options = {}) {
  if (!authorizedState || typeof authorizedState !== 'object') {
    return {
      status: 'INSUFFICIENT_EVIDENCE',
      drift_detected: false,
      overall_drift_severity: DRIFT_SEVERITY_LEVELS.NONE,
      error: 'Missing or invalid Authorized Baseline state.',
      findings: [
        {
          code: 'DRIFT-BASELINE-MISSING',
          category: 'GOVERNANCE',
          severity: DRIFT_SEVERITY_LEVELS.HIGH,
          details: 'No valid Authorized State baseline provided for runtime comparison.'
        }
      ],
      diff_summary: {}
    };
  }

  // Handle explicitly invalid or unauthenticated baseline
  if (authorizedState.status === 'BASELINE_INVALID' || authorizedState.status === 'INVALID') {
    return {
      status: 'INSUFFICIENT_EVIDENCE',
      drift_detected: false,
      overall_drift_severity: DRIFT_SEVERITY_LEVELS.CRITICAL,
      error: authorizedState.error || 'Authorized baseline is cryptographically invalid or has been tampered with.',
      findings: [
        {
          code: 'DRIFT-BASELINE-TAMPERED',
          category: 'GOVERNANCE',
          severity: DRIFT_SEVERITY_LEVELS.CRITICAL,
          details: authorizedState.error || 'Authorized baseline failed cryptographic integrity verification.'
        }
      ],
      diff_summary: {}
    };
  }

  if (authorizedState.status === 'BASELINE_SIGNATURE_VALID_UNTRUSTED') {
    return {
      status: 'INSUFFICIENT_EVIDENCE',
      drift_detected: false,
      overall_drift_severity: DRIFT_SEVERITY_LEVELS.HIGH,
      error: authorizedState.error || 'Authorized baseline signer is not trusted by independent TrustAnchorStore.',
      findings: [
        {
          code: 'DRIFT-BASELINE-UNTRUSTED',
          category: 'GOVERNANCE',
          severity: DRIFT_SEVERITY_LEVELS.HIGH,
          details: authorizedState.error || 'Authorized baseline signer is not trusted by independent TrustAnchorStore.'
        }
      ],
      diff_summary: {}
    };
  }

  if (authorizedState.status === 'BASELINE_REVOKED') {
    return {
      status: 'INSUFFICIENT_EVIDENCE',
      drift_detected: false,
      overall_drift_severity: DRIFT_SEVERITY_LEVELS.CRITICAL,
      error: authorizedState.error || 'Authorized baseline signing key has been revoked.',
      findings: [
        {
          code: 'DRIFT-BASELINE-REVOKED',
          category: 'GOVERNANCE',
          severity: DRIFT_SEVERITY_LEVELS.CRITICAL,
          details: authorizedState.error || 'Authorized baseline signing key has been revoked.'
        }
      ],
      diff_summary: {}
    };
  }

  if (authorizedState.status === 'BASELINE_BINDING_MISMATCH') {
    return {
      status: 'INSUFFICIENT_EVIDENCE',
      drift_detected: false,
      overall_drift_severity: DRIFT_SEVERITY_LEVELS.HIGH,
      error: authorizedState.error || 'Authorized baseline binding mismatch against target release certificate/artifact/evaluation.',
      findings: [
        {
          code: 'DRIFT-BASELINE-BINDING-MISMATCH',
          category: 'GOVERNANCE',
          severity: DRIFT_SEVERITY_LEVELS.HIGH,
          details: authorizedState.error || 'Authorized baseline binding mismatch against target release certificate/artifact/evaluation.'
        }
      ],
      diff_summary: {}
    };
  }

  if (authorizedState.status === 'BASELINE_UNAUTHENTICATED' || authorizedState.status === 'UNAUTHENTICATED' || authorizedState.trust_level === 'UNTRUSTED') {
    return {
      status: 'INSUFFICIENT_EVIDENCE',
      drift_detected: false,
      overall_drift_severity: DRIFT_SEVERITY_LEVELS.HIGH,
      error: authorizedState.error || 'Authorized baseline is not cryptographically authentic.',
      findings: [
        {
          code: 'DRIFT-BASELINE-UNTRUSTED',
          category: 'GOVERNANCE',
          severity: DRIFT_SEVERITY_LEVELS.HIGH,
          details: authorizedState.error || 'Authorized baseline lacks cryptographic proof of authenticity.'
        }
      ],
      diff_summary: {}
    };
  }

  if (!observedSnapshot || typeof observedSnapshot !== 'object') {
    return {
      status: 'INSUFFICIENT_EVIDENCE',
      drift_detected: false,
      overall_drift_severity: DRIFT_SEVERITY_LEVELS.NONE,
      error: 'Missing or invalid Observed Runtime Snapshot.',
      findings: [
        {
          code: 'DRIFT-SNAPSHOT-MISSING',
          category: 'GOVERNANCE',
          severity: DRIFT_SEVERITY_LEVELS.HIGH,
          details: 'No valid Observed Runtime Snapshot provided for comparison.'
        }
      ],
      diff_summary: {}
    };
  }

  const findings = [];
  const diffSummary = {};
  const observations = observedSnapshot.observations || observedSnapshot;

  // 1. Artifact Identity Comparison
  const authorizedArtifactSha = authorizedState.artifact_sha256 || 
                                authorizedState.target_release_sha || 
                                (authorizedState.artifact && (authorizedState.artifact.sha256 || authorizedState.artifact.digest)) || 
                                (typeof authorizedState.artifact === 'string' ? authorizedState.artifact : null);
  const artifactObs = observations.artifact || {};

  if (authorizedArtifactSha) {
    if (artifactObs.status === 'ARTIFACT_MISSING') {
      findings.push({
        code: 'DRIFT-ART-MISSING',
        category: 'ARTIFACT_DRIFT',
        name: 'Runtime Target Artifact Missing',
        severity: DRIFT_SEVERITY_LEVELS.CRITICAL,
        details: `Authorized artifact expected at "${artifactObs.path || 'unspecified'}" but file does not exist.`,
        expected: authorizedArtifactSha,
        actual: null
      });
      diffSummary.artifact = { status: 'MISSING', expected: authorizedArtifactSha, actual: null };
    } else if (artifactObs.status === 'PERMISSION_DENIED') {
      findings.push({
        code: 'DRIFT-ART-UNAVAILABLE',
        category: 'ARTIFACT_DRIFT',
        name: 'Runtime Artifact Access Denied',
        severity: DRIFT_SEVERITY_LEVELS.HIGH,
        details: `Access denied reading runtime artifact: ${artifactObs.error || 'Permission denied'}`,
        expected: authorizedArtifactSha,
        actual: null
      });
      diffSummary.artifact = { status: 'UNAVAILABLE', error: artifactObs.error };
    } else if (artifactObs.sha256) {
      if (artifactObs.sha256.toLowerCase() === authorizedArtifactSha.toLowerCase()) {
        diffSummary.artifact = { status: 'MATCH', digest: artifactObs.sha256 };
      } else {
        findings.push({
          code: 'DRIFT-ART-01',
          category: 'ARTIFACT_DRIFT',
          name: 'Artifact Digest Mismatch (Tampering / Code Drift)',
          severity: DRIFT_SEVERITY_LEVELS.CRITICAL,
          details: `Observed artifact SHA-256 (${artifactObs.sha256.substring(0, 16)}...) differs from authorized release digest (${authorizedArtifactSha.substring(0, 16)}...).`,
          expected: authorizedArtifactSha,
          actual: artifactObs.sha256
        });
        diffSummary.artifact = { status: 'MISMATCH', expected: authorizedArtifactSha, actual: artifactObs.sha256 };
      }
    } else {
      diffSummary.artifact = { status: 'UNSPECIFIED' };
    }

    // Workload Execution Binding Evaluation
    if (artifactObs.workload_binding) {
      const wb = artifactObs.workload_binding;
      if (wb.status === 'WORKLOAD_PATH_MISMATCH') {
        findings.push({
          code: 'DRIFT-WRK-MISMATCH',
          category: 'ARTIFACT_DRIFT',
          name: 'Running Workload Executes Mismatched Binary',
          severity: DRIFT_SEVERITY_LEVELS.CRITICAL,
          details: wb.details || `Workload process executes mismatched path: running "${wb.running_binary}" vs target "${wb.target_path}"`,
          expected: wb.target_path || artifactObs.path,
          actual: wb.running_binary
        });
        diffSummary.workload_binding = { status: 'MISMATCH', expected: wb.target_path || artifactObs.path, actual: wb.running_binary };
      } else if (wb.status === 'WORKLOAD_BOUND_VERIFIED') {
        diffSummary.workload_binding = { status: 'MATCH', pid: wb.pid, path: wb.matched_path };
      } else if (options.require_workload_binding === true || authorizedState.require_workload_binding === true) {
        findings.push({
          code: 'DRIFT-WRK-UNRESOLVED',
          category: 'ARTIFACT_DRIFT',
          name: 'Workload Execution Binding Unresolved',
          severity: DRIFT_SEVERITY_LEVELS.HIGH,
          details: wb.details || 'Workload running process could not be bound to physical artifact on disk.'
        });
        diffSummary.workload_binding = { status: 'UNRESOLVED' };
      } else {
        diffSummary.workload_binding = { status: wb.status || 'ON_DISK_ONLY' };
      }
    }
  } else {
    diffSummary.artifact = { status: 'NOT_REQUIRED' };
  }

  // 2. Container Image Identity Comparison
  const authorizedImageDigest = authorizedState.image_digest || authorizedState.container_image_digest || null;
  const containerObs = observations.container || {};

  if (authorizedImageDigest) {
    if (containerObs.status === 'UNAVAILABLE' || containerObs.status === 'CONTAINER_ENGINE_UNAVAILABLE') {
      findings.push({
        code: 'DRIFT-IMG-UNAVAILABLE',
        category: 'CONTAINER_IMAGE_DRIFT',
        name: 'Container Runtime Unavailable',
        severity: DRIFT_SEVERITY_LEVELS.HIGH,
        details: containerObs.error || 'Container runtime daemon could not be reached'
      });
      diffSummary.container = { status: 'UNAVAILABLE' };
    } else if (!containerObs.image_digest) {
      findings.push({
        code: 'DRIFT-IMG-MUTABLE',
        category: 'CONTAINER_IMAGE_DRIFT',
        name: 'Container Image Digest Unpinned',
        severity: DRIFT_SEVERITY_LEVELS.HIGH,
        details: `Container running with mutable reference "${containerObs.image_ref || 'unknown'}" lacking immutable SHA-256 digest.`,
        expected: authorizedImageDigest,
        actual: containerObs.image_ref || null
      });
      diffSummary.container = { status: 'UNPINNED', expected: authorizedImageDigest, actual: containerObs.image_ref };
    } else if (containerObs.image_digest.toLowerCase() === authorizedImageDigest.toLowerCase()) {
      diffSummary.container = { status: 'MATCH', digest: containerObs.image_digest };
    } else {
      findings.push({
        code: 'DRIFT-IMG-01',
        category: 'CONTAINER_IMAGE_DRIFT',
        name: 'Container Image Digest Mismatch',
        severity: DRIFT_SEVERITY_LEVELS.CRITICAL,
        details: `Running container image digest (${containerObs.image_digest.substring(0, 19)}...) differs from authorized image (${authorizedImageDigest.substring(0, 19)}...).`,
        expected: authorizedImageDigest,
        actual: containerObs.image_digest
      });
      diffSummary.container = { status: 'MISMATCH', expected: authorizedImageDigest, actual: containerObs.image_digest };
    }

    if (options.require_verified_container === true && containerObs.trust_level === 'CLAIMED') {
      findings.push({
        code: 'DRIFT-IMG-UNTRUSTED',
        category: 'CONTAINER_IMAGE_DRIFT',
        name: 'Container Image Observation Not Verified',
        severity: DRIFT_SEVERITY_LEVELS.HIGH,
        details: 'Container observation is based on caller-supplied metadata rather than a direct query via controlled runtime adapter.'
      });
      diffSummary.container_trust = { status: 'CLAIMED_UNVERIFIED' };
    }
  } else {
    diffSummary.container = { status: 'NOT_REQUIRED' };
  }

  // 3. Configuration Identity Comparison
  const authorizedConfigFingerprint = authorizedState.config_fingerprint || null;
  const configObs = observations.configuration || {};
  const authorizedKeyId = authorizedState.config_key_id || 
                          (authorizedState.baseline && (authorizedState.baseline.config_key_id || (authorizedState.baseline.configuration_baseline && authorizedState.baseline.configuration_baseline.key_id))) || 
                          null;
  const observedKeyId = configObs.key_id || null;

  if (authorizedConfigFingerprint) {
    if (!configObs.config_fingerprint) {
      findings.push({
        code: 'DRIFT-CFG-MISSING',
        category: 'CONFIGURATION_DRIFT',
        name: 'Configuration Fingerprint Missing',
        severity: DRIFT_SEVERITY_LEVELS.MEDIUM,
        details: 'Observed snapshot does not contain runtime configuration fingerprint.',
        expected: authorizedConfigFingerprint,
        actual: null
      });
      diffSummary.configuration = { status: 'MISSING', expected: authorizedConfigFingerprint };
    } else if (authorizedKeyId && observedKeyId && authorizedKeyId !== observedKeyId) {
      findings.push({
        code: 'DRIFT-CFG-INCOMPARABLE',
        category: 'CONFIGURATION_DRIFT',
        name: 'Configuration Key Context Incomparable',
        severity: DRIFT_SEVERITY_LEVELS.MEDIUM,
        details: `Configuration fingerprints cannot be compared due to mismatched key context (authorized: "${authorizedKeyId}", observed: "${observedKeyId}"). Not a false configuration drift.`,
        expected_key_id: authorizedKeyId,
        actual_key_id: observedKeyId
      });
      diffSummary.configuration = { 
        status: 'INCOMPARABLE', 
        reason: 'KEY_CONTEXT_MISMATCH', 
        expected_key_id: authorizedKeyId, 
        actual_key_id: observedKeyId 
      };
    } else if (configObs.config_fingerprint.toLowerCase() === authorizedConfigFingerprint.toLowerCase()) {
      diffSummary.configuration = { status: 'MATCH', fingerprint: configObs.config_fingerprint };
    } else {
      findings.push({
        code: 'DRIFT-CFG-01',
        category: 'CONFIGURATION_DRIFT',
        name: 'Runtime Configuration Drift Detected',
        severity: DRIFT_SEVERITY_LEVELS.MEDIUM,
        details: 'Runtime configuration fingerprint differs from authorized baseline.',
        expected: authorizedConfigFingerprint,
        actual: configObs.config_fingerprint
      });
      diffSummary.configuration = { status: 'MISMATCH', expected: authorizedConfigFingerprint, actual: configObs.config_fingerprint };
    }
  } else {
    diffSummary.configuration = { status: 'NOT_REQUIRED' };
  }

  // 4. Environment Scope Comparison
  const authorizedEnv = authorizedState.environment || 
                        (authorizedState.target_system && authorizedState.target_system.environment) || null;
  const envObs = observations.environment || {};

  if (authorizedEnv) {
    const observedEnv = envObs.observed_env || envObs.environment || null;
    if (!observedEnv) {
      findings.push({
        code: 'DRIFT-ENV-MISSING',
        category: 'ENVIRONMENT_DRIFT',
        name: 'Environment Scope Missing',
        severity: DRIFT_SEVERITY_LEVELS.HIGH,
        details: 'Observed snapshot lacks environment declaration.',
        expected: authorizedEnv,
        actual: null
      });
      diffSummary.environment = { status: 'MISSING', expected: authorizedEnv };
    } else if (observedEnv.toLowerCase() === authorizedEnv.toLowerCase()) {
      diffSummary.environment = { status: 'MATCH', environment: observedEnv };
    } else {
      findings.push({
        code: 'DRIFT-ENV-01',
        category: 'ENVIRONMENT_DRIFT',
        name: 'Environment Scope Mismatch',
        severity: DRIFT_SEVERITY_LEVELS.HIGH,
        details: `Artifact authorized exclusively for environment "${authorizedEnv}", but observed executing in "${observedEnv}".`,
        expected: authorizedEnv,
        actual: observedEnv
      });
      diffSummary.environment = { status: 'MISMATCH', expected: authorizedEnv, actual: observedEnv };
    }
  } else {
    diffSummary.environment = { status: 'NOT_REQUIRED' };
  }

  // 5. Policy Identity Comparison (Policy Drift & Provenance)
  const authorizedPolicyHash = authorizedState.policy_sha256 || null;
  const policyObs = (observations && observations.policy) || 
                    (observedSnapshot.observations && observedSnapshot.observations.policy) || 
                    observedSnapshot.policy || {};
  const observedPolicyProvenance = policyObs.provenance || 
                                  (observedSnapshot.bindings && observedSnapshot.bindings.policy_provenance) || 
                                  (policyObs.policy_sha256 && !policyObs.provenance ? 'CALLER_CLAIMED_HASH' : (observedSnapshot.policy_sha256 ? 'CALLER_CLAIMED_HASH' : null));
  const observedPolicyHash = policyObs.policy_sha256 || 
                             (observedSnapshot.bindings && observedSnapshot.bindings.policy_sha256) || 
                             observedSnapshot.policy_sha256 || null;

  if (authorizedPolicyHash) {
    if (!observedPolicyHash) {
      if (options.require_policy_match === true) {
        findings.push({
          code: 'DRIFT-POL-MISSING',
          category: 'POLICY_DRIFT',
          name: 'Runtime Policy Hash Missing',
          severity: DRIFT_SEVERITY_LEVELS.HIGH,
          details: 'Active runtime policy hash missing from observed snapshot.'
        });
        diffSummary.policy = { status: 'MISSING' };
      } else {
        diffSummary.policy = { status: 'NOT_REQUIRED' };
      }
    } else if (observedPolicyProvenance === 'CALLER_CLAIMED_HASH' && (options.require_verified_policy === true || options.require_policy_match === true)) {
      findings.push({
        code: 'DRIFT-POL-UNVERIFIED',
        category: 'POLICY_DRIFT',
        name: 'Observed Policy Hash Caller Claim Unverified',
        severity: DRIFT_SEVERITY_LEVELS.HIGH,
        details: 'Observed policy hash was supplied directly by caller without Policy Resolver object or internal provenance. Cannot serve as authoritative comparator.',
        expected: authorizedPolicyHash,
        actual: observedPolicyHash
      });
      diffSummary.policy = { status: 'CLAIMED_UNVERIFIED', caller_hash: observedPolicyHash };
    } else if (authorizedPolicyHash.toLowerCase() === observedPolicyHash.toLowerCase()) {
      diffSummary.policy = { status: 'MATCH', policy_sha256: observedPolicyHash };
    } else {
      findings.push({
        code: 'DRIFT-POL-01',
        category: 'POLICY_DRIFT',
        name: 'Runtime Policy Definition Drift Detected',
        severity: DRIFT_SEVERITY_LEVELS.HIGH,
        details: `Active runtime policy hash (${observedPolicyHash.substring(0, 16)}...) differs from authorized policy hash (${authorizedPolicyHash.substring(0, 16)}...).`,
        expected: authorizedPolicyHash,
        actual: observedPolicyHash
      });
      diffSummary.policy = { status: 'MISMATCH', expected: authorizedPolicyHash, actual: observedPolicyHash };
    }
  } else {
    diffSummary.policy = { status: 'NOT_REQUIRED' };
  }

  // 6. Compute Max Severity and Status
  let maxWeight = 0;
  let overallSeverity = DRIFT_SEVERITY_LEVELS.NONE;

  for (const f of findings) {
    const w = SEVERITY_WEIGHT[f.severity] || 0;
    if (w > maxWeight) {
      maxWeight = w;
      overallSeverity = f.severity;
    }
  }

  const driftDetected = findings.length > 0;
  let status = driftDetected ? 'DRIFT_DETECTED' : 'NO_DRIFT';
  if (findings.some(f => 
    f.code === 'DRIFT-IMG-UNAVAILABLE' || 
    f.code === 'DRIFT-WRK-UNRESOLVED' || 
    f.code === 'DRIFT-SNAPSHOT-MISSING' || 
    f.code === 'DRIFT-CFG-INCOMPARABLE' || 
    f.code === 'DRIFT-POL-UNVERIFIED' || 
    f.code === 'DRIFT-BASELINE-UNTRUSTED' || 
    f.code === 'DRIFT-BASELINE-REVOKED' || 
    f.code === 'DRIFT-BASELINE-BINDING-MISMATCH'
  )) {
    status = 'INSUFFICIENT_EVIDENCE';
  }

  return {
    status: status,
    drift_detected: driftDetected,
    overall_drift_severity: overallSeverity,
    findings_count: findings.length,
    findings: findings,
    diff_summary: diffSummary,
    comparison_timestamp: new Date().toISOString()
  };
}

module.exports = {
  DRIFT_SEVERITY_LEVELS,
  resolveAuthorizedBaseline,
  compareRuntimeState
};
