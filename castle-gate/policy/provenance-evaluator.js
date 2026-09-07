/**
 * Castle Security & Quality Gate — Provenance & Attestations Policy Evaluator
 * 
 * Evaluates Provenance Policies (PRV-*) against collected Provenance Evidence:
 * - Presence of SLSA v1 Build Provenance (PRV-BUILD-PROVENANCE-MISSING)
 * - Cryptographic DSSE signatures & trust anchors (PRV-SIGNATURE-MISSING, PRV-SIGNER-UNTRUSTED)
 * - SBOM attestation presence (PRV-SBOM-MISSING)
 * - Transparency log verification (PRV-TRANSPARENCY-MISSING)
 * - Hermetic build verification (PRV-BUILD-NOT-HERMETIC)
 * - SLSA Readiness Level assessment (PRV-SLSA-LEVEL-DEFICIT)
 * 
 * Principles:
 * - Functional and stateless: has NO independent authority.
 * - Single Policy Authority: outputs violations consumed exclusively by GateDecisionEngine.
 * - No Accidental Enforcement: default rules are UNSPECIFIED / null.
 */

'use strict';

/**
 * Assesses SLSA readiness level and verification status, distinguishing:
 * - SLSA_PROVENANCE_PRESENT: Build definition and provenance metadata generated (Level 1).
 * - SLSA_REQUIREMENTS_OBSERVED: Properties observed locally, but runner is not verified by hosted CI.
 * - SLSA_COMPATIBLE_ARCHITECTURE: System supports SLSA requirements, pending runner attestation.
 * - SLSA_LEVEL_VERIFIED: Full requirements verified including hosted builder identity and cryptographic attestation.
 * 
 * @param {Object} provenanceEvidence 
 * @returns {Object} { level: number, status: string, is_verified: boolean, details: string }
 */
function getSlsaAssessment(provenanceEvidence = {}) {
  const buildDef = provenanceEvidence.buildDefinition || (provenanceEvidence.provenance && provenanceEvidence.provenance.buildDefinition);
  const runDetails = provenanceEvidence.runDetails || (provenanceEvidence.provenance && provenanceEvidence.provenance.runDetails);
  const hermeticAssessment = provenanceEvidence.hermetic_assessment || {};

  if (!buildDef || !runDetails) {
    return {
      level: 0,
      status: 'SLSA_MISSING',
      is_verified: false,
      details: 'No build definition or run details captured in provenance.'
    };
  }

  // Level 1: Build definition and provenance generated
  let level = 1;
  let status = 'SLSA_PROVENANCE_PRESENT';
  let isVerified = true;
  let details = 'SLSA v1.0 build provenance metadata generated and structured.';

  const builderId = (runDetails.builder && runDetails.builder.id) || '';
  const isHosted = builderId.includes('github.com') || builderId.includes('gitlab.com') || builderId.includes('cloudbuild');
  const isSigned = provenanceEvidence.is_signed === true || (Array.isArray(provenanceEvidence.envelopes) && provenanceEvidence.envelopes.length > 0);

  // Check Level 2
  if (isSigned) {
    if (isHosted) {
      level = 2;
      status = 'SLSA_LEVEL_VERIFIED';
      isVerified = true;
      details = 'SLSA Level 2 verified: Cryptographically signed attestation and hosted build platform identity.';
    } else {
      // Local runner: Observed Level 2 requirements, but platform cannot be verified as isolated/hosted
      status = 'SLSA_REQUIREMENTS_OBSERVED';
      isVerified = false;
      details = 'SLSA Level 2 requirements observed (signed attestation), but build ran on local/unverified runner platform.';
    }
  }

  // Check Level 3
  if (level === 2 && isVerified) {
    if (hermeticAssessment.target_build_hermetic === true) {
      level = 3;
      status = 'SLSA_LEVEL_VERIFIED';
      isVerified = true;
      details = 'SLSA Level 3 verified: Hosted CI runner, cryptographically signed attestation, and hermetic build with attested network isolation.';
    } else if (hermeticAssessment.dependencies_pinned === true) {
      status = 'SLSA_REQUIREMENTS_OBSERVED';
      details = 'SLSA Level 3 requirements partially observed (dependencies pinned in lockfile), but network isolation during build was not attested.';
    }
  }

  return {
    level,
    status,
    is_verified: isVerified,
    details
  };
}

/**
 * Assesses numerical SLSA readiness level (0 to 3) based on build provenance evidence.
 * 
 * @param {Object} provenanceEvidence 
 * @returns {number} Level 0 to 3
 */
function assessSlsaLevel(provenanceEvidence = {}) {
  const assessment = getSlsaAssessment(provenanceEvidence);
  return assessment.level;
}

/**
 * Evaluates provenance rules against collected provenance evidence.
 * 
 * @param {Object} provenanceRules Policy rules { require_build_provenance, require_signed_attestation, ... }
 * @param {Object} provenanceEvidence Collected evidence from builder, DSSE, Rekor, etc.
 * @param {Object} [context] Evaluation context { gate_level }
 * @returns {Object} { passed: boolean, violations: Array<Object>, summary: Object }
 */
function evaluateProvenanceRules(provenanceRules, provenanceEvidence, context = {}) {
  const violations = [];
  const rules = provenanceRules || {};
  const evidence = provenanceEvidence || {};

  const provenanceData = evidence.provenance || evidence.buildDefinition ? evidence : null;
  const envelopes = Array.isArray(evidence.envelopes) ? evidence.envelopes : (evidence.dsse_envelope ? [evidence.dsse_envelope] : []);
  const statements = Array.isArray(evidence.statements) ? evidence.statements : [];
  const transparency = evidence.transparency_receipt || evidence.transparency || null;
  const hermetic = evidence.hermetic_assessment || {};
  const trustAnchor = evidence.trust_anchor || {};

  // 1. Require Build Provenance
  if (rules.require_build_provenance === true) {
    const hasProvenance = Boolean(provenanceData || statements.some(s => s.predicateType === 'https://slsa.dev/provenance/v1'));
    if (!hasProvenance) {
      violations.push({
        code: 'PRV-BUILD-PROVENANCE-MISSING',
        name: 'Required SLSA Build Provenance Missing',
        details: 'Build provenance metadata is strictly required by policy, but no SLSA provenance statement was found.',
        severity: 'CRITICAL',
        metric: 'build_provenance_present',
        actual: false,
        expected: true
      });
    }
  }

  // 2. Require Signed Attestation
  if (rules.require_signed_attestation === true) {
    const hasSignatures = envelopes.length > 0 && envelopes.every(e => Array.isArray(e.signatures) && e.signatures.length > 0);
    if (!hasSignatures) {
      violations.push({
        code: 'PRV-SIGNATURE-MISSING',
        name: 'Required Signed Cryptographic Attestation Missing',
        details: 'Cryptographically signed DSSE attestation envelopes are required by policy, but no valid signed envelopes were provided.',
        severity: 'CRITICAL',
        metric: 'signed_attestations_count',
        actual: envelopes.length,
        expected: '>= 1'
      });
    }
  }

  // 3. Require SBOM Attestation
  if (rules.require_sbom_attestation === true) {
    const hasSbom = Boolean(evidence.sbom || statements.some(s => s.predicateType === 'https://cyclonedx.org/bom'));
    if (!hasSbom) {
      violations.push({
        code: 'PRV-SBOM-MISSING',
        name: 'Required SBOM Attestation Missing',
        details: 'CycloneDX or SPDX Software Bill of Materials (SBOM) attestation is required by policy, but was not attached.',
        severity: 'HIGH',
        metric: 'sbom_attestation_present',
        actual: false,
        expected: true
      });
    }
  }

  // 4. Require Trusted Signer
  if (rules.require_trusted_signer === true) {
    const isAnchorTrusted = trustAnchor.trusted === true || (trustAnchor.status === 'ACTIVE' && !trustAnchor.revoked);
    if (!isAnchorTrusted) {
      violations.push({
        code: 'PRV-SIGNER-UNTRUSTED',
        name: 'Signing Key ID Not In Authorized Trust Anchor Store',
        details: `Signer key [${trustAnchor.key_id || 'unknown'}] is not registered as an active, unrevoked authority in TrustAnchorStore.`,
        severity: 'CRITICAL',
        metric: 'trust_anchor_verified',
        actual: false,
        expected: true
      });
    }
  }

  // 5. Require Transparency Log
  if (rules.require_transparency_log === true) {
    const hasTransparency = Boolean(transparency && (transparency.success === true || transparency.entry_uuid || transparency.log_index !== undefined));
    if (!hasTransparency) {
      violations.push({
        code: 'PRV-TRANSPARENCY-MISSING',
        name: 'Transparency Log Registration Missing',
        details: 'A transparency log entry (Rekor public receipt or local offline Merkle proof) is required by policy, but none was found.',
        severity: 'HIGH',
        metric: 'transparency_log_registered',
        actual: false,
        expected: true
      });
    }
  }

  // 6. Require Hermetic Build
  if (rules.require_hermetic_build === true) {
    const isHermetic = hermetic.target_build_hermetic === true || hermetic.hermetic === true;
    if (!isHermetic) {
      violations.push({
        code: 'PRV-BUILD-NOT-HERMETIC',
        name: 'Target Build Is Not Hermetic',
        details: `Build was evaluated as non-hermetic (${hermetic.hermeticity_status || 'HERMETICITY_NOT_VERIFIED'}): ${hermetic.details || 'Dependencies are unpinned or network isolation was not attested.'}`,
        severity: 'HIGH',
        metric: 'target_build_hermetic',
        actual: false,
        expected: true
      });
    }
  }

  // 6.1 Optional rule: Require Pinned Dependencies
  if (rules.require_pinned_dependencies === true) {
    const isPinned = hermetic.dependencies_pinned === true;
    if (!isPinned) {
      violations.push({
        code: 'PRV-DEPS-NOT-PINNED',
        name: 'Dependencies Not Pinned in Lockfile',
        details: `Dependencies are not fully sealed with cryptographic digests: ${hermetic.details || 'Unpinned packages detected.'}`,
        severity: 'HIGH',
        metric: 'dependencies_pinned',
        actual: false,
        expected: true
      });
    }
  }

  // 7. Minimum SLSA Readiness Level
  const minSlsa = typeof rules.min_slsa_level === 'number' ? rules.min_slsa_level : null;
  const slsaAssessment = getSlsaAssessment(evidence);
  const measuredSlsa = slsaAssessment.level;
  if (minSlsa !== null && measuredSlsa < minSlsa) {
    violations.push({
      code: 'PRV-SLSA-LEVEL-DEFICIT',
      name: 'SLSA Readiness Level Below Policy Requirement',
      details: `Measured SLSA readiness level (${measuredSlsa}, status: ${slsaAssessment.status}) does not satisfy policy requirement (${minSlsa}). ${slsaAssessment.details}`,
      severity: 'HIGH',
      metric: 'slsa_readiness_level',
      actual: measuredSlsa,
      expected: minSlsa
    });
  }

  const summary = {
    build_provenance_present: Boolean(provenanceData),
    signed_envelopes_count: envelopes.length,
    statements_count: statements.length,
    transparency_mode: transparency ? transparency.mode : 'NONE',
    transparency_log_registered: Boolean(transparency && transparency.success),
    dependencies_pinned: hermetic.dependencies_pinned === true,
    lockfile_integrity_valid: hermetic.lockfile_integrity_valid === true,
    network_isolation_attested: hermetic.network_isolation_attested === true,
    reproducible_output_confirmed: hermetic.reproducible_output_confirmed === true,
    target_build_hermetic: hermetic.target_build_hermetic === true,
    hermeticity_status: hermetic.hermeticity_status || (hermetic.hermetic ? 'HERMETIC_VERIFIED' : 'HERMETICITY_NOT_VERIFIED'),
    hermetic_build: hermetic.target_build_hermetic === true,
    slsa_readiness_level: slsaAssessment.level,
    slsa_readiness_status: slsaAssessment.status,
    slsa_level_verified: slsaAssessment.is_verified,
    slsa_details: slsaAssessment.details,
    violations_count: violations.length
  };

  return {
    passed: violations.length === 0,
    violations: violations,
    summary: summary
  };
}

module.exports = {
  getSlsaAssessment,
  assessSlsaLevel,
  evaluateProvenanceRules
};
