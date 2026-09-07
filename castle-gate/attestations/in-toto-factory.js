/**
 * Castle Security & Quality Gate — in-toto Statement v1 & DSSE Attestation Factory
 * 
 * Generates canonical in-toto Statement v1 specifications for the 5 official typed predicates:
 * 1. Build Provenance: https://slsa.dev/provenance/v1
 * 2. Castle Gate Verdict: https://castlegate.grupocastillo.com/verdict/v1
 * 3. SBOM Attestation: https://cyclonedx.org/bom
 * 4. Supply Chain Evidence: https://castlegate.grupocastillo.com/supply-chain/v1
 * 5. Release Authorization: https://castlegate.grupocastillo.com/authorization/v1
 * 
 * Wraps generated statements into Dead Simple Signing Envelopes (DSSE) with Ed25519 signatures.
 */

'use strict';

const crypto = require('crypto');
const { createDsseEnvelope, createInTotoStatement } = require('../crypto/dsse');
const { canonicalize, canonicalHash } = require('../crypto/canonicalizer');
const { deriveKeyId } = require('../crypto/signing-key');

const PREDICATE_TYPES = Object.freeze({
  BUILD_PROVENANCE: 'https://slsa.dev/provenance/v1',
  VERDICT: 'https://castlegate.grupocastillo.com/verdict/v1',
  SBOM: 'https://cyclonedx.org/bom',
  SUPPLY_CHAIN: 'https://castlegate.grupocastillo.com/supply-chain/v1',
  AUTHORIZATION: 'https://castlegate.grupocastillo.com/authorization/v1'
});

/**
 * Normalizes subjects to array of { name, digest: { sha256, ... } }.
 * 
 * @param {Array|Object|string} subjects 
 * @returns {Array<Object>} Normalized subjects list
 */
function normalizeSubjects(subjects) {
  if (!subjects) {
    return [{ name: 'unspecified_artifact', digest: { sha256: '0'.repeat(64) } }];
  }

  const list = Array.isArray(subjects) ? subjects : [subjects];
  return list.map(item => {
    if (typeof item === 'string') {
      return {
        name: item,
        digest: { sha256: 'unspecified' }
      };
    }
    if (item && typeof item === 'object') {
      return {
        name: item.name || 'unspecified_subject',
        digest: item.digest || (item.sha256 ? { sha256: item.sha256 } : { sha256: 'unspecified' })
      };
    }
    return { name: 'invalid_subject', digest: { sha256: '0'.repeat(64) } };
  });
}

/**
 * 1. Build Provenance Statement (SLSA v1)
 */
function createBuildProvenanceStatement(subjects, provenanceData) {
  return createInTotoStatement({
    subjects: normalizeSubjects(subjects),
    predicateType: PREDICATE_TYPES.BUILD_PROVENANCE,
    predicate: provenanceData || {}
  });
}

/**
 * 2. Castle Gate Verdict Statement
 */
function createVerdictStatement(subjects, gateDecision, cqsResult = {}) {
  const cqsSummary = (cqsResult && cqsResult.summary) || {};
  const gateBreakers = (cqsResult && cqsResult.gate_breakers) || { status: 'CLEARED', evaluated_gates: [] };

  const predicate = {
    decision_id: gateDecision.decision_id || `GATE-DEC-${Date.now()}`,
    evaluation_id: gateDecision.versioning ? gateDecision.versioning.evaluation_id : 'UNSPECIFIED',
    timestamp: gateDecision.timestamp || new Date().toISOString(),
    gate_level: gateDecision.gate_level || 'UNSPECIFIED',
    gate_state: gateDecision.gate_state || 'UNSPECIFIED',
    gate_passed: gateDecision.gate_state === 'PASSED',
    cqs_metrics: {
      raw_score: cqsSummary.cqs_raw_score ?? null,
      display_score: cqsSummary.cqs_display_score ?? null,
      verdict: cqsSummary.final_verdict || 'UNSPECIFIED',
      active_gate_breakers_count: gateBreakers.evaluated_gates ? gateBreakers.evaluated_gates.filter(g => g.triggered).length : 0
    },
    policy_binding: {
      policy_level: gateDecision.gate_level,
      policy_name: gateDecision.gate_level_name,
      policy_version: gateDecision.versioning ? gateDecision.versioning.gate_policy_version : '1.0.0',
      cqs_specification_version: gateDecision.versioning ? gateDecision.versioning.cqs_specification_version : '1.1.0'
    },
    blockers: gateDecision.blockers || [],
    traceability: gateDecision.traceability_chain || {}
  };

  return createInTotoStatement({
    subjects: normalizeSubjects(subjects),
    predicateType: PREDICATE_TYPES.VERDICT,
    predicate: predicate
  });
}

/**
 * 3. SBOM Attestation Statement
 */
function createSbomStatement(subjects, sbomData) {
  const sbomObj = typeof sbomData === 'string' ? JSON.parse(sbomData) : (sbomData || {});
  const sbomSha256 = canonicalHash(sbomObj);

  const predicate = {
    bom_format: sbomObj.bomFormat || 'CycloneDX',
    spec_version: sbomObj.specVersion || '1.5',
    serial_number: sbomObj.serialNumber || 'unspecified',
    sbom_sha256: sbomSha256,
    components_count: Array.isArray(sbomObj.components) ? sbomObj.components.length : 0,
    dependencies_count: Array.isArray(sbomObj.dependencies) ? sbomObj.dependencies.length : 0,
    vulnerabilities_count: Array.isArray(sbomObj.vulnerabilities) ? sbomObj.vulnerabilities.length : 0
  };

  return createInTotoStatement({
    subjects: normalizeSubjects(subjects),
    predicateType: PREDICATE_TYPES.SBOM,
    predicate: predicate
  });
}

/**
 * 4. Supply Chain Evidence Statement
 */
function createSupplyChainStatement(subjects, supplyChainEvidence = {}, supplyChainSummary = {}) {
  const summary = supplyChainSummary || {};
  const predicate = {
    assessment_timestamp: new Date().toISOString(),
    risk_metrics: {
      max_risk_priority_score: summary.max_risk_priority_score ?? 0.0,
      p1_immediate_count: summary.p1_immediate_count ?? 0,
      p2_high_count: summary.p2_high_count ?? 0,
      p3_medium_count: summary.p3_medium_count ?? 0,
      p4_low_count: summary.p4_low_count ?? 0,
      total_vulnerabilities: summary.total_vulnerabilities ?? 0
    },
    threat_intelligence: {
      cisa_kev_active_count: summary.cisa_kev_active_count ?? 0,
      max_epss_score: summary.max_epss_score ?? 0.0,
      intelligence_freshness: summary.intelligence_freshness || 'UNKNOWN'
    },
    infrastructure_and_containers: {
      iac_critical_count: summary.iac_critical_count ?? 0,
      iac_high_count: summary.iac_high_count ?? 0,
      container_digest_pinned: (supplyChainEvidence.container && supplyChainEvidence.container.pinned_by_digest) ?? true
    },
    violations_count: summary.violations_count ?? 0
  };

  return createInTotoStatement({
    subjects: normalizeSubjects(subjects),
    predicateType: PREDICATE_TYPES.SUPPLY_CHAIN,
    predicate: predicate
  });
}

/**
 * 5. Release Authorization Statement (Two-person review ready)
 */
function createReleaseAuthorizationStatement(subjects, authData = {}) {
  const reviewers = Array.isArray(authData.reviewers) ? authData.reviewers : [];

  const predicate = {
    certificate_id: authData.certificate_id || `AUTH-CERT-${Date.now()}`,
    authority_class: authData.authority_class || 'CASTLE_GATE_AUTOMATED_AUTHORITY',
    issued_at: authData.issued_at || new Date().toISOString(),
    gate_state: authData.gate_state || 'PASSED',
    signing_identity: authData.signing_identity || 'engineering@grupocastillo.com',
    trust_anchor_id: authData.trust_anchor_id || 'anchor-castle-prod-primary',
    policy_sha256: authData.policy_sha256 || 'unspecified',
    reviewers: reviewers,
    two_person_review_satisfied: reviewers.length >= 2 && reviewers.every(r => r.decision === 'APPROVED')
  };

  return createInTotoStatement({
    subjects: normalizeSubjects(subjects),
    predicateType: PREDICATE_TYPES.AUTHORIZATION,
    predicate: predicate
  });
}

/**
 * Packs statements into signed DSSE envelopes and creates unified attestation bundle.
 * 
 * @param {Array<Object>} subjects Physical artifacts to attest
 * @param {Object} bundleData { provenance, gateDecision, cqsResult, sbom, supplyChainEvidence, authData }
 * @param {string|crypto.KeyObject} privateKeyPem Ed25519 private key
 * @param {Object} [options] { keyId }
 * @returns {Object} Attestation bundle with 5 signed DSSE envelopes
 */
function createAttestationBundle(subjects, bundleData, privateKeyPem, options = {}) {
  // Support single options object signature
  if (!Array.isArray(subjects) && typeof subjects === 'object' && !bundleData) {
    const opts = subjects;
    const resolvedSubjects = normalizeSubjects(opts.subjects || opts.subject || {
      name: opts.subjectName || 'artifact',
      digest: opts.subjectDigestSha256 ? { sha256: opts.subjectDigestSha256 } : undefined
    });
    const resolvedData = {
      provenance: opts.provenance || opts.provenanceEvidence,
      gateDecision: opts.gateDecision,
      cqsResult: opts.cqsResult,
      sbom: opts.sbom || opts.cycloneDxSbom,
      supplyChainEvidence: opts.supplyChainEvidence,
      authData: opts.authData
    };
    return createAttestationBundle(resolvedSubjects, resolvedData, opts.privateKeyPem, { keyId: opts.keyId });
  }

  const normSubjects = normalizeSubjects(subjects);
  const statements = [];
  const envelopes = [];
  const safeData = bundleData || {};

  // 1. Provenance
  if (safeData.provenance) {
    const stmt = createBuildProvenanceStatement(normSubjects, safeData.provenance);
    statements.push(stmt);
    if (privateKeyPem) {
      envelopes.push(createDsseEnvelope(stmt, privateKeyPem, options));
    }
  }

  // 2. Verdict
  if (safeData.gateDecision) {
    const stmt = createVerdictStatement(normSubjects, safeData.gateDecision, safeData.cqsResult);
    statements.push(stmt);
    if (privateKeyPem) {
      envelopes.push(createDsseEnvelope(stmt, privateKeyPem, options));
    }
  }

  // 3. SBOM
  if (safeData.sbom) {
    const stmt = createSbomStatement(normSubjects, safeData.sbom);
    statements.push(stmt);
    if (privateKeyPem) {
      envelopes.push(createDsseEnvelope(stmt, privateKeyPem, options));
    }
  }

  // 4. Supply Chain
  if (safeData.supplyChainEvidence || safeData.supplyChainSummary) {
    const stmt = createSupplyChainStatement(normSubjects, safeData.supplyChainEvidence, safeData.supplyChainSummary);
    statements.push(stmt);
    if (privateKeyPem) {
      envelopes.push(createDsseEnvelope(stmt, privateKeyPem, options));
    }
  }

  // 5. Authorization
  if (safeData.authData || (safeData.gateDecision && safeData.gateDecision.gate_state === 'PASSED')) {
    const stmt = createReleaseAuthorizationStatement(normSubjects, safeData.authData || {
      gate_state: safeData.gateDecision.gate_state
    });
    statements.push(stmt);
    if (privateKeyPem) {
      envelopes.push(createDsseEnvelope(stmt, privateKeyPem, options));
    }
  }

  return {
    bundle_version: '1.0.0',
    created_at: new Date().toISOString(),
    subjects: normSubjects,
    statements: statements,
    envelopes: envelopes,
    is_signed: envelopes.length > 0
  };
}

module.exports = {
  PREDICATE_TYPES,
  normalizeSubjects,
  createBuildProvenanceStatement,
  createVerdictStatement,
  createSbomStatement,
  createSupplyChainStatement,
  createReleaseAuthorizationStatement,
  createAttestationBundle
};
