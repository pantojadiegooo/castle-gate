'use strict';

/**
 * Test helper: builds and signs a reevaluation package exactly like `castle-gate scan --key`
 * writes .castle/reevaluation-package.json.
 */

const fs = require('fs');
const crypto = require('crypto');
const { canonicalize } = require('../../castle-gate/crypto/canonicalizer');
const { signPayload } = require('../../castle-gate/crypto/signer');
const { REEVALUATION_PACKAGE_SCHEMA } = require('../../castle-gate/cli/bin');
const helpers = require('./complete-evidence.cjs');

function buildPackagePayload(overrides = {}) {
  return {
    schema_version: REEVALUATION_PACKAGE_SCHEMA,
    package_id: 'EVP-TEST-REEVAL',
    timestamp: new Date().toISOString(),
    target_system: { name: 'reeval-target', environment: 'production' },
    commit_sha: null,
    gate_level: 'C1',
    gate_state: 'PASSED',
    cqs_result: helpers.completeCqsResult('EVAL-REEVAL'),
    gate_evidence: { scan_integrity: helpers.completeScanIntegrity() },
    quality_evidence: null,
    supply_chain_evidence: helpers.completeSupplyChainEvidence(),
    provenance_evidence: null,
    ...overrides
  };
}

/** Returns { ...payload, integrity } signed with privateKeyPem (or unsigned when null). */
function signPackage(payload, privateKeyPem) {
  const normalized = JSON.parse(JSON.stringify(payload));
  const digest = crypto.createHash('sha256').update(canonicalize(normalized), 'utf8').digest('hex');
  return {
    ...normalized,
    integrity: {
      canonical_algorithm: 'RFC-8785-JCS',
      payload_sha256: digest,
      signed: Boolean(privateKeyPem),
      signature: privateKeyPem ? signPayload(normalized, privateKeyPem) : null
    }
  };
}

function writeSignedPackage(file, privateKeyPem, overrides = {}) {
  const pkg = signPackage(buildPackagePayload(overrides), privateKeyPem);
  fs.writeFileSync(file, JSON.stringify(pkg, null, 2));
  return pkg;
}

module.exports = { buildPackagePayload, signPackage, writeSignedPackage };
