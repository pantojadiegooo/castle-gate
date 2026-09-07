/**
 * Castle Security & Quality Gate — Runtime Verification & Drift Evaluator
 * 
 * Principle: Single Policy Authority.
 * Evaluates runtime drift evidence against Gate Policy rules (rules.runtime_drift_rules).
 * Emits typed policy violations for GateDecisionEngine to enforce release clearance.
 */

'use strict';

const { DRIFT_SEVERITY_LEVELS } = require('../runtime/drift-comparator');

const SEVERITY_ORDER = {
  NONE: 0,
  INFO: 1,
  LOW: 2,
  MEDIUM: 3,
  HIGH: 4,
  CRITICAL: 5
};

/**
 * Evaluates Runtime Drift rules against collected runtime comparison evidence.
 * 
 * @param {Object} runtimeRules Policy rules for runtime verification (rules.runtime_drift_rules)
 * @param {Object} runtimeEvidence Drift comparison result or runtime evidence object
 * @param {Object} [context] Evaluation context (e.g. { gate_level })
 * @returns {Object} { passed: boolean, violations: Array<Object>, summary: Object }
 */
function evaluateRuntimeRules(runtimeRules, runtimeEvidence = {}, context = {}) {
  // If no runtime rules defined or policy is UNSPECIFIED -> Pass by default (No Accidental Enforcement)
  if (!runtimeRules || typeof runtimeRules !== 'object') {
    return {
      passed: true,
      violations: [],
      summary: {
        enforced: false,
        drift_status: runtimeEvidence.status || 'UNSPECIFIED',
        violations_count: 0
      }
    };
  }

  const violations = [];
  const comparison = runtimeEvidence.drift_comparison || runtimeEvidence;
  const findings = Array.isArray(comparison.findings) ? comparison.findings : [];
  const overallSeverity = comparison.overall_drift_severity || DRIFT_SEVERITY_LEVELS.NONE;

  // Rule 1: require_artifact_match
  if (runtimeRules.require_artifact_match === true || runtimeRules.block_on_artifact_drift === true) {
    const artDrift = findings.find(f => f.category === 'ARTIFACT_DRIFT' || f.code.startsWith('DRIFT-ART'));
    if (artDrift) {
      violations.push({
        type: 'RUNTIME_POLICY_VIOLATION',
        code: 'RD-ART-MATCH',
        name: 'Runtime Artifact Identity Mismatch',
        details: artDrift.details || 'Runtime physical artifact digest does not match authorized release digest.',
        severity: 'CRITICAL',
        metric: 'artifact_drift',
        actual: artDrift.actual || 'mismatch',
        expected: artDrift.expected || 'match'
      });
    }
  }

  // Rule 2: require_image_digest_match
  if (runtimeRules.require_image_digest_match === true || runtimeRules.block_on_image_drift === true) {
    const imgDrift = findings.find(f => f.category === 'CONTAINER_IMAGE_DRIFT' || f.code.startsWith('DRIFT-IMG'));
    if (imgDrift) {
      violations.push({
        type: 'RUNTIME_POLICY_VIOLATION',
        code: 'RD-IMG-MATCH',
        name: 'Container Image Digest Mismatch or Unpinned',
        details: imgDrift.details || 'Running container image digest differs from authorized subject digest.',
        severity: 'CRITICAL',
        metric: 'container_image_drift',
        actual: imgDrift.actual || 'mismatch',
        expected: imgDrift.expected || 'match'
      });
    }
  }

  // Rule 3: require_config_match
  if (runtimeRules.require_config_match === true) {
    const cfgDrift = findings.find(f => f.category === 'CONFIGURATION_DRIFT' || f.code.startsWith('DRIFT-CFG'));
    if (cfgDrift) {
      violations.push({
        type: 'RUNTIME_POLICY_VIOLATION',
        code: 'RD-CFG-MATCH',
        name: 'Runtime Configuration Fingerprint Drift',
        details: cfgDrift.details || 'Observed runtime configuration has drifted from authorized baseline.',
        severity: cfgDrift.severity || 'HIGH',
        metric: 'config_drift',
        actual: cfgDrift.actual || 'mismatch',
        expected: cfgDrift.expected || 'match'
      });
    }
  }

  // Rule 4: require_environment_match
  if (runtimeRules.require_environment_match === true) {
    const envDrift = findings.find(f => f.category === 'ENVIRONMENT_DRIFT' || f.code.startsWith('DRIFT-ENV'));
    if (envDrift) {
      violations.push({
        type: 'RUNTIME_POLICY_VIOLATION',
        code: 'RD-ENV-MATCH',
        name: 'Runtime Environment Boundary Violation',
        details: envDrift.details || 'Workload running in unauthorized environment target.',
        severity: 'HIGH',
        metric: 'environment_drift',
        actual: envDrift.actual || 'mismatch',
        expected: envDrift.expected || 'match'
      });
    }
  }

  // Rule 5: require_policy_match
  if (runtimeRules.require_policy_match === true) {
    const polDrift = findings.find(f => f.category === 'POLICY_DRIFT' || f.code.startsWith('DRIFT-POL'));
    if (polDrift) {
      violations.push({
        type: 'RUNTIME_POLICY_VIOLATION',
        code: 'RD-POL-MATCH',
        name: 'Runtime Policy Definition Drift',
        details: polDrift.details || 'Active runtime policy definition differs from authorized release policy.',
        severity: 'HIGH',
        metric: 'policy_drift',
        actual: polDrift.actual || 'mismatch',
        expected: polDrift.expected || 'match'
      });
    }
  }

  // Rule 6: require_workload_binding
  if (runtimeRules.require_workload_binding === true) {
    const wrkDrift = findings.find(f => f.code === 'DRIFT-WRK-MISMATCH' || f.code === 'DRIFT-WRK-UNRESOLVED');
    if (wrkDrift) {
      violations.push({
        type: 'RUNTIME_POLICY_VIOLATION',
        code: wrkDrift.code === 'DRIFT-WRK-MISMATCH' ? 'RD-WRK-MISMATCH' : 'RD-WRK-UNRESOLVED',
        name: 'Running Workload Execution Binding Deficit',
        details: wrkDrift.details || 'Running workload process execution path does not match target artifact.',
        severity: wrkDrift.severity || 'CRITICAL',
        metric: 'workload_binding',
        actual: wrkDrift.actual || 'unbound',
        expected: wrkDrift.expected || 'bound'
      });
    }
  }

  // Rule 7: max_allowable_drift_severity
  if (runtimeRules.max_allowable_drift_severity && runtimeRules.max_allowable_drift_severity !== 'UNSPECIFIED') {
    const maxAllowed = String(runtimeRules.max_allowable_drift_severity).toUpperCase();
    const maxAllowedWeight = SEVERITY_ORDER[maxAllowed] ?? 999;
    const actualWeight = SEVERITY_ORDER[overallSeverity] ?? 0;

    if (actualWeight > maxAllowedWeight) {
      violations.push({
        type: 'RUNTIME_POLICY_VIOLATION',
        code: 'RD-SEVERITY-EXCEEDED',
        name: 'Allowable Runtime Drift Severity Exceeded',
        details: `Overall runtime drift severity [${overallSeverity}] exceeds maximum policy threshold [${maxAllowed}].`,
        severity: 'HIGH',
        metric: 'overall_drift_severity',
        actual: overallSeverity,
        expected: maxAllowed
      });
    }
  }

  const passed = violations.length === 0;

  return {
    passed: passed,
    violations: violations,
    summary: {
      enforced: true,
      gate_level: context.gate_level || 'UNSPECIFIED',
      drift_status: comparison.status || (passed ? 'NO_DRIFT' : 'DRIFT_DETECTED'),
      overall_drift_severity: overallSeverity,
      findings_count: findings.length,
      violations_count: violations.length
    }
  };
}

module.exports = {
  evaluateRuntimeRules
};
