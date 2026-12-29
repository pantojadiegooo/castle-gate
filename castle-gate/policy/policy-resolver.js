/**
 * Castle Security & Quality Gate — Policy Resolver (Phase 3 Matrix Support)
 * 
 * Resolves Gate Level (C1 to C6) to its corresponding Gate Policy.
 * Supports default template resolution or custom policy configuration overrides.
 * Enforces policy validation against CQS normative assets without template mutation.
 */

'use strict';

const path = require('path');
const fs = require('fs');
const { validateGatePolicy, VALID_GATE_LEVELS } = require('./policy-validator');

/**
 * Loads default policies and level taxonomy from disk without mutating them.
 * 
 * @returns {Object} { levels, defaultPolicies }
 */
function loadPolicyAssets() {
  const levelsPath = path.join(__dirname, 'gate-levels.json');
  const policiesPath = path.join(__dirname, 'default-policies.json');

  const levels = JSON.parse(fs.readFileSync(levelsPath, 'utf8'));
  const defaultPolicies = JSON.parse(fs.readFileSync(policiesPath, 'utf8'));

  return {
    levels: levels.levels,
    defaultPolicies: defaultPolicies.policies
  };
}

const RATIFIED_MATRIX_PATH = path.join(__dirname, 'CASTLE-GATE-POLICY-MATRIX-RATIFIED.json');

/**
 * Loads the ratified policy matrix (the governing authority). Returns null only if the
 * file is absent; a present-but-corrupt ratified matrix is a hard error (fail closed).
 */
function loadRatifiedPolicies() {
  if (!fs.existsSync(RATIFIED_MATRIX_PATH)) return null;
  const data = JSON.parse(fs.readFileSync(RATIFIED_MATRIX_PATH, 'utf8'));
  if (!data || typeof data.policies !== 'object' || data.policies === null) {
    throw new Error('[Gate Policy Resolver] Ratified policy matrix is malformed (missing "policies").');
  }
  return data.policies;
}

/**
 * Engine safety floors. These are not governance thresholds: they are the minimum evidence
 * the engine needs before it can call anything PASSED. Policies and overrides can only make
 * them stricter (see tightenPolicy), never looser.
 *
 * minimum_applicable_coverage_ratio: share (0..1) of the APPLICABLE CQS weight that must have
 *   been measured (PASS/FAIL). Applicable = nominal − controls whose N/A is evidence-backed
 *   (registered sensor or honored signed attestation); an N/A without provenance is unmeasured.
 * max_na_exclusion_ratio: at most this share (0..1) of the nominal weight may be excluded as
 *   evidence-backed N/A; above it the extra N/A counts as unmeasured and the gate is EVIDENCE_PENDING.
 * require_security_data_execution: every SEC control plus MNT-02.1 / MNT-02.2 must be executed
 *   (PASS/FAIL or evidence-backed N/A): security and data at 100%.
 * (minimum_executed_weight_ratio, the former nominal-weight floor, is no longer set here; a
 *  policy or override that sets it is still enforced, tighten-only.)
 * See castle-gate/policy/coverage-policy.js.
 */
const DEPENDENCY_FLOOR = Object.freeze({
  block_cisa_kev_active: true,
  block_critical_vulnerabilities: true,
  require_conclusive_dependency_audit: true
});
const LEVEL_SAFETY_FLOORS = Object.freeze({
  C1: { minimum_applicable_coverage_ratio: 0.30, max_na_exclusion_ratio: 0.40, require_scan_integrity: true, require_security_data_execution: false },
  C2: { minimum_applicable_coverage_ratio: 0.50, max_na_exclusion_ratio: 0.35, require_scan_integrity: true, require_security_data_execution: false },
  C3: { minimum_applicable_coverage_ratio: 0.70, max_na_exclusion_ratio: 0.30, require_scan_integrity: true, require_security_data_execution: true },
  C4: {
    minimum_applicable_coverage_ratio: 0.90,
    max_na_exclusion_ratio: 0.25,
    require_scan_integrity: true,
    require_security_data_execution: true,
    supply_chain_rules: { ...DEPENDENCY_FLOOR }
  },
  C5: {
    minimum_applicable_coverage_ratio: 0.95,
    max_na_exclusion_ratio: 0.20,
    require_scan_integrity: true,
    require_security_data_execution: true,
    supply_chain_rules: { ...DEPENDENCY_FLOOR }
  },
  C6: {
    minimum_applicable_coverage_ratio: 1.00,
    max_na_exclusion_ratio: 0.15,
    require_scan_integrity: true,
    require_security_data_execution: true,
    supply_chain_rules: { ...DEPENDENCY_FLOOR }
  }
});

const RULE_BLOCK_KEYS = ['quality_rules', 'supply_chain_rules', 'provenance_rules', 'runtime_drift_rules'];
const LIST_UNION_KEYS = ['required_controls', 'required_domains', 'required_evidence_types', 'mandatory_gate_breakers'];
// Identity/governance fields always come from the governing (ratified) policy.
const GOVERNANCE_KEYS = new Set(['level', 'name', 'intended_scope', 'risk_profile', 'policy_version', 'governance_status',
  'decision_reference', 'approval_authority_class', 'governance', 'integrity', '_validation', '_override_metadata', 'provenance', 'rules',
  '_policy_source', '_tightened_by_override']);

const isNum = (v) => typeof v === 'number' && Number.isFinite(v);
const isSpecified = (v) => v !== undefined && v !== null && v !== 'UNSPECIFIED';
const isLoosening = (key) => /^(allow|skip|disable|ignore|bypass)_/.test(key);

/**
 * Merges a single scalar rule so that the result is never weaker than either input.
 *  - min_* / minimum_* numbers: higher wins          - max_* / *_max_* numbers: lower wins
 *  - require_* / block_* / other booleans: true wins - allow_* / skip_* booleans: false wins
 *  - anything else: the governing (base) value wins when specified
 */
function tightenScalar(key, base, over) {
  if (!isSpecified(over)) return base;
  if (!isSpecified(base)) {
    // Nothing governed yet: an override may introduce a constraint, but never a permission.
    if (typeof over === 'boolean' && isLoosening(key)) return false;
    return over;
  }
  if (typeof base === 'boolean' || typeof over === 'boolean') {
    const b = base === true, o = over === true;
    return isLoosening(key) ? (b && o) : (b || o);
  }
  if (isNum(base) && isNum(over)) {
    if (/^min(imum)?_/.test(key) || key === 'approval_roles_required') return Math.max(base, over);
    if (/(^|_)max_/.test(key) || key === 'remediation_window_hours') return Math.min(base, over);
    return base;
  }
  return base;
}

function tightenRuleBlock(base, over) {
  const b = (base && typeof base === 'object' && !Array.isArray(base)) ? base : null;
  const o = (over && typeof over === 'object' && !Array.isArray(over)) ? over : null;
  if (!b && !o) return base === undefined ? null : base;
  const out = { ...(b || {}) };
  for (const [k, v] of Object.entries(o || {})) out[k] = tightenScalar(k, out[k], v);
  return out;
}

/**
 * Returns a policy that is at least as strict as `base` and at least as strict as `override`.
 * The override can never lower a minimum, drop a required control, re-enable unexecuted
 * controls or change the policy's identity/governance metadata.
 */
function tightenPolicy(base, override) {
  const result = JSON.parse(JSON.stringify(base || {}));
  if (!override || typeof override !== 'object') return result;
  const src = { ...override, ...((override.rules && typeof override.rules === 'object') ? override.rules : {}) };

  for (const [key, value] of Object.entries(src)) {
    if (GOVERNANCE_KEYS.has(key)) continue;
    if (LIST_UNION_KEYS.includes(key)) {
      if (Array.isArray(value)) {
        const current = Array.isArray(result[key]) ? result[key] : [];
        result[key] = Array.from(new Set([...current, ...value]));
      }
      continue;
    }
    if (RULE_BLOCK_KEYS.includes(key)) {
      result[key] = tightenRuleBlock(result[key], value);
      continue;
    }
    result[key] = tightenScalar(key, result[key], value);
  }
  return result;
}

/**
 * Builds the governing policy for a level: ratified matrix (or the default template only
 * when the ratified matrix lacks that level) + engine safety floors + tighten-only override.
 */
function buildEffectivePolicy(level, customPolicyOverride = null) {
  if (!VALID_GATE_LEVELS.includes(level)) {
    throw new Error(`[Gate Policy Resolver] Invalid Gate Level: "${level}". Allowed levels: ${VALID_GATE_LEVELS.join(', ')}`);
  }
  const ratified = loadRatifiedPolicies();
  let base;
  let source;
  if (ratified && ratified[level]) {
    base = JSON.parse(JSON.stringify(ratified[level]));
    source = 'RATIFIED_MATRIX';
  } else {
    const { defaultPolicies } = loadPolicyAssets();
    if (!defaultPolicies[level]) {
      throw new Error(`[Gate Policy Resolver] No default policy template registered for level: "${level}".`);
    }
    base = JSON.parse(JSON.stringify(defaultPolicies[level]));
    source = 'DEFAULT_TEMPLATE';
  }

  let policy = tightenPolicy(base, LEVEL_SAFETY_FLOORS[level]);
  const tightened = !!customPolicyOverride;
  if (customPolicyOverride) policy = tightenPolicy(policy, customPolicyOverride);
  policy._policy_source = source;
  policy._tightened_by_override = tightened;
  return policy;
}

/**
 * Resolves a Gate Policy for a target level.
 *
 * The ratified matrix is the base. A custom override can only tighten it (deep, rule by
 * rule); it can never fall back to the unratified default templates or relax thresholds.
 *
 * @param {string} level 'C1' | 'C2' | 'C3' | 'C4' | 'C5' | 'C6'
 * @param {Object} [customPolicyOverride] Optional tighten-only policy override object
 * @returns {Object} Resolved and validated Gate Policy
 */
function resolveGatePolicy(level, customPolicyOverride = null) {
  const resolvedPolicy = buildEffectivePolicy(level, customPolicyOverride);

  if (customPolicyOverride) {
    resolvedPolicy._override_metadata = {
      applied_at: new Date().toISOString(),
      mode: 'TIGHTEN_ONLY',
      provenance: (customPolicyOverride && customPolicyOverride.provenance) || 'PROJECT_OVERRIDE'
    };
  }

  // Populate rules sub-object for backward compatibility
  resolvedPolicy.rules = {
    required_controls: resolvedPolicy.required_controls,
    required_domains: resolvedPolicy.required_domains,
    required_evidence_types: resolvedPolicy.required_evidence_types,
    minimum_cqs_score: resolvedPolicy.minimum_cqs_score,
    mandatory_gate_breakers: resolvedPolicy.mandatory_gate_breakers,
    allow_unexecuted_controls: resolvedPolicy.allow_unexecuted_controls,
    allow_conditional_approval: resolvedPolicy.allow_conditional_approval,
    approval_roles_required: resolvedPolicy.approval_roles_required,
    remediation_window_hours: resolvedPolicy.remediation_window_hours,
    post_verification_required: resolvedPolicy.post_verification_required,
    minimum_executed_weight_ratio: resolvedPolicy.minimum_executed_weight_ratio,
    minimum_applicable_coverage_ratio: resolvedPolicy.minimum_applicable_coverage_ratio,
    max_na_exclusion_ratio: resolvedPolicy.max_na_exclusion_ratio,
    require_security_data_execution: resolvedPolicy.require_security_data_execution,
    require_scan_integrity: resolvedPolicy.require_scan_integrity,
    quality_rules: resolvedPolicy.quality_rules || null,
    supply_chain_rules: resolvedPolicy.supply_chain_rules || null,
    provenance_rules: resolvedPolicy.provenance_rules || null,
    runtime_drift_rules: resolvedPolicy.runtime_drift_rules || null
  };

  resolvedPolicy.governance = {
    status: resolvedPolicy.governance_status,
    decision_reference: resolvedPolicy.decision_reference
  };

  // Validate resolved policy against CQS normative assets
  const validation = validateGatePolicy(resolvedPolicy);
  if (!validation.valid) {
    throw new Error(`[Gate Policy Resolver] Policy validation failed for level "${level}": ${validation.errors.join('; ')}`);
  }

  resolvedPolicy._validation = validation;

  // Compute RFC 8785 canonical hash of the policy artifact
  const crypto = require('crypto');
  const { canonicalize } = require('../crypto/canonicalizer');
  const canonicalString = canonicalize(resolvedPolicy);
  const policyHash = crypto.createHash('sha256').update(canonicalString, 'utf8').digest('hex');

  resolvedPolicy.integrity = {
    canonical_algorithm: 'RFC-8785-JCS',
    policy_sha256: policyHash
  };

  return resolvedPolicy;
}

module.exports = {
  VALID_GATE_LEVELS,
  LEVEL_SAFETY_FLOORS,
  loadPolicyAssets,
  loadRatifiedPolicies,
  tightenPolicy,
  buildEffectivePolicy,
  resolveGatePolicy,
  validateGatePolicy
};

