/**
 * Castle Security & Quality Gate — Decision Engine (Phase 3 Matrix Support)
 * 
 * Principle: "CQS = WHAT IS MEASURED, CQS ENGINE = HOW IT IS COMPUTED, 
 *             CASTLE GATE = HOW THE RESULT IS USED TO CONTROL DELIVERY"
 * 
 * Consumes CQS evaluation results and applies Gate Level policies (C1 to C6)
 * to issue deterministic delivery and release decisions.
 */

'use strict';

const {
  GATE_STATE_NOT_STARTED,
  GATE_STATE_IN_PROGRESS,
  GATE_STATE_EVIDENCE_PENDING,
  GATE_STATE_EVALUATION_PENDING,
  GATE_STATE_BLOCKED,
  GATE_STATE_CONDITIONAL,
  GATE_STATE_PASSED,
  GATE_STATE_REQUIRES_REMEDIATION,
  GATE_STATE_VERIFICATION_PENDING,
  GATE_STATE_CLOSED
} = require('./gate-states');

const { resolveGatePolicy } = require('../policy/policy-resolver');
const { assessEvidenceCoverage, publicCompleteness } = require('../policy/coverage-policy');

const GATE_VERSION = '1.5.0';

// Higher = stricter. The decision can only move up this ladder.
const STATE_SEVERITY = Object.freeze({
  [GATE_STATE_PASSED]: 1,
  [GATE_STATE_CONDITIONAL]: 2,
  [GATE_STATE_REQUIRES_REMEDIATION]: 3,
  [GATE_STATE_EVIDENCE_PENDING]: 4,
  [GATE_STATE_BLOCKED]: 5
});

function isCriticalVulnerability(v) {
  if (!v || typeof v !== 'object') return false;
  const sev = typeof v.severity === 'string' ? v.severity.toUpperCase() : null;
  if (sev === 'CRITICAL') return true;
  const cvss = typeof v.cvss_score === 'number' ? v.cvss_score : (typeof v.severity === 'number' ? v.severity : null);
  if (cvss !== null && cvss >= 9.0) return true;
  return false;
}

/**
 * Evaluates delivery release readiness for a target system.
 * 
 * @param {Object} params {
 *   cqs_evaluation_result: Object,
 *   gate_level: string ('C1'..'C6'),
 *   policy_override?: Object,
 *   evidence_package?: Object
 * }
 * @returns {Object} Deterministic Gate Decision
 */
function evaluateGateDecision(params) {
  const { cqs_evaluation_result, gate_level, policy_override, evidence_package } = params;

  if (!cqs_evaluation_result) {
    throw new Error('[Gate Decision Engine] Missing CQS Evaluation Result. Gate must consume CQS Engine output.');
  }

  const policy = resolveGatePolicy(gate_level, policy_override);
  const rules = policy.rules;

  const timestamp = new Date().toISOString();
  const decisionId = `GATE-DEC-${gate_level}-${Date.now()}`;

  const blockers = [];
  const requiredActions = [];
  let gateState;
  let decisionRationale = [];

  // Monotonic state: a later step can only make the decision stricter, never looser.
  const escalate = (state) => {
    if ((STATE_SEVERITY[state] || 0) > (STATE_SEVERITY[gateState] || 0)) gateState = state;
  };

  const scanIntegrity = params.scan_integrity !== undefined ? params.scan_integrity
    : (evidence_package && evidence_package.gate_evidence ? evidence_package.gate_evidence.scan_integrity : undefined);

  // Step 1: Gate Breakers Evaluation (Mandatory Binary Vetoes)
  const cqsBreakers = cqs_evaluation_result.gate_breakers || { status: 'CLEARED', evaluated_gates: [] };
  const triggeredBreakers = cqsBreakers.evaluated_gates.filter(g => g.triggered);

  if (cqsBreakers.status === 'BLOCKED' || triggeredBreakers.length > 0) {
    escalate(GATE_STATE_BLOCKED);
    for (const tb of triggeredBreakers) {
      blockers.push({
        type: 'GATE_BREAKER',
        code: tb.code,
        name: tb.name,
        details: tb.details,
        severity: 'CRITICAL_RELEASE_VETO'
      });
      requiredActions.push(`Remediate triggered Gate Breaker: [${tb.code}] ${tb.name}`);
    }
    decisionRationale.push(`Release blocked by ${triggeredBreakers.length} active Gate Breaker(s). Mandatory veto enforced.`);
  }

  // Collect every evaluated control straight from the CQS domain tree (do not trust summaries).
  const allEvaluatedControls = {};
  let atomicNominal = 0, atomicApplicable = 0, atomicNa = 0;
  const unexecutedControlIds = [];
  if (Array.isArray(cqs_evaluation_result.domains)) {
    for (const d of cqs_evaluation_result.domains) {
      for (const sub of (Array.isArray(d.subcriteria) ? d.subcriteria : [])) {
        for (const c of (Array.isArray(sub.controls) ? sub.controls : [])) {
          allEvaluatedControls[c.control_id] = c;
          const w = typeof c.nominal_weight === 'number' ? c.nominal_weight : 0;
          atomicNominal += w;
          if (c.status === 'PASS' || c.status === 'FAIL') atomicApplicable += w;
          else if (c.status === 'N/A') atomicNa += w;
          else unexecutedControlIds.push(c.control_id);
        }
      }
    }
  }
  const executedApplicableRatio = atomicNominal > 0 ? atomicApplicable / atomicNominal : 0;

  // Step 2: Unexecuted Controls & Incomplete Evaluation Check (control-level, fail closed)
  const hasUnexecuted = cqs_evaluation_result.summary.has_unexecuted_components === true || unexecutedControlIds.length > 0;
  if (hasUnexecuted && rules.allow_unexecuted_controls !== true) {
    escalate(GATE_STATE_EVIDENCE_PENDING);
    blockers.push({
      type: 'INCOMPLETE_EVALUATION',
      details: `Evaluation cycle contains ${unexecutedControlIds.length} unexecuted control(s) not permitted by Gate policy.`,
      unexecuted_controls: unexecutedControlIds,
      severity: 'HIGH'
    });
    requiredActions.push('Submit complete evaluation evidence for all pending unexecuted controls.');
    decisionRationale.push('Policy does not allow unexecuted controls for release clearance.');
  }

  // Step 2.1: Scan integrity (truncated scans, probe errors, timeouts, empty targets)
  if (rules.require_scan_integrity !== false) {
    const integrity = scanIntegrity;
    const integrityProblems = [];
    if (!integrity || typeof integrity !== 'object') {
      integrityProblems.push('SCAN_INTEGRITY_EVIDENCE_MISSING');
    } else {
      if (integrity.complete !== true) integrityProblems.push(...(Array.isArray(integrity.incomplete_reasons) && integrity.incomplete_reasons.length ? integrity.incomplete_reasons : ['SCAN_INCOMPLETE']));
      if (integrity.truncated === true && !integrityProblems.includes('SCAN_TRUNCATED')) integrityProblems.push('SCAN_TRUNCATED');
      if (integrity.timed_out === true && !integrityProblems.includes('ORCHESTRATOR_TIMEOUT')) integrityProblems.push('ORCHESTRATOR_TIMEOUT');
      if (!(typeof integrity.source_files_scanned === 'number' && integrity.source_files_scanned >= 1) && !integrityProblems.includes('NO_SOURCE_FILES_SCANNED')) {
        integrityProblems.push('NO_SOURCE_FILES_SCANNED');
      }
    }
    if (integrityProblems.length > 0) {
      escalate(GATE_STATE_EVIDENCE_PENDING);
      blockers.push({
        type: 'SCAN_INCOMPLETE',
        details: `Source scan did not cover the full target: ${Array.from(new Set(integrityProblems)).join(', ')}.`,
        reasons: Array.from(new Set(integrityProblems)),
        limits_hit: integrity && Array.isArray(integrity.limits_hit) ? integrity.limits_hit.slice(0, 20) : [],
        severity: 'HIGH'
      });
      requiredActions.push('Re-run the scan so it covers the complete target (no truncation, probe errors or timeouts, at least one source file).');
      decisionRationale.push('Scan evidence is incomplete; a partial scan can never authorize a release.');
    }
  }

  // Step 2.2: Evidence coverage over the APPLICABLE weight (see policy/coverage-policy.js).
  // Applicable = nominal − evidence-backed N/A (registered sensor or signed attestation, within
  // the level cap). An N/A without provenance, or above the cap, counts as unmeasured.
  const coverage = assessEvidenceCoverage(cqs_evaluation_result, rules);
  const minCoverage = coverage.minimum_applicable_coverage_ratio;
  const pct = (v) => `${(v * 100).toFixed(1)}%`;

  if (coverage.na_cap_exceeded) {
    const over = coverage.na_rejected.filter(r => r.reason === 'NA_OVER_CAP').map(r => r.control_id);
    escalate(GATE_STATE_EVIDENCE_PENDING);
    blockers.push({
      type: 'NA_EXCLUSION_CAP_EXCEEDED',
      details: `Evidence-backed N/A would exclude more than ${pct(coverage.max_na_exclusion_ratio)} of the nominal CQS weight at level ${gate_level}; ` +
        `${over.length} N/A control(s) above the cap count as unmeasured: ${over.join(', ')}.`,
      metric: 'na_exclusion_ratio',
      actual: coverage.na_exclusion_ratio,
      expected: coverage.max_na_exclusion_ratio,
      controls: over,
      severity: 'HIGH'
    });
    requiredActions.push('Too much of the target was declared not applicable: measure the controls above the N/A cap or confirm the scope with signed attestations reviewed by the operator.');
    decisionRationale.push('N/A exclusion exceeds the level cap.');
  }

  if (minCoverage !== null && coverage.applicable_coverage_ratio + 1e-9 < minCoverage) {
    escalate(GATE_STATE_EVIDENCE_PENDING);
    blockers.push({
      type: 'INSUFFICIENT_EVIDENCE_COVERAGE',
      details: `Only ${pct(coverage.applicable_coverage_ratio)} of the applicable CQS weight was measured (${coverage.measured_weight.toFixed(2)} / ${coverage.applicable_weight.toFixed(2)}; ` +
        `${coverage.na_excluded_weight.toFixed(2)} excluded as evidence-backed N/A); level ${gate_level} requires at least ${pct(minCoverage)}. See evidence_completeness.coverage_plan.`,
      metric: 'applicable_coverage_ratio',
      actual: coverage.applicable_coverage_ratio,
      expected: minCoverage,
      severity: 'HIGH'
    });
    requiredActions.push('Provide measured evidence for more CQS controls (evidence_completeness.coverage_plan lists the sensor, flag or attestation for each one).');
    decisionRationale.push('Measured evidence coverage is below the level minimum.');
  }

  // Legacy nominal-weight floor: no longer a safety floor, but still enforced if a policy sets it.
  const minExecutedRatio = typeof rules.minimum_executed_weight_ratio === 'number' ? rules.minimum_executed_weight_ratio : null;
  if (minExecutedRatio !== null && executedApplicableRatio + 1e-9 < minExecutedRatio) {
    escalate(GATE_STATE_EVIDENCE_PENDING);
    blockers.push({
      type: 'INSUFFICIENT_EVIDENCE_COVERAGE',
      details: `Only ${pct(executedApplicableRatio)} of the nominal CQS weight was measured (PASS/FAIL); the policy requires at least ${pct(minExecutedRatio)}.`,
      metric: 'executed_applicable_weight_ratio',
      actual: executedApplicableRatio,
      expected: minExecutedRatio,
      severity: 'HIGH'
    });
    requiredActions.push('Provide measured evidence for more CQS controls before requesting release.');
    decisionRationale.push('Measured nominal evidence coverage is below the policy minimum.');
  }

  // Security and data at 100%: every SEC control + MNT-02.1/02.2 executed (PASS/FAIL or backed N/A).
  if (coverage.security_data.required && coverage.security_data.missing.length > 0) {
    const missing = coverage.security_data.missing;
    escalate(GATE_STATE_EVIDENCE_PENDING);
    blockers.push({
      type: 'SECURITY_DATA_CONTROLS_UNEXECUTED',
      details: `Level ${gate_level} requires every security and data control to be executed (PASS/FAIL or evidence-backed N/A); missing: ${missing.join(', ')}.`,
      controls: missing,
      severity: 'HIGH'
    });
    requiredActions.push(`Execute the missing security/data control(s): ${missing.join(', ')} (see evidence_completeness.coverage_plan).`);
    decisionRationale.push(`${missing.length} security/data control(s) were not executed.`);
  }

  // Step 2.5: Mandatory Required Controls Check (FAIL => BLOCKED, UNEXECUTED/missing => EVIDENCE_PENDING)
  if (Array.isArray(rules.required_controls) && rules.required_controls.length > 0) {
    const failingRequired = [];
    const pendingRequired = [];
    for (const reqId of rules.required_controls) {
      const ctrl = allEvaluatedControls[reqId];
      if (!ctrl) pendingRequired.push(reqId);
      else if (ctrl.status === 'FAIL') failingRequired.push(reqId);
      else if (ctrl.status === 'N/A' && coverage._unbackedNa.has(reqId)) pendingRequired.push(reqId); // N/A without provenance is not evidence
      else if (ctrl.status !== 'PASS' && ctrl.status !== 'N/A') pendingRequired.push(reqId);
    }

    if (failingRequired.length > 0) {
      escalate(GATE_STATE_BLOCKED);
      for (const frc of failingRequired) {
        blockers.push({
          type: 'REQUIRED_CONTROL_FAILED',
          code: frc,
          name: `Required Control ${frc} Failed`,
          details: `Policy level ${gate_level} strictly requires control ${frc} to pass or have an active authorized waiver.`,
          severity: 'CRITICAL_RELEASE_BLOCKER'
        });
        requiredActions.push(`Remediate or obtain authorized waiver for mandatory control: ${frc}`);
      }
      decisionRationale.push(`${failingRequired.length} mandatory required control(s) failed evaluation: ${failingRequired.join(', ')}.`);
    }

    if (pendingRequired.length > 0) {
      escalate(GATE_STATE_EVIDENCE_PENDING);
      blockers.push({
        type: 'REQUIRED_CONTROL_UNEXECUTED',
        details: `Policy level ${gate_level} requires ${pendingRequired.length} control(s) that have no executed evidence: ${pendingRequired.join(', ')}.`,
        controls: pendingRequired,
        severity: 'HIGH'
      });
      requiredActions.push(`Provide executed evidence for required control(s): ${pendingRequired.join(', ')}`);
      decisionRationale.push(`${pendingRequired.length} mandatory required control(s) were not executed.`);
    }
  }

  // Step 2.6: Required domains must have been evaluated
  if (Array.isArray(rules.required_domains) && rules.required_domains.length > 0 && Array.isArray(cqs_evaluation_result.domains)) {
    const domainByCode = {};
    for (const d of cqs_evaluation_result.domains) domainByCode[d.domain_code] = d;
    const pendingDomains = rules.required_domains.filter(code => !domainByCode[code] || domainByCode[code].status === 'UNEXECUTED');
    if (pendingDomains.length > 0) {
      escalate(GATE_STATE_EVIDENCE_PENDING);
      blockers.push({
        type: 'REQUIRED_DOMAIN_UNEXECUTED',
        details: `Required domain(s) not evaluated: ${pendingDomains.join(', ')}.`,
        domains: pendingDomains,
        severity: 'HIGH'
      });
      requiredActions.push(`Provide evidence for required domain(s): ${pendingDomains.join(', ')}`);
    }
  }

  // Step 3: Quality Rules Evaluation (Coverage, Duplication, Complexity, Smells)
  const { evaluateQualityRules } = require('../policy/quality-evaluator');
  const qualityRules = rules.quality_rules || null;
  const qualityEvidence = params.quality_evidence || (evidence_package && evidence_package.quality_evidence) || null;
  let qualityEvaluationResult = null;

  if (qualityRules) {
    qualityEvaluationResult = evaluateQualityRules(qualityRules, qualityEvidence || {}, { gate_level });
    if (!qualityEvaluationResult.passed) {
      escalate(GATE_STATE_BLOCKED);
      for (const v of qualityEvaluationResult.violations) {
        blockers.push({
          type: 'QUALITY_POLICY_VIOLATION',
          code: v.code,
          name: v.name,
          details: v.details,
          severity: v.severity || 'HIGH',
          metric: v.metric,
          actual: v.actual,
          expected: v.expected
        });
        requiredActions.push(`Remediate Quality Policy violation: [${v.code}] ${v.details}`);
      }
      decisionRationale.push(`Release blocked by ${qualityEvaluationResult.violations.length} Quality Policy violation(s).`);
    }
  }

  // Step 3.5: Supply Chain Rules Evaluation (CVE Priority, KEV, EPSS, Container, IaC)
  const { evaluateSupplyChainRules } = require('../policy/supply-chain-evaluator');
  const supplyChainRules = rules.supply_chain_rules || null;
  const supplyChainEvidence = params.supply_chain_evidence || (evidence_package && evidence_package.supply_chain_evidence) || null;
  let supplyChainEvaluationResult = null;

  if (supplyChainRules) {
    supplyChainEvaluationResult = evaluateSupplyChainRules(supplyChainRules, supplyChainEvidence || {}, { gate_level });
    if (!supplyChainEvaluationResult.passed) {
      escalate(GATE_STATE_BLOCKED);
      for (const v of supplyChainEvaluationResult.violations) {
        blockers.push({
          type: 'SUPPLY_CHAIN_POLICY_VIOLATION',
          code: v.code,
          name: v.name,
          details: v.details,
          severity: v.severity || 'HIGH',
          metric: v.metric,
          actual: v.actual,
          expected: v.expected
        });
        requiredActions.push(`Remediate Supply Chain Policy violation: [${v.code}] ${v.details}`);
      }
      decisionRationale.push(`Release blocked by ${supplyChainEvaluationResult.violations.length} Supply Chain Policy violation(s).`);
    }
  }

  // Step 3.6: Provenance Rules Evaluation (Build Provenance, DSSE, Rekor, Hermeticity)
  const { evaluateProvenanceRules } = require('../policy/provenance-evaluator');
  const provenanceRules = rules.provenance_rules || null;
  const provenanceEvidence = params.provenance_evidence || (evidence_package && evidence_package.provenance_evidence) || null;
  let provenanceEvaluationResult = null;

  if (provenanceRules) {
    provenanceEvaluationResult = evaluateProvenanceRules(provenanceRules, provenanceEvidence || {}, { gate_level });
    if (!provenanceEvaluationResult.passed) {
      escalate(GATE_STATE_BLOCKED);
      for (const v of provenanceEvaluationResult.violations) {
        blockers.push({
          type: 'PROVENANCE_POLICY_VIOLATION',
          code: v.code,
          name: v.name,
          details: v.details,
          severity: v.severity || 'HIGH',
          metric: v.metric,
          actual: v.actual,
          expected: v.expected
        });
        requiredActions.push(`Remediate Provenance Policy violation: [${v.code}] ${v.details}`);
      }
      decisionRationale.push(`Release blocked by ${provenanceEvaluationResult.violations.length} Provenance Policy violation(s).`);
    }
  }

  // Step 3.7: Runtime Drift Rules Evaluation (Artifact Identity, Container Image, Config, Environment)
  const { evaluateRuntimeRules } = require('../policy/runtime-evaluator');
  const runtimeRules = rules.runtime_drift_rules || null;
  const runtimeEvidence = params.runtime_evidence || (evidence_package && evidence_package.runtime_evidence) || null;
  let runtimeEvaluationResult = null;

  if (runtimeRules) {
    runtimeEvaluationResult = evaluateRuntimeRules(runtimeRules, runtimeEvidence || {}, { gate_level });
    if (!runtimeEvaluationResult.passed) {
      escalate(GATE_STATE_BLOCKED);
      for (const v of runtimeEvaluationResult.violations) {
        blockers.push({
          type: 'RUNTIME_POLICY_VIOLATION',
          code: v.code,
          name: v.name,
          details: v.details,
          severity: v.severity || 'HIGH',
          metric: v.metric,
          actual: v.actual,
          expected: v.expected
        });
        requiredActions.push(`Remediate Runtime Drift Policy violation: [${v.code}] ${v.details}`);
      }
      decisionRationale.push(`Release blocked by ${runtimeEvaluationResult.violations.length} Runtime Drift Policy violation(s).`);
    }
  }

  // Step 3.8: Dependency floor (C4+): critical / KEV dependency vulnerabilities block,
  // and an inconclusive dependency audit can never authorize a release.
  const scRules = supplyChainRules || {};
  let dependencySummary = null;
  if (scRules.require_conclusive_dependency_audit === true || scRules.block_critical_vulnerabilities === true) {
    const ev = supplyChainEvidence || {};
    const audit = ev.dependency_audit && typeof ev.dependency_audit === 'object' ? ev.dependency_audit : null;
    const auditStatus = audit && typeof audit.status === 'string' ? audit.status.toUpperCase() : 'MISSING';
    const vulns = Array.isArray(ev.vulnerabilities) ? ev.vulnerabilities : [];
    const criticalVulns = vulns.filter(isCriticalVulnerability);
    dependencySummary = { audit_status: auditStatus, vulnerabilities: vulns.length, critical: criticalVulns.length };

    if (scRules.require_conclusive_dependency_audit === true) {
      const conclusive = auditStatus === 'PASS' || auditStatus === 'N/A' || auditStatus === 'NOT_APPLICABLE' ||
        (auditStatus === 'FAIL' && vulns.length > 0);
      const kevUnavailable = vulns.length > 0 && ev.cisa_kev && ev.cisa_kev.catalog_available === false;
      if (!conclusive || kevUnavailable) {
        escalate(GATE_STATE_EVIDENCE_PENDING);
        blockers.push({
          type: 'DEPENDENCY_AUDIT_INCONCLUSIVE',
          code: 'SP-DEP-AUDIT-INCONCLUSIVE',
          details: kevUnavailable
            ? 'CISA KEV catalog was unavailable while dependency vulnerabilities exist; exploitation status is unknown.'
            : `Dependency audit status is "${auditStatus}"${audit && audit.reason ? ` (${audit.reason})` : ''}; level ${gate_level} requires a conclusive audit.`,
          metric: 'dependency_audit.status',
          actual: auditStatus,
          expected: 'PASS | FAIL (with vulnerabilities[]) | N/A',
          severity: 'HIGH'
        });
        requiredActions.push('Re-run the dependency audit until it completes conclusively (lockfile present, advisory sources reachable).');
        decisionRationale.push('Dependency audit evidence is inconclusive.');
      }
    }

    if (scRules.block_critical_vulnerabilities === true && criticalVulns.length > 0) {
      escalate(GATE_STATE_BLOCKED);
      blockers.push({
        type: 'SUPPLY_CHAIN_POLICY_VIOLATION',
        code: 'SP-CVE-CRITICAL',
        name: 'Critical Dependency Vulnerabilities Present',
        details: `${criticalVulns.length} dependency vulnerability(ies) rated CRITICAL: ${criticalVulns.slice(0, 10).map(v => v.id || 'unknown').join(', ')}.`,
        metric: 'critical_dependency_vulnerabilities',
        actual: criticalVulns.length,
        expected: 0,
        severity: 'CRITICAL'
      });
      requiredActions.push('Upgrade or remove dependencies with CRITICAL vulnerabilities.');
      decisionRationale.push('Critical dependency vulnerabilities block release at this level.');
    }
  }

  // Step 4: Minimum CQS Score + CQS verdict.
  // PASSED requires: numeric minimum met AND CQS verdict pass AND nothing above blocked/pending.
  const cqsRawScore = cqs_evaluation_result.summary.cqs_raw_score;
  const minScoreRule = rules.minimum_cqs_score;
  const cqsVerdict = cqs_evaluation_result.summary.final_verdict;

  if (cqsRawScore === null || typeof cqsRawScore !== 'number' || Number.isNaN(cqsRawScore)) {
    escalate(GATE_STATE_EVIDENCE_PENDING);
    blockers.push({ type: 'SCORE_UNAVAILABLE', details: 'No CQS score could be computed from the submitted evidence.', severity: 'HIGH' });
    decisionRationale.push('CQS score unavailable.');
  } else if (typeof minScoreRule === 'number' && cqsRawScore < minScoreRule) {
    escalate(GATE_STATE_REQUIRES_REMEDIATION);
    blockers.push({
      type: 'SCORE_DEFICIT',
      details: `CQS score (${cqsRawScore.toFixed(2)}) is below policy minimum threshold (${minScoreRule}).`,
      severity: 'HIGH'
    });
    requiredActions.push(`Improve engineering quality to achieve minimum CQS threshold of ${minScoreRule}.`);
    decisionRationale.push(`CQS score fails policy threshold requirement of ${minScoreRule}.`);
  }

  // The CQS verdict is always honoured (it is never skipped because a numeric minimum was met).
  let effectiveVerdict = cqsVerdict;
  if (cqsVerdict === 'CYCLE_INCOMPLETE_UNEXECUTED' && rules.allow_unexecuted_controls === true && typeof cqsRawScore === 'number') {
    // Policy explicitly tolerates unexecuted NON-required controls (required ones were checked above);
    // grade the measured part with the frozen CQS bands.
    effectiveVerdict = cqsRawScore >= 85.0 ? 'PASS_RELEASE' : (cqsRawScore >= 70.0 ? 'CONDITIONAL_APPROVAL' : 'FAIL_BLOCKED');
  }

  if (effectiveVerdict === 'PASS_RELEASE') {
    // eligible for PASSED if nothing else objected
  } else if (effectiveVerdict === 'CONDITIONAL_APPROVAL') {
    if (rules.allow_conditional_approval === true) {
      escalate(GATE_STATE_CONDITIONAL);
      requiredActions.push('Obtain formal engineering sign-off for conditional items.');
      decisionRationale.push('CQS evaluation certified CONDITIONAL_APPROVAL.');
    } else {
      escalate(GATE_STATE_REQUIRES_REMEDIATION);
      blockers.push({ type: 'CQS_VERDICT', details: `CQS verdict CONDITIONAL_APPROVAL is not accepted at level ${gate_level}.`, severity: 'HIGH' });
      decisionRationale.push('Conditional approval is not allowed by policy.');
    }
  } else if (effectiveVerdict === 'CYCLE_INCOMPLETE_UNEXECUTED') {
    escalate(GATE_STATE_EVIDENCE_PENDING);
    decisionRationale.push('CQS evaluation incomplete: contains UNEXECUTED controls.');
    requiredActions.push('Provide evaluation evidence for unexecuted controls.');
  } else {
    escalate(GATE_STATE_REQUIRES_REMEDIATION);
    blockers.push({ type: 'CQS_VERDICT', details: `CQS verdict is "${cqsVerdict}".`, severity: 'HIGH' });
    decisionRationale.push(`CQS verdict is "${cqsVerdict}". Remediation required.`);
    requiredActions.push('Remediate failing controls identified in CQS report.');
  }

  // PASSED is only reachable when no step escalated the decision.
  if (!gateState) {
    gateState = GATE_STATE_PASSED;
    decisionRationale.push('All gate policies and CQS quality requirements successfully satisfied.');
  }

  return {
    decision_id: decisionId,
    timestamp: timestamp,
    gate_level: gate_level,
    gate_level_name: policy.name,
    gate_state: gateState,
    versioning: {
      cqs_specification_version: cqs_evaluation_result.specification_version,
      cqs_engine_version: '1.1.0',
      gate_version: GATE_VERSION,
      gate_policy_version: policy.policy_version,
      evaluation_id: cqs_evaluation_result.evaluation_id,
      evidence_package_id: evidence_package ? evidence_package.package_id : 'UNSPECIFIED'
    },
    cqs_summary: {
      raw_score: cqsRawScore,
      display_score: cqs_evaluation_result.summary.cqs_display_score,
      verdict: cqs_evaluation_result.summary.final_verdict,
      applicable_weight: cqs_evaluation_result.summary.total_applicable_weight,
      excluded_weight: cqs_evaluation_result.summary.total_excluded_weight
    },
    evidence_completeness: {
      ...publicCompleteness(coverage),
      // Nominal-weight share (kept for compatibility): measured / nominal.
      executed_applicable_weight_ratio: executedApplicableRatio,
      minimum_executed_weight_ratio: minExecutedRatio,
      unexecuted_controls: unexecutedControlIds,
      scan_integrity: scanIntegrity || null
    },
    dependency_summary: dependencySummary,
    quality_summary: qualityEvaluationResult ? qualityEvaluationResult.summary : null,
    supply_chain_summary: supplyChainEvaluationResult ? supplyChainEvaluationResult.summary : null,
    provenance_summary: provenanceEvaluationResult ? provenanceEvaluationResult.summary : null,
    runtime_summary: runtimeEvaluationResult ? runtimeEvaluationResult.summary : null,
    policy_applied: {
      level: policy.level,
      name: policy.name,
      rules: policy.rules,
      governance_status: policy.governance_status || (policy.governance ? policy.governance.status : 'UNSPECIFIED')
    },
    blockers: blockers,
    required_actions: requiredActions,
    decision_rationale: decisionRationale.join(' '),
    traceability_chain: {
      evidence_package_id: evidence_package ? evidence_package.package_id : 'UNSPECIFIED',
      evaluation_id: cqs_evaluation_result.evaluation_id,
      domains_evaluated: cqs_evaluation_result.domains.map(d => ({
        code: d.domain_code,
        score: d.normalized_score,
        status: d.status
      })),
      gate_decision_id: decisionId,
      quality_metrics: qualityEvaluationResult ? qualityEvaluationResult.summary : null,
      supply_chain_metrics: supplyChainEvaluationResult ? supplyChainEvaluationResult.summary : null,
      provenance_metrics: provenanceEvaluationResult ? provenanceEvaluationResult.summary : null,
      runtime_metrics: runtimeEvaluationResult ? runtimeEvaluationResult.summary : null
    }
  };
}

module.exports = {
  GATE_VERSION,
  evaluateGateDecision
};
