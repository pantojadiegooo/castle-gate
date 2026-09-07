/**
 * Castle Security & Quality Gate — Supply Chain Evaluator (Functional Helper)
 * 
 * Evaluates Supply Chain Policies (SP-*) against collected Supply Chain Evidence:
 * - Risk Priority Scores (RPS) and P1/P2/P3/P4 distribution
 * - CISA KEV active exploitation ground truth
 * - FIRST.org EPSS exploit prediction thresholds
 * - Container image digest pinning & root user checks
 * - Infrastructure as Code (IaC) misconfigurations
 * - Threat intelligence freshness (FRESH vs STALE vs UNAVAILABLE)
 * 
 * Principles:
 * - Functional and stateless: has NO independent lifecycle, NO separate authority.
 * - Single Policy Authority: generates violations consumed exclusively by GateDecisionEngine.
 * - Non-destructive: preserves original CVSS severity and vectors intact.
 */

'use strict';

/**
 * Evaluates supply chain rules against collected supply chain evidence.
 * 
 * @param {Object} supplyChainRules Policy configuration for supply chain
 * @param {Object} supplyChainEvidence Collected evidence from SCA, KEV, EPSS, Container, IaC
 * @param {Object} [context] Evaluation context { gate_level }
 * @returns {Object} { passed: boolean, violations: Array<Object>, summary: Object }
 */
function evaluateSupplyChainRules(supplyChainRules, supplyChainEvidence, context = {}) {
  const violations = [];
  const rules = supplyChainRules || {};
  const evidence = supplyChainEvidence || {};

  const vulns = Array.isArray(evidence.vulnerabilities) ? evidence.vulnerabilities : [];
  const kevEvidence = evidence.cisa_kev || {};
  const containerEvidence = evidence.container || {};
  const iacEvidence = evidence.iac || {};
  const intelSources = evidence.intelligence_sources || {};

  // 1. CVE Priority Evaluation (P1 / P2 / Risk Priority Score)
  let maxRpsFound = 0.0;
  let p1Count = 0;
  let p2Count = 0;
  let p3Count = 0;
  let p4Count = 0;
  let kevActiveCount = 0;
  let maxEpssFound = 0.0;

  for (const v of vulns) {
    const rp = v.risk_priority || {};
    const rps = typeof rp.score === 'number' ? rp.score : 0.0;
    if (rps > maxRpsFound) maxRpsFound = rps;

    const cat = rp.category || 'P4_LOW';
    if (cat === 'P1_IMMEDIATE') p1Count++;
    else if (cat === 'P2_HIGH') p2Count++;
    else if (cat === 'P3_MEDIUM') p3Count++;
    else p4Count++;

    if (v.cisa_kev && v.cisa_kev.in_kev === true) {
      kevActiveCount++;
    }

    const epssScore = v.epss && typeof v.epss.score === 'number' ? v.epss.score : 0.0;
    if (epssScore > maxEpssFound) maxEpssFound = epssScore;
  }

  // Also account for KEV adapter direct findings if present
  if (typeof kevEvidence.kev_active_count === 'number') {
    kevActiveCount = Math.max(kevActiveCount, kevEvidence.kev_active_count);
  }

  // Max Risk Priority Score check
  const maxAllowedRps = typeof rules.max_risk_priority_score === 'number' ? rules.max_risk_priority_score : null;
  if (maxAllowedRps !== null && maxRpsFound > maxAllowedRps) {
    violations.push({
      code: 'SP-RISK-SCORE-01',
      name: 'Vulnerability Risk Priority Score Exceeds Threshold',
      details: `Maximum measured Risk Priority Score (${maxRpsFound.toFixed(1)}) exceeds policy limit of ${maxAllowedRps}.`,
      severity: 'CRITICAL',
      metric: 'max_risk_priority_score',
      actual: maxRpsFound,
      expected: maxAllowedRps
    });
  }

  // P1 CVE limit check
  const maxP1 = typeof rules.max_p1_cves === 'number' ? rules.max_p1_cves : null;
  if (maxP1 !== null && p1Count > maxP1) {
    violations.push({
      code: 'SP-CVE-P1-MAX',
      name: 'Immediate Priority (P1) Vulnerabilities Exceed Limit',
      details: `Detected ${p1Count} P1_IMMEDIATE vulnerability(ies), exceeding policy limit of ${maxP1}.`,
      severity: 'CRITICAL',
      metric: 'p1_cves_count',
      actual: p1Count,
      expected: maxP1
    });
  }

  // P2 CVE limit check
  const maxP2 = typeof rules.max_p2_cves === 'number' ? rules.max_p2_cves : null;
  if (maxP2 !== null && p2Count > maxP2) {
    violations.push({
      code: 'SP-CVE-P2-MAX',
      name: 'High Priority (P2) Vulnerabilities Exceed Limit',
      details: `Detected ${p2Count} P2_HIGH vulnerability(ies), exceeding policy limit of ${maxP2}.`,
      severity: 'HIGH',
      metric: 'p2_cves_count',
      actual: p2Count,
      expected: maxP2
    });
  }

  // CISA KEV active exploitation check
  if (rules.block_cisa_kev_active === true && kevActiveCount > 0) {
    violations.push({
      code: 'SP-KEV-EXPLOITED',
      name: 'Active Exploitation Detected in CISA KEV',
      details: `Target system contains ${kevActiveCount} vulnerability(ies) cataloged as actively exploited in the wild by CISA KEV.`,
      severity: 'CRITICAL',
      metric: 'cisa_kev_active_count',
      actual: kevActiveCount,
      expected: 0
    });
  }

  // EPSS probability threshold check
  const maxEpss = typeof rules.max_epss_score === 'number' ? rules.max_epss_score : null;
  if (maxEpss !== null && maxEpssFound > maxEpss) {
    violations.push({
      code: 'SP-EPSS-THRESHOLD',
      name: 'EPSS Exploit Probability Exceeds Policy Limit',
      details: `Maximum measured EPSS probability (${maxEpssFound.toFixed(3)}) exceeds policy threshold of ${maxEpss}.`,
      severity: 'HIGH',
      metric: 'max_epss_score',
      actual: maxEpssFound,
      expected: maxEpss
    });
  }

  // 2. Container Policy Evaluation
  if (rules.require_container_digest_pinning === true) {
    const containerFindings = Array.isArray(containerEvidence.findings) ? containerEvidence.findings : [];
    const unpinned = containerFindings.filter(f => f.rule_id === 'SP-CONT-DIGEST-MISSING');
    if (unpinned.length > 0) {
      violations.push({
        code: 'SP-CONT-DIGEST-MISSING',
        name: 'Container Image Not Pinned to Immutable Digest',
        details: `${unpinned.length} container image reference(s) lack immutable @sha256 digest pinning.`,
        severity: 'HIGH',
        metric: 'unpinned_container_count',
        actual: unpinned.length,
        expected: 0
      });
    }
  }

  // 3. IaC Policy Evaluation
  const iacFindings = Array.isArray(iacEvidence.findings) ? iacEvidence.findings : [];
  const requireIac = rules.require_iac_scan === true;

  if (requireIac && (!evidence.iac || (iacFindings.length === 0 && !iacEvidence.executed))) {
    violations.push({
      code: 'SP-IAC-MISSING',
      name: 'Required IaC Security Evidence Missing',
      details: 'Infrastructure as Code scan is required by policy, but no IaC evidence was provided.',
      severity: 'HIGH',
      metric: 'iac_evidence_present',
      actual: false,
      expected: true
    });
  }

  const iacCriticals = iacFindings.filter(f => f.severity === 'CRITICAL').length;
  const maxIacCrit = typeof rules.max_iac_critical_violations === 'number' ? rules.max_iac_critical_violations : null;
  if (maxIacCrit !== null && iacCriticals > maxIacCrit) {
    violations.push({
      code: 'SP-IAC-CRITICAL',
      name: 'Critical IaC Security Violations Exceed Threshold',
      details: `Detected ${iacCriticals} critical Infrastructure as Code misconfiguration(s), exceeding limit of ${maxIacCrit}.`,
      severity: 'CRITICAL',
      metric: 'iac_critical_violations',
      actual: iacCriticals,
      expected: maxIacCrit
    });
  }

  const iacHighs = iacFindings.filter(f => f.severity === 'HIGH').length;
  const maxIacHigh = typeof rules.max_iac_high_violations === 'number' ? rules.max_iac_high_violations : null;
  if (maxIacHigh !== null && iacHighs > maxIacHigh) {
    violations.push({
      code: 'SP-IAC-HIGH',
      name: 'High Severity IaC Violations Exceed Threshold',
      details: `Detected ${iacHighs} high-severity Infrastructure as Code misconfiguration(s), exceeding limit of ${maxIacHigh}.`,
      severity: 'HIGH',
      metric: 'iac_high_violations',
      actual: iacHighs,
      expected: maxIacHigh
    });
  }

  // 4. Intelligence Freshness Evaluation
  if (rules.require_fresh_intelligence === true) {
    const freshness = intelSources.freshness_status || 'EVIDENCE_UNAVAILABLE';
    if (freshness === 'EVIDENCE_STALE') {
      violations.push({
        code: 'SP-INTEL-STALE',
        name: 'Threat Intelligence Feeds Are Stale',
        details: `Threat intelligence evidence exceeds max allowable age (${rules.intelligence_max_age_hours || 168}h). Fresh intelligence required.`,
        severity: 'MEDIUM',
        metric: 'intelligence_freshness',
        actual: freshness,
        expected: 'EVIDENCE_FRESH'
      });
    } else if (freshness === 'EVIDENCE_UNAVAILABLE') {
      violations.push({
        code: 'SP-INTEL-UNAVAILABLE',
        name: 'Threat Intelligence Feeds Unavailable',
        details: 'Threat intelligence is required by policy, but neither remote feeds nor valid offline snapshots are available.',
        severity: 'HIGH',
        metric: 'intelligence_freshness',
        actual: freshness,
        expected: 'EVIDENCE_FRESH'
      });
    }
  }

  // Compile unified summary
  const summary = {
    total_vulnerabilities: vulns.length,
    p1_immediate_count: p1Count,
    p2_high_count: p2Count,
    p3_medium_count: p3Count,
    p4_low_count: p4Count,
    max_risk_priority_score: maxRpsFound,
    cisa_kev_active_count: kevActiveCount,
    max_epss_score: maxEpssFound,
    iac_critical_count: iacCriticals,
    iac_high_count: iacHighs,
    intelligence_freshness: intelSources.freshness_status || 'UNKNOWN',
    violations_count: violations.length
  };

  return {
    passed: violations.length === 0,
    violations: violations,
    summary: summary
  };
}

module.exports = {
  evaluateSupplyChainRules
};
