/**
 * Castle Security & Quality Gate — Quality Evaluator (Functional Helper)
 * 
 * Evaluates Quality Policies (QP-*) against collected Quality Evidence.
 * 
 * Principles:
 * - Functional and stateless: has NO independent lifecycle, NO separate authority.
 * - Enforces Single Enforcement Authority: ignores findings whose `enforcement_owner`
 *   is 'SECURITY_GATE_BREAKER' (e.g. eval, debugger) to prevent double vetoes.
 * - Strict empty coverage handling: NO_MEASURABLE_DATA results in QP-COV-EMPTY when
 *   coverage is required, never assuming 100%.
 * - Strict CPD limit handling: analysis_complete === false results in QP-DUP-INCOMPLETE
 *   when duplication analysis is required.
 */

'use strict';

/**
 * Evaluates quality rules against quality evidence.
 * 
 * @param {Object} qualityRules Policy rules for quality engineering
 * @param {Object} qualityEvidence Collected evidence from CoverageAdapter, DuplicationProbe, AstProbe
 * @param {Object} [context] Optional evaluation context
 * @returns {Object} { passed: boolean, violations: Array<Object>, summary: Object }
 */
function evaluateQualityRules(qualityRules, qualityEvidence, context = {}) {
  const violations = [];
  const rules = qualityRules || {};
  const evidence = qualityEvidence || {};

  const covData = evidence.coverage || null;
  const dupData = evidence.duplication || null;
  const astData = evidence.ast || null;

  // 1. Line & Branch Coverage Evaluation
  const minLineCoverage = typeof rules.min_line_coverage === 'number' ? rules.min_line_coverage : null;
  const minBranchCoverage = typeof rules.min_branch_coverage === 'number' ? rules.min_branch_coverage : null;
  const requireCoverage = rules.require_coverage === true || minLineCoverage !== null;

  if (requireCoverage) {
    if (!covData || !covData.metrics || !covData.metrics.line_coverage) {
      violations.push({
        code: 'QP-COV-MISSING',
        name: 'Required Coverage Evidence Missing',
        details: 'Coverage is required by Gate Policy, but no coverage report was provided or parsed.',
        severity: 'CRITICAL',
        metric: 'coverage',
        actual: null,
        expected: minLineCoverage || 1.0
      });
    } else {
      const lineCov = covData.metrics.line_coverage;
      const branchCov = covData.metrics.branch_coverage;

      // Check empty / non-measurable data
      if (lineCov.status === 'NO_MEASURABLE_DATA' || lineCov.found === 0) {
        violations.push({
          code: 'QP-COV-EMPTY',
          name: 'Mandatory Coverage Has No Measurable Lines',
          details: 'Coverage report contains no executable lines (lines_found = 0), but coverage is required.',
          severity: 'CRITICAL',
          metric: 'line_coverage',
          actual: 0,
          expected: minLineCoverage || 1.0
        });
      } else if (minLineCoverage !== null && lineCov.pct !== null && lineCov.pct < minLineCoverage) {
        violations.push({
          code: 'QP-COV-01',
          name: 'Line Coverage Below Policy Threshold',
          details: `Measured line coverage ${lineCov.pct}% is below policy threshold ${minLineCoverage}%.`,
          severity: 'HIGH',
          metric: 'line_coverage',
          actual: lineCov.pct,
          expected: minLineCoverage
        });
      }

      if (minBranchCoverage !== null && branchCov) {
        if (branchCov.status === 'NO_MEASURABLE_DATA' || branchCov.found === 0) {
          violations.push({
            code: 'QP-BRANCH-EMPTY',
            name: 'Mandatory Branch Coverage Has No Measurable Branches',
            details: 'Coverage report contains no measurable branches, but branch coverage threshold was specified.',
            severity: 'HIGH',
            metric: 'branch_coverage',
            actual: 0,
            expected: minBranchCoverage
          });
        } else if (branchCov.pct !== null && branchCov.pct < minBranchCoverage) {
          violations.push({
            code: 'QP-BRANCH-01',
            name: 'Branch Coverage Below Policy Threshold',
            details: `Measured branch coverage ${branchCov.pct}% is below policy threshold ${minBranchCoverage}%.`,
            severity: 'HIGH',
            metric: 'branch_coverage',
            actual: branchCov.pct,
            expected: minBranchCoverage
          });
        }
      }
    }
  }

  // 2. Duplication (CPD) Evaluation
  const maxDuplicationPct = typeof rules.max_duplication_pct === 'number' ? rules.max_duplication_pct : null;
  const requireDuplication = rules.require_duplication === true || maxDuplicationPct !== null;

  if (requireDuplication && dupData) {
    const dupMetrics = (dupData.gate_evidence && dupData.gate_evidence.duplication_metrics) || dupData.metrics || {};

    // Incomplete analysis check
    if (dupData.analysis_complete === false || dupMetrics.analysis_complete === false) {
      const limitStr = dupData.limit_reached || dupMetrics.limit_reached || 'LIMIT_UNKNOWN';
      const detailStr = dupData.limit_details || dupMetrics.limit_details || 'CPD reached resource safety limit';
      violations.push({
        code: 'QP-DUP-INCOMPLETE',
        name: 'Duplication Analysis Incomplete',
        details: `Duplication analysis was truncated due to safety limit: ${limitStr} (${detailStr}). Fail-closed enforced.`,
        severity: 'CRITICAL',
        metric: 'duplication_complete',
        actual: false,
        expected: true
      });
    } else if (maxDuplicationPct !== null && typeof dupMetrics.duplication_pct === 'number') {
      if (dupMetrics.duplication_pct > maxDuplicationPct) {
        violations.push({
          code: 'QP-DUP-01',
          name: 'Code Duplication Exceeds Policy Threshold',
          details: `Measured code duplication ${dupMetrics.duplication_pct}% exceeds policy threshold ${maxDuplicationPct}%.`,
          severity: 'HIGH',
          metric: 'duplication_pct',
          actual: dupMetrics.duplication_pct,
          expected: maxDuplicationPct
        });
      }
    }
  }

  // 3. Complexity Evaluation
  const maxComplexity = typeof rules.max_complexity === 'number' ? rules.max_complexity : null;
  if (maxComplexity !== null && astData) {
    const compMetrics = (astData.gate_evidence && astData.gate_evidence.complexity_metrics) || {};
    const actualMaxCC = compMetrics.max_complexity || 1;

    if (actualMaxCC > maxComplexity) {
      violations.push({
        code: 'QP-COMPLEXITY-01',
        name: 'Function Complexity Exceeds Policy Threshold',
        details: `Maximum function cyclomatic complexity (${actualMaxCC}) exceeds policy threshold ${maxComplexity}.`,
        severity: 'HIGH',
        metric: 'max_complexity',
        actual: actualMaxCC,
        expected: maxComplexity
      });
    }
  }

  // 4. Code Smells (Single Enforcement Authority)
  let qualitySmellsCount = 0;
  if (astData && astData.findings) {
    const allFindings = Array.isArray(astData.findings) ? astData.findings : Object.values(astData.findings).flat();
    for (const f of allFindings) {
      // Exclude findings owned by CQS Control or Security Gate Breaker to avoid double veto!
      if (f.enforcement_owner === 'SECURITY_GATE_BREAKER' || f.enforcement_owner === 'CQS_CONTROL') {
        continue;
      }
      qualitySmellsCount++;
    }
  }

  const maxSmells = typeof rules.max_smells === 'number' ? rules.max_smells : null;
  if (maxSmells !== null && qualitySmellsCount > maxSmells) {
    violations.push({
      code: 'QP-SMELL-01',
      name: 'Code Smells Count Exceeds Policy Threshold',
      details: `Detected ${qualitySmellsCount} quality code smell(s), exceeding policy limit of ${maxSmells}.`,
      severity: 'MEDIUM',
      metric: 'code_smells_count',
      actual: qualitySmellsCount,
      expected: maxSmells
    });
  }

  // Compile unified summary
  const summary = {
    line_coverage_pct: (covData && covData.metrics && covData.metrics.line_coverage) ? covData.metrics.line_coverage.pct : null,
    branch_coverage_pct: (covData && covData.metrics && covData.metrics.branch_coverage) ? covData.metrics.branch_coverage.pct : null,
    duplication_pct: (dupData && dupData.gate_evidence && dupData.gate_evidence.duplication_metrics) ? dupData.gate_evidence.duplication_metrics.duplication_pct : null,
    max_complexity: (astData && astData.gate_evidence && astData.gate_evidence.complexity_metrics) ? astData.gate_evidence.complexity_metrics.max_complexity : null,
    mean_complexity: (astData && astData.gate_evidence && astData.gate_evidence.complexity_metrics) ? astData.gate_evidence.complexity_metrics.mean_complexity : null,
    max_nesting_depth: (astData && astData.gate_evidence && astData.gate_evidence.quality_metrics) ? astData.gate_evidence.quality_metrics.max_nesting_depth : null,
    quality_smells_count: qualitySmellsCount,
    violations_count: violations.length
  };

  return {
    passed: violations.length === 0,
    violations: violations,
    summary: summary
  };
}

module.exports = {
  evaluateQualityRules
};
