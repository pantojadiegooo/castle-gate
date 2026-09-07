/**
 * Castle Security & Quality Gate — Deterministic Risk Priority Calculator
 * 
 * Computes Castle Gate Risk Priority Score (RPS) for vulnerabilities
 * by combining CVSS (severity), EPSS (exploit probability), CISA KEV (ground truth),
 * dependency context (direct/transitive/dev) and fix availability.
 * 
 * Principles:
 * - Mathematical determinism: reproducible score in [0.0, 100.0].
 * - Non-destructive: original CVSS base score and vector are NEVER altered.
 * - Active exploitation ground truth: CISA KEV presence elevates priority to P1.
 */

'use strict';

const PRIORITY_P1 = 'P1_IMMEDIATE';
const PRIORITY_P2 = 'P2_HIGH';
const PRIORITY_P3 = 'P3_MEDIUM';
const PRIORITY_P4 = 'P4_LOW';

const SEVERITY_WEIGHTS = Object.freeze({
  CRITICAL: 1.0,
  HIGH: 0.8,
  MODERATE: 0.5,
  MEDIUM: 0.5,
  LOW: 0.2,
  INFO: 0.0
});

/**
 * Normalizes CVSS score or severity string to [0.0, 1.0].
 * 
 * @param {number|string} cvss 
 * @param {string} [severityFallback] 
 * @returns {number}
 */
function normalizeCvss(cvss, severityFallback = 'MEDIUM') {
  if (typeof cvss === 'number' && !isNaN(cvss)) {
    return Number(Math.min(1.0, Math.max(0.0, cvss / 10.0)).toFixed(4));
  }
  const sevKey = (typeof cvss === 'string' ? cvss : severityFallback).toUpperCase();
  return SEVERITY_WEIGHTS[sevKey] !== undefined ? SEVERITY_WEIGHTS[sevKey] : 0.5;
}

/**
 * Calculates context factor based on runtime dependency position.
 * 
 * @param {Object} context { scope: 'runtime'|'dev'|'test', transitive: boolean }
 * @returns {number} Context factor in [0.2, 1.0]
 */
function calculateContextFactor(context = {}) {
  const scope = (context.scope || 'runtime').toLowerCase();
  if (scope === 'dev' || scope === 'test' || scope === 'development') {
    return 0.2;
  }
  if (context.transitive === true) {
    return 0.7;
  }
  return 1.0;
}

/**
 * Computes deterministic Castle Gate Risk Priority Score (RPS).
 * 
 * @param {Object} params {
 *   cvss_score?: number|string,
 *   severity?: string,
 *   epss_score?: number,
 *   in_cisa_kev?: boolean,
 *   context?: { scope?: string, transitive?: boolean },
 *   has_fix?: boolean
 * }
 * @returns {Object} { score: number, category: string, factors: Object }
 */
function calculateRiskPriority(params = {}) {
  const sCvss = normalizeCvss(params.cvss_score, params.severity);
  const eEpss = typeof params.epss_score === 'number' && !isNaN(params.epss_score)
    ? Math.min(1.0, Math.max(0.0, params.epss_score))
    : 0.001; // Baseline conservatively low when EPSS is unknown
  const kKev = params.in_cisa_kev === true ? 1.0 : 0.0;
  const cContext = calculateContextFactor(params.context);
  const fFix = params.has_fix === false ? 0.8 : 1.0;

  let rps;
  if (kKev === 1.0) {
    // Ground truth of active exploitation in the wild: guaranteed high priority
    const calculated = 50.0 * sCvss + 30.0 * eEpss + 20.0 * cContext;
    rps = Math.max(85.0, calculated);
  } else {
    // Probabilistic & theoretical severity model
    rps = 100.0 * (0.45 * sCvss + 0.35 * eEpss + 0.15 * cContext + 0.05 * fFix);
  }

  // Ensure bounded in [0.0, 100.0]
  rps = Math.min(100.0, Math.max(0.0, Number(rps.toFixed(2))));

  // Deterministic category assignment
  let category;
  if (rps >= 80.0 || (kKev === 1.0 && cContext >= 0.7)) {
    category = PRIORITY_P1;
  } else if (rps >= 60.0) {
    category = PRIORITY_P2;
  } else if (rps >= 40.0) {
    category = PRIORITY_P3;
  } else {
    category = PRIORITY_P4;
  }

  return {
    score: rps,
    category: category,
    factors: {
      s_cvss: Number(sCvss.toFixed(3)),
      e_epss: Number(eEpss.toFixed(5)),
      k_kev: kKev,
      c_context: cContext,
      f_fix: fFix
    }
  };
}

module.exports = {
  PRIORITY_P1,
  PRIORITY_P2,
  PRIORITY_P3,
  PRIORITY_P4,
  normalizeCvss,
  calculateContextFactor,
  calculateRiskPriority
};
