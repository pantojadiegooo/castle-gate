/**
 * Castle Gate Monitor — CVSS v3.0/v3.1 base score from a vector string (FIRST specification, §7.1 & Appendix A
 * "Roundup"). CVSS v4 vectors are recognised but not scored here (v4 needs the MacroVector lookup table);
 * callers fall back to the advisory's own severity label and say so.
 */

'use strict';

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 }
};

function roundup(x) {
  const i = Math.round(x * 100000);
  if (i % 10000 === 0) return i / 100000;
  return (Math.floor(i / 10000) + 1) / 10;
}

/** @returns {{version: string, score: number|null, severity: string|null, error?: string}} */
function scoreVector(vector) {
  if (typeof vector !== 'string') return { version: null, score: null, severity: null, error: 'no vector' };
  const v = vector.trim();
  if (/^CVSS:4\.0\//.test(v)) return { version: '4.0', score: null, severity: null, error: 'CVSS v4 vectors are not scored locally' };
  const m = /^CVSS:(3\.[01])\/(.+)$/.exec(v);
  if (!m) return { version: null, score: null, severity: null, error: 'unsupported CVSS vector' };
  const metrics = {};
  for (const part of m[2].split('/')) {
    const [k, val] = part.split(':');
    if (!k || val === undefined || metrics[k] !== undefined) return { version: m[1], score: null, severity: null, error: `malformed metric "${part}"` };
    metrics[k] = val;
  }
  const need = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
  for (const k of need) if (metrics[k] === undefined) return { version: m[1], score: null, severity: null, error: `missing base metric ${k}` };
  const changed = metrics.S === 'C';
  if (!['U', 'C'].includes(metrics.S)) return { version: m[1], score: null, severity: null, error: 'bad S' };
  const PR = changed ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 };
  const av = W.AV[metrics.AV]; const ac = W.AC[metrics.AC]; const pr = PR[metrics.PR]; const ui = W.UI[metrics.UI];
  const c = W.CIA[metrics.C]; const i = W.CIA[metrics.I]; const a = W.CIA[metrics.A];
  if ([av, ac, pr, ui, c, i, a].some(x => x === undefined)) return { version: m[1], score: null, severity: null, error: 'unknown metric value' };
  const iss = 1 - ((1 - c) * (1 - i) * (1 - a));
  const impact = changed ? (7.52 * (iss - 0.029)) - (3.25 * Math.pow(iss - 0.02, 15)) : 6.42 * iss;
  const expl = 8.22 * av * ac * pr * ui;
  let score;
  if (impact <= 0) score = 0;
  else score = changed ? roundup(Math.min(1.08 * (impact + expl), 10)) : roundup(Math.min(impact + expl, 10));
  return { version: m[1], score, severity: severityOf(score) };
}

function severityOf(score) {
  if (score === null || score === undefined) return null;
  if (score === 0) return 'NONE';
  if (score < 4) return 'LOW';
  if (score < 7) return 'MEDIUM';
  if (score < 9) return 'HIGH';
  return 'CRITICAL';
}

module.exports = { scoreVector, severityOf, roundup };
