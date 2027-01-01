/**
 * Castle Gate Monitor — minimal SemVer 2.0.0 parser/comparator for OSV "SEMVER"/npm ranges.
 * No dependency: precedence rules of semver.org §11 (prerelease < release, numeric ids < alnum ids).
 */

'use strict';

const SEMVER_RE = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

function parse(v) {
  if (typeof v !== 'string') return null;
  const m = SEMVER_RE.exec(v.trim());
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]), pre: m[4] ? m[4].split('.') : [], raw: v.trim() };
}

function cmpIds(a, b) {
  const an = /^\d+$/.test(a); const bn = /^\d+$/.test(b);
  if (an && bn) return Math.sign(Number(a) - Number(b));
  if (an) return -1;
  if (bn) return 1;
  return a < b ? -1 : (a > b ? 1 : 0);
}

/** compare(a, b) -> -1 | 0 | 1. Unparseable versions throw (callers decide; never silently "safe"). */
function compare(a, b) {
  const x = typeof a === 'string' ? parse(a) : a;
  const y = typeof b === 'string' ? parse(b) : b;
  if (!x || !y) throw new Error(`not a semantic version: "${!x ? a : b}"`);
  for (const k of ['major', 'minor', 'patch']) if (x[k] !== y[k]) return x[k] < y[k] ? -1 : 1;
  if (!x.pre.length && !y.pre.length) return 0;
  if (!x.pre.length) return 1;
  if (!y.pre.length) return -1;
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
    if (x.pre[i] === undefined) return -1;
    if (y.pre[i] === undefined) return 1;
    const c = cmpIds(x.pre[i], y.pre[i]);
    if (c) return c;
  }
  return 0;
}

const valid = (v) => parse(v) !== null;

module.exports = { parse, compare, valid };
