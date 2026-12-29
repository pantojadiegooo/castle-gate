/**
 * Castle Gate Monitor — security-header policy extraction and drift classification.
 *
 * Every security-relevant response header is reduced to a structured policy; two policies are
 * compared header by header and each difference is classified as WEAKENED (alert), STRENGTHENED
 * (info) or CHANGED (strength not decidable => medium). Covers what Mozilla HTTP Observatory /
 * securityheaders-style scanners grade (CSP, HSTS, XFO, nosniff, Referrer-Policy, cookies, CORS,
 * COOP/COEP/CORP, Permissions-Policy) but as a DIFF against the operator-approved baseline, so a
 * single directive loosened by a bad deploy or a compromised edge config is caught, not just a grade.
 */

'use strict';

const { parseCsp, validateCsp } = require('../analyzers/deploy-config-probe');

const FETCH_DIRECTIVES = ['script-src', 'script-src-elem', 'script-src-attr', 'style-src', 'img-src', 'connect-src', 'font-src', 'object-src', 'media-src', 'frame-src', 'child-src', 'worker-src', 'manifest-src'];
const NO_FALLBACK = ['base-uri', 'form-action', 'frame-ancestors'];
const DANGEROUS_SOURCES = new Set(["'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", "'wasm-unsafe-eval'", '*', 'data:', 'blob:', 'http:', 'https:', 'filesystem:']);
const REFERRER_RANK = ['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'origin', 'origin-when-cross-origin', 'no-referrer-when-downgrade', 'unsafe-url'];
const COOP_RANK = ['same-origin', 'same-origin-allow-popups', 'noopener-allow-popups', 'unsafe-none'];
const CORP_RANK = ['same-origin', 'same-site', 'cross-origin'];
const COEP_RANK = ['require-corp', 'credentialless', 'unsafe-none'];

function values(rawHeaders, name) {
  const out = [];
  for (let i = 0; i + 1 < (rawHeaders || []).length; i += 2) if (String(rawHeaders[i]).toLowerCase() === name) out.push(String(rawHeaders[i + 1]).trim());
  return out;
}

const NONCE_OR_HASH = /^'(nonce-|sha(256|384|512)-)/i;

function cspPolicy(list) {
  if (!list.length) return null;
  const d = parseCsp(list[0]);
  const directives = {};
  for (const [k, v] of Object.entries(d)) directives[k] = v.map(t => (NONCE_OR_HASH.test(t) && /^'nonce-/i.test(t) ? "'nonce-*'" : t)).sort();
  return { directives, count: list.length, valid: validateCsp(list[0].replace(/'nonce-[^']+'/gi, "'sha256-castle-monitor-nonce'")).ok };
}

function effective(directives, name) {
  if (directives[name]) return directives[name];
  if (NO_FALLBACK.includes(name)) return null;
  if (['script-src-elem', 'script-src-attr'].includes(name)) return directives['script-src'] || directives['default-src'] || null;
  if (['frame-src', 'worker-src'].includes(name)) return directives['child-src'] || directives['default-src'] || null;
  return directives['default-src'] || null;
}

function hsts(v) {
  if (!v) return null;
  const m = /max-age\s*=\s*"?(\d+)"?/i.exec(v);
  return { max_age: m ? Number(m[1]) : 0, include_subdomains: /includesubdomains/i.test(v), preload: /\bpreload\b/i.test(v) };
}

function permissions(v) {
  if (!v) return null;
  const out = {};
  for (const part of v.split(',')) {
    const m = /^\s*([a-z0-9-]+)\s*=\s*(.*)$/i.exec(part);
    if (m) out[m[1].toLowerCase()] = m[2].trim();
  }
  return out;
}

/** Structured security policy of one response. */
function extractPolicy(rawHeaders, extra = {}) {
  const one = (n) => { const v = values(rawHeaders, n); return v.length ? v.join(', ') : null; };
  const csp = values(rawHeaders, 'content-security-policy');
  const cspRo = values(rawHeaders, 'content-security-policy-report-only');
  const xfo = one('x-frame-options');
  return {
    csp: cspPolicy(csp.length ? csp : (extra.metaCsp || [])),
    csp_via_meta: !csp.length && !!(extra.metaCsp && extra.metaCsp.length),
    csp_report_only: cspRo.length ? true : false,
    hsts: hsts(values(rawHeaders, 'strict-transport-security')[0] || null),
    x_frame_options: xfo ? xfo.toUpperCase() : null,
    x_content_type_options: one('x-content-type-options') ? one('x-content-type-options').toLowerCase() : null,
    referrer_policy: one('referrer-policy') ? one('referrer-policy').toLowerCase().split(',').map(s => s.trim()).filter(Boolean).pop() : null,
    permissions_policy: permissions(one('permissions-policy')),
    coop: one('cross-origin-opener-policy') ? one('cross-origin-opener-policy').toLowerCase().split(';')[0].trim() : null,
    coep: one('cross-origin-embedder-policy') ? one('cross-origin-embedder-policy').toLowerCase().split(';')[0].trim() : null,
    corp: one('cross-origin-resource-policy') ? one('cross-origin-resource-policy').toLowerCase() : null,
    acao: one('access-control-allow-origin'),
    acac: one('access-control-allow-credentials') ? one('access-control-allow-credentials').toLowerCase() : null,
    server_disclosure: [one('x-powered-by'), /\d/.test(one('server') || '') ? one('server') : null, one('x-aspnet-version')].filter(Boolean),
    cookies: (extra.cookies || []).map(c => {
      const a = c.attributes.map(x => x.toLowerCase());
      const ss = a.find(x => x.startsWith('samesite='));
      return { name: c.name, secure: a.includes('secure'), httponly: a.includes('httponly'), samesite: ss ? ss.split('=')[1] : null, host_prefix: c.name.startsWith('__Host-') };
    }).sort((x, y) => x.name.localeCompare(y.name))
  };
}

function rankDiff(rank, from, to) {
  const r = (v) => (v === null || v === undefined ? rank.length : (rank.indexOf(v) === -1 ? rank.length - 0.5 : rank.indexOf(v)));
  const a = r(from); const b = r(to);
  return a === b ? 0 : (b > a ? -1 : 1); // -1 weakened, +1 strengthened
}

/**
 * Compares a baseline policy with the current one.
 * @returns {Array<{header, change: 'weakened'|'strengthened'|'changed', detail, from, to}>}
 */
function comparePolicies(base, cur) {
  const out = [];
  const push = (header, change, detail, from, to) => out.push({ header, change, detail, from: from === undefined ? null : from, to: to === undefined ? null : to });

  // CSP
  if (base.csp && !cur.csp) push('content-security-policy', 'weakened', 'Content-Security-Policy removed', base.csp, null);
  else if (!base.csp && cur.csp) push('content-security-policy', 'strengthened', 'Content-Security-Policy added', null, cur.csp);
  else if (base.csp && cur.csp) {
    const b = base.csp.directives; const c = cur.csp.directives;
    if (base.csp.valid && !cur.csp.valid) push('content-security-policy', 'weakened', 'CSP no longer passes the Castle Gate CSP validator', null, null);
    const names = ['default-src'].concat(FETCH_DIRECTIVES, NO_FALLBACK).filter(n => n === 'default-src' || NO_FALLBACK.includes(n) || b[n] || c[n]);
    for (const name of names) {
      const be = name === 'default-src' ? b[name] || null : effective(b, name);
      const ce = name === 'default-src' ? c[name] || null : effective(c, name);
      if (be && !ce) { push('content-security-policy', 'weakened', `${name} no longer restricted`, be, null); continue; }
      if (!be && ce) { push('content-security-policy', 'strengthened', `${name} now restricted`, null, ce); continue; }
      if (!be || !ce) continue;
      const added = ce.filter(t => !be.includes(t) && !/^'sha(256|384|512)-/i.test(t));
      const removed = be.filter(t => !ce.includes(t) && !/^'sha(256|384|512)-/i.test(t));
      if (removed.includes("'strict-dynamic'")) push('content-security-policy', 'weakened', `${name}: 'strict-dynamic' removed`, be, ce);
      if (removed.includes("'none'") && ce.length) push('content-security-policy', 'weakened', `${name}: 'none' replaced by ${ce.join(' ')}`, be, ce);
      const realAdded = added.filter(t => t !== "'strict-dynamic'" && t !== "'none'");
      if (realAdded.length) push('content-security-policy', 'weakened', `${name}: new source(s) allowed: ${realAdded.join(' ')}${realAdded.some(t => DANGEROUS_SOURCES.has(t.toLowerCase())) ? ' (dangerous)' : ''}`, be, ce);
      else if (removed.length && !removed.includes("'strict-dynamic'") && !removed.includes("'none'")) push('content-security-policy', 'strengthened', `${name}: source(s) removed: ${removed.join(' ')}`, be, ce);
    }
    for (const flag of ['upgrade-insecure-requests', 'block-all-mixed-content']) {
      if (b[flag] && !c[flag]) push('content-security-policy', 'weakened', `${flag} removed`, true, false);
    }
    if (b['require-trusted-types-for'] && !c['require-trusted-types-for']) push('content-security-policy', 'weakened', 'require-trusted-types-for removed', b['require-trusted-types-for'], null);
    if (!base.csp_via_meta && cur.csp_via_meta) push('content-security-policy', 'weakened', 'CSP moved from header to <meta> (frame-ancestors/report-uri/sandbox ignored in meta)', 'header', 'meta');
  }

  // HSTS
  if (base.hsts && !cur.hsts) push('strict-transport-security', 'weakened', 'HSTS removed', base.hsts, null);
  else if (!base.hsts && cur.hsts) push('strict-transport-security', 'strengthened', 'HSTS added', null, cur.hsts);
  else if (base.hsts && cur.hsts) {
    if (cur.hsts.max_age < base.hsts.max_age) push('strict-transport-security', 'weakened', `max-age lowered ${base.hsts.max_age} -> ${cur.hsts.max_age}${cur.hsts.max_age === 0 ? ' (max-age=0 deletes the HSTS pin)' : ''}`, base.hsts, cur.hsts);
    else if (cur.hsts.max_age > base.hsts.max_age) push('strict-transport-security', 'strengthened', `max-age raised ${base.hsts.max_age} -> ${cur.hsts.max_age}`, base.hsts, cur.hsts);
    for (const k of ['include_subdomains', 'preload']) {
      if (base.hsts[k] && !cur.hsts[k]) push('strict-transport-security', 'weakened', `${k} removed`, true, false);
      if (!base.hsts[k] && cur.hsts[k]) push('strict-transport-security', 'strengthened', `${k} added`, false, true);
    }
  }

  // Simple ranked headers
  const ranked = [
    ['x-frame-options', ['DENY', 'SAMEORIGIN'], 'x_frame_options'],
    ['referrer-policy', REFERRER_RANK, 'referrer_policy'],
    ['cross-origin-opener-policy', COOP_RANK, 'coop'],
    ['cross-origin-embedder-policy', COEP_RANK, 'coep'],
    ['cross-origin-resource-policy', CORP_RANK, 'corp'],
    ['x-content-type-options', ['nosniff'], 'x_content_type_options']
  ];
  for (const [header, rank, k] of ranked) {
    if (base[k] === cur[k]) continue;
    const d = rankDiff(rank, base[k], cur[k]);
    push(header, d < 0 ? 'weakened' : d > 0 ? 'strengthened' : 'changed', `${base[k] || '(absent)'} -> ${cur[k] || '(absent)'}`, base[k], cur[k]);
  }

  // Permissions-Policy: a feature dropped or its allowlist widened is a weakening.
  const bp = base.permissions_policy || {}; const cp = cur.permissions_policy || {};
  if (base.permissions_policy && !cur.permissions_policy) push('permissions-policy', 'weakened', 'Permissions-Policy removed', bp, null);
  else {
    for (const [f, v] of Object.entries(bp)) {
      if (!(f in cp)) push('permissions-policy', 'weakened', `${f} no longer restricted`, v, null);
      else if (cp[f] !== v) {
        const width = (x) => (x === '()' ? 0 : x === '*' ? 3 : /\*/.test(x) ? 2 : 1 + (x.match(/"/g) || []).length / 2);
        push('permissions-policy', width(cp[f]) > width(v) ? 'weakened' : width(cp[f]) < width(v) ? 'strengthened' : 'changed', `${f}=${v} -> ${f}=${cp[f]}`, v, cp[f]);
      }
    }
    for (const f of Object.keys(cp)) if (!(f in bp)) push('permissions-policy', 'strengthened', `${f} now restricted`, null, cp[f]);
  }

  // CORS
  if (base.acao !== cur.acao) {
    const wide = (v) => v === '*' || v === 'null';
    push('access-control-allow-origin', (cur.acao && (!base.acao || wide(cur.acao))) ? 'weakened' : (!cur.acao ? 'strengthened' : 'changed'), `${base.acao || '(absent)'} -> ${cur.acao || '(absent)'}`, base.acao, cur.acao);
  }
  if (base.acac !== 'true' && cur.acac === 'true') push('access-control-allow-credentials', 'weakened', 'credentials now allowed cross-origin', base.acac, cur.acac);

  // Version disclosure
  const newDisc = cur.server_disclosure.filter(x => !base.server_disclosure.includes(x));
  if (newDisc.length) push('server', 'weakened', `software/version now disclosed: ${newDisc.join(', ')}`, base.server_disclosure, cur.server_disclosure);

  // Cookies
  const bc = new Map(base.cookies.map(c => [c.name, c]));
  for (const c of cur.cookies) {
    const b = bc.get(c.name);
    if (!b) { if (!c.secure || !c.httponly || !c.samesite) push('set-cookie', 'weakened', `new cookie ${c.name} without ${[!c.secure && 'Secure', !c.httponly && 'HttpOnly', !c.samesite && 'SameSite'].filter(Boolean).join('/')}`, null, c); continue; }
    for (const k of ['secure', 'httponly']) if (b[k] && !c[k]) push('set-cookie', 'weakened', `cookie ${c.name} lost ${k === 'secure' ? 'Secure' : 'HttpOnly'}`, b, c);
    const ssRank = ['strict', 'lax', 'none', null];
    if (ssRank.indexOf(c.samesite) > ssRank.indexOf(b.samesite)) push('set-cookie', 'weakened', `cookie ${c.name} SameSite ${b.samesite || '(absent)'} -> ${c.samesite || '(absent)'}`, b, c);
  }
  return out;
}

/** Observatory-style score (0..100, NOT Mozilla's official algorithm): a quick posture number for trends. */
function postureScore(p) {
  let s = 100;
  if (!p.csp) s -= 25; else if (!p.csp.valid) s -= 15;
  if (!p.hsts) s -= 20; else if (p.hsts.max_age < 15552000) s -= 10;
  if (!p.x_frame_options && !(p.csp && p.csp.directives['frame-ancestors'])) s -= 20;
  if (p.x_content_type_options !== 'nosniff') s -= 5;
  if (!p.referrer_policy || ['unsafe-url', 'no-referrer-when-downgrade'].includes(p.referrer_policy)) s -= 5;
  if (p.acao === '*' && p.acac === 'true') s -= 50;
  for (const c of p.cookies) if (!c.secure || !c.httponly) s -= 10;
  if (p.server_disclosure.length) s -= 5;
  if (p.coop) s += 5;
  if (p.csp && p.csp.directives['require-trusted-types-for']) s += 5;
  return Math.max(0, Math.min(100, s));
}

module.exports = { extractPolicy, comparePolicies, postureScore, values };
