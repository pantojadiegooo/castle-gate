/**
 * Castle Gate Monitor — look-alike / phishing domain watch (opt-in: `check_lookalikes`).
 *
 * Permutations of the client's registrable domain, written from scratch for Castle Gate (no
 * third-party permutation engine is copied): omission, repetition, transposition, QWERTY
 * adjacent-key replacement, homoglyphs (ASCII look-alikes and common IDN confusables, returned in
 * punycode via the WHATWG URL domainToASCII built into Node), hyphenation, vowel swap, TLD swaps
 * from a short fixed list, brand-keyword combos ("brand-login.com") and bitsquatting.
 *
 * Bounded: at most `max_candidates` (hard cap 300) candidates and `lookalike_max_lookups` DNS
 * queries per run (default 60, hard cap 400). Each candidate costs one NS query when it is not
 * registered (the common case) and up to four (NS, A, AAAA, MX) when it is. A rotating cursor in
 * the observation makes successive daily runs walk the whole candidate list. Certificate
 * Transparency names from the existing CT provider (providers.js, e.g. crt.sh) are checked first.
 *
 * Alerts (`lookalike-domain`): a NEW look-alike that resolves with MX (it can receive, and
 * usually send, phishing mail) => HIGH; with A/AAAA serving a page that contains the brand (only
 * when `lookalike_fetch_pages` is on) => HIGH; with A/AAAA otherwise => MEDIUM. Registered with
 * NS only (parked, no service) is recorded, not alerted. Already-known look-alikes (previous
 * verified history) do not alert again unless they gain mail or a branded page. The owner's
 * defensive registrations go in `lookalike_allowlist` and are never queried.
 *
 * Fail-closed: no resolver => UNEXECUTED; resolver errors other than NXDOMAIN/NODATA => the
 * candidate is "unknown" and the run is PARTIAL (never "no look-alikes").
 */

'use strict';

const https = require('https');
const { domainToASCII, domainToUnicode } = require('url');
const { makeAlert } = require('./alerts');

const LOOKALIKE_SCHEMA = 'castle-gate/lookalikes/v1';
const HARD_MAX_CANDIDATES = 300;
const DEFAULT_MAX_LOOKUPS = 60;
const HARD_MAX_LOOKUPS = 400;
const MAX_PAGE_FETCHES = 5;
const PAGE_MAX_BYTES = 256 * 1024;
const TLDS = Object.freeze(['com', 'net', 'org', 'mx', 'com.mx', 'lat', 'co', 'io', 'info', 'online', 'site', 'shop', 'app', 'xyz']);
const MULTI = new Set(['com.mx', 'org.mx', 'net.mx', 'edu.mx', 'gob.mx', 'co.uk', 'org.uk', 'com.br', 'com.ar', 'com.co', 'com.pe', 'com.es', 'com.au', 'co.jp', 'com.gt', 'com.sv', 'com.ec', 'com.uy', 'com.ve', 'com.cl']);
const KEYWORDS = Object.freeze(['login', 'secure', 'pago', 'pagos', 'soporte', 'support', 'cuenta', 'verify', 'mx', 'online', 'app', 'portal']);
const QWERTY_ROWS = ['1234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
/** ASCII look-alikes (multi-character both ways) and common IDN confusables (Cyrillic/Greek/Latin ext.). */
const ASCII_GLYPHS = [['o', '0'], ['l', '1'], ['i', '1'], ['i', 'l'], ['m', 'rn'], ['w', 'vv'], ['d', 'cl'], ['e', '3'], ['a', '4'], ['s', '5'], ['g', 'q'], ['b', '6'], ['n', 'm'], ['u', 'v']];
const IDN_GLYPHS = { a: ['\u0430', '\u00e0', '\u00e1'], c: ['\u0441'], e: ['\u0435', '\u00e9'], i: ['\u0456', '\u00ed'], j: ['\u0458'], o: ['\u043e', '\u03bf', '\u00f3'], p: ['\u0440'], s: ['\u0455'], x: ['\u0445'], y: ['\u0443'], h: ['\u04bb'], k: ['\u03ba'], n: ['\u00f1'], u: ['\u00fa'] };
const LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const PUNY_LABEL_RE = /^xn--[a-z0-9-]{1,59}$/;

class LookalikeError extends Error {}

function adjacentKeys(ch) {
  const out = [];
  QWERTY_ROWS.forEach((row, r) => {
    const i = row.indexOf(ch);
    if (i < 0) return;
    if (row[i - 1]) out.push(row[i - 1]);
    if (row[i + 1]) out.push(row[i + 1]);
    for (const rr of [r - 1, r + 1]) { const other = QWERTY_ROWS[rr]; if (!other) continue; for (const j of [i - 1, i, i + 1]) if (other[j] && /[a-z0-9]/.test(other[j])) out.push(other[j]); }
  });
  return Array.from(new Set(out));
}

/** Split a registrable domain into its brand label and public suffix. */
function splitDomain(domain) {
  const d = String(domain || '').trim().toLowerCase().replace(/\.$/, '');
  const labels = d.split('.');
  if (labels.length < 2 || labels.some(l => !LABEL_RE.test(l))) throw new LookalikeError(`"${domain}" is not a registrable DNS name`);
  const two = labels.slice(-2).join('.');
  if (MULTI.has(two)) { if (labels.length < 3) throw new LookalikeError(`"${domain}" is a public suffix`); return { brand: labels[labels.length - 3], suffix: two, domain: labels.slice(-3).join('.') }; }
  return { brand: labels[labels.length - 2], suffix: labels[labels.length - 1], domain: two };
}

function validCandidate(label) { return LABEL_RE.test(label) && label.slice(2, 4) !== '--'; }

/**
 * Deterministic candidate list for a domain, capped, round-robin across techniques so every
 * technique is represented even under the cap. Each: { domain (ASCII/punycode), unicode, technique }.
 */
function generateLookalikes(domain, { max = HARD_MAX_CANDIDATES, tlds = TLDS } = {}) {
  const { brand, suffix, domain: self } = splitDomain(domain);
  const cap = Math.min(Math.max(1, max | 0), HARD_MAX_CANDIDATES);
  const by = {};
  const push = (technique, label, sfx = suffix) => { (by[technique] = by[technique] || []).push([label, sfx]); };
  const n = brand.length;
  for (let i = 0; i < n; i++) push('omission', brand.slice(0, i) + brand.slice(i + 1));
  for (let i = 0; i < n; i++) push('repetition', brand.slice(0, i + 1) + brand[i] + brand.slice(i + 1));
  for (let i = 0; i < n - 1; i++) if (brand[i] !== brand[i + 1]) push('transposition', brand.slice(0, i) + brand[i + 1] + brand[i] + brand.slice(i + 2));
  for (let i = 0; i < n; i++) for (const k of adjacentKeys(brand[i])) push('replacement', brand.slice(0, i) + k + brand.slice(i + 1));
  for (const [a, b] of ASCII_GLYPHS) {
    for (const [from, to] of [[a, b], [b, a]]) {
      let idx = brand.indexOf(from);
      while (idx >= 0) { push('homoglyph', brand.slice(0, idx) + to + brand.slice(idx + from.length)); idx = brand.indexOf(from, idx + 1); }
    }
  }
  for (let i = 0; i < n; i++) for (const g of IDN_GLYPHS[brand[i]] || []) {
    const ascii = domainToASCII(`${brand.slice(0, i)}${g}${brand.slice(i + 1)}.${suffix}`);
    if (ascii) { const lbl = ascii.split('.')[0]; if (PUNY_LABEL_RE.test(lbl)) push('idn-homoglyph', lbl); }
  }
  for (let i = 1; i < n; i++) if (brand[i - 1] !== '-' && brand[i] !== '-') push('hyphenation', `${brand.slice(0, i)}-${brand.slice(i)}`);
  const vowels = 'aeiou';
  for (let i = 0; i < n; i++) if (vowels.includes(brand[i])) for (const v of vowels) if (v !== brand[i]) push('vowel-swap', brand.slice(0, i) + v + brand.slice(i + 1));
  for (const t of tlds) if (t !== suffix) push('tld-swap', brand, t);
  for (const k of KEYWORDS) { push('keyword', `${brand}-${k}`, 'com'); push('keyword', `${k}-${brand}`, 'com'); if (suffix !== 'com') push('keyword', `${brand}-${k}`); }
  for (let i = 0; i < n; i++) {
    const code = brand.charCodeAt(i);
    for (let bit = 0; bit < 7; bit++) { const c = String.fromCharCode(code ^ (1 << bit)); if (/[a-z0-9-]/.test(c)) push('bitsquatting', brand.slice(0, i) + c + brand.slice(i + 1)); }
  }
  const order = ['idn-homoglyph', 'homoglyph', 'omission', 'transposition', 'repetition', 'replacement', 'tld-swap', 'keyword', 'hyphenation', 'vowel-swap', 'bitsquatting'];
  const seen = new Set([self]);
  const queues = order.map(t => ({ t, list: (by[t] || []).map(([l, s]) => ({ label: l, domain: `${l}.${s}` })) }));
  const out = [];
  let progress = true;
  while (out.length < cap && progress) {
    progress = false;
    for (const q of queues) {
      while (q.list.length) {
        const c = q.list.shift();
        if (seen.has(c.domain) || !(validCandidate(c.label) || PUNY_LABEL_RE.test(c.label)) || c.domain.length > 253) continue;
        seen.add(c.domain);
        out.push({ domain: c.domain, unicode: domainToUnicode(c.domain) || c.domain, technique: q.t });
        progress = true;
        break;
      }
      if (out.length >= cap) break;
    }
  }
  return out;
}

const NX_CODES = new Set(['ENOTFOUND', 'NOTFOUND']);
const NODATA_CODES = new Set(['ENODATA', 'NODATA']);

async function query(resolver, fn, name, budget) {
  if (budget.used >= budget.max) return { skipped: true };
  if (typeof resolver[fn] !== 'function') return { error: `resolver has no ${fn}` };
  budget.used++;
  try { return { value: await resolver[fn](name) }; } catch (e) {
    if (e && NX_CODES.has(e.code)) return { nx: true, value: [] };
    if (e && NODATA_CODES.has(e.code)) return { value: [] };
    return { error: (e && e.code) || 'ERR' };
  }
}

/** Bounded https GET of a look-alike's home page (no redirects, no cookies, 8 s, 256 KB). */
function fetchPageText(host, { timeoutMs = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.get({ host, path: '/', agent: false, timeout: timeoutMs, headers: { 'User-Agent': 'Castle-Gate-Monitor', Accept: 'text/html' } }, (res) => {
      const chunks = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > PAGE_MAX_BYTES) { res.destroy(); resolve(Buffer.concat(chunks).toString('utf8')); return; } chunks.push(c); });
      res.on('end', () => (res.statusCode >= 200 && res.statusCode < 300 ? resolve(Buffer.concat(chunks).toString('utf8')) : reject(new Error(`HTTP ${res.statusCode}`))));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

/** CT names (from providers.js CT provider) that look like the brand but are another registrable domain. */
function ctCandidates(entries, self, brand, allow) {
  const out = [];
  const seen = new Set();
  for (const e of entries || []) {
    for (const raw of e.names || []) {
      const name = String(raw).toLowerCase().replace(/^\*\./, '');
      let reg;
      try { reg = splitDomain(name).domain; } catch (err) { continue; }
      if (reg === self || seen.has(reg) || allow.has(reg)) continue;
      const uni = domainToUnicode(reg) || reg;
      if (!uni.includes(brand) && !reg.includes(brand)) continue;
      seen.add(reg);
      out.push({ domain: reg, unicode: uni, technique: 'ct-log' });
    }
  }
  return out.slice(0, 50);
}

/**
 * @param {{domain, resolver, maxLookups?, maxCandidates?, allowlist?, previous?, ctProvider?,
 *          fetchPages?: boolean, pageFetcher?: (host)=>Promise<string>, now?}} opts
 */
async function observeLookalikes(opts) {
  const observedAt = new Date(opts.now ? opts.now() : Date.now()).toISOString();
  let split;
  try { split = splitDomain(opts.domain); } catch (e) { return { schema: LOOKALIKE_SCHEMA, status: 'UNEXECUTED', reason: e.message, observed_at: observedAt, alive: [], known: (opts.previous && opts.previous.known) || [] }; }
  const base = { schema: LOOKALIKE_SCHEMA, domain: split.domain, brand: split.brand, observed_at: observedAt };
  const known = (opts.previous && Array.isArray(opts.previous.known)) ? opts.previous.known : [];
  if (!opts.resolver) return { ...base, status: 'UNEXECUTED', reason: 'no DNS resolver available (DNS skipped or not injected)', alive: [], known };
  const maxLookups = Math.min(Math.max(1, opts.maxLookups || DEFAULT_MAX_LOOKUPS), HARD_MAX_LOOKUPS);
  const allow = new Set((opts.allowlist || []).map(d => String(d).toLowerCase()));
  const generated = generateLookalikes(split.domain, { max: opts.maxCandidates || HARD_MAX_CANDIDATES }).filter(c => !allow.has(c.domain));
  let ct = { status: 'NOT_CONFIGURED', names: 0 };
  let ctList = [];
  if (opts.ctProvider) {
    try { const entries = await opts.ctProvider.query(`%${split.brand}%`); ctList = ctCandidates(entries, split.domain, split.brand, allow); ct = { status: 'OBSERVED', provider: opts.ctProvider.name, names: ctList.length }; } catch (e) { ct = { status: 'UNEXECUTED', provider: opts.ctProvider.name, reason: String(e.message).slice(0, 160) }; }
  }
  const genSet = new Set(generated.map(c => c.domain));
  const ctOnly = ctList.filter(c => !genSet.has(c.domain));
  // Rotating cursor over the generated list; CT names always first.
  const start = opts.previous && Number.isInteger(opts.previous.cursor) && generated.length ? opts.previous.cursor % generated.length : 0;
  const rotated = generated.slice(start).concat(generated.slice(0, start));
  const queue = ctOnly.concat(rotated);
  const budget = { used: 0, max: maxLookups };
  const alive = []; const errors = [];
  if (ct.status === 'UNEXECUTED') errors.push(`CT names: ${ct.reason}`);
  let checked = 0; let generatedChecked = 0;
  const fetcher = opts.pageFetcher || (opts.fetchPages ? fetchPageText : null);
  let pageFetches = 0;
  for (const c of queue) {
    if (budget.used >= budget.max) break;
    const ns = await query(opts.resolver, 'resolveNs', c.domain, budget);
    if (ns.skipped) break;
    checked++;
    if (c.technique !== 'ct-log') generatedChecked++;
    if (ns.error) { errors.push(`${c.domain}: NS ${ns.error}`); continue; }
    if (ns.nx) continue;
    const a = await query(opts.resolver, 'resolve4', c.domain, budget);
    const aaaa = await query(opts.resolver, 'resolve6', c.domain, budget);
    const mx = await query(opts.resolver, 'resolveMx', c.domain, budget);
    const unknown = [a, aaaa, mx].filter(x => x.error || x.skipped).length;
    const rec = {
      domain: c.domain, unicode: c.unicode, technique: c.technique,
      ns: (ns.value || []).length > 0,
      a: [].concat(a.value || [], aaaa.value || []).map(String).slice(0, 4),
      mx: (mx.value || []).map(m => String(m.exchange || '').toLowerCase().replace(/\.$/, '')).filter(Boolean).slice(0, 4),
      incomplete: unknown > 0,
      brand_page: null
    };
    if (!rec.ns && !rec.a.length && !rec.mx.length && !unknown) continue; // exists without records (e.g. empty delegation)
    if (unknown) errors.push(`${c.domain}: ${unknown} record lookup(s) could not run`);
    if (rec.a.length && fetcher && pageFetches < MAX_PAGE_FETCHES) {
      pageFetches++;
      try { const html = await fetcher(c.domain); rec.brand_page = new RegExp(split.brand.replace(/[^a-z0-9]/g, '.'), 'i').test(String(html).slice(0, PAGE_MAX_BYTES)); } catch (e) { rec.brand_page = null; rec.page_error = String(e.message).slice(0, 80); }
    }
    alive.push(rec);
  }
  const cursor = generated.length ? (start + generatedChecked) % generated.length : 0;
  const status = checked === 0 ? 'UNEXECUTED' : (errors.length || checked < queue.length ? 'PARTIAL' : 'OBSERVED');
  return {
    ...base, status,
    reason: checked === 0 ? 'no candidate could be checked (budget 0 or resolver unavailable)' : (checked < queue.length ? `checked ${checked}/${queue.length} candidates this run (lookup budget ${maxLookups}); the cursor continues next run` : null),
    candidates_total: queue.length, candidates_checked: checked, lookups_used: budget.used, max_lookups: maxLookups, cursor,
    allowlisted: allow.size, ct, alive, errors: errors.slice(0, 20), known
  };
}

const sigOf = (r) => `${r.domain}|${r.mx.length ? 'mx' : ''}|${r.brand_page ? 'brand' : ''}|${r.a.length ? 'a' : ''}`;

/** Alerts for NEW look-alikes (or ones that gained mail / a branded page); updates obs.known. */
function evaluateLookalikes(obs) {
  const alerts = [];
  if (!obs || !Array.isArray(obs.alive)) return alerts;
  const known = new Set(obs.known || []);
  const next = new Set(known);
  for (const r of obs.alive) {
    const sig = sigOf(r);
    next.add(sig);
    if (!r.mx.length && !r.a.length) continue; // parked (NS only): recorded, not alerted
    if (known.has(sig)) continue;
    const sev = r.mx.length || r.brand_page ? 'HIGH' : 'MEDIUM';
    const why = [r.mx.length ? `receives mail (MX ${r.mx[0]})` : null, r.a.length ? `resolves to ${r.a[0]}` : null, r.brand_page ? 'serves a page that contains the brand' : null].filter(Boolean).join(', ');
    alerts.push(makeAlert({ type: 'lookalike-domain', severity: sev, subject: `${obs.domain}|${r.domain}`, title: `Look-alike domain ${r.unicode !== r.domain ? `${r.unicode} (${r.domain})` : r.domain} of ${obs.domain} is registered and ${why} [${r.technique}]`, evidence: { lookalike: r.domain, unicode: r.unicode, technique: r.technique, mx: r.mx, a: r.a, brand_page: r.brand_page, protected_domain: obs.domain }, standards: ['MITRE ATT&CK T1583.001 (acquire domains)', 'APWG phishing best practices'], action: 'Check who registered it; if it imitates the client, report it to the registrar/hosting abuse contact and warn staff and customers. If it is yours, add it to lookalike_allowlist.' }));
  }
  obs.known = Array.from(next).sort().slice(-2000);
  return alerts;
}

/** Previous look-alike observation in verified history entries (newest first). */
function previousLookalikes(entries, domain) {
  for (let i = (entries || []).length - 1; i >= 0; i--) {
    const l = entries[i].observation && entries[i].observation.lookalikes;
    if (l && l.schema === LOOKALIKE_SCHEMA && l.domain === domain) return l;
  }
  return null;
}

async function runLookalikes(opts) {
  let domain;
  try { domain = splitDomain(opts.domain).domain; } catch (e) { domain = null; }
  const previous = domain ? previousLookalikes(opts.previousEntries, domain) : null;
  const obs = await observeLookalikes({ ...opts, previous });
  const alerts = evaluateLookalikes(obs);
  return { observation: obs, alerts };
}

module.exports = { LOOKALIKE_SCHEMA, TLDS, LookalikeError, splitDomain, generateLookalikes, adjacentKeys, observeLookalikes, evaluateLookalikes, previousLookalikes, runLookalikes, ctCandidates, DEFAULT_MAX_LOOKUPS };
