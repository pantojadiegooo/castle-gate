/**
 * Castle Gate Monitor — security.txt watch (RFC 9116), opt-in `check_security_txt`.
 *
 * One GET of https://<site>/.well-known/security.txt through the live probe's fetchPage (same-host
 * https redirects only, shared request budget and timeouts). A file is "found" only when it is not
 * an HTML page (single-page apps answer 200 with their shell for every path) and carries at least
 * one RFC 9116 field. A network error, budget/deadline exhaustion or a 5xx makes the check
 * UNEXECUTED: absence is only concluded from a real 404/4xx or a non-security.txt 200.
 */

'use strict';

const crypto = require('crypto');
const live = require('../evidence/live/live-site-probe');

const I = live.internals;
const SECURITY_TXT_PATH = '/.well-known/security.txt';
const EXPIRING_DAYS = 30;
const MAX_FIELDS = 40;
const KNOWN = ['contact', 'expires', 'encryption', 'acknowledgments', 'preferred-languages', 'canonical', 'policy', 'hiring', 'csaf'];

const isHtml = (t) => /<(!doctype html|html|head|body)[\s>]/i.test(String(t).slice(0, 2048));

/** Parses the RFC 9116 field lines (cleartext PGP signature envelope tolerated, not verified). */
function parseSecurityTxt(text) {
  let t = String(text || '').replace(/^\uFEFF/, '');
  const signed = /^-----BEGIN PGP SIGNED MESSAGE-----/m.test(t);
  if (signed) {
    t = t.replace(/^-----BEGIN PGP SIGNED MESSAGE-----\r?\n(?:Hash:[^\n]*\r?\n)*\r?\n?/m, '').replace(/-----BEGIN PGP SIGNATURE-----[\s\S]*$/m, '');
    t = t.replace(/^- /gm, ''); // dash-escaped lines (RFC 4880 7.1)
  }
  const fields = {};
  let n = 0;
  for (const raw of t.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^([A-Za-z][A-Za-z-]{0,40}):\s*(.{1,500})$/.exec(line);
    if (!m || ++n > MAX_FIELDS) continue;
    const k = m[1].toLowerCase();
    if (!KNOWN.includes(k)) continue;
    (fields[k] = fields[k] || []).push(m[2].trim());
  }
  const expiresRaw = fields.expires ? fields.expires[0] : null;
  const expiresMs = expiresRaw ? Date.parse(expiresRaw) : NaN;
  const problems = [];
  if (!fields.contact) problems.push('no Contact field (required by RFC 9116 2.5.3)');
  if (!expiresRaw) problems.push('no Expires field (required by RFC 9116 2.5.5)');
  else if (!Number.isFinite(expiresMs)) problems.push(`Expires "${expiresRaw.slice(0, 60)}" is not an RFC 3339 date`);
  if (fields.expires && fields.expires.length > 1) problems.push('Expires appears more than once');
  return {
    signed,
    contacts: Array.from(new Set(fields.contact || [])).sort(),
    expires: Number.isFinite(expiresMs) ? new Date(expiresMs).toISOString() : null,
    expires_raw: expiresRaw,
    encryption: fields.encryption || [],
    canonical: fields.canonical || [],
    policy: fields.policy || [],
    preferred_languages: fields['preferred-languages'] ? fields['preferred-languages'][0] : null,
    field_count: Object.values(fields).reduce((a, v) => a + v.length, 0),
    problems
  };
}

async function observeSecurityTxt(ctx) {
  const r = await I.fetchPage(ctx, SECURITY_TXT_PATH, 'security.txt', 'text/plain');
  const e = r.entry;
  if (!e || e.error) return { observation: { status: 'UNEXECUTED', path: SECURITY_TXT_PATH, reason: e && e.error ? `${e.error.code}: ${e.error.message}` : 'redirect loop' }, coverage: `UNEXECUTED: ${e && e.error ? e.error.code : 'redirect loop'}` };
  if (r.redirect_blocked) return { observation: { status: 'OBSERVED', path: SECURITY_TXT_PATH, http_status: e.status, found: false, problems: [`redirect not followed: ${r.redirect_blocked.reason}`] }, coverage: 'EXECUTED (redirected off-host, not followed)' };
  if (e.status >= 500) return { observation: { status: 'UNEXECUTED', path: SECURITY_TXT_PATH, http_status: e.status, reason: `server error ${e.status}` }, coverage: `UNEXECUTED: server answered ${e.status}` };
  const text = r.body ? r.body.toString('utf8') : '';
  const base = { status: 'OBSERVED', path: SECURITY_TXT_PATH, http_status: e.status, content_type: e.headers['content-type'] || null };
  if (e.status !== 200 || !text || isHtml(text)) return { observation: { ...base, found: false, problems: e.status === 200 ? ['200 answer is not a security.txt (HTML or empty: catch-all route)'] : [] }, coverage: 'EXECUTED' };
  const p = parseSecurityTxt(text);
  if (!p.field_count) return { observation: { ...base, found: false, problems: ['200 answer carries no RFC 9116 field'] }, coverage: 'EXECUTED' };
  if (!/^text\/plain\b/i.test(String(base.content_type || ''))) p.problems.push(`Content-Type is ${base.content_type || '(none)'}, RFC 9116 requires text/plain`);
  return { observation: { ...base, found: true, bytes: r.body.length, body_sha256: crypto.createHash('sha256').update(r.body).digest('hex'), ...p }, coverage: 'EXECUTED' };
}

function evaluateSecurityTxt(base, cur, add, { nowMs }) {
  const c = cur.security_txt;
  if (!c || c.status !== 'OBSERVED') return;
  const b = base.security_txt && base.security_txt.status === 'OBSERVED' ? base.security_txt : null;
  if (!c.found) {
    const had = !!(b && b.found);
    add({ type: 'security-txt-missing', severity: had ? 'LOW' : 'INFO', subject: c.path, title: had ? `security.txt disappeared from ${cur.site_host} (it was published at baseline)` : `${cur.site_host} publishes no security.txt (RFC 9116)`, evidence: { path: c.path, http_status: c.http_status, problems: c.problems || [] }, standards: ['RFC 9116'], action: 'Publish /.well-known/security.txt with Contact and Expires so researchers can report vulnerabilities.' });
    return;
  }
  if (c.expires) {
    const d = Math.floor(((Date.parse(c.expires) - nowMs) / 86400000) * 10) / 10;
    if (d <= 0) add({ type: 'security-txt-expired', severity: 'MEDIUM', subject: c.path, title: `security.txt of ${cur.site_host} EXPIRED on ${c.expires}`, evidence: { expires: c.expires, days_left: d, contacts: c.contacts }, standards: ['RFC 9116 2.5.5'], action: 'Review the contacts and publish a new Expires date (less than a year ahead).' });
    else if (d <= EXPIRING_DAYS) add({ type: 'security-txt-expiring', severity: 'LOW', subject: c.path, title: `security.txt of ${cur.site_host} expires in ${d} days`, evidence: { expires: c.expires, days_left: d }, standards: ['RFC 9116 2.5.5'], action: 'Renew the Expires date.' });
  }
  if (b && b.found && JSON.stringify(b.contacts || []) !== JSON.stringify(c.contacts || [])) {
    add({ type: 'security-txt-changed', severity: 'MEDIUM', subject: `${c.path}|contact`, title: `security.txt Contact of ${cur.site_host} changed since the baseline`, evidence: { before: b.contacts, now: c.contacts, signed: c.signed }, standards: ['RFC 9116 2.5.3'], action: 'Confirm the new contact is yours: an attacker who can edit the site can redirect vulnerability reports.' });
  }
}

module.exports = { parseSecurityTxt, observeSecurityTxt, evaluateSecurityTxt, SECURITY_TXT_PATH };
