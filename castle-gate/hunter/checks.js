/**
 * Castle Hunter — the test families (see families.js for the catalogue and references).
 * Every request goes through ctx.client.send (client.js), which enforces methods, rate, caps,
 * window and kill switch. Checks only READ responses; evidence is redacted before it is logged.
 */

'use strict';

const crypto = require('crypto');
const { FAMILIES } = require('./families');
const { detectLibraries } = require('./signatures');
const { snapshotDns } = require('../monitor/dns-checks');
const {
  validateCsp, validateHsts, validateNosniff, validateReferrerPolicy, validatePermissionsPolicy, validateXfo, validateFrameAncestors, parseCsp
} = require('../analyzers/deploy-config-probe');

const SENSITIVE_PATHS = [
  { path: '/.env', type: 'exposed-env-file', severity: 'CRITICAL', validate: (b, t) => !isHtml(t) && (t.match(/^[A-Z_][A-Z0-9_]{1,64}\s*=/gm) || []).length >= 2, evidence: (t) => ({ variable_names: Array.from(new Set((t.match(/^[A-Z_][A-Z0-9_]{1,64}(?=\s*=)/gm) || []))).slice(0, 15), values: '<redacted>' }) },
  { path: '/.git/config', type: 'exposed-git-config', severity: 'HIGH', validate: (b, t) => !isHtml(t) && /^\s*\[core\]/m.test(t), evidence: (t) => ({ sections: (t.match(/^\s*\[[^\]\n]{1,80}\]/gm) || []).map(s => s.trim().replace(/"[^"]*"/, '"<redacted>"')).slice(0, 10) }) },
  { path: '/.git/HEAD', type: 'exposed-git-head', severity: 'HIGH', validate: (b, t) => /^(ref: refs\/[^\s]{1,200}|[0-9a-f]{40})\s*$/.test(t), evidence: (t) => ({ head_kind: t.startsWith('ref:') ? 'symbolic ref' : 'detached sha' }) },
  { path: '/backup.zip', type: 'exposed-backup-archive', severity: 'HIGH', maxBody: 4096, validate: (b) => b.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04])), evidence: () => ({ magic: 'zip (PK\\x03\\x04)' }) },
  { path: '/backup.tar.gz', type: 'exposed-backup-archive', severity: 'HIGH', maxBody: 4096, validate: (b) => b[0] === 0x1f && b[1] === 0x8b, evidence: () => ({ magic: 'gzip (1f 8b)' }) },
  { path: '/site.zip', type: 'exposed-backup-archive', severity: 'HIGH', maxBody: 4096, validate: (b) => b.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04])), evidence: () => ({ magic: 'zip (PK\\x03\\x04)' }) },
  { path: '/db.sql', type: 'exposed-backup-archive', severity: 'CRITICAL', maxBody: 65536, validate: (b, t) => !isHtml(t) && /(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/i.test(t), evidence: () => ({ kind: 'SQL dump', content: '<redacted>' }) },
  { path: '/dump.sql', type: 'exposed-backup-archive', severity: 'CRITICAL', maxBody: 65536, validate: (b, t) => !isHtml(t) && /(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/i.test(t), evidence: () => ({ kind: 'SQL dump', content: '<redacted>' }) },
  { path: '/.DS_Store', type: 'exposed-ds-store', severity: 'LOW', maxBody: 65536, validate: (b) => b.length >= 8 && b.subarray(4, 8).toString('latin1') === 'Bud1', evidence: () => ({ magic: 'Bud1 (macOS Finder metadata lists file names)' }) },
  { path: '/server-status', type: 'exposed-server-status', severity: 'MEDIUM', validate: (b, t) => /Apache Server Status for|Server uptime:|Current Time:.*Restart Time:/is.test(t), evidence: () => ({ kind: 'Apache mod_status page (client IPs and URLs of live requests)' }) }
];
const DIRECTORY_PATHS = ['/uploads/', '/images/', '/files/', '/backup/'];
const LISTING_MARKERS = [/<title>\s*Index of \//i, /<h1>\s*Index of \//i, /Directory listing for \//i, /\[To Parent Directory\]/i];
const ADMIN_PATHS = ['/admin/', '/wp-login.php', '/administrator/', '/phpmyadmin/', '/login', '/admin/login'];
const REDIRECT_PARAMS = ['next', 'url', 'redirect', 'redirect_uri', 'return', 'returnTo', 'continue', 'dest', 'goto', 'r'];
const REFLECT_PARAMS = ['q', 's', 'search', 'query', 'id', 'page', 'keyword'];
const STACK_PATTERNS = [
  /\bat [^\s()<>]{1,200} \((?:\/|[A-Za-z]:\\|file:|node:|webpack:)[^)\n]{0,300}:\d+:\d+\)/, /\bat Object\.<anonymous>/, /\bnode_modules[\/\\][^\s"'<>]{1,200}/,
  /Traceback \(most recent call last\)/, /\bFile "[^"\n]{1,300}\.py", line \d+/, /Exception in thread "/, /\bat [\w$]+(?:\.[\w$<>]+)+\([\w$]+\.(?:java|kt|scala):\d+\)/,
  /\bSystem\.[A-Za-z.]{2,80}Exception\b|Server Error in '\/' Application/, /<b>(?:Fatal error|Parse error|Warning|Notice)<\/b>:|\bin \/[^\s<]{1,300}\.php on line \d+/,
  /\bORA-\d{5}\b/, /\bSQLSTATE\b/, /goroutine \d+ \[running\]/, /Werkzeug Debugger|Whoops! There was an error|DEBUG = True/
];
const DEBUG_HEADERS = ['x-debug-token', 'x-debug-token-link', 'x-debug-exception', 'x-debug-exception-file'];
const SESSION_COOKIE = /(sess|sid|auth|token|jwt|login|remember)/i;
const SEV_RANK = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

function isHtml(t) { return /<(!doctype html|html|head|body)[\s>]/i.test(String(t).slice(0, 2048)); }
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const oneLine = (s, n = 200) => String(s).replace(/[\u0000-\u001f\u007f]+/g, ' ').slice(0, n);
const curl = (host, port, p, extra = '') => `curl -sS -D - -o /dev/null ${extra}'https://${host}${port === 443 ? '' : `:${port}`}${p}'`;
const headerOf = (res, name) => (res && res.headers && res.headers[name] !== undefined ? [].concat(res.headers[name]).map(String) : []);

/** Same-origin path of a URL found in a page, or null. */
function sameOriginPath(ref, base) {
  try {
    const u = new URL(ref, base);
    const b = new URL(base);
    if (u.protocol !== 'https:' || u.host !== b.host) return null;
    return u.pathname + u.search;
  } catch (e) { return null; }
}

function attr(tag, name) {
  const m = new RegExp(`\\s${name}\\s*=\\s*("([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(tag);
  return m ? (m[2] !== undefined ? m[2] : m[3] !== undefined ? m[3] : m[4]) : null;
}
function tags(html, name) { return String(html).match(new RegExp(`<${name}\\b[^>]*>`, 'gi')) || []; }

class Checker {
  constructor(ctx) {
    this.ctx = ctx; // { client, target:{hostname,port}, families:Set, marker, findings:[], coverage:{}, responses:[], dnsResolver?, dnsServers?, subdomains:[] }
    this.cache = new Map();
    this.origin = `https://${ctx.target.hostname}${ctx.target.port === 443 ? '' : `:${ctx.target.port}`}`;
  }

  async get(path, opts = {}) {
    const key = !opts.headers && !opts.method ? `${path}|${opts.maxBody || 0}` : null;
    if (key && this.cache.has(key)) return this.cache.get(key);
    const res = await this.ctx.client.send({ method: opts.method || 'GET', path, headers: opts.headers, family: opts.family, check: opts.check, maxBody: opts.maxBody });
    this.ctx.responses.push(res);
    if (key) this.cache.set(key, res);
    return res;
  }

  add(f) {
    const t = this.ctx.target;
    const fam = FAMILIES[f.family];
    this.ctx.findings.push({
      type: f.type, family: f.family, severity: f.severity, title: f.title, host: t.port === 443 ? t.hostname : `${t.hostname}:${t.port}`,
      path: f.path || null, evidence: f.evidence || {}, reproduction: f.reproduction || [], recommendation: f.recommendation,
      references: fam ? fam.refs : [], fix: f.fix || null, confirmed: f.confirmed !== false
    });
  }

  softMatch(res) {
    return this.soft404 && res.status === this.soft404.status && sha(res.body) === this.soft404.sha;
  }

  async baseline() {
    let home = await this.get('/', { family: 'baseline', check: 'home' });
    if ([301, 302, 303, 307, 308].includes(home.status) && home.headers.location) {
      const p = sameOriginPath(home.headers.location, this.origin + '/');
      if (p && p !== '/') { home = await this.get(p, { family: 'baseline', check: 'home-redirect' }); this.homePath = p; }
    }
    this.home = home;
    this.homeText = home.body.toString('utf8');
    const nf = await this.get(`/castle-hunter-${this.ctx.marker}-not-found`, { family: 'baseline', check: 'soft-404' });
    this.soft404 = { status: nf.status, sha: sha(nf.body) };
    this.notFound = nf;
  }

  async run(families) {
    for (const f of families) {
      if (!this[`fam_${f.replace(/-/g, '_')}`]) continue;
      this.ctx.coverage[f] = 'RUNNING';
      const r = await this[`fam_${f.replace(/-/g, '_')}`]();
      this.ctx.coverage[f] = r || 'EXECUTED';
    }
  }

  // ---------------------------------------------------------------- exposed files / listings
  async fam_sensitive_files() {
    const { hostname, port } = this.ctx.target;
    for (const s of SENSITIVE_PATHS) {
      const res = await this.get(s.path, { family: 'sensitive-files', check: s.type, maxBody: s.maxBody });
      if (res.status !== 200 || this.softMatch(res) || !res.body.length) continue;
      const text = res.body.toString('utf8');
      if (!s.validate(res.body, text)) continue;
      this.add({ family: 'sensitive-files', type: s.type, severity: s.severity, title: `${s.path} is publicly downloadable`, path: s.path, evidence: { status: 200, bytes: res.body.length, ...s.evidence(text) },
        reproduction: [curl(hostname, port, s.path)], recommendation: `Remove ${s.path} from the deployed output (build/publish directory) and block dot-files and archives at the edge; rotate any secret it contained.` });
    }
    // Source maps of same-origin scripts (SourceMap header, sourceMappingURL comment, then <src>.map).
    for (const p of this.scriptPaths().slice(0, 3)) {
      const js = await this.get(p, { family: 'sensitive-files', check: 'script', maxBody: 1024 * 1024 });
      if (js.status !== 200) continue;
      const hdr = headerOf(js, 'sourcemap')[0] || headerOf(js, 'x-sourcemap')[0];
      const cm = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)\s*$/m.exec(js.body.toString('utf8').slice(-2048));
      const ref = hdr || (cm && !cm[1].startsWith('data:') ? cm[1] : null) || `${p.split('?')[0]}.map`;
      const mp = sameOriginPath(ref, this.origin + p);
      if (!mp) continue;
      const map = await this.get(mp, { family: 'sensitive-files', check: 'source-map', maxBody: 2 * 1024 * 1024 });
      if (map.status !== 200 || this.softMatch(map)) continue;
      let j = null;
      try { j = JSON.parse(map.body.toString('utf8')); } catch (e) { j = null; }
      if (!j || j.version !== 3 || typeof j.mappings !== 'string' || !Array.isArray(j.sources)) continue;
      this.add({ family: 'sensitive-files', type: 'exposed-source-map', severity: Array.isArray(j.sourcesContent) && j.sourcesContent.length ? 'MEDIUM' : 'LOW',
        title: `Production source map ${mp} is public`, path: mp,
        evidence: { status: 200, sources: j.sources.length, includes_original_source: Array.isArray(j.sourcesContent) && j.sourcesContent.length > 0, sample_sources: j.sources.slice(0, 5).map(s => oneLine(s, 120)) },
        reproduction: [curl(hostname, port, mp)], recommendation: 'Disable production browser source maps in the build config (Vite build.sourcemap=false or "hidden", Next.js productionBrowserSourceMaps=false) or upload them privately to your error tracker.',
        fix: { kind: 'sourcemap-build' } });
    }
  }

  async fam_security_txt() {
    const { hostname, port } = this.ctx.target;
    const res = await this.get('/.well-known/security.txt', { family: 'security-txt', check: 'security.txt' });
    const text = res.body.toString('utf8');
    const ok = res.status === 200 && !this.softMatch(res) && /^text\/plain/i.test(headerOf(res, 'content-type')[0] || '') && /^Contact:\s*\S+/mi.test(text);
    if (!ok) {
      this.add({ family: 'security-txt', type: 'missing-security-txt', severity: 'LOW', title: 'No valid /.well-known/security.txt', path: '/.well-known/security.txt',
        evidence: { status: res.status, content_type: headerOf(res, 'content-type')[0] || null }, reproduction: [curl(hostname, port, '/.well-known/security.txt')],
        recommendation: 'Publish an RFC 9116 security.txt with Contact and Expires so researchers can report vulnerabilities.', fix: { kind: 'security-txt' } });
    }
  }

  async fam_directory_listing() {
    const { hostname, port } = this.ctx.target;
    const dirs = DIRECTORY_PATHS.slice();
    for (const p of this.scriptPaths()) { const d = p.split('?')[0].replace(/[^/]+$/, ''); if (d.length > 1 && !dirs.includes(d) && dirs.length < 5) dirs.push(d); }
    for (const d of dirs) {
      const res = await this.get(d, { family: 'directory-listing', check: 'listing' });
      if (res.status !== 200 || this.softMatch(res)) continue;
      const t = res.body.toString('utf8');
      if (!LISTING_MARKERS.some(re => re.test(t))) continue;
      const entries = (t.match(/<a href="[^"?#/][^"]{0,200}"/gi) || []).length;
      this.add({ family: 'directory-listing', type: 'directory-listing', severity: 'MEDIUM', title: `Directory listing enabled at ${d}`, path: d, evidence: { status: 200, entries_listed: entries },
        reproduction: [curl(hostname, port, d)], recommendation: 'Disable auto-indexing on the web server/CDN (Apache Options -Indexes, nginx autoindex off) and keep only intended files in the public directory.' });
    }
  }

  async fam_admin_panels() {
    const { hostname, port } = this.ctx.target;
    for (const p of ADMIN_PATHS) {
      const res = await this.get(p, { family: 'admin-panels', check: 'admin-path' });
      const t = res.body.toString('utf8');
      const basic = res.status === 401 && headerOf(res, 'www-authenticate').length;
      const form = res.status === 200 && !this.softMatch(res) && /<input[^>]+type\s*=\s*["']?password/i.test(t);
      if (!basic && !form) continue;
      this.add({ family: 'admin-panels', type: 'admin-panel', severity: 'INFO', title: `Login/admin surface reachable at ${p} (report only, nothing submitted)`, path: p,
        evidence: { status: res.status, kind: basic ? 'HTTP authentication challenge' : 'password form' }, reproduction: [curl(hostname, port, p)],
        recommendation: 'Confirm the panel must be public; if not, restrict it (IP allow-list, SSO, VPN). Require MFA and rate limiting on the login.' });
    }
  }

  // ---------------------------------------------------------------- inert-marker probes
  async fam_open_redirect() {
    const { hostname, port } = this.ctx.target;
    const markerHost = `castle-hunter-${this.ctx.marker}.invalid`;
    const markerUrl = `https://${markerHost}/`;
    const hits = (res) => {
      const loc = headerOf(res, 'location')[0];
      if (!loc || res.status < 300 || res.status > 399) return false;
      try { return new URL(loc, this.origin + '/').hostname === markerHost; } catch (e) { return false; }
    };
    const all = '/?' + REDIRECT_PARAMS.map(p => `${p}=${encodeURIComponent(markerUrl)}`).join('&');
    const res = await this.get(all, { family: 'open-redirect', check: 'all-params' });
    if (!hits(res)) return;
    for (const p of REDIRECT_PARAMS) { // narrow down only after a confirmed hit
      const one = `/?${p}=${encodeURIComponent(markerUrl)}`;
      const r1 = await this.get(one, { family: 'open-redirect', check: `param:${p}` });
      if (!hits(r1)) continue;
      this.add({ family: 'open-redirect', type: 'open-redirect', severity: 'MEDIUM', title: `Open redirect through "${p}"`, path: one, evidence: { status: r1.status, location_host: markerHost, note: 'marker host is under .invalid (RFC 2606) and was never contacted' },
        reproduction: [curl(hostname, port, one)], recommendation: `Only redirect to same-origin relative paths or an allow-list; reject absolute URLs and protocol-relative values in "${p}".` });
      return;
    }
  }

  async fam_reflected_input() {
    const { hostname, port } = this.ctx.target;
    const token = (i) => `cgh${this.ctx.marker}p${i}x`;
    const q = '/?' + REFLECT_PARAMS.map((p, i) => `${p}=${encodeURIComponent(`${token(i)}<"'`)}`).join('&');
    const probes = [[q, REFLECT_PARAMS], [`/${token(9)}%3C%22%27`, ['(path)']]];
    for (const [p, names] of probes) {
      const res = await this.get(p, { family: 'reflected-input', check: 'marker' });
      if (!/html/i.test(headerOf(res, 'content-type')[0] || '')) continue;
      const t = res.body.toString('utf8');
      names.forEach((name, i) => {
        const tok = name === '(path)' ? token(9) : token(i);
        const at = t.indexOf(tok);
        if (at < 0) return;
        const rest = t.slice(at + tok.length, at + tok.length + 12);
        const lt = rest.startsWith('<');
        const quote = /^(<|&lt;|&#0*60;|&#x0*3c;)?["']/i.test(rest);
        if (!lt && !quote) return;
        this.add({ family: 'reflected-input', type: 'reflected-input', severity: lt ? 'HIGH' : 'MEDIUM',
          title: `Input "${name}" is reflected unescaped in HTML`, path: p,
          evidence: { parameter: name, unescaped: lt ? '< (tag injection possible)' : 'quote (attribute breakout possible)', snippet: oneLine(t.slice(Math.max(0, at - 60), at + tok.length + 40), 160), marker: 'inert (no script was sent)' },
          reproduction: [curl(hostname, port, p)], recommendation: 'HTML-encode untrusted input for its output context (text, attribute, URL, JS) with the framework\'s auto-escaping; add a strict CSP as defence in depth.' });
      });
    }
  }

  async fam_cors() {
    const { hostname, port } = this.ctx.target;
    const origin = `https://castle-hunter-${this.ctx.marker}.invalid`;
    const r1 = await this.get(this.homePath || '/', { family: 'cors', check: 'origin-reflection', headers: { origin } });
    const acao = headerOf(r1, 'access-control-allow-origin')[0];
    const acac = /^true$/i.test(headerOf(r1, 'access-control-allow-credentials')[0] || '');
    if (acao === origin) {
      this.add({ family: 'cors', type: acac ? 'cors-reflection-credentials' : 'cors-reflection', severity: acac ? 'HIGH' : 'LOW', title: `CORS reflects arbitrary Origin${acac ? ' with credentials' : ''}`, path: this.homePath || '/',
        evidence: { access_control_allow_origin: '<reflected marker origin>', access_control_allow_credentials: acac }, reproduction: [curl(hostname, port, this.homePath || '/', `-H 'Origin: ${origin}' `)],
        recommendation: 'Answer CORS only for an explicit allow-list of origins; never echo the request Origin together with Access-Control-Allow-Credentials: true.' });
    }
    const r2 = await this.get(this.homePath || '/', { family: 'cors', check: 'null-origin', headers: { origin: 'null' } });
    if (headerOf(r2, 'access-control-allow-origin')[0] === 'null' && /^true$/i.test(headerOf(r2, 'access-control-allow-credentials')[0] || '')) {
      this.add({ family: 'cors', type: 'cors-null-credentials', severity: 'HIGH', title: 'CORS trusts Origin: null with credentials', path: this.homePath || '/', evidence: { access_control_allow_origin: 'null', access_control_allow_credentials: true },
        reproduction: [curl(hostname, port, this.homePath || '/', "-H 'Origin: null' ")], recommendation: 'Never allow the "null" origin (sandboxed iframes and file: pages send it).' });
    }
  }

  async fam_host_header() {
    const { hostname, port } = this.ctx.target;
    const mh = `castle-hunter-${this.ctx.marker}.invalid`;
    const reqs = [[{ 'x-forwarded-host': mh, 'x-host': mh, 'x-forwarded-server': mh }, 'X-Forwarded-Host'], [{ host: mh }, 'Host']];
    for (const [headers, label] of reqs) {
      const res = await this.get(this.homePath || '/', { family: 'host-header', check: label, headers });
      const loc = headerOf(res, 'location')[0] || '';
      const inLoc = loc.includes(mh);
      const inBody = res.body.toString('utf8').includes(mh);
      if (!inLoc && !inBody) continue;
      this.add({ family: 'host-header', type: 'host-header-reflection', severity: inLoc ? 'MEDIUM' : 'MEDIUM', title: `${label} value is reflected in the ${inLoc ? 'Location header' : 'response body'}`, path: this.homePath || '/',
        evidence: { header: label, reflected_in: inLoc ? 'location' : 'body' }, reproduction: [curl(hostname, port, this.homePath || '/', `-H '${label}: ${mh}' `)],
        recommendation: 'Build absolute URLs from a configured canonical origin, not from Host / X-Forwarded-Host; only trust forwarding headers set by your own proxy (cache poisoning, password-reset poisoning).' });
      return;
    }
  }

  // ---------------------------------------------------------------- passive header / HTML analysis
  homeHeaders() { return this.home ? this.home.headers : {}; }

  async fam_clickjacking() {
    const h = this.homeHeaders();
    const xfo = headerOf(this.home, 'x-frame-options')[0];
    const csp = headerOf(this.home, 'content-security-policy')[0];
    const fa = csp ? parseCsp(csp)['frame-ancestors'] : null;
    const ok = (xfo && validateXfo(xfo).ok) || (fa && validateFrameAncestors(fa).ok);
    if (ok) return;
    this.add({ family: 'clickjacking', type: 'clickjacking', severity: 'MEDIUM', title: 'Page can be framed by any site (no X-Frame-Options / frame-ancestors)', path: this.homePath || '/',
      evidence: { x_frame_options: xfo || null, csp_frame_ancestors: fa ? fa.join(' ') : null, status: this.home.status, content_type: h['content-type'] || null },
      reproduction: [curl(this.ctx.target.hostname, this.ctx.target.port, this.homePath || '/')], recommendation: "Send X-Frame-Options: DENY and Content-Security-Policy frame-ancestors 'none' (or 'self').",
      fix: { kind: 'vercel-headers', headers: { 'X-Frame-Options': 'DENY' }, csp_directives: { 'frame-ancestors': ["'none'"] } } });
  }

  async fam_security_headers() {
    const t = this.ctx.target;
    const rep = [curl(t.hostname, t.port, this.homePath || '/')];
    const one = (n) => headerOf(this.home, n)[0];
    const checks = [
      ['strict-transport-security', 'missing-hsts', 'MEDIUM', validateHsts, { 'Strict-Transport-Security': 'max-age=63072000; includeSubDomains' }, 'Send HSTS with max-age >= 1 year and includeSubDomains (check every subdomain serves HTTPS first).'],
      ['x-content-type-options', 'missing-nosniff', 'LOW', validateNosniff, { 'X-Content-Type-Options': 'nosniff' }, 'Send X-Content-Type-Options: nosniff.'],
      ['referrer-policy', 'missing-referrer-policy', 'LOW', validateReferrerPolicy, { 'Referrer-Policy': 'strict-origin-when-cross-origin' }, 'Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).'],
      ['permissions-policy', 'missing-permissions-policy', 'LOW', validatePermissionsPolicy, { 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()' }, 'Send a Permissions-Policy that disables powerful features the site does not use.']
    ];
    for (const [name, type, severity, validator, headers, rec] of checks) {
      const v = one(name);
      const r = v ? validator(v) : { ok: false, reason: 'header absent' };
      if (r.ok) continue;
      this.add({ family: 'security-headers', type, severity, title: `${name} ${v ? 'is weak' : 'is missing'} (${r.reason})`, path: this.homePath || '/', evidence: { header: name, value: v ? oneLine(v, 200) : null, reason: r.reason }, reproduction: rep, recommendation: rec, fix: { kind: 'vercel-headers', headers } });
    }
    const csp = one('content-security-policy');
    if (!csp) {
      this.add({ family: 'security-headers', type: 'missing-csp', severity: 'MEDIUM', title: 'Content-Security-Policy is missing', path: this.homePath || '/', evidence: { header: 'content-security-policy', value: null }, reproduction: rep,
        recommendation: "Ship a CSP. Castle Hunter prepares a non-breaking baseline (object-src 'none'; base-uri 'self'; frame-ancestors 'none') plus a strict Content-Security-Policy-Report-Only to tune before enforcing script-src.",
        fix: { kind: 'vercel-headers', headers: {}, csp_directives: { 'object-src': ["'none'"], 'base-uri': ["'self'"], 'frame-ancestors': ["'none'"] }, csp_report_only: "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" } });
    } else {
      const r = validateCsp(csp);
      if (!r.ok) this.add({ family: 'security-headers', type: 'weak-csp', severity: 'LOW', title: `Content-Security-Policy is weak (${r.reason})`, path: this.homePath || '/', evidence: { header: 'content-security-policy', reason: r.reason }, reproduction: rep, recommendation: "Remove 'unsafe-inline'/'unsafe-eval' and wildcard script sources; use hashes or per-response nonces." });
    }
  }

  async fam_mixed_content() {
    const html = this.homeText || '';
    const active = []; const passive = [];
    for (const [tag, a, bucket] of [['script', 'src', active], ['iframe', 'src', active], ['link', 'href', active], ['object', 'data', active], ['form', 'action', active], ['img', 'src', passive], ['audio', 'src', passive], ['video', 'src', passive], ['source', 'src', passive]]) {
      for (const tg of tags(html, tag)) {
        const v = attr(tg, a);
        if (!v || !/^http:\/\//i.test(v)) continue;
        if (tag === 'link' && !/rel\s*=\s*["']?[^"'>]*(stylesheet|preload|modulepreload|icon)/i.test(tg)) continue;
        let host = '?'; try { host = new URL(v).host; } catch (e) { /* keep ? */ }
        bucket.push(`${tag}: http://${host}/…`);
      }
    }
    const t = this.ctx.target;
    if (active.length) this.add({ family: 'mixed-content', type: 'mixed-content-active', severity: 'MEDIUM', title: `HTTPS page loads active content over HTTP (${active.length})`, path: this.homePath || '/', evidence: { resources: active.slice(0, 10) }, reproduction: [curl(t.hostname, t.port, this.homePath || '/')], recommendation: 'Load every subresource and form target over https://; upgrade-insecure-requests is a stop-gap.', fix: { kind: 'vercel-headers', headers: {}, csp_directives: { 'upgrade-insecure-requests': [] } } });
    if (passive.length) this.add({ family: 'mixed-content', type: 'mixed-content-passive', severity: 'LOW', title: `HTTPS page loads images/media over HTTP (${passive.length})`, path: this.homePath || '/', evidence: { resources: passive.slice(0, 10) }, reproduction: [curl(t.hostname, t.port, this.homePath || '/')], recommendation: 'Serve media over https://.', fix: { kind: 'vercel-headers', headers: {}, csp_directives: { 'upgrade-insecure-requests': [] } } });
  }

  async fam_cookies() {
    const seen = new Map();
    for (const r of this.ctx.responses) for (const c of headerOf(r, 'set-cookie')) {
      const parts = c.split(';').map(x => x.trim());
      const name = (parts[0] || '').split('=')[0].trim();
      if (!name || seen.has(name)) continue;
      const attrs = parts.slice(1).map(a => a.toLowerCase());
      const missing = [];
      if (!attrs.includes('secure')) missing.push('Secure');
      if (!attrs.includes('httponly')) missing.push('HttpOnly');
      if (!attrs.some(a => /^samesite\s*=\s*(lax|strict)$/.test(a) || (/^samesite\s*=\s*none$/.test(a) && attrs.includes('secure')))) missing.push('SameSite');
      seen.set(name, { missing, path: r.path });
    }
    const t = this.ctx.target;
    for (const [name, s] of seen) {
      if (!s.missing.length) continue;
      const sessionish = SESSION_COOKIE.test(name);
      const sev = (s.missing.includes('Secure') || (sessionish && s.missing.includes('HttpOnly'))) ? 'MEDIUM' : 'LOW';
      this.add({ family: 'cookies', type: 'cookie-insecure', severity: sev, title: `Cookie "${name}" lacks ${s.missing.join(', ')}`, path: s.path, evidence: { cookie: name, value: '<redacted>', missing_flags: s.missing, looks_like_session: sessionish },
        reproduction: [curl(t.hostname, t.port, s.path)], recommendation: 'Set Secure, HttpOnly (unless JavaScript must read it) and SameSite=Lax/Strict where the cookie is created.', fix: { kind: 'cookie-flags', cookie: name, add: s.missing } });
    }
  }

  async fam_verbose_errors() {
    const t = this.ctx.target;
    await this.get(`/castle-hunter-${this.ctx.marker}/%c0%ae%25`, { family: 'verbose-errors', check: 'malformed-path' });
    const reported = new Set();
    for (const r of this.ctx.responses) {
      const text = r.body.toString('utf8');
      for (const h of DEBUG_HEADERS) if (headerOf(r, h).length && !reported.has(`h:${h}`)) {
        reported.add(`h:${h}`);
        this.add({ family: 'verbose-errors', type: 'debug-header', severity: 'MEDIUM', title: `Debug header ${h} exposed`, path: r.path, evidence: { header: h }, reproduction: [curl(t.hostname, t.port, r.path)], recommendation: 'Disable debug/profiler mode in production.' });
      }
      const re = STACK_PATTERNS.find(x => x.test(text));
      if (re && !reported.has('stack')) {
        reported.add('stack');
        const m = re.exec(text);
        this.add({ family: 'verbose-errors', type: 'verbose-error', severity: 'MEDIUM', title: 'Stack trace / debug output in an HTTP response', path: r.path, evidence: { status: r.status, snippet: oneLine(text.slice(Math.max(0, m.index - 40), m.index + 120), 180) },
          reproduction: [curl(t.hostname, t.port, r.path)], recommendation: 'Return generic error pages in production and log details server-side only.' });
      }
    }
    for (const n of ['server', 'x-powered-by']) {
      const v = headerOf(this.home, n)[0];
      if (v && /\d+\.\d+/.test(v)) this.add({ family: 'verbose-errors', type: 'version-disclosure', severity: 'INFO', title: `${n} discloses a version (${oneLine(v, 60)})`, path: this.homePath || '/', evidence: { header: n, value: oneLine(v, 80) }, reproduction: [curl(t.hostname, t.port, this.homePath || '/')], recommendation: `Remove or genericize the ${n} header.` });
    }
  }

  scriptPaths() {
    const out = [];
    for (const tg of tags(this.homeText || '', 'script')) {
      const src = attr(tg, 'src');
      const p = src ? sameOriginPath(src, this.origin + (this.homePath || '/')) : null;
      if (p && !out.includes(p)) out.push(p);
    }
    return out;
  }

  async fam_outdated_libraries() {
    const t = this.ctx.target;
    const found = new Map();
    const note = (list, where) => { for (const l of list) if (l.vulnerable && !found.has(l.library)) found.set(l.library, { ...l, where }); };
    for (const tg of tags(this.homeText || '', 'script')) { const src = attr(tg, 'src'); if (src) note(detectLibraries(src, 'url'), src.slice(0, 200)); }
    for (const p of this.scriptPaths().slice(0, 3)) {
      const js = await this.get(p, { family: 'outdated-libraries', check: 'script', maxBody: 1024 * 1024 });
      if (js.status === 200) note(detectLibraries(js.body.toString('utf8'), 'banner'), p);
    }
    for (const l of found.values()) {
      this.add({ family: 'outdated-libraries', type: 'outdated-library', severity: l.severity, title: `${l.library} ${l.version} is outdated (${l.advisories.join(', ')})`, path: this.homePath || '/',
        evidence: { library: l.library, version: l.version, fixed_in: l.fixed_in, matched_in: l.matched_in, where: l.where, advisories: l.advisories, note: l.note },
        reproduction: [curl(t.hostname, t.port, l.matched_in === 'banner' ? l.where : (this.homePath || '/'))], recommendation: `Upgrade ${l.library} to a supported, fixed release and redeploy; confirm against the advisory before closing.` });
    }
  }

  async fam_http_methods() {
    const t = this.ctx.target;
    const res = await this.get('/', { method: 'OPTIONS', family: 'http-methods', check: 'options' });
    const allow = (headerOf(res, 'allow')[0] || '') + ',' + (headerOf(res, 'access-control-allow-methods')[0] || '');
    const methods = allow.toUpperCase().split(/[\s,]+/).filter(Boolean);
    if (methods.includes('TRACE') || methods.includes('TRACK')) {
      this.add({ family: 'http-methods', type: 'trace-method-advertised', severity: 'LOW', title: 'TRACE/TRACK advertised in Allow', path: '/', evidence: { allow: oneLine(allow, 200), note: 'TRACE was not sent (non-destructive policy); finding is based on the server\'s own Allow header' },
        reproduction: [`curl -sS -X OPTIONS -D - -o /dev/null 'https://${t.hostname}${t.port === 443 ? '' : `:${t.port}`}/'`], recommendation: 'Disable TRACE/TRACK on the web server (Apache TraceEnable off).' });
    }
    const writes = methods.filter(m => ['PUT', 'DELETE', 'PATCH'].includes(m));
    if (writes.length) this.add({ family: 'http-methods', type: 'write-methods-advertised', severity: 'INFO', title: `Write methods advertised on / (${writes.join(', ')}); not tested`, path: '/', evidence: { allow: oneLine(allow, 200) }, reproduction: [], recommendation: 'Confirm these methods require authentication; Castle Hunter never sends them.' });
  }

  async fam_subdomain_takeover() {
    const subs = this.ctx.subdomains || [];
    if (!subs.length) return 'UNEXECUTED: scope lists no subdomains';
    let snap;
    try { snap = await snapshotDns(this.ctx.target.hostname, { resolver: this.ctx.dnsResolver, servers: this.ctx.dnsServers, subdomains: subs }); } catch (e) { return `UNEXECUTED: ${e.message}`; }
    if (!snap || snap.status !== 'OBSERVED') return `UNEXECUTED: ${snap ? snap.reason || 'DNS not observed' : 'no snapshot'}`;
    for (const s of snap.subdomains) {
      if (!s.provider || !s.target_nxdomain) continue;
      this.add({ family: 'subdomain-takeover', type: 'subdomain-takeover-candidate', severity: s.provider_nxdomain_signal ? 'HIGH' : 'MEDIUM', title: `${s.name} CNAMEs to an unclaimed ${s.provider} target`, path: null,
        evidence: { name: s.name, cname_chain: s.cname_chain, target_nxdomain: true, provider: s.provider, note: 'DNS-only lead; no HTTP request was sent to the subdomain' },
        reproduction: [`dig +short CNAME ${s.name}`, `dig +short A ${s.target}`], recommendation: `Remove the dangling CNAME for ${s.name} or re-claim the ${s.provider} resource now.` });
    }
  }
}

function worstSeverity(findings) {
  return findings.reduce((w, f) => (SEV_RANK[f.severity] > SEV_RANK[w] ? f.severity : w), 'INFO');
}

module.exports = { Checker, SEV_RANK, worstSeverity, SENSITIVE_PATHS, ADMIN_PATHS, REDIRECT_PARAMS, sameOriginPath };
