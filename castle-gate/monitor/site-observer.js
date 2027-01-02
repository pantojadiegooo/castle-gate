/**
 * Castle Gate Monitor — one bounded observation of a deployed site.
 *
 * Reuses the live-site sensor's network primitives (castle-gate/evidence/live/live-site-probe.js):
 * GET only, agent:false, no cookies/credentials, fixed User-Agent, per-request timeout, a total
 * deadline and a hard request budget shared by EVERY origin touched (site pages, sitemap,
 * third-party scripts fetched for hashing). Redirects are never followed blindly.
 * Network failures make the affected check UNEXECUTED, never PASS.
 */

'use strict';

const crypto = require('crypto');
const live = require('../evidence/live/live-site-probe');
const { validateHsts, validateNosniff, validateReferrerPolicy, validatePermissionsPolicy } = require('../analyzers/deploy-config-probe');
const { extractPolicy, postureScore } = require('./header-policy');
const { extractDom } = require('./dom-integrity');
const { snapshotDns } = require('./dns-checks');
const { bodyMarker, providerFor } = require('./takeover-fingerprints');
const { observeTlsHosts, observeTlsEdges } = require('./tls-watch');
const { observeSecurityTxt } = require('./security-txt');
const { observeExposedFiles } = require('./exposed-files');
const { blocklistProviderSet, runBlocklists } = require('./providers');
const { apexOf } = require('./tls-watch');

const I = live.internals;
const OBS_SCHEMA = 'castle-gate/monitor-observation/v1';
const DEFAULT_MAX_REQUESTS = 45;
const DEFAULT_TOTAL_TIMEOUT_MS = 150000;
const MAX_RESOURCES_HARD = 30;

const DEFAULT_CONFIG = Object.freeze({
  max_pages: 6,
  extra_paths: [],
  payment_paths: [],
  volatile_patterns: [],
  csrf_field_names: null,
  script_justifications: {},
  allowed_cert_issuers: [],
  subdomains: [],
  max_resources: 15,
  // Opt-in sensors that add network requests (all within the shared request budget/deadline).
  tls_all_hosts: false,
  tls_each_ip: false,
  check_security_txt: false,
  check_exposed_files: false,
  // Guard modules (docs/MONITOR.md). All OFF by default; each is bounded and fail-closed.
  check_urlhaus: false, // abuse.ch URLhaus lookup (env CASTLE_GATE_URLHAUS_AUTH_KEY)
  hash_third_party_scripts: false, // hash up to 10 third-party scripts (2 MB each) and alert on content change
  expected_rotation: {}, // {script-url-or-origin: why} vendors that rotate builds => LOW instead of HIGH
  check_lookalikes: false, // look-alike / phishing domains (DNS via the run's resolver)
  lookalike_domain: null, // protected registrable domain (default: registrable domain of the site host)
  lookalike_max_lookups: 60,
  lookalike_allowlist: [], // the owner's own defensive registrations (never queried, never alerted)
  lookalike_fetch_pages: false, // GET the home page of live look-alikes (max 5) to look for the brand
  check_breaches: false, // breach exposure of the client's e-mail domains (env CASTLE_GATE_HIBP_API_KEY)
  authorized_breach_domains: [] // the ONLY domains the breach watch may query (verified by the owner at HIBP)
});
const BOOLEAN_KEYS = ['tls_all_hosts', 'tls_each_ip', 'check_security_txt', 'check_exposed_files', 'check_urlhaus', 'hash_third_party_scripts', 'check_lookalikes', 'lookalike_fetch_pages', 'check_breaches'];
const DOMAIN_NAME_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
const TP_SCRIPT_MAX = 10;

function normalizeConfig(cfg = {}) {
  const c = { ...DEFAULT_CONFIG, ...(cfg || {}) };
  const unknown = Object.keys(cfg || {}).filter(k => !(k in DEFAULT_CONFIG));
  if (unknown.length) throw new Error(`unknown monitor config key(s): ${unknown.join(', ')}`);
  if (!Number.isInteger(c.max_pages) || c.max_pages < 1 || c.max_pages > 1 + I.MAX_EXTRA_PATHS + 5) throw new Error(`max_pages must be an integer 1..${1 + I.MAX_EXTRA_PATHS + 5}`);
  if (!Number.isInteger(c.max_resources) || c.max_resources < 0 || c.max_resources > MAX_RESOURCES_HARD) throw new Error(`max_resources must be an integer 0..${MAX_RESOURCES_HARD}`);
  for (const k of ['extra_paths', 'payment_paths', 'volatile_patterns', 'allowed_cert_issuers', 'subdomains']) if (!Array.isArray(c[k]) || c[k].some(x => typeof x !== 'string')) throw new Error(`${k} must be an array of strings`);
  c.extra_paths = c.extra_paths.map(p => live.normalizeLivePath(p));
  c.payment_paths = c.payment_paths.map(p => live.normalizeLivePath(p));
  for (const p of c.volatile_patterns) new RegExp(p); // throws on invalid
  for (const s of c.subdomains) if (!/^[a-z0-9]([a-z0-9-]{0,62}\.)+[a-z]{2,63}$/i.test(s)) throw new Error(`invalid subdomain "${s}"`);
  for (const k of BOOLEAN_KEYS) if (typeof c[k] !== 'boolean') throw new Error(`${k} must be true or false`);
  if (typeof c.script_justifications !== 'object' || Array.isArray(c.script_justifications)) throw new Error('script_justifications must be an object {url-or-origin: justification}');
  if (!c.expected_rotation || typeof c.expected_rotation !== 'object' || Array.isArray(c.expected_rotation) || Object.values(c.expected_rotation).some(v => typeof v !== 'string')) throw new Error('expected_rotation must be an object {script-url-or-origin: reason}');
  if (c.lookalike_domain !== null && (typeof c.lookalike_domain !== 'string' || !DOMAIN_NAME_RE.test(c.lookalike_domain.toLowerCase()))) throw new Error('lookalike_domain must be a DNS name or null');
  if (!Number.isInteger(c.lookalike_max_lookups) || c.lookalike_max_lookups < 1 || c.lookalike_max_lookups > 400) throw new Error('lookalike_max_lookups must be an integer 1..400');
  for (const k of ['lookalike_allowlist', 'authorized_breach_domains']) {
    if (!Array.isArray(c[k]) || c[k].some(x => typeof x !== 'string' || !DOMAIN_NAME_RE.test(x.toLowerCase()))) throw new Error(`${k} must be an array of DNS names`);
    c[k] = Array.from(new Set(c[k].map(x => x.toLowerCase())));
  }
  if (c.authorized_breach_domains.length > 5) throw new Error('authorized_breach_domains: at most 5 domains');
  return c;
}

/** Child context for another https origin that SHARES the parent's budget, deadline and log. */
function childContext(parent, origin, opts) {
  const child = I.makeContext({ siteUrl: origin + '/', ca: opts.ca, now: parent.now, maxRequests: parent.maxRequests, version: opts.version, timeoutMs: parent.timeoutMs });
  Object.defineProperty(child, 'used', { get: () => parent.used, set: (v) => { parent.used = v; } });
  child.deadline = parent.deadline;
  child.log = parent.log;
  child.maxRequests = parent.maxRequests;
  return child;
}

function parseSri(integrity) {
  const tokens = String(integrity || '').trim().split(/\s+/).filter(Boolean);
  const valid = tokens.map(t => /^(sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})(\?.*)?$/.exec(t)).filter(Boolean).map(m => ({ alg: m[1], digest: m[2] }));
  if (!valid.length) return null;
  const order = ['sha256', 'sha384', 'sha512'];
  const strongest = valid.reduce((a, b) => (order.indexOf(b.alg) > order.indexOf(a.alg) ? b : a)).alg;
  return { strongest, digests: valid.filter(v => v.alg === strongest).map(v => v.digest) };
}

function digestAll(body) {
  const d = (alg) => crypto.createHash(alg).update(body).digest('base64');
  return { sha256: d('sha256'), sha384: d('sha384'), sha512: d('sha512') };
}

function trimControl(c) { return c ? { status: c.status, details: String(c.details || '').slice(0, 600) } : null; }

/** URLs sent to the blocklist providers: home + watched pages + apex and www. of the public domain (max 20). */
function blocklistUrls(ctx, pages) {
  const urls = [ctx.site.href].concat(pages.map(p => p.url));
  const host = ctx.hostname;
  if (DOMAIN_NAME_RE.test(host)) {
    const apex = apexOf(host);
    const port = ctx.site.port ? `:${ctx.site.port}` : '';
    urls.push(`https://${apex}${port}/`, `https://www.${apex}${port}/`);
  }
  return Array.from(new Set(urls)).slice(0, 20);
}

/**
 * @param {Object} opts { siteUrl, config, ca, httpPort, now, version, maxRequests, totalTimeoutMs,
 *                        resolver, dnsServers, ctProvider, blocklistProvider, skip:Set<string> }
 */
async function observeSite(opts) {
  const config = normalizeConfig(opts.config);
  const skip = opts.skip || new Set();
  const ctx = I.makeContext({ siteUrl: opts.siteUrl, ca: opts.ca, httpPort: opts.httpPort, now: opts.now, version: opts.version, maxRequests: opts.maxRequests || DEFAULT_MAX_REQUESTS, totalTimeoutMs: opts.totalTimeoutMs || DEFAULT_TOTAL_TIMEOUT_MS, timeoutMs: opts.timeoutMs });
  ctx.detailedChain = true;
  const observedAt = new Date(ctx.startMs).toISOString();
  const coverage = {};
  const notes = [];
  const controls = {};
  const homePath = (ctx.site.pathname || '/') + (ctx.site.search || '');

  // TLS
  const hs = await I.tlsHandshake(ctx, { verify: true });
  let rawHs = null;
  if (!hs.ok && hs.error.class === 'tls') rawHs = await I.tlsHandshake(ctx, { verify: false });
  controls['SEC-01.1'] = I.evaluateTls(ctx, hs, rawHs);
  const tlsTrusted = hs.ok && hs.authorized && !hs.identity_error;
  coverage.tls = hs.ok || (rawHs && rawHs.ok) ? 'EXECUTED' : `UNEXECUTED: ${hs.error ? hs.error.code : 'no handshake'}`;

  // HTTP -> HTTPS
  if (skip.has('http')) { coverage.http_redirect = 'SKIPPED by operator'; controls['SEC-01.2'] = { status: 'UNEXECUTED', details: 'skipped by operator (--skip http)' }; }
  else {
    const plain = await I.fetchOnce(ctx, { scheme: 'http', path: homePath, label: 'plain-http home' });
    controls['SEC-01.2'] = I.evaluatePlainHttp(ctx, plain);
    coverage.http_redirect = plain.entry.error ? `UNEXECUTED: ${plain.entry.error.code}` : 'EXECUTED';
  }

  const pages = [];
  const resources = [];
  const redirects = [];
  let homeBody = null;
  // Redirects seen while fetching monitored pages (evidence for foreign-redirect; nothing is followed off-host).
  const noteRedirects = (p, r) => {
    if (!r || (!(r.hops || []).length && !r.redirect_blocked)) return;
    redirects.push({
      path: p,
      hops: (r.hops || []).map(h => ({ status: h.status, location: h.location ? String(h.location).slice(0, 300) : null })),
      final_url: r.entry && r.entry.url ? r.entry.url : null,
      blocked: r.redirect_blocked ? { reason: String(r.redirect_blocked.reason || '').slice(0, 300), url: r.redirect_blocked.url ? String(r.redirect_blocked.url).slice(0, 300) : null, cross_host: !!r.redirect_blocked.cross_host } : null
    });
  };
  if (!tlsTrusted) {
    coverage.pages = 'UNEXECUTED: TLS identity did not validate (responses from an unauthenticated endpoint prove nothing)';
  } else {
    const home = await I.fetchPage(ctx, homePath, 'home');
    noteRedirects(homePath, home);
    const paths = [homePath];
    const ok = (r) => r.entry && !r.entry.error && r.entry.status >= 200 && r.entry.status < 300 && !r.redirect_blocked && r.body;
    const fetched = [];
    if (ok(home)) {
      fetched.push({ path: homePath, r: home });
      homeBody = home.body.toString('utf8');
      let extra = config.extra_paths.filter(p => p !== homePath);
      if (extra.length < config.max_pages - 1) {
        const discovered = await I.discoverSitemapPaths(ctx, homePath, notes);
        extra = Array.from(new Set(extra.concat(config.payment_paths, discovered)));
      }
      for (const p of extra.slice(0, config.max_pages - 1)) {
        if (paths.includes(p)) continue;
        paths.push(p);
        const r = await I.fetchPage(ctx, p, `page ${p}`);
        noteRedirects(p, r);
        if (ok(r)) fetched.push({ path: p, r });
        else notes.push(`${p}: not observed (${r.entry && r.entry.error ? r.entry.error.code : r.redirect_blocked ? r.redirect_blocked.reason : `status ${r.entry && r.entry.status}`})`);
      }
    } else {
      notes.push(`home page not observed (${home.entry && home.entry.error ? `${home.entry.error.code}: ${home.entry.error.message}` : home.redirect_blocked ? home.redirect_blocked.reason : `status ${home.entry && home.entry.status}`})`);
    }
    coverage.pages = fetched.length ? `EXECUTED (${fetched.length} page(s))` : 'UNEXECUTED: home page did not answer 2xx';

    for (const { path: p, r } of fetched) {
      const isHtml = /html/i.test(String(r.entry.headers['content-type'] || ''));
      const policy = extractPolicy(r.entry.raw_headers, { metaCsp: I.metaCsp(r.body, r.entry), cookies: r.entry.set_cookie_attributes || [] });
      let dom = null;
      if (isHtml) {
        try { dom = extractDom(r.body.toString('utf8'), r.entry.url, config); } catch (e) { notes.push(`${p}: DOM not parseable (${e.message})`); }
      }
      pages.push({ path: p, url: r.entry.url, status: r.entry.status, content_type: r.entry.headers['content-type'] || null, body_sha256: r.entry.body_sha256, policy, posture_score: postureScore(policy), payment_page: config.payment_paths.includes(p), dom });
    }

    // CQS header verdicts with the shared validators.
    if (fetched.length) {
      const pgs = fetched.map(f => ({ entry: f.r.entry, body: f.r.body }));
      const nonceCounts = new Map();
      controls['SEC-02.1'] = I.aggregatePages(pgs, 'Content-Security-Policy', (pg) => I.evaluatePageCsp(pg, nonceCounts));
      controls['SEC-02.2'] = I.aggregatePages(pgs, 'Strict-Transport-Security', I.headerCheck('strict-transport-security', validateHsts, { first: true }));
      controls['SEC-02.3'] = I.aggregatePages(pgs, 'framing protection', I.evaluatePageFrame);
      controls['SEC-02.4'] = I.aggregatePages(pgs, 'X-Content-Type-Options', I.headerCheck('x-content-type-options', validateNosniff, { first: true }));
      controls['SEC-02.5'] = I.aggregatePages(pgs, 'Referrer-Policy', I.headerCheck('referrer-policy', validateReferrerPolicy, { join: ',' }));
      controls['SEC-02.6'] = I.aggregatePages(pgs, 'Permissions-Policy', I.headerCheck('permissions-policy', validatePermissionsPolicy, { join: ',' }));
      controls['SEC-05.3'] = I.evaluateVersionDisclosure(pgs.map(p => p.entry));
    }

    // Sub-resources: hash every script/stylesheet we can, verify declared SRI (PCI DSS 6.4.3 / 11.6.1).
    const wanted = new Map();
    for (const pg of pages) {
      if (!pg.dom) continue;
      for (const s of pg.dom.scripts) if (s.src) { const w = wanted.get(s.src) || { url: s.src, kind: 'script', integrity: new Set(), pages: new Set() }; if (s.integrity) w.integrity.add(s.integrity); w.pages.add(pg.path); wanted.set(s.src, w); }
      for (const l of pg.dom.stylesheets) { const w = wanted.get(l.href) || { url: l.href, kind: l.rel.includes('stylesheet') ? 'stylesheet' : 'script', integrity: new Set(), pages: new Set() }; if (l.integrity) w.integrity.add(l.integrity); w.pages.add(pg.path); wanted.set(l.href, w); }
    }
    const list = Array.from(wanted.values()).map(w => {
      let u = null; try { u = new URL(w.url); } catch (e) { /* ignore */ }
      return { ...w, origin: u ? u.origin : null, same_origin: u ? u.origin === ctx.site.origin : false, protocol: u ? u.protocol : null };
    });
    const prio = (w) => (w.integrity.size ? 0 : 2) + (w.same_origin ? 1 : 0);
    list.sort((a, b) => prio(a) - prio(b) || a.url.localeCompare(b.url));
    const children = new Map();
    let fetchedCount = 0;
    let tpFetched = 0;
    for (const w of list) {
      const rec = { url: w.url, kind: w.kind, origin: w.origin, same_origin: w.same_origin, pages: Array.from(w.pages).sort(), integrity: Array.from(w.integrity).sort(), fetched: false };
      resources.push(rec);
      if (w.protocol === 'http:') { rec.error = 'loaded over plain http (mixed content)'; continue; }
      if (w.protocol !== 'https:') { rec.error = `unsupported scheme ${w.protocol}`; continue; }
      // hash_third_party_scripts: up to TP_SCRIPT_MAX third-party scripts get their own allowance
      // (still inside the shared request budget/deadline), so max_resources cannot starve them.
      const tpScript = config.hash_third_party_scripts && w.kind === 'script' && !w.same_origin;
      if (tpScript && tpFetched < TP_SCRIPT_MAX) tpFetched++;
      else if (tpScript) { rec.error = `not fetched: hash_third_party_scripts cap (${TP_SCRIPT_MAX}) reached`; continue; }
      else if (fetchedCount >= config.max_resources) { rec.error = `not fetched: max_resources (${config.max_resources}) reached`; continue; }
      else fetchedCount++;
      let c = ctx;
      if (!w.same_origin) { if (!children.has(w.origin)) children.set(w.origin, childContext(ctx, w.origin, opts)); c = children.get(w.origin); }
      const u = new URL(w.url);
      const r = await I.fetchPage(c, u.pathname + u.search, `${w.kind} ${w.url}`, '*/*');
      if (!r.entry || r.entry.error || r.entry.status !== 200 || !r.body || r.redirect_blocked) {
        rec.error = r.entry && r.entry.error ? `${r.entry.error.code}: ${r.entry.error.message}` : r.redirect_blocked ? r.redirect_blocked.reason : `status ${r.entry && r.entry.status}`;
        continue;
      }
      if (r.entry.body_truncated) { rec.error = 'body larger than the sensor limit (not hashed)'; continue; }
      rec.fetched = true;
      rec.status = r.entry.status;
      rec.bytes = r.body.length;
      rec.content_type = r.entry.headers['content-type'] || null;
      Object.assign(rec, digestAll(r.body));
      rec.sri = rec.integrity.map(int => {
        const p = parseSri(int);
        if (!p) return { integrity: int, valid_metadata: false, match: false };
        return { integrity: int, valid_metadata: true, algorithm: p.strongest, match: p.digests.includes(rec[p.strongest]) };
      });
      rec.cors_mode_ok = !rec.integrity.length || w.same_origin || /\*|https?:\/\//.test(String(r.entry.headers['access-control-allow-origin'] || ''));
    }
    coverage.resources = list.length ? `EXECUTED (${resources.filter(r => r.fetched).length}/${list.length} fetched and hashed)` : 'N/A: no external scripts/stylesheets';
  }

  // DNS
  let dnsSnap = null;
  if (skip.has('dns')) { coverage.dns = 'SKIPPED by operator'; }
  else {
    try {
      dnsSnap = await snapshotDns(ctx.hostname, { resolver: opts.resolver, servers: opts.dnsServers, subdomains: config.subdomains, dnssecProbe: opts.dnssecProbe });
      coverage.dns = dnsSnap.status === 'OBSERVED' ? 'EXECUTED' : `UNEXECUTED: ${dnsSnap.reason || (dnsSnap.errors || []).join('; ')}`;
      coverage.dnssec = dnsSnap.dnssec ? `${dnsSnap.dnssec.status}${dnsSnap.dnssec.reason ? `: ${dnsSnap.dnssec.reason}` : ''}` : 'UNEXECUTED';
    } catch (e) { coverage.dns = `UNEXECUTED: ${e.message}`; }
    if (dnsSnap && dnsSnap.site_cname_target && homeBody) {
      const p = providerFor(dnsSnap.site_cname_target);
      dnsSnap.site_body_takeover_marker = bodyMarker(p, homeBody);
    }
  }

  // Opt-in sensors (each bounded by the shared budget; a check that could not run is UNEXECUTED).
  const extra = {};
  if (config.tls_all_hosts) { const t = await observeTlsHosts(ctx, opts, config); extra.tls_hosts = t.observation; coverage.tls_hosts = t.coverage; }
  if (config.tls_each_ip) { const t = await observeTlsEdges(ctx, opts, dnsSnap); extra.tls_edges = t.observation; coverage.tls_edges = t.coverage; }
  const untrusted = 'UNEXECUTED: TLS identity did not validate';
  if (config.check_security_txt) {
    if (tlsTrusted) { const t = await observeSecurityTxt(ctx); extra.security_txt = t.observation; coverage.security_txt = t.coverage; }
    else { extra.security_txt = { status: 'UNEXECUTED', reason: untrusted }; coverage.security_txt = untrusted; }
  }
  if (config.check_exposed_files) {
    if (tlsTrusted) { const t = await observeExposedFiles(ctx, pages); extra.exposed_files = t.observation; coverage.exposed_files = t.coverage; }
    else { extra.exposed_files = { status: 'UNEXECUTED', reason: untrusted, checks: [] }; coverage.exposed_files = untrusted; }
  }

  // Third-party script content hashes (opt-in; computed from the resource pass above, never executed).
  if (config.hash_third_party_scripts) {
    if (!tlsTrusted) { extra.third_party_scripts = { status: 'UNEXECUTED', reason: untrusted, scripts: [] }; coverage.third_party_scripts = untrusted; }
    else {
      const tp = resources.filter(r => r.kind === 'script' && !r.same_origin && r.origin);
      const scripts = tp.map(r => ({ src: r.url, origin: r.origin, pages: r.pages, fetched: r.fetched, sha256: r.sha256 || null, sha384: r.sha384 || null, bytes: r.bytes || null, error: r.error || null }));
      const hashed = scripts.filter(x => x.fetched).length;
      const status = !tp.length || hashed === tp.length ? 'OBSERVED' : (hashed ? 'PARTIAL' : 'UNEXECUTED');
      extra.third_party_scripts = { status, total: tp.length, hashed, max_scripts: TP_SCRIPT_MAX, max_bytes: live.internals.MAX_BODY_BYTES, digest_encoding: 'base64', scripts };
      coverage.third_party_scripts = !tp.length ? 'N/A: no third-party scripts' : `${status === 'OBSERVED' ? 'EXECUTED' : status} (${hashed}/${tp.length} hashed)`;
    }
  }

  // Certificate Transparency (pluggable)
  let ct = { status: 'UNEXECUTED', reason: 'no CT provider configured (--ct crtsh | --ct-fixture <file>)' };
  if (opts.ctProvider && !skip.has('ct')) {
    try { ct = { status: 'OBSERVED', provider: opts.ctProvider.name, entries: (await opts.ctProvider.query(ctx.hostname)).slice(0, 2000) }; } catch (e) { ct = { status: 'UNEXECUTED', provider: opts.ctProvider.name, reason: String(e.message).slice(0, 200) }; }
  }
  coverage.certificate_transparency = ct.status === 'OBSERVED' ? `EXECUTED (${ct.provider})` : `UNEXECUTED: ${ct.reason}`;

  // Blocklists (pluggable, key via env)
  // Several URLs (home, every watched page, the apex and its www.) against every configured provider;
  // each provider's own status is recorded (a provider without its key is UNEXECUTED, never PASS).
  let blocklist;
  if (skip.has('blocklist')) blocklist = { status: 'UNEXECUTED', reason: 'skipped by operator (--skip blocklist)', providers: [], matches: [] };
  else {
    const set = blocklistProviderSet({ explicit: opts.blocklistProvider || null, config, env: opts.env || {}, urlhausTransport: opts.urlhausTransport || null });
    blocklist = await runBlocklists(set, blocklistUrls(ctx, pages));
  }
  coverage.blocklist = blocklist.status === 'OBSERVED' ? `EXECUTED (${blocklist.provider})` : blocklist.status === 'PARTIAL' ? `PARTIAL (${blocklist.provider}); ${blocklist.reason}` : `UNEXECUTED: ${blocklist.reason}`;

  // PCI DSS 6.4.3-style script inventory (every script seen, with operator justification if given).
  const inventory = [];
  for (const pg of pages) {
    if (!pg.dom) continue;
    for (const s of pg.dom.scripts) inventory.push({ kind: 'external', ref: s.src, origin: (() => { try { return new URL(s.src).origin; } catch (e) { return null; } })(), page: pg.path });
    for (const s of pg.dom.inline_scripts) inventory.push({ kind: 'inline', ref: s.hash, origin: pg.dom.origin, page: pg.path, type: s.type });
  }
  const invMap = new Map();
  for (const it of inventory) {
    const k = `${it.kind}|${it.ref}`;
    const e = invMap.get(k) || { kind: it.kind, ref: it.ref, origin: it.origin, type: it.type || null, pages: [], justification: config.script_justifications[it.ref] || config.script_justifications[it.origin] || null };
    if (!e.pages.includes(it.page)) e.pages.push(it.page);
    invMap.set(k, e);
  }

  const finishedAt = new Date(ctx.now()).toISOString();
  const pickHs = (h) => h ? { ok: h.ok, authorized: h.authorized === true, authorization_error: h.authorization_error || null, identity_error: h.identity_error ? h.identity_error.message : null, protocol: h.protocol || null, cipher: h.cipher || null, alpn: h.alpn || null, error: h.error || null, chain: h.peer_chain || null } : null;
  return {
    schema: OBS_SCHEMA,
    site_url: ctx.site.href,
    site_host: ctx.siteHost,
    observed_at: observedAt,
    finished_at: finishedAt,
    tool_version: ctx.userAgent.split('/')[1],
    user_agent: ctx.userAgent,
    config,
    limits: { request_timeout_ms: ctx.timeoutMs, total_timeout_ms: ctx.deadline - ctx.startMs, max_requests: ctx.maxRequests, requests_used: ctx.used },
    trust: opts.ca ? { default_trust_plus_operator_ca: true, operator_ca_file_sha256: opts.ca.sha256 } : { default_trust_plus_operator_ca: false },
    tls: { verified: pickHs(hs), unverified: pickHs(rawHs) },
    cqs_controls: Object.fromEntries(Object.entries(controls).map(([k, v]) => [k, trimControl(v)])),
    pages,
    redirects,
    resources,
    script_inventory: Array.from(invMap.values()).sort((a, b) => a.ref.localeCompare(b.ref)),
    dns: dnsSnap,
    ct,
    blocklist,
    ...extra,
    coverage,
    notes,
    requests: ctx.log.filter(e => e.kind === 'http').map(e => ({ label: e.label, url: e.url, status: e.status || null, started_at: e.started_at, duration_ms: e.duration_ms, body_sha256: e.body_sha256 || null, error: e.error ? e.error.code : null }))
  };
}

module.exports = { observeSite, normalizeConfig, parseSri, blocklistUrls, DEFAULT_CONFIG, OBS_SCHEMA, DEFAULT_MAX_REQUESTS, TP_SCRIPT_MAX };
