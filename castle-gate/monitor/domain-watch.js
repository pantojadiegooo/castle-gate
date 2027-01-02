/**
 * Castle Gate Monitor — domain registration (RDAP) and e-mail security watch.
 *
 * "Alerta si cambian el DNS o el dominio del cliente": every run (opt-in, `monitor run --rdap` or
 * `--rdap-fixture <file>`) records, in the signed monitor history,
 *   - the registry RDAP record of the registrable domain (RFC 9082/9083; server found through the
 *     IANA RDAP bootstrap file, RFC 9224): registrar + IANA registrar id, EPP status codes
 *     (RFC 8056 mapping), name servers, DNSSEC delegation (secureDNS.delegationSigned + DS set),
 *     creation / expiry / last-changed dates, and a FINGERPRINT (never the personal data) of the
 *     registrant / admin / tech contacts when the registry does not redact them;
 *   - the e-mail security records: MX, SPF, DMARC, DKIM (operator-listed selectors), MTA-STS
 *     (TXT + policy mode, RFC 8461) and TLS-RPT (RFC 8460), plus the recursive SPF lookup count
 *     and a posture grade (email-auth.js: email-spf-weak, email-dmarc-weak, email-dkim-missing,
 *     email-transport-posture, email-null-mail-recommended, email-auth-weakened).
 *
 * Reference ("accepted") state: the latest verified history entry whose domain observation is
 * marked accepted. The first observation is accepted on first use (TOFU, stated in the entry);
 * later observations are accepted only when they show no drift, or when the operator passes
 * --rdap-accept after confirming a change was theirs. So a registrar / name-server / lock change
 * keeps alerting on every run until a human acknowledges it — it never "heals" by itself.
 *
 * Network: the RDAP and MTA-STS lookups go through a pluggable provider
 * ({ name, fetchJson(url), fetchText(url) }); the offline fixture provider serves tests and
 * air-gapped runs. Anything that cannot be observed is UNEXECUTED, never PASS.
 */

'use strict';

const fs = require('fs');
const https = require('https');
const crypto = require('crypto');
const { makeAlert } = require('./alerts');
const { getJson } = require('./intel');
const { makeResolver } = require('./dns-checks');
const emailAuth = require('./email-auth');

const DOMAIN_SCHEMA = 'castle-gate/domain-watch/v1';
const IANA_DNS_BOOTSTRAP = 'https://data.iana.org/rdap/dns.json';
const DAY_MS = 86400000;
/** Domain expiry tiers: [days, severity]. 60/30/14/7 days (and expired). */
const DOMAIN_EXPIRY_TIERS = [[0, 'CRITICAL', 'expired'], [7, 'CRITICAL', '<= 7 days'], [14, 'HIGH', '<= 14 days'], [30, 'MEDIUM', '<= 30 days'], [60, 'LOW', '<= 60 days']];
const TRANSFER_LOCKS = ['clientTransferProhibited', 'serverTransferProhibited'];
const OTHER_LOCKS = ['clientUpdateProhibited', 'clientDeleteProhibited', 'serverUpdateProhibited', 'serverDeleteProhibited'];
const DANGER_STATUSES = { pendingTransfer: 'the domain is being transferred to another registrar', pendingDelete: 'the domain is scheduled for deletion', redemptionPeriod: 'the domain expired and is in redemption', clientHold: 'the registrar suspended the domain (it stops resolving)', serverHold: 'the registry suspended the domain (it stops resolving)', inactive: 'the domain has no delegation' };
const MAX_DKIM_SELECTORS = 10;
const MAX_TEXT_BYTES = 64 * 1024;
const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const DOMAIN_RE = new RegExp(`^(?=.{1,253}$)(?:${LABEL}\\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`);
const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9._-]{0,62})$/i;
/** Second-level public suffixes common for Castle Gate clients (operator --rdap-domain overrides). */
const MULTI_LABEL_SUFFIXES = new Set(['com.mx', 'org.mx', 'net.mx', 'edu.mx', 'gob.mx', 'co.uk', 'org.uk', 'com.br', 'com.ar', 'com.co', 'com.pe', 'com.es', 'com.au', 'co.jp', 'com.gt', 'com.sv', 'com.ec', 'com.uy', 'com.ve', 'com.cl']);

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const sortU = (a) => Array.from(new Set(a)).sort();
const lc = (s) => String(s || '').trim().toLowerCase().replace(/\.$/, '');

class DomainWatchError extends Error {}

/** Registrable domain of a host (operator can always pass --rdap-domain instead). */
function registrableDomain(host) {
  const h = lc(host);
  if (!DOMAIN_RE.test(h)) throw new DomainWatchError(`"${host}" is not a public DNS name; pass --rdap-domain <registrable domain>`);
  const labels = h.split('.');
  const two = labels.slice(-2).join('.');
  if (MULTI_LABEL_SUFFIXES.has(two)) {
    if (labels.length < 3) throw new DomainWatchError(`"${host}" is a public suffix, not a registrable domain`);
    return labels.slice(-3).join('.');
  }
  return two;
}

function validateDomain(d) {
  const v = lc(d);
  if (!DOMAIN_RE.test(v)) throw new DomainWatchError(`invalid domain "${d}"`);
  return v;
}

// ---------------------------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------------------------

function getText(urlStr, { timeoutMs = 10000, maxBytes = MAX_TEXT_BYTES } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    if (u.protocol !== 'https:') return reject(new DomainWatchError(`refusing non-https URL ${urlStr}`));
    const req = https.get(u, { agent: false, headers: { 'User-Agent': 'Castle-Gate-Monitor', Accept: 'text/plain' }, timeout: timeoutMs }, (res) => {
      const chunks = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > maxBytes) { req.destroy(new DomainWatchError(`${urlStr}: larger than ${maxBytes} bytes`)); return; } chunks.push(c); });
      res.on('end', () => (res.statusCode === 200 ? resolve(Buffer.concat(chunks).toString('utf8')) : reject(new DomainWatchError(`${urlStr}: HTTP ${res.statusCode}`))));
    });
    req.on('timeout', () => req.destroy(new DomainWatchError(`${urlStr}: timed out after ${timeoutMs} ms`)));
    req.on('error', reject);
  });
}

/** Online provider (opt-in): IANA bootstrap + registry RDAP over https, no redirects followed. */
function rdapHttpProvider({ timeoutMs = 15000, bootstrapUrl = IANA_DNS_BOOTSTRAP } = {}) {
  return {
    name: 'rdap-https',
    bootstrapUrl,
    fetchJson: (url) => getJson(url, { timeoutMs, maxBytes: 4 * 1024 * 1024 }),
    fetchText: (url) => getText(url, { timeoutMs })
  };
}

/**
 * Offline provider from a fixture document:
 * { "bootstrap": <IANA dns.json>, "rdap": { "<url>": <RDAP domain object> },
 *   "dns": { "MX <name>": [{priority, exchange}], "TXT <name>": [["chunk", ...]] },
 *   "mta_sts_policies": { "<domain>": "version: STSv1\nmode: enforce\n..." } }
 * Also returns a resolver stub answering from "dns" (ENODATA for anything absent).
 */
function fixtureProvider(source) {
  const doc = typeof source === 'string' ? JSON.parse(fs.readFileSync(source, 'utf8')) : source;
  if (!doc || typeof doc !== 'object' || !doc.bootstrap) throw new DomainWatchError('RDAP fixture needs a "bootstrap" object (IANA dns.json format)');
  const dnsMap = doc.dns || {};
  const nodata = (name) => { const e = new Error(`no data for ${name}`); e.code = 'ENODATA'; return e; };
  const resolver = {};
  for (const [fn, type] of [['resolveTxt', 'TXT'], ['resolveMx', 'MX'], ['resolveNs', 'NS']]) {
    resolver[fn] = async (name) => { const v = dnsMap[`${type} ${lc(name)}`]; if (!v) throw nodata(name); return JSON.parse(JSON.stringify(v)); };
  }
  return {
    name: `fixture:${typeof source === 'string' ? require('path').basename(source) : 'inline'}`,
    bootstrapUrl: IANA_DNS_BOOTSTRAP,
    resolver,
    async fetchJson(url) {
      if (url === IANA_DNS_BOOTSTRAP) return JSON.parse(JSON.stringify(doc.bootstrap));
      const r = (doc.rdap || {})[url];
      if (!r) throw new DomainWatchError(`${url}: HTTP 404`);
      return JSON.parse(JSON.stringify(r));
    },
    async fetchText(url) {
      const m = /^https:\/\/mta-sts\.([^/]+)\/\.well-known\/mta-sts\.txt$/.exec(url);
      const t = m && (doc.mta_sts_policies || {})[m[1]];
      if (typeof t !== 'string') throw new DomainWatchError(`${url}: HTTP 404`);
      return t;
    }
  };
}

// ---------------------------------------------------------------------------------------------
// RDAP parsing (RFC 9083, RFC 8056, RFC 9224, RFC 9537)
// ---------------------------------------------------------------------------------------------

/** RFC 9224: longest matching TLD label sequence. Returns the https base URL (with trailing /). */
function bootstrapLookup(bootstrap, domain) {
  const services = bootstrap && Array.isArray(bootstrap.services) ? bootstrap.services : null;
  if (!services) throw new DomainWatchError('RDAP bootstrap file has no "services" array');
  const labels = domain.split('.');
  for (let i = 1; i < labels.length; i++) {
    const suffix = labels.slice(i).join('.');
    for (const svc of services) {
      if (!Array.isArray(svc) || !Array.isArray(svc[0]) || !Array.isArray(svc[1])) continue;
      if (!svc[0].map(lc).includes(suffix)) continue;
      const url = svc[1].find(u => /^https:\/\//i.test(String(u)));
      if (!url) throw new DomainWatchError(`RDAP bootstrap lists no https server for .${suffix}`);
      return { tld: suffix, base: String(url).endsWith('/') ? String(url) : `${url}/` };
    }
  }
  return null;
}

/** "client transfer prohibited" (RDAP) -> "clientTransferProhibited" (EPP). */
function eppStatus(s) {
  const words = String(s || '').trim().split(/[\s_-]+/).filter(Boolean);
  if (words.length === 1) return words[0];
  return words.map((w, i) => (i === 0 ? w.toLowerCase() : w.charAt(0).toUpperCase() + w.slice(1).toLowerCase())).join('');
}

function vcardProps(entity) {
  const props = {};
  const arr = entity && Array.isArray(entity.vcardArray) && Array.isArray(entity.vcardArray[1]) ? entity.vcardArray[1] : [];
  for (const p of arr) {
    if (!Array.isArray(p) || p.length < 4) continue;
    const name = String(p[0]).toLowerCase();
    let v = p[3];
    if (name === 'adr') v = Array.isArray(v) ? v[6] : (p[1] && p[1].cc) || '';
    if (Array.isArray(v)) v = v.filter(Boolean).join(' ');
    if (!(name in props)) props[name] = String(v === undefined || v === null ? '' : v).trim();
  }
  return props;
}

function flattenEntities(list, out = []) {
  for (const e of Array.isArray(list) ? list : []) {
    if (!e || typeof e !== 'object') continue;
    out.push(e);
    flattenEntities(e.entities, out);
  }
  return out;
}

const REDACTED_RE = /redact|privacy|withheld|not disclosed|data protected|gdpr|statutory masking|proxy|whoisguard|please query|non-public/i;

/** Fingerprint of a contact (never the personal data itself); redacted => { redacted: true }. */
function contactFingerprint(entity, rdapRedactions) {
  if (!entity) return null;
  const p = vcardProps(entity);
  const fields = { fn: p.fn || '', org: p.org || '', email: (p.email || '').toLowerCase(), country: (p.adr || '').toUpperCase() };
  const values = Object.values(fields).filter(Boolean);
  const redactedByRfc9537 = rdapRedactions.some(r => /registrant|admin|tech|contact/i.test(JSON.stringify(r)));
  if (!values.length || values.every(v => REDACTED_RE.test(v)) || (redactedByRfc9537 && values.some(v => REDACTED_RE.test(v)))) return { redacted: true };
  return { redacted: false, fingerprint: sha256(JSON.stringify(fields)), org: fields.org && !REDACTED_RE.test(fields.org) ? fields.org.slice(0, 120) : null, country: fields.country.slice(0, 8) || null };
}

function parseRdapDomain(doc, domain) {
  if (!doc || typeof doc !== 'object' || (doc.objectClassName && doc.objectClassName !== 'domain')) throw new DomainWatchError('RDAP answer is not a domain object');
  if (doc.ldhName && lc(doc.ldhName) !== domain) throw new DomainWatchError(`RDAP answer is for ${lc(doc.ldhName)}, not ${domain}`);
  const entities = flattenEntities(doc.entities);
  const role = (r) => entities.find(e => Array.isArray(e.roles) && e.roles.map(lc).includes(r)) || null;
  const reg = role('registrar');
  const regProps = reg ? vcardProps(reg) : {};
  const ianaId = reg && Array.isArray(reg.publicIds) ? (reg.publicIds.find(x => /iana/i.test(String(x.type))) || {}).identifier : null;
  const ev = {};
  for (const e of Array.isArray(doc.events) ? doc.events : []) if (e && e.eventAction && e.eventDate && !(lc(e.eventAction) in ev)) ev[lc(e.eventAction)] = String(e.eventDate);
  const iso = (v) => { const t = Date.parse(v); return Number.isFinite(t) ? new Date(t).toISOString() : null; };
  const sd = doc.secureDNS || {};
  const redactions = Array.isArray(doc.redacted) ? doc.redacted : [];
  const contacts = {};
  for (const r of ['registrant', 'administrative', 'technical']) { const c = contactFingerprint(role(r), redactions); if (c) contacts[r] = c; }
  return {
    registrar: { name: (regProps.fn || regProps.org || '').slice(0, 200) || null, iana_id: ianaId !== undefined && ianaId !== null ? String(ianaId).slice(0, 20) : null },
    statuses: sortU((Array.isArray(doc.status) ? doc.status : []).map(eppStatus)),
    nameservers: sortU((Array.isArray(doc.nameservers) ? doc.nameservers : []).map(n => lc(n && (n.ldhName || n.unicodeName))).filter(Boolean)),
    dnssec: {
      delegation_signed: typeof sd.delegationSigned === 'boolean' ? sd.delegationSigned : null,
      ds: sortU((Array.isArray(sd.dsData) ? sd.dsData : []).map(x => `${x.keyTag} ${x.algorithm} ${x.digestType} ${String(x.digest || '').toLowerCase()}`))
    },
    created_at: iso(ev.registration),
    expires_at: iso(ev.expiration),
    last_changed_at: iso(ev['last changed']),
    contacts
  };
}

// ---------------------------------------------------------------------------------------------
// E-mail security records
// ---------------------------------------------------------------------------------------------

async function txt(resolver, name, errors) {
  try { return sortU((await resolver.resolveTxt(name)).map(r => (Array.isArray(r) ? r.join('') : String(r)))); } catch (e) {
    if (e && (e.code === 'ENODATA' || e.code === 'ENOTFOUND' || e.code === 'NODATA' || e.code === 'NOTFOUND')) return [];
    errors.push(`TXT ${name}: ${e.code || 'ERR'}`); return null;
  }
}

function parseMtaStsPolicy(text) {
  const out = { mode: null, max_age: null, mx: [] };
  for (const line of String(text).split(/\r?\n/)) {
    const m = /^\s*([a-z_]+)\s*:\s*(.*?)\s*$/i.exec(line);
    if (!m) continue;
    const k = m[1].toLowerCase();
    if (k === 'mode') out.mode = m[2].toLowerCase();
    else if (k === 'max_age') out.max_age = /^\d+$/.test(m[2]) ? Number(m[2]) : null;
    else if (k === 'mx') out.mx.push(m[2].toLowerCase());
  }
  out.mx = sortU(out.mx);
  return out;
}

function dkimSummary(records) {
  return records.filter(r => /(^|;)\s*(v=DKIM1|p=)/i.test(r)).map(r => {
    const tag = (n) => { const m = new RegExp(`(?:^|;)\\s*${n}=([^;]*)`, 'i').exec(r); return m ? m[1].replace(/\s+/g, '') : null; };
    const p = tag('p');
    return p === '' ? 'revoked (p= empty)' : `k=${(tag('k') || 'rsa').toLowerCase()} p_sha256=${p ? sha256(p).slice(0, 32) : 'none'}`;
  });
}

async function snapshotEmail(domain, resolver, provider, selectors) {
  const errors = [];
  let mx = null;
  try { mx = sortU((await resolver.resolveMx(domain)).map(m => `${m.priority} ${lc(m.exchange)}`)); } catch (e) {
    if (e && ['ENODATA', 'ENOTFOUND', 'NODATA', 'NOTFOUND'].includes(e.code)) mx = []; else errors.push(`MX ${domain}: ${e.code || 'ERR'}`);
  }
  const apexTxt = await txt(resolver, domain, errors);
  const dmarc = await txt(resolver, `_dmarc.${domain}`, errors);
  const sts = await txt(resolver, `_mta-sts.${domain}`, errors);
  const tlsrpt = await txt(resolver, `_smtp._tls.${domain}`, errors);
  const dkim = {};
  for (const s of selectors) { const r = await txt(resolver, `${s}._domainkey.${domain}`, errors); dkim[s] = r === null ? null : dkimSummary(r); }
  const stsTxt = sts === null ? null : sts.filter(t => /^v=STSv1\b/i.test(t));
  let policy = null;
  if (stsTxt && stsTxt.length && provider && typeof provider.fetchText === 'function') {
    try { policy = parseMtaStsPolicy(await provider.fetchText(`https://mta-sts.${domain}/.well-known/mta-sts.txt`)); } catch (e) { errors.push(`MTA-STS policy: ${String(e.message).slice(0, 120)}`); }
  }
  const records = {
    MX: mx,
    SPF: apexTxt === null ? null : apexTxt.filter(t => /^v=spf1\b/i.test(t)),
    DMARC: dmarc === null ? null : dmarc.filter(t => /^v=DMARC1\b/i.test(t)),
    DKIM: dkim,
    MTA_STS: stsTxt,
    MTA_STS_POLICY: policy,
    TLS_RPT: tlsrpt === null ? null : tlsrpt.filter(t => /^v=TLSRPTv1\b/i.test(t))
  };
  const anyNull = ['MX', 'SPF', 'DMARC', 'MTA_STS', 'TLS_RPT'].some(k => records[k] === null) || Object.values(dkim).some(v => v === null);
  // Recursive SPF lookup count (RFC 7208 §4.6.4), bounded by email-auth MAX_SPF_QUERIES TXT queries.
  let spfAnalysis = null;
  if (records.SPF && records.SPF.length === 1) {
    try { spfAnalysis = await emailAuth.countSpfLookups(records.SPF[0], resolver); } catch (e) { spfAnalysis = { count: null, complete: false, exceeded: false, unresolved: [], error: String(e.message).slice(0, 120) }; }
  }
  return { status: anyNull && errors.length ? 'PARTIAL' : 'OBSERVED', records, spf_analysis: spfAnalysis, errors: errors.slice(0, 20) };
}

// ---------------------------------------------------------------------------------------------
// Observation + evaluation
// ---------------------------------------------------------------------------------------------

/**
 * @param {{domain, provider, resolver?, dnsServers?, dkimSelectors?, now?}} opts
 * @returns {Promise<Object>} domain-watch observation (not yet "accepted": see evaluateDomainWatch)
 */
async function observeDomain(opts) {
  const now = () => (opts.now ? opts.now() : Date.now());
  const domain = validateDomain(opts.domain);
  const selectors = sortU((opts.dkimSelectors || []).map(s => String(s).toLowerCase()));
  if (selectors.length > MAX_DKIM_SELECTORS) throw new DomainWatchError(`at most ${MAX_DKIM_SELECTORS} DKIM selectors`);
  for (const s of selectors) if (!SELECTOR_RE.test(s)) throw new DomainWatchError(`invalid DKIM selector "${s}"`);
  const provider = opts.provider;
  if (!provider || typeof provider.fetchJson !== 'function') throw new DomainWatchError('no RDAP provider (use --rdap or --rdap-fixture)');
  const observedAt = new Date(now()).toISOString();
  let rdap;
  try {
    const bootstrap = await provider.fetchJson(provider.bootstrapUrl || IANA_DNS_BOOTSTRAP);
    const svc = bootstrapLookup(bootstrap, domain);
    if (!svc) rdap = { status: 'UNEXECUTED', reason: `no RDAP service is registered for this TLD in the IANA bootstrap (publication ${bootstrap && bootstrap.publication})` };
    else {
      const url = `${svc.base}domain/${encodeURIComponent(domain)}`;
      const doc = await provider.fetchJson(url);
      rdap = { status: 'OBSERVED', source_url: url, tld: svc.tld, bootstrap_publication: bootstrap.publication || null, response_sha256: sha256(JSON.stringify(doc)), ...parseRdapDomain(doc, domain) };
    }
  } catch (e) {
    rdap = { status: 'UNEXECUTED', reason: String(e && e.message ? e.message : e).slice(0, 200) };
  }
  const resolver = opts.resolver || provider.resolver || makeResolver(opts.dnsServers);
  let email;
  try { email = await snapshotEmail(domain, resolver, provider, selectors); } catch (e) { email = { status: 'UNEXECUTED', reason: String(e.message).slice(0, 200), records: null, errors: [] }; }
  email.grade = emailAuth.gradeEmail(email, selectors);
  return { schema: DOMAIN_SCHEMA, domain, provider: provider.name || null, dkim_selectors: selectors, observed_at: observedAt, finished_at: new Date(now()).toISOString(), rdap, email };
}

const diff = (a, b) => ({ added: (b || []).filter(x => !(a || []).includes(x)), removed: (a || []).filter(x => !(b || []).includes(x)) });

/**
 * Alerts for the current domain observation against the accepted reference (or null: first run).
 * Expiry tiers need no reference. Returns { alerts, drift: boolean }.
 */
function evaluateDomainWatch(ref, cur, nowMs) {
  const alerts = [];
  let drift = false;
  const D = cur.domain;
  const add = (a, isDrift = true) => { alerts.push(makeAlert(a)); if (isDrift) drift = true; };
  const r = cur.rdap; const rr = ref && ref.rdap && ref.rdap.status === 'OBSERVED' ? ref.rdap : null;
  const STD = ['RFC 9083 (RDAP)', 'ICANN Transfer Policy'];
  if (r && r.status === 'OBSERVED') {
    if (r.expires_at) {
      const days = Math.floor((Date.parse(r.expires_at) - nowMs) / DAY_MS);
      const tier = DOMAIN_EXPIRY_TIERS.find(([lim]) => days <= lim);
      if (tier) add({ type: 'domain-expiry', severity: tier[1], subject: D, title: `Domain ${D} ${tier[2] === 'expired' ? 'has EXPIRED' : `expires in ${days} days`} (${tier[2]} tier)`, evidence: { days_left: days, expires_at: r.expires_at, registrar: r.registrar }, standards: STD, action: 'Renew the domain at the registrar now and enable auto-renew; an expired domain can be lost or taken over.' }, false);
    }
    for (const s of r.statuses) if (DANGER_STATUSES[s] && !(rr && rr.statuses.includes(s))) add({ type: 'domain-status-danger', severity: 'CRITICAL', subject: `${D}|${s}`, title: `Domain ${D} has status ${s}: ${DANGER_STATUSES[s]}`, evidence: { status: s, statuses: r.statuses }, standards: STD.concat(['RFC 8056']), action: 'Call the registrar immediately; if you did not request it, report a hijack attempt.' });
    if (!r.statuses.some(s => TRANSFER_LOCKS.includes(s)) && !(rr && rr.statuses.some(s => TRANSFER_LOCKS.includes(s)))) add({ type: 'domain-transfer-lock-absent', severity: 'MEDIUM', subject: D, title: `Domain ${D} has no transfer lock (clientTransferProhibited)`, evidence: { statuses: r.statuses }, standards: STD, action: 'Ask the registrar to enable the transfer lock (and registry lock if offered).' }, false);
    if (rr) {
      const regChanged = (rr.registrar.iana_id || rr.registrar.name) !== (r.registrar.iana_id || r.registrar.name) || (rr.registrar.iana_id && r.registrar.iana_id && rr.registrar.iana_id !== r.registrar.iana_id);
      if (regChanged) add({ type: 'domain-registrar-changed', severity: 'CRITICAL', subject: `${D}|${r.registrar.iana_id || r.registrar.name}`, title: `Registrar of ${D} changed: ${rr.registrar.name || '?'} (IANA ${rr.registrar.iana_id || '?'}) -> ${r.registrar.name || '?'} (IANA ${r.registrar.iana_id || '?'})`, evidence: { before: rr.registrar, now: r.registrar }, standards: STD, action: 'If you did not transfer the domain, this is a hijack: contact both registrars and the registry now.' });
      const hadLock = rr.statuses.filter(s => TRANSFER_LOCKS.includes(s));
      const lostLock = hadLock.filter(s => !r.statuses.includes(s));
      if (lostLock.length) add({ type: 'domain-transfer-lock-removed', severity: 'CRITICAL', subject: `${D}|${lostLock.join(',')}`, title: `Transfer lock removed from ${D} (${lostLock.join(', ')}): the domain can now be moved to another registrar`, evidence: { removed: lostLock, statuses_before: rr.statuses, statuses_now: r.statuses }, standards: STD.concat(['RFC 8056']), action: 'Re-enable the lock at the registrar unless you are transferring the domain on purpose.' });
      const lostOther = OTHER_LOCKS.filter(s => rr.statuses.includes(s) && !r.statuses.includes(s));
      if (lostOther.length) add({ type: 'domain-lock-removed', severity: 'HIGH', subject: `${D}|${lostOther.join(',')}`, title: `Protection status removed from ${D}: ${lostOther.join(', ')}`, evidence: { removed: lostOther }, standards: STD });
      const ns = diff(rr.nameservers, r.nameservers);
      if (ns.added.length || ns.removed.length) add({ type: 'domain-nameservers-changed', severity: 'CRITICAL', subject: `${D}|${r.nameservers.join(',')}`, title: `Name servers of ${D} changed at the registry (+${ns.added.join(', ') || '-'} / -${ns.removed.join(', ') || '-'})`, evidence: { ...ns, before: rr.nameservers, now: r.nameservers }, standards: STD, action: 'Unless you migrated DNS, someone controls where the domain points: lock the account and restore the name servers.' });
      if (rr.dnssec.delegation_signed === true && r.dnssec.delegation_signed === false) add({ type: 'domain-dnssec-disabled', severity: 'HIGH', subject: D, title: `DNSSEC was turned off for ${D} (delegation no longer signed)`, evidence: { before: rr.dnssec, now: r.dnssec }, standards: ['RFC 4033'] });
      else if (r.dnssec.delegation_signed && JSON.stringify(rr.dnssec.ds) !== JSON.stringify(r.dnssec.ds)) add({ type: 'domain-dnssec-ds-changed', severity: 'MEDIUM', subject: `${D}|${r.dnssec.ds.join(',')}`, title: `DNSSEC DS records of ${D} changed (key rollover?)`, evidence: diff(rr.dnssec.ds, r.dnssec.ds), standards: ['RFC 4034'] });
      for (const [role, c] of Object.entries(r.contacts || {})) {
        const b = (rr.contacts || {})[role];
        if (c && b && !c.redacted && !b.redacted && c.fingerprint !== b.fingerprint) add({ type: 'domain-contact-changed', severity: 'HIGH', subject: `${D}|${role}|${c.fingerprint.slice(0, 16)}`, title: `The ${role} contact of ${D} changed at the registry`, evidence: { role, before: { org: b.org, country: b.country }, now: { org: c.org, country: c.country } }, standards: STD, action: 'Confirm the change with the domain owner; a changed registrant e-mail is a classic first step of a hijack.' });
      }
      if (rr.expires_at && r.expires_at && Date.parse(r.expires_at) > Date.parse(rr.expires_at)) add({ type: 'domain-renewed', severity: 'INFO', subject: `${D}|${r.expires_at}`, title: `Domain ${D} renewed until ${r.expires_at.slice(0, 10)}`, evidence: { before: rr.expires_at, now: r.expires_at } }, false);
    }
  } else if (rr) {
    add({ type: 'monitoring-gap', severity: 'LOW', subject: 'rdap', title: `RDAP for ${D} could not be read this run (${r ? r.reason : 'not run'})`, evidence: { reason: r ? r.reason : null } }, false);
  }

  const e = cur.email; const er = ref && ref.email && ref.email.records ? ref.email.records : null;
  if (e && e.records && er) {
    const EM = ['RFC 7208 (SPF)', 'RFC 7489 (DMARC)', 'RFC 6376 (DKIM)', 'RFC 8461 (MTA-STS)', 'RFC 8460 (TLS-RPT)'];
    const rec = (k, sev, detail, a, extra = {}) => add({ type: k === 'MX' ? 'mx-changed' : 'email-security-drift', severity: sev, subject: `${D}|${k}|${a.added.join(',')}|${a.removed.join(',')}`, title: `${k} of ${D}: ${detail} (+${a.added.join(', ') || '-'} / -${a.removed.join(', ') || '-'})`, evidence: { record: k, ...a, ...extra }, standards: EM, action: 'Confirm the change with whoever manages the e-mail; unexplained changes let others send as, or receive mail for, the domain.' });
    for (const k of ['MX', 'SPF', 'DMARC', 'MTA_STS', 'TLS_RPT']) {
      if (e.records[k] === null || er[k] === null || er[k] === undefined) continue;
      const a = diff(er[k], e.records[k]);
      if (!a.added.length && !a.removed.length) continue;
      let sev = { MX: 'HIGH', SPF: 'MEDIUM', DMARC: 'MEDIUM', MTA_STS: 'MEDIUM', TLS_RPT: 'LOW' }[k];
      let detail = `${k} changed`;
      if (k === 'MX') detail = 'mail servers changed (mail for the domain may go elsewhere)';
      if (k === 'SPF' && er.SPF.length && !e.records.SPF.length) { sev = 'HIGH'; detail = 'SPF record removed'; }
      if (k === 'SPF' && e.records.SPF.some(x => /[+?]all\b/i.test(x)) && !er.SPF.some(x => /[+?]all\b/i.test(x))) { sev = 'HIGH'; detail = 'SPF now ends in +all/?all (anyone may send as the domain)'; }
      if (k === 'DMARC' && er.DMARC.length && !e.records.DMARC.length) { sev = 'HIGH'; detail = 'DMARC record removed: the domain can be spoofed in e-mail'; }
      if (k === 'DMARC' && e.records.DMARC.length && er.DMARC.some(x => /p=(reject|quarantine)/i.test(x)) && e.records.DMARC.every(x => /p=none/i.test(x))) { sev = 'HIGH'; detail = 'DMARC policy downgraded to p=none'; }
      if (k === 'MTA_STS' && er.MTA_STS.length && !e.records.MTA_STS.length) detail = 'MTA-STS removed';
      rec(k, sev, detail, a);
    }
    for (const [s, v] of Object.entries(e.records.DKIM || {})) {
      const b = (er.DKIM || {})[s];
      if (!v || !b) continue;
      const a = diff(b, v);
      if (!a.added.length && !a.removed.length) continue;
      rec(`DKIM ${s}`, b.length && !v.length ? 'HIGH' : 'MEDIUM', b.length && !v.length ? `DKIM selector ${s} removed (signed mail will fail)` : `DKIM key for selector ${s} changed (rotation?)`, a);
    }
    const pb = er.MTA_STS_POLICY; const pc = e.records.MTA_STS_POLICY;
    if (pb && pc && pb.mode === 'enforce' && pc.mode !== 'enforce') rec('MTA-STS policy', 'HIGH', `MTA-STS mode downgraded enforce -> ${pc.mode}`, { added: [String(pc.mode)], removed: ['enforce'] });
  }
  // E-mail authentication grading (castle-gate/monitor/email-auth.js): posture every run, weakening vs the accepted state.
  if (e && e.records) {
    emailAuth.postureAlerts(D, e.grade || emailAuth.gradeEmail(e, cur.dkim_selectors || []), add);
    if (er) emailAuth.weakenedAlerts(D, er, e.records, add);
  }
  return { alerts, drift };
}

/** Latest accepted domain-watch observation in verified history entries (newest first). */
function acceptedReference(previousEntries, domain) {
  for (let i = previousEntries.length - 1; i >= 0; i--) {
    const d = previousEntries[i].observation && previousEntries[i].observation.domain;
    if (d && d.schema === DOMAIN_SCHEMA && d.domain === domain && d.accepted === true) return d;
  }
  return null;
}

/**
 * Observe + evaluate against the verified history. opts.accept (operator) marks this observation
 * as the new accepted state. Returns { observation, alerts }.
 */
async function runDomainWatch(opts) {
  const cur = await observeDomain(opts);
  const ref = acceptedReference(opts.previousEntries || [], cur.domain);
  const nowMs = Date.parse(cur.finished_at);
  const { alerts, drift } = evaluateDomainWatch(ref, cur, nowMs);
  const complete = cur.rdap.status === 'OBSERVED' && cur.email.status === 'OBSERVED';
  if (opts.accept && complete) { cur.accepted = true; cur.accepted_reason = 'operator-accepted (--rdap-accept)'; } else if (!ref && complete) { cur.accepted = true; cur.accepted_reason = 'first-observation (trust on first use)'; } else if (ref && complete && !drift) { cur.accepted = true; cur.accepted_reason = 'no-drift'; } else { cur.accepted = false; cur.accepted_reason = !complete ? 'incomplete observation' : 'drift pending operator review'; }
  cur.reference_observed_at = ref ? ref.observed_at : null;
  return { observation: cur, alerts };
}

module.exports = {
  DOMAIN_SCHEMA, IANA_DNS_BOOTSTRAP, DOMAIN_EXPIRY_TIERS, DomainWatchError,
  registrableDomain, rdapHttpProvider, fixtureProvider, bootstrapLookup, eppStatus, parseRdapDomain, parseMtaStsPolicy,
  observeDomain, evaluateDomainWatch, acceptedReference, runDomainWatch
};
