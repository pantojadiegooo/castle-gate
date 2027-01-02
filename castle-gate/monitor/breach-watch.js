/**
 * Castle Gate Monitor — breach exposure of the client's e-mail domains (opt-in: `check_breaches`).
 *
 * Provider interface: { name, domainSearch(domain) -> Promise<{ breaches: [{ name, date, count }] }> }.
 * The only online provider is Have I Been Pwned's domain search (API v3,
 * GET https://haveibeenpwned.com/api/v3/breacheddomain/{domain}, header `hibp-api-key`). HIBP only
 * answers for domains the owner verified in the HIBP dashboard and needs a paid key; its answer
 * maps each e-mail ALIAS (local part) to breach names. Castle Gate converts that answer to counts
 * per breach INSIDE the provider, before anything else sees it: no alias, local part or address is
 * ever returned, stored, logged, alerted or shown. Breach dates come from HIBP's public breach
 * metadata (GET /api/v3/breach/{name}, at most MAX_META lookups); when unavailable the date is null.
 *
 * Scope: only domains listed in the signed config's `authorized_breach_domains` are queried; any
 * other domain is refused. The key is read from the environment only (CASTLE_GATE_HIBP_API_KEY)
 * and never written anywhere. No key / no authorized domain / HTTP error => UNEXECUTED.
 */

'use strict';

const https = require('https');
const { makeAlert } = require('./alerts');

const BREACH_SCHEMA = 'castle-gate/breach-watch/v1';
const HIBP_BASE = 'https://haveibeenpwned.com/api/v3';
const MAX_DOMAINS = 5;
const MAX_BREACHES = 500;
const MAX_META = 25;
const MAX_BYTES = 8 * 1024 * 1024;
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
/** HIBP breach names are short identifiers ("Adobe", "LinkedIn2021"); anything else is dropped. */
const BREACH_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._()'&+-]{0,63}$/;

class BreachWatchError extends Error {}

const safeName = (n) => (typeof n === 'string' && BREACH_NAME_RE.test(n) && !n.includes('@') ? n : null);

/**
 * HIBP domain-search answer {alias: [breachName, ...]} -> [{ name, count }] sorted by name.
 * The aliases are only iterated, never copied; names that do not look like breach names are
 * dropped (so a malformed answer cannot smuggle an address through).
 */
function countsFromAliasMap(doc) {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new BreachWatchError('breach provider answer is not an object');
  const counts = new Map();
  for (const list of Object.values(doc)) {
    if (!Array.isArray(list)) continue;
    for (const raw of new Set(list)) { const n = safeName(raw); if (n) counts.set(n, (counts.get(n) || 0) + 1); }
    if (counts.size > MAX_BREACHES) break;
  }
  return Array.from(counts, ([name, count]) => ({ name, count })).sort((a, b) => a.name.localeCompare(b.name));
}

function httpsGetJson(url, headers, { timeoutMs = 15000 } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { agent: false, timeout: timeoutMs, headers: { 'User-Agent': 'Castle-Gate-Monitor', Accept: 'application/json', ...headers } }, (res) => {
      const chunks = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > MAX_BYTES) { req.destroy(new BreachWatchError('answer too large')); return; } chunks.push(c); });
      res.on('end', () => {
        if (res.statusCode === 404) return resolve({ status: 404, json: null });
        if (res.statusCode !== 200) return resolve({ status: res.statusCode, json: null });
        try { resolve({ status: 200, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) }); } catch (e) { reject(new BreachWatchError('malformed JSON')); }
      });
    });
    req.on('timeout', () => req.destroy(new BreachWatchError('timeout')));
    req.on('error', (e) => reject(new BreachWatchError(e.code || 'network error')));
  });
}

const HIBP_STATUS = { 400: 'bad request (domain format)', 401: 'unauthorised (key invalid or missing)', 403: 'forbidden (domain not verified in the HIBP dashboard for this key, or no user agent)', 429: 'rate limited', 503: 'service unavailable' };

/**
 * HIBP v3 domain search. `transport(url, headers) -> Promise<{status, json}>` is injectable (tests
 * use a local fake; nothing reaches HIBP in tests). Errors carry only the HTTP status, never the
 * key or the answer body.
 */
function hibpProvider(key, { transport = httpsGetJson, base = HIBP_BASE, maxMeta = MAX_META } = {}) {
  if (!key) throw new BreachWatchError('CASTLE_GATE_HIBP_API_KEY is not set');
  const scrub = (m) => String(m || '').split(key).join('<key>').slice(0, 160);
  return {
    name: 'hibp-v3-domain-search',
    async domainSearch(domain) {
      let r;
      try { r = await transport(`${base}/breacheddomain/${encodeURIComponent(domain)}`, { 'hibp-api-key': key }); } catch (e) { throw new BreachWatchError(`HIBP: ${scrub(e.message)}`); }
      if (r.status === 404) return { breaches: [] };
      if (r.status !== 200) throw new BreachWatchError(`HIBP: HTTP ${r.status} ${HIBP_STATUS[r.status] || ''}`.trim());
      const counts = countsFromAliasMap(r.json); // aliases end here
      r = null;
      let meta = 0;
      for (const b of counts) {
        b.date = null;
        if (meta >= maxMeta) continue;
        meta++;
        try {
          const m = await transport(`${base}/breach/${encodeURIComponent(b.name)}`, {});
          if (m.status === 200 && m.json && typeof m.json.BreachDate === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(m.json.BreachDate)) b.date = m.json.BreachDate;
        } catch (e) { /* date stays null */ }
      }
      return { breaches: counts };
    }
  };
}

/** Offline provider: { "<domain>": { "<alias>": ["Breach", ...] } } (the HIBP answer shape) or { "<domain>": { "breaches": [...] } }. */
function fixtureBreachProvider(source) {
  const doc = typeof source === 'string' ? JSON.parse(require('fs').readFileSync(source, 'utf8')) : source;
  return {
    name: 'fixture',
    async domainSearch(domain) {
      const d = doc[domain];
      if (d === undefined) return { breaches: [] };
      if (d && Array.isArray(d.breaches)) return { breaches: d.breaches.map(b => ({ name: safeName(b.name), date: typeof b.date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(b.date) ? b.date : null, count: Number.isInteger(b.count) && b.count >= 0 ? b.count : 0 })).filter(b => b.name) };
      const counts = countsFromAliasMap(d);
      const dates = doc.__dates || {};
      return { breaches: counts.map(b => ({ ...b, date: dates[b.name] || null })) };
    }
  };
}

/** Sanitises whatever a provider returned to [{name, date, count}] (defence in depth). */
function sanitize(breaches) {
  if (!Array.isArray(breaches)) throw new BreachWatchError('provider returned no breaches array');
  return breaches.map(b => ({ name: safeName(b && b.name), date: b && typeof b.date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(b.date) ? b.date : null, count: b && Number.isInteger(b.count) && b.count >= 0 ? b.count : 0 })).filter(b => b.name).slice(0, MAX_BREACHES);
}

/**
 * @param {{config, provider?, env?, now?, previous?}} opts  config: normalized monitor config.
 * @returns {Promise<Object>} observation (castle-gate/breach-watch/v1)
 */
async function observeBreaches(opts) {
  const config = opts.config || {};
  const observedAt = new Date(opts.now ? opts.now() : Date.now()).toISOString();
  const authorized = (config.authorized_breach_domains || []).map(d => String(d).toLowerCase());
  const requested = (opts.domains || authorized).map(d => String(d).toLowerCase());
  const base = { schema: BREACH_SCHEMA, observed_at: observedAt, authorized_domains: authorized };
  if (!config.check_breaches) return { ...base, status: 'UNEXECUTED', reason: 'check_breaches is off', domains: [] };
  if (!authorized.length) return { ...base, status: 'UNEXECUTED', reason: 'no authorized_breach_domains in the signed monitor config', domains: [] };
  let provider = opts.provider || null;
  let providerReason = null;
  if (!provider) {
    const env = opts.env || process.env;
    try { provider = hibpProvider(env.CASTLE_GATE_HIBP_API_KEY); } catch (e) { providerReason = e.message; }
  }
  const domains = [];
  for (const d of requested.slice(0, MAX_DOMAINS)) {
    if (!DOMAIN_RE.test(d) || !authorized.includes(d)) { domains.push({ domain: DOMAIN_RE.test(d) ? d : '(invalid)', status: 'REFUSED', reason: 'domain is not listed in authorized_breach_domains' }); continue; }
    if (!provider) { domains.push({ domain: d, status: 'UNEXECUTED', reason: providerReason }); continue; }
    try {
      const r = await provider.domainSearch(d);
      const breaches = sanitize(r && r.breaches);
      domains.push({ domain: d, status: 'OBSERVED', provider: provider.name, breaches, breach_count: breaches.length, exposed_accounts_total: breaches.reduce((s, b) => s + b.count, 0) });
    } catch (e) { domains.push({ domain: d, status: 'UNEXECUTED', provider: provider.name, reason: String(e.message).slice(0, 160) }); }
  }
  const ok = domains.filter(x => x.status === 'OBSERVED').length;
  const status = !ok ? 'UNEXECUTED' : (ok < domains.length ? 'PARTIAL' : 'OBSERVED');
  return { ...base, status, provider: provider ? provider.name : null, reason: !ok ? (domains.map(x => x.reason).filter(Boolean)[0] || 'nothing observed') : null, domains };
}

/** Known (domain|breach) pairs from the previous verified breach observations. */
function knownBreaches(previousEntries) {
  const known = new Set();
  for (const e of previousEntries || []) {
    const b = e.observation && e.observation.breaches;
    if (!b || b.schema !== BREACH_SCHEMA) continue;
    for (const d of b.domains || []) if (d.status === 'OBSERVED') for (const x of d.breaches || []) known.add(`${d.domain}|${x.name}`);
  }
  return known;
}

/** `breach-exposure-new` HIGH for each breach not seen in any previous verified run (counts only). */
function evaluateBreaches(obs, known) {
  const alerts = [];
  for (const d of obs.domains || []) {
    if (d.status !== 'OBSERVED') continue;
    for (const b of d.breaches) {
      if (known.has(`${d.domain}|${b.name}`)) continue;
      alerts.push(makeAlert({ type: 'breach-exposure-new', severity: 'HIGH', subject: `${d.domain}|${b.name}`, title: `${b.count} account(s) at ${d.domain} appear in the "${b.name}" breach${b.date ? ` (${b.date})` : ''}`, evidence: { domain: d.domain, breach: b.name, breach_date: b.date, accounts: b.count, provider: d.provider }, standards: ['OWASP ASVS V2 (credential stuffing)', 'NIST SP 800-63B §5.1.1.2'], action: 'Have the affected staff change that password everywhere it was reused and turn on two-factor sign-in; the owner sees which accounts in the HIBP dashboard, Castle Gate never stores them.' }));
    }
  }
  return alerts;
}

async function runBreachWatch(opts) {
  const obs = await observeBreaches(opts);
  return { observation: obs, alerts: evaluateBreaches(obs, knownBreaches(opts.previousEntries)) };
}

module.exports = { BREACH_SCHEMA, BreachWatchError, countsFromAliasMap, hibpProvider, fixtureBreachProvider, observeBreaches, evaluateBreaches, knownBreaches, runBreachWatch, sanitize };
