/**
 * Castle Gate Monitor — pluggable external intelligence: Certificate Transparency and blocklists.
 *
 * CT provider:        { name, query(domain) -> Promise<Array<{id, issuer, not_before, not_after, serial, names, logged_at}>> }
 *   - crtshProvider(): crt.sh JSON (opt-in, online).   - fixtureCtProvider(file): offline/tests.
 * Blocklist provider: { name, check(urls) -> Promise<{matches: Array<{url, threat}>}> }
 *   - Google Web Risk (commercial use) with CASTLE_GATE_WEB_RISK_API_KEY,
 *   - Google Safe Browsing v4 Lookup (non-commercial terms) with CASTLE_GATE_SAFE_BROWSING_API_KEY,
 *   - fixtureBlocklistProvider(file) for offline use/tests,
 *   - abuse.ch URLhaus (opt-in, CASTLE_GATE_URLHAUS_AUTH_KEY; transport injected, see urlhausProvider).
 * blocklistProviderSet() + runBlocklists() check several URLs (home, watched pages, apex, www)
 * against every configured provider and record each provider's own status.
 * No key / no provider => the check is UNEXECUTED (never PASS). Keys are read from the environment
 * only and are never written to the observation, the history or any log.
 */

'use strict';

const fs = require('fs');
const https = require('https');
const { getJson } = require('./intel');

const CA_BY_CAA = [
  [/^letsencrypt\.org$/i, /Let's Encrypt|ISRG/i],
  [/^pki\.goog$/i, /Google Trust Services/i],
  [/^digicert\.com$/i, /DigiCert|GeoTrust|RapidSSL|Thawte/i],
  [/^(sectigo\.com|comodoca\.com|comodo\.com|usertrust\.com)$/i, /Sectigo|COMODO|USERTrust/i],
  [/^(amazon\.com|amazontrust\.com|awstrust\.com|amazonaws\.com)$/i, /Amazon/i],
  [/^globalsign\.com$/i, /GlobalSign/i],
  [/^ssl\.com$/i, /SSL\.com/i],
  [/^zerossl\.com$/i, /ZeroSSL/i],
  [/^buypass\.(com|no)$/i, /Buypass/i],
  [/^(godaddy\.com|starfieldtech\.com)$/i, /GoDaddy|Starfield/i],
  [/^entrust\.net$/i, /Entrust/i],
  [/^microsoft\.com$/i, /Microsoft/i]
];

/** Does an issuer DN belong to one of the CAs authorized by CAA "issue" values? null = undecidable. */
function issuerAuthorizedByCaa(issuer, caaRecords) {
  const issue = (caaRecords || []).map(r => r.split(' ')).filter(p => p[1] === 'issue' || p[1] === 'issuewild').map(p => (p[2] || '').split(';')[0].trim());
  if (!issue.length) return null;
  if (issue.every(v => v === '')) return false; // issue ";" => nobody may issue
  let known = false;
  for (const v of issue) {
    const row = CA_BY_CAA.find(([d]) => d.test(v));
    if (!row) continue;
    known = true;
    if (row[1].test(issuer)) return true;
  }
  return known ? false : null;
}

function normalizeCtEntry(e) {
  return {
    id: String(e.id !== undefined ? e.id : (e.serial_number || e.serial || '')),
    issuer: String(e.issuer_name || e.issuer || ''),
    not_before: e.not_before || null,
    not_after: e.not_after || null,
    serial: String(e.serial_number || e.serial || ''),
    names: Array.from(new Set(String(Array.isArray(e.names) ? e.names.join('\n') : (e.name_value || e.common_name || '')).split(/\n/).map(s => s.trim().toLowerCase()).filter(Boolean))).sort(),
    logged_at: e.entry_timestamp || e.logged_at || null
  };
}

function crtshProvider({ timeoutMs = 20000 } = {}) {
  return {
    name: 'crt.sh',
    async query(domain) {
      const j = await getJson(`https://crt.sh/?q=${encodeURIComponent(domain)}&output=json&exclude=expired`, { timeoutMs, maxBytes: 20 * 1024 * 1024 });
      if (!Array.isArray(j)) throw new Error('crt.sh returned a non-array');
      return j.slice(0, 5000).map(normalizeCtEntry);
    }
  };
}

function fixtureCtProvider(file) {
  return {
    name: `fixture:${require('path').basename(file)}`,
    async query(domain) {
      const j = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (domain.includes('%')) { // crt.sh-style LIKE pattern (used by the look-alike watch): every entry whose names match
        const re = new RegExp(`^${domain.split('%').map(x => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`, 'i');
        const all = Array.isArray(j) ? j : [].concat(...Object.values(j).filter(Array.isArray));
        return all.map(normalizeCtEntry).filter(e => e.names.some(n => re.test(n)));
      }
      const list = Array.isArray(j) ? j : (j[domain] || []);
      return list.map(normalizeCtEntry).filter(e => !e.names.length || e.names.some(n => n === domain || n === `*.${domain.split('.').slice(1).join('.')}` || n.endsWith(`.${domain}`) || domain.endsWith(n.replace(/^\*\./, '.'))));
    }
  };
}

function postJson(url, body, timeoutMs) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(body);
    const req = https.request(url, { method: 'POST', agent: false, timeout: timeoutMs, headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data), 'User-Agent': 'Castle-Gate-Monitor' } }, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        if (res.statusCode !== 200) return reject(new Error(`HTTP ${res.statusCode}`));
        try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch (e) { reject(new Error('malformed JSON')); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end(data);
  });
}

function webRiskProvider(key, { timeoutMs = 10000 } = {}) {
  return {
    name: 'google-web-risk',
    async check(urls) {
      const matches = [];
      for (const u of urls.slice(0, 10)) {
        const qs = ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'].map(t => `threatTypes=${t}`).join('&');
        let j;
        try { j = await getJson(`https://webrisk.googleapis.com/v1/uris:search?${qs}&uri=${encodeURIComponent(u)}&key=${encodeURIComponent(key)}`, { timeoutMs }); } catch (e) { throw new Error(String(e.message).replace(key, '<key>')); }
        if (j && j.threat) matches.push({ url: u, threat: (j.threat.threatTypes || []).join(',') });
      }
      return { matches };
    }
  };
}

function safeBrowsingProvider(key, { timeoutMs = 10000 } = {}) {
  return {
    name: 'google-safe-browsing-v4',
    async check(urls) {
      let j;
      try {
        j = await postJson(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(key)}`, {
          client: { clientId: 'castle-gate-monitor', clientVersion: '1' },
          threatInfo: { threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'], platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: urls.slice(0, 50).map(url => ({ url })) }
        }, timeoutMs);
      } catch (e) { throw new Error(String(e.message).replace(key, '<key>')); }
      return { matches: (j.matches || []).map(m => ({ url: m.threat && m.threat.url, threat: m.threatType })) };
    }
  };
}

function fixtureBlocklistProvider(file) {
  return {
    name: `fixture:${require('path').basename(file)}`,
    async check(urls) {
      const j = JSON.parse(fs.readFileSync(file, 'utf8'));
      const listed = new Map((j.listed || []).map(x => [x.url, x.threat || 'LISTED']));
      return { matches: urls.filter(u => listed.has(u)).map(u => ({ url: u, threat: listed.get(u) })) };
    }
  };
}

/**
 * abuse.ch URLhaus lookup (opt-in: config `check_urlhaus` + env CASTLE_GATE_URLHAUS_AUTH_KEY).
 * URLhaus requires an Auth-Key header on its API. The exact endpoint and answer shape are NOT
 * hard-coded here: nothing in this repository pins them, and Castle Gate does not guess a
 * third-party API. The provider therefore delegates the HTTP exchange to an injected
 * `transport(url, { authKey }) -> Promise<{ listed: boolean, threat?: string }>`.
 * TODO(urlhaus): add the online transport once the endpoint/answer shape is confirmed against
 * abuse.ch's current API documentation (and its terms of use for commercial monitoring).
 * Without a transport the check throws => UNEXECUTED (never "not listed").
 */
function urlhausProvider(authKey, { transport = null, maxUrls = 20 } = {}) {
  if (!authKey) throw new Error('URLhaus needs CASTLE_GATE_URLHAUS_AUTH_KEY');
  return {
    name: 'abuse.ch-urlhaus',
    async check(urls) {
      if (typeof transport !== 'function') throw new Error('URLhaus online transport not implemented yet (TODO: confirm the abuse.ch API endpoint); no lookup was made');
      const matches = [];
      for (const u of urls.slice(0, maxUrls)) {
        let r;
        try { r = await transport(u, { authKey }); } catch (e) { throw new Error(String(e && e.message ? e.message : e).split(authKey).join('<key>').slice(0, 200)); }
        if (!r || typeof r.listed !== 'boolean') throw new Error('URLhaus transport returned no verdict');
        if (r.listed) matches.push({ url: u, threat: String(r.threat || 'malware_url').slice(0, 80) });
      }
      return { matches, checked: Math.min(urls.length, maxUrls) };
    }
  };
}

/** Offline URLhaus transport from a fixture: { "listed": [{ "url", "threat" }] } (tests / air-gapped). */
function fixtureUrlhausTransport(source) {
  const doc = typeof source === 'string' ? JSON.parse(fs.readFileSync(source, 'utf8')) : source;
  const listed = new Map((doc.listed || []).map(x => [x.url, x.threat || 'malware_download']));
  return async (url) => (listed.has(url) ? { listed: true, threat: listed.get(url) } : { listed: false });
}

/**
 * Every blocklist provider this run should try, each { name, provider | null, reason }. A provider
 * without its key (or turned off) is kept in the list so the observation records it UNEXECUTED.
 *   - Google (Web Risk for commercial use, else Safe Browsing v4 Lookup, non-commercial terms):
 *     the explicit provider (fixture / injected) or the env key.
 *   - abuse.ch URLhaus: only when config.check_urlhaus is true.
 */
function blocklistProviderSet({ explicit = null, config = {}, env = process.env, urlhausTransport = null } = {}) {
  const set = [];
  if (explicit) set.push({ name: explicit.name, provider: explicit });
  else {
    const g = blocklistFromEnv(env);
    set.push(g ? { name: g.name, provider: g } : { name: 'google-web-risk|safe-browsing', provider: null, reason: 'no blocklist provider (set CASTLE_GATE_WEB_RISK_API_KEY or CASTLE_GATE_SAFE_BROWSING_API_KEY, or --blocklist-fixture)' });
  }
  if (config.check_urlhaus) {
    const key = env.CASTLE_GATE_URLHAUS_AUTH_KEY;
    set.push(key ? { name: 'abuse.ch-urlhaus', provider: urlhausProvider(key, { transport: urlhausTransport }) } : { name: 'abuse.ch-urlhaus', provider: null, reason: 'CASTLE_GATE_URLHAUS_AUTH_KEY is not set' });
  }
  return set;
}

/** Run every provider over the same URL list; per-provider status, aggregated matches. */
async function runBlocklists(set, urls) {
  const providers = [];
  const matches = [];
  for (const p of set) {
    if (!p.provider) { providers.push({ name: p.name, status: 'UNEXECUTED', reason: p.reason }); continue; }
    try {
      const r = await p.provider.check(urls);
      const m = (r.matches || []).filter(x => x && x.url).map(x => ({ url: String(x.url), threat: String(x.threat || 'LISTED').slice(0, 80), provider: p.provider.name }));
      providers.push({ name: p.provider.name, status: 'OBSERVED', checked: Number.isInteger(r.checked) ? r.checked : urls.length, matches: m.length });
      matches.push(...m);
    } catch (e) { providers.push({ name: p.provider.name, status: 'UNEXECUTED', reason: String(e.message).slice(0, 200) }); }
  }
  const ran = providers.filter(p => p.status === 'OBSERVED');
  const status = !ran.length ? 'UNEXECUTED' : (ran.length < providers.length ? 'PARTIAL' : 'OBSERVED');
  return {
    status,
    provider: ran.map(p => p.name).join('+') || (providers[0] && providers[0].name) || null,
    reason: !ran.length ? providers.map(p => `${p.name}: ${p.reason}`).join('; ') : (status === 'PARTIAL' ? providers.filter(p => p.status !== 'OBSERVED').map(p => `${p.name}: ${p.reason}`).join('; ') : null),
    checked: urls.length, urls, providers, matches
  };
}

/** Provider from the environment; null when no key (the check is then UNEXECUTED). */
function blocklistFromEnv(env = process.env) {
  if (env.CASTLE_GATE_WEB_RISK_API_KEY) return webRiskProvider(env.CASTLE_GATE_WEB_RISK_API_KEY);
  if (env.CASTLE_GATE_SAFE_BROWSING_API_KEY) return safeBrowsingProvider(env.CASTLE_GATE_SAFE_BROWSING_API_KEY);
  return null;
}

module.exports = { crtshProvider, fixtureCtProvider, webRiskProvider, safeBrowsingProvider, fixtureBlocklistProvider, blocklistFromEnv, urlhausProvider, fixtureUrlhausTransport, blocklistProviderSet, runBlocklists, issuerAuthorizedByCaa, normalizeCtEntry };
