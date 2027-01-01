/**
 * Castle Gate Monitor — pluggable external intelligence: Certificate Transparency and blocklists.
 *
 * CT provider:        { name, query(domain) -> Promise<Array<{id, issuer, not_before, not_after, serial, names, logged_at}>> }
 *   - crtshProvider(): crt.sh JSON (opt-in, online).   - fixtureCtProvider(file): offline/tests.
 * Blocklist provider: { name, check(urls) -> Promise<{matches: Array<{url, threat}>}> }
 *   - Google Web Risk (commercial use) with CASTLE_GATE_WEB_RISK_API_KEY,
 *   - Google Safe Browsing v4 Lookup (non-commercial terms) with CASTLE_GATE_SAFE_BROWSING_API_KEY,
 *   - fixtureBlocklistProvider(file) for offline use/tests.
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

/** Provider from the environment; null when no key (the check is then UNEXECUTED). */
function blocklistFromEnv(env = process.env) {
  if (env.CASTLE_GATE_WEB_RISK_API_KEY) return webRiskProvider(env.CASTLE_GATE_WEB_RISK_API_KEY);
  if (env.CASTLE_GATE_SAFE_BROWSING_API_KEY) return safeBrowsingProvider(env.CASTLE_GATE_SAFE_BROWSING_API_KEY);
  return null;
}

module.exports = { crtshProvider, fixtureCtProvider, webRiskProvider, safeBrowsingProvider, fixtureBlocklistProvider, blocklistFromEnv, issuerAuthorizedByCaa, normalizeCtEntry };
