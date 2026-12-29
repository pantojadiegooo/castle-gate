/**
 * Castle Gate Monitor — vulnerability intelligence for deployed packages.
 *
 * Sources (all optional except one OSV source):
 *  - OSV offline dump: a directory of OSV JSON records exactly as OSV.dev publishes them
 *    (extract gs://osv-vulnerabilities/npm/all.zip, or point at a clone of github/advisory-database,
 *    whose advisories/github-reviewed/YYYY/MM/GHSA-xxxx/GHSA-xxxx.json files ARE OSV records).
 *    Searched recursively (bounded). Withdrawn records are ignored.
 *  - OSV online API (opt-in, "osv-api"): POST /v1/querybatch, then GET /v1/vulns/{id} for details.
 *  - CISA KEV catalog JSON (known_exploited_vulnerabilities.json), via the existing CisaKevAdapter.
 *  - FIRST EPSS: the daily CSV (cve,epss,percentile with a leading #model line) or the API JSON.
 * Matching implements the OSV schema range semantics (introduced / fixed / last_affected / limit,
 * plus explicit "versions") with SemVer 2.0 precedence for the npm ecosystem.
 * Priority: CISA KEV > CVSS >= 9.0 (or CRITICAL label) > EPSS (desc) > CVSS (desc).
 */

'use strict';

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const semver = require('./semver');
const { scoreVector } = require('./cvss');
const { CisaKevAdapter } = require('../evidence/adapters/cisa-kev-adapter');
const { OsvAdapter } = require('../evidence/adapters/osv-adapter');

const MAX_RECORD_BYTES = 5 * 1024 * 1024;
const MAX_FILES = 400000;
const MAX_DEPTH = 8;
const MAX_API_DETAILS = 500;
const DEFAULT_OSV_API = 'https://api.osv.dev';

class IntelError extends Error {}

function walkJson(dir, onFile) {
  let count = 0;
  const stack = [[dir, 0]];
  while (stack.length) {
    const [d, depth] = stack.pop();
    let entries;
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { throw new IntelError(`cannot read intel directory ${d}: ${e.message}`); }
    for (const e of entries) {
      const p = path.join(d, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) { if (depth < MAX_DEPTH && !e.name.startsWith('.')) stack.push([p, depth + 1]); continue; }
      if (!e.isFile() || !e.name.endsWith('.json')) continue;
      if (++count > MAX_FILES) throw new IntelError(`intel directory has more than ${MAX_FILES} JSON files`);
      onFile(p);
    }
  }
  return count;
}

/** Index of npm OSV records by package name. */
class OsvIndex {
  constructor() { this.byPackage = new Map(); this.byId = new Map(); this.records = 0; this.skipped = 0; this.digest = crypto.createHash('sha256'); }
  add(rec) {
    if (!rec || typeof rec !== 'object' || typeof rec.id !== 'string' || !Array.isArray(rec.affected)) { this.skipped++; return; }
    if (rec.withdrawn) { this.skipped++; return; }
    let used = false;
    for (const a of rec.affected) {
      const pkg = a && a.package;
      if (!pkg || pkg.ecosystem !== 'npm' || typeof pkg.name !== 'string') continue;
      if (!this.byPackage.has(pkg.name)) this.byPackage.set(pkg.name, []);
      const list = this.byPackage.get(pkg.name);
      if (!list.includes(rec)) list.push(rec);
      used = true;
    }
    if (used) { this.byId.set(rec.id, rec); this.records++; this.digest.update(`${rec.id}@${rec.modified || ''}\n`); } else this.skipped++;
  }
  find(id) {
    if (this.byId.has(id)) return this.byId.get(id);
    for (const r of this.byId.values()) if (Array.isArray(r.aliases) && r.aliases.includes(id)) return r;
    return null;
  }
  summary() { return { records: this.records, skipped: this.skipped, packages: this.byPackage.size, index_sha256: this.digest.copy().digest('hex') }; }
}

function loadOsvDirectory(dir) {
  let st;
  try { st = fs.statSync(dir); } catch (e) { throw new IntelError(`intel directory not found: ${dir}`); }
  if (!st.isDirectory()) throw new IntelError(`--intel must be a directory of OSV JSON records (or "osv-api"): ${dir}`);
  const idx = new OsvIndex();
  const errors = [];
  const files = walkJson(dir, (p) => {
    const size = fs.statSync(p).size;
    if (size > MAX_RECORD_BYTES) { errors.push(`${p}: larger than ${MAX_RECORD_BYTES} bytes`); return; }
    let rec;
    try { rec = JSON.parse(fs.readFileSync(p, 'utf8')); } catch (e) { errors.push(`${path.basename(p)}: ${e.message}`); return; }
    if (Array.isArray(rec)) rec.forEach(r => idx.add(r)); else idx.add(rec);
  });
  if (idx.records === 0) throw new IntelError(`no npm OSV records found under ${dir} (${files} JSON file(s) read); refusing to report "no vulnerabilities" from an empty source`);
  return { index: idx, source: { kind: 'osv-offline-dump', path: path.resolve(dir), files, parse_errors: errors.slice(0, 20), ...idx.summary() } };
}

function getJson(urlStr, { timeoutMs = 10000, maxBytes = MAX_RECORD_BYTES } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) return reject(new IntelError(`refusing non-https intel URL ${urlStr}`));
    const req = (u.protocol === 'https:' ? https : http).get(u, { agent: false, headers: { 'User-Agent': 'Castle-Gate-Monitor', Accept: 'application/json' }, timeout: timeoutMs }, (res) => {
      const chunks = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > maxBytes) { req.destroy(new IntelError(`${urlStr}: response larger than ${maxBytes} bytes`)); return; } chunks.push(c); });
      res.on('end', () => {
        if (res.statusCode !== 200) return reject(new IntelError(`${urlStr}: HTTP ${res.statusCode}`));
        try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch (e) { reject(new IntelError(`${urlStr}: malformed JSON`)); }
      });
    });
    req.on('timeout', () => req.destroy(new IntelError(`${urlStr}: timed out after ${timeoutMs} ms`)));
    req.on('error', reject);
  });
}

/** Online mode (opt-in): OSV querybatch for the deployed packages, then full records by id. */
async function loadOsvApi(packages, { apiUrl = DEFAULT_OSV_API, timeoutMs = 15000 } = {}) {
  const base = apiUrl.replace(/\/+$/, '');
  const queries = [];
  const seen = new Set();
  for (const p of packages) {
    const k = `${p.name}@${p.version}`;
    if (seen.has(k) || !semver.valid(p.version)) continue;
    seen.add(k);
    queries.push({ package: { name: p.name, ecosystem: 'npm' }, version: p.version });
  }
  const ids = new Set();
  const adapter = new OsvAdapter();
  for (let i = 0; i < queries.length; i += 1000) {
    const res = await adapter.postBatch(queries.slice(i, i + 1000), { apiUrl: `${base}/v1/querybatch`, timeoutMs });
    if (!res || !Array.isArray(res.results)) throw new IntelError('OSV querybatch returned no results array');
    for (const r of res.results) for (const v of (r && r.vulns) || []) if (v && typeof v.id === 'string') ids.add(v.id);
  }
  if (ids.size > MAX_API_DETAILS) throw new IntelError(`OSV API returned ${ids.size} advisories (> ${MAX_API_DETAILS}); use the offline dump`);
  const idx = new OsvIndex();
  for (const id of ids) idx.add(await getJson(`${base}/v1/vulns/${encodeURIComponent(id)}`, { timeoutMs }));
  return { index: idx, source: { kind: 'osv-api', api: base, queried_packages: queries.length, advisories_fetched: ids.size, ...idx.summary() } };
}

function loadKev(file) {
  if (!file) return null;
  let data;
  try { data = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { throw new IntelError(`--kev ${file}: ${e.message}`); }
  const kev = new CisaKevAdapter({ offline: true, cacheDir: path.join(require('os').tmpdir(), 'castle-gate-monitor-unused-cache') });
  try { kev.populateFromCatalog(data, data.dateReleased); } catch (e) { throw new IntelError(`--kev ${file}: ${e.message}`); }
  return { adapter: kev, meta: { ...kev.catalogMetadata, sha256: crypto.createHash('sha256').update(JSON.stringify(data)).digest('hex') } };
}

function loadEpss(file) {
  if (!file) return null;
  const text = fs.readFileSync(file, 'utf8');
  const map = new Map();
  let model = null;
  if (/^\s*[{[]/.test(text)) {
    const j = JSON.parse(text);
    for (const r of (j.data || j)) if (r && r.cve) map.set(String(r.cve).toUpperCase(), { epss: Number(r.epss), percentile: Number(r.percentile), date: r.date || null });
  } else {
    for (const line of text.split(/\r?\n/)) {
      if (line.startsWith('#')) { model = line.slice(1).trim(); continue; }
      const [cve, epss, pct] = line.split(',');
      if (!/^CVE-\d{4}-\d+$/i.test(cve || '')) continue;
      map.set(cve.toUpperCase(), { epss: Number(epss), percentile: Number(pct), date: null });
    }
  }
  return { map, meta: { path: path.resolve(file), entries: map.size, model, sha256: crypto.createHash('sha256').update(text).digest('hex') } };
}

/** OSV range evaluation for one affected[] entry. Returns { affected, unknown } (unknown => unparseable). */
function affectedEntryMatches(a, version) {
  if (Array.isArray(a.versions) && a.versions.includes(version)) return { affected: true };
  let unknown = false;
  for (const r of a.ranges || []) {
    if (!r || !['SEMVER', 'ECOSYSTEM'].includes(r.type) || !Array.isArray(r.events)) continue;
    let affected = false;
    const evs = r.events.map(e => {
      const [kind, v] = Object.entries(e || {})[0] || [];
      return { kind, v };
    }).filter(e => e.kind && typeof e.v === 'string');
    const key = (v) => (v === '0' ? '0.0.0-0' : v);
    try {
      evs.sort((x, y) => semver.compare(key(x.v), key(y.v)));
      for (const e of evs) {
        const c = semver.compare(version, key(e.v));
        if (e.kind === 'introduced' && c >= 0) affected = true;
        else if (e.kind === 'fixed' && c >= 0) affected = false;
        else if (e.kind === 'last_affected' && c > 0) affected = false;
        else if (e.kind === 'limit' && c >= 0) affected = false;
      }
    } catch (err) { unknown = true; continue; }
    if (affected) return { affected: true };
  }
  return { affected: false, unknown };
}

function recordAffects(rec, name, version) {
  let unknown = false;
  for (const a of rec.affected || []) {
    if (!a.package || a.package.ecosystem !== 'npm' || a.package.name !== name) continue;
    const r = affectedEntryMatches(a, version);
    if (r.affected) return { affected: true };
    if (r.unknown) unknown = true;
  }
  return { affected: false, unknown };
}

function fixedVersions(rec, name) {
  const out = new Set();
  for (const a of rec.affected || []) {
    if (!a.package || a.package.ecosystem !== 'npm' || a.package.name !== name) continue;
    for (const r of a.ranges || []) for (const e of r.events || []) if (e && typeof e.fixed === 'string' && semver.valid(e.fixed)) out.add(e.fixed);
  }
  return Array.from(out).sort(semver.compare);
}

function cvssOf(rec) {
  let best = null;
  for (const s of rec.severity || []) {
    if (!s || typeof s.score !== 'string') continue;
    const r = scoreVector(s.score);
    if (r.score !== null && (!best || r.score > best.score)) best = { score: r.score, vector: s.score, version: r.version };
    if (r.score === null && !best && /^CVSS:4/.test(s.score)) best = { score: null, vector: s.score, version: '4.0', note: r.error };
  }
  for (const a of rec.affected || []) {
    for (const s of (a && a.severity) || []) {
      const r = scoreVector(s && s.score);
      if (r.score !== null && (!best || best.score === null || r.score > best.score)) best = { score: r.score, vector: s.score, version: r.version };
    }
  }
  return best;
}

function labelOf(rec) {
  const ds = rec.database_specific || {};
  const l = typeof ds.severity === 'string' ? ds.severity.toUpperCase() : null;
  return l === 'MODERATE' ? 'MEDIUM' : l;
}

const cvesOf = (rec) => [rec.id].concat(rec.aliases || []).filter(x => typeof x === 'string' && /^CVE-\d{4}-\d+$/i.test(x)).map(x => x.toUpperCase());

/** Canonical group id over id+aliases (GHSA/CVE duplicates collapse into one finding). */
function groupIdOf(rec) {
  const ids = [rec.id].concat(rec.aliases || []).filter(x => typeof x === 'string');
  const cves = ids.filter(x => /^CVE-/i.test(x)).sort();
  return cves[0] || ids.sort()[0];
}

/**
 * Matches deployed packages against the index and enriches with KEV/EPSS/CVSS.
 * @returns {{matches: Object[], unknown_ranges: Object[]}}
 */
function matchPackages(packages, index, { kev, epss } = {}) {
  const groups = new Map();
  const unknown = [];
  for (const p of packages) {
    if (!semver.valid(p.version)) { unknown.push({ package: p.name, version: p.version, reason: 'version is not SemVer (git/file/alias dependency)' }); continue; }
    for (const rec of index.byPackage.get(p.name) || []) {
      const r = recordAffects(rec, p.name, p.version);
      if (r.unknown && !r.affected) unknown.push({ package: p.name, version: p.version, advisory: rec.id, reason: 'unparseable range' });
      if (!r.affected) continue;
      const gid = groupIdOf(rec);
      const key = `${p.name}@${p.version}#${gid}`;
      if (!groups.has(key)) groups.set(key, { key, group_id: gid, package: p.name, version: p.version, records: [], paths: new Set(), direct: false, dev: true });
      const g = groups.get(key);
      if (!g.records.includes(rec)) g.records.push(rec);
      g.paths.add(p.path);
      g.direct = g.direct || p.direct === true;
      g.dev = g.dev && p.dev === true;
    }
  }
  const matches = [];
  for (const g of groups.values()) {
    const ids = Array.from(new Set(g.records.flatMap(r => [r.id].concat(r.aliases || [])))).sort();
    const cves = Array.from(new Set(g.records.flatMap(cvesOf))).sort();
    let cvss = null;
    for (const r of g.records) { const c = cvssOf(r); if (c && (!cvss || (c.score || 0) > (cvss.score || 0))) cvss = c; }
    const label = g.records.map(labelOf).find(Boolean) || null;
    let kevHit = null;
    if (kev) for (const c of cves) { const l = kev.adapter.lookup(c); if (l.in_kev) { kevHit = { cve: l.cve_id, date_added: l.date_added, due_date: l.due_date, required_action: l.required_action }; break; } }
    let ep = null;
    if (epss) for (const c of cves) { const e = epss.map.get(c); if (e && (!ep || e.epss > ep.epss)) ep = { cve: c, ...e }; }
    const fixed = Array.from(new Set(g.records.flatMap(r => fixedVersions(r, g.package)))).sort(semver.compare);
    const primary = g.records.slice().sort((a, b) => String(a.id).localeCompare(String(b.id)))[0];
    const severity = kevHit ? 'CRITICAL' : (cvss && cvss.score !== null ? (cvss.score >= 9 ? 'CRITICAL' : cvss.score >= 7 ? 'HIGH' : cvss.score >= 4 ? 'MEDIUM' : 'LOW') : (label || 'MEDIUM'));
    matches.push({
      key: g.key,
      group_id: g.group_id,
      advisory_ids: ids,
      cves,
      package: g.package,
      version: g.version,
      paths: Array.from(g.paths).sort().slice(0, 20),
      direct: g.direct,
      dev_only: g.dev,
      summary: (primary.summary || primary.details || '').slice(0, 300),
      published: g.records.map(r => r.published).filter(Boolean).sort()[0] || null,
      modified: g.records.map(r => r.modified).filter(Boolean).sort().slice(-1)[0] || null,
      cvss,
      severity_label: label,
      severity,
      kev: kevHit,
      epss: ep,
      fixed_versions: fixed,
      references: Array.from(new Set(g.records.flatMap(r => (r.references || []).map(x => x && x.url)).filter(u => typeof u === 'string' && /^https:\/\//.test(u)))).slice(0, 8)
    });
  }
  prioritize(matches);
  return { matches, unknown_ranges: unknown.slice(0, 200) };
}

function prioritize(matches) {
  const crit = (m) => (m.cvss && m.cvss.score !== null && m.cvss.score >= 9) || (!m.cvss || m.cvss.score === null ? m.severity_label === 'CRITICAL' : false);
  matches.sort((a, b) =>
    (b.kev ? 1 : 0) - (a.kev ? 1 : 0) ||
    (crit(b) ? 1 : 0) - (crit(a) ? 1 : 0) ||
    ((b.epss ? b.epss.epss : -1) - (a.epss ? a.epss.epss : -1)) ||
    (((b.cvss && b.cvss.score) || 0) - ((a.cvss && a.cvss.score) || 0)) ||
    a.key.localeCompare(b.key));
  matches.forEach((m, i) => {
    m.priority_rank = i + 1;
    m.priority_reason = m.kev ? `CISA KEV: actively exploited (${m.kev.cve}, due ${m.kev.due_date || 'n/a'})`
      : crit(m) ? `CVSS ${m.cvss && m.cvss.score !== null ? m.cvss.score : m.severity_label} (critical)`
        : m.epss ? `EPSS ${m.epss.epss} (percentile ${m.epss.percentile})`
          : `CVSS ${m.cvss && m.cvss.score !== null ? m.cvss.score : (m.severity_label || 'unscored')}`;
  });
  return matches;
}

/**
 * Minimal safe version for a package: the smallest version > installed that is a "fixed" event of
 * the advisory group AND not affected by ANY advisory in the index for that package. Prefers the
 * installed major line when such a fix exists there.
 */
function minimalSafeVersion(index, name, installed, advisoryRecords) {
  const all = index.byPackage.get(name) || [];
  const candidates = new Set();
  for (const r of advisoryRecords.concat(all)) for (const f of fixedVersions(r, name)) if (semver.compare(f, installed) > 0) candidates.add(f);
  const sorted = Array.from(candidates).sort(semver.compare);
  const safe = sorted.filter(v => all.every(r => !recordAffects(r, name, v).affected) && advisoryRecords.every(r => !recordAffects(r, name, v).affected));
  const maj = semver.parse(installed).major;
  const sameMajor = safe.find(v => semver.parse(v).major === maj);
  const chosen = sameMajor || safe[0] || null;
  return { version: chosen, same_major: !!sameMajor, candidates_considered: sorted, rejected_still_vulnerable: sorted.filter(v => !safe.includes(v)) };
}

module.exports = {
  IntelError, OsvIndex, DEFAULT_OSV_API,
  loadOsvDirectory, loadOsvApi, loadKev, loadEpss,
  affectedEntryMatches, recordAffects, fixedVersions, matchPackages, prioritize, minimalSafeVersion, groupIdOf, getJson
};
