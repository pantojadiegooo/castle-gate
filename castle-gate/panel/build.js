/**
 * Castle Gate client panel — data collection, verification and the static build.
 *
 * Every block is verified at BUILD time before anything is rendered:
 *   - monitor: the signed hash-chained history (history.verifyStream) with the client's monitor key;
 *   - seal: the published seal statement (verifySealStatement) with the seal authority key, bound
 *     to the client's exact origin;
 *   - reports: each signed JSON twin (verifyMonthlyReport) with the report key, its site, and the
 *     HTML twin must print the same payload SHA-256.
 * A block that does not verify is rendered as "No verificado" with no data from it — never green.
 * Remediation plans (local, unsigned) are only shown next to a vulnerability that the VERIFIED
 * history reports, and are labelled as prepared-but-unpublished, pending the owner's approval.
 *
 * Output layout (only <out>/public is meant to be served, behind authentication):
 *   <out>/public/<random slug>/index.html, status.json, panel.js, panel.css, reports/*
 *   <out>/public/index.html + robots.txt   (empty landing: no client list, noindex)
 *   <out>/operator-manifest.json           (operator only: id -> slug; NEVER deploy it)
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const history = require('../monitor/history');
const { computeResponseTimes } = require('../monitor/slo');
const { sevRank } = require('../monitor/alerts');
const { verifySealStatement, reasonText } = require('../seal/statement');
const { verifyMonthlyReport, monthPeriod } = require('../reports/monthly-report');
const { normalizeOrigin, originFileName, loadPublicKeyPem, keyIdOf, isoTime, isPlainObject, writeFileAtomic } = require('../seal/common');
const { canonicalize } = require('../crypto/canonicalizer');
const { explainAlert } = require('./explain');

const PANEL_STATUS_SCHEMA = 'castle-gate/panel-status/v1';
const CLIENTS_SCHEMA = 'castle-gate/panel-clients/v1';
const MANIFEST_SCHEMA = 'castle-gate/panel-manifest/v1';
const SLUG_RE = /^[a-z2-7]{26}$/;
const CLIENT_ID_RE = /^[a-z0-9](?:[a-z0-9-]{0,62})$/;
const CLIENT_KEYS = ['id', 'name', 'site', 'monitor_key', 'seal_authority_key', 'report_key', 'stream', 'remediation_dir', 'time_zone'];
const DAY_MS = 86400000;
const MAX_JSON_BYTES = 8 * 1024 * 1024;
const MAX_ALERTS = 50;
const SLO_WINDOW_DAYS = 30;

const SEV_LC = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', INFO: 'info' };
const SEV_LABEL = { critical: 'Crítica', high: 'Alta', medium: 'Media', low: 'Baja', info: 'Informativa' };
const SEAL_LABEL = { PROTECTED: 'Protegido por Castle Gate', ATTENTION: 'Sello en revisión', SUSPENDED: 'Sello suspendido', NOT_VERIFIED: 'No verificado', NONE: 'Sin sello emitido' };
const OVERALL = {
  ok: { label: 'Todo en orden', text: 'Tu sitio está protegido y bajo vigilancia. No hay nada pendiente de tu parte.' },
  attention: { label: 'Requiere atención', text: 'Tu sitio está bajo vigilancia; hay puntos que conviene atender pronto.' },
  critical: { label: 'Atención urgente', text: 'Detectamos un problema importante. El equipo ya está trabajando en él.' },
  unverified: { label: 'No verificado', text: 'Parte de la información no se pudo verificar con su firma digital, así que no la mostramos como buena.' }
};
const REPORT_OVERALL = { OK: 'Todo en orden', ATTENTION: 'Requiere atención', CRITICAL: 'Atención urgente' };
const DECISION_ES = { PASSED: 'Aprobada', BLOCKED: 'Bloqueada', REQUIRES_REMEDIATION: 'Requiere correcciones', EVIDENCE_PENDING: 'Faltan pruebas', CONDITIONAL: 'Condicionada', NO_VERIFICADO: 'Firma no verificada' };

class PanelError extends Error {}

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const str = (v, max = 300) => (v === undefined || v === null ? null : (String(v).length > max ? `${String(v).slice(0, max)}…` : String(v)));

// ---------------------------------------------------------------------------------------------
// Slugs & manifest
// ---------------------------------------------------------------------------------------------

/** 128 random bits, RFC 4648 base32 lower-case (26 chars): unguessable, case-insensitive-safe. */
function generateSlug() {
  const bytes = crypto.randomBytes(16);
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  let bits = 0; let value = 0; let out = '';
  for (const b of bytes) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += alphabet[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

function readManifest(file) {
  if (!fs.existsSync(file)) return null;
  let m;
  try { m = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { throw new PanelError(`${file} is not valid JSON; refusing to guess slugs (move it away to start over).`); }
  if (!m || m.schema !== MANIFEST_SCHEMA || !Array.isArray(m.clients)) throw new PanelError(`${file} is not a ${MANIFEST_SCHEMA} manifest.`);
  for (const c of m.clients) if (!c || !SLUG_RE.test(String(c.slug)) || !CLIENT_ID_RE.test(String(c.id))) throw new PanelError(`${file} has an invalid entry.`);
  return m;
}

// ---------------------------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------------------------

function loadClients(file) {
  if (!fs.existsSync(file) || !fs.statSync(file).isFile()) throw new PanelError(`clients file not found: ${file}`);
  let doc;
  try { doc = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { throw new PanelError(`${file} is not valid JSON.`); }
  if (!isPlainObject(doc) || doc.schema !== CLIENTS_SCHEMA || !Array.isArray(doc.clients) || !doc.clients.length) throw new PanelError(`${file} must be {"schema":"${CLIENTS_SCHEMA}","clients":[...]} with at least one client.`);
  const base = path.dirname(path.resolve(file));
  const seen = new Set();
  return doc.clients.map((c, i) => {
    if (!isPlainObject(c)) throw new PanelError(`clients[${i}] is not an object.`);
    const unknown = Object.keys(c).filter(k => !CLIENT_KEYS.includes(k));
    if (unknown.length) throw new PanelError(`clients[${i}]: unknown key(s) ${unknown.join(', ')}.`);
    if (!CLIENT_ID_RE.test(String(c.id))) throw new PanelError(`clients[${i}].id must match ${CLIENT_ID_RE}.`);
    if (seen.has(c.id)) throw new PanelError(`duplicate client id "${c.id}".`);
    seen.add(c.id);
    if (typeof c.name !== 'string' || !c.name.trim() || c.name.length > 120) throw new PanelError(`clients[${i}].name is required (1..120 chars).`);
    let origin;
    try { origin = normalizeOrigin(c.site); } catch (e) { throw new PanelError(`clients[${i}].site: ${e.message}`); }
    const key = (k) => {
      if (typeof c[k] !== 'string' || !c[k]) throw new PanelError(`clients[${i}].${k} (public key file) is required.`);
      try { return loadPublicKeyPem(path.resolve(base, c[k])); } catch (e) { throw new PanelError(`clients[${i}].${k}: ${e.message}`); }
    };
    const tz = c.time_zone || 'America/Mexico_City';
    try { new Intl.DateTimeFormat('es-MX', { timeZone: tz }); } catch (e) { throw new PanelError(`clients[${i}].time_zone "${tz}" is not a valid IANA time zone.`); }
    const stream = c.stream || history.streamFor(origin);
    try { history.streamDir('.', stream); } catch (e) { throw new PanelError(`clients[${i}].stream: ${e.message}`); }
    return {
      id: c.id,
      name: c.name.trim(),
      site: origin,
      stream,
      timeZone: tz,
      monitorKey: key('monitor_key'),
      authorityKey: key('seal_authority_key'),
      reportKey: key('report_key'),
      remediationDir: c.remediation_dir ? path.resolve(base, c.remediation_dir) : null
    };
  });
}

// ---------------------------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------------------------

function lastOf(entries, pred) { for (let i = entries.length - 1; i >= 0; i--) if (pred(entries[i])) return entries[i]; return null; }

function alertView(a) {
  const severity = SEV_LC[a.severity] || 'medium';
  const ex = explainAlert(a.type, a.severity);
  return {
    id: str(a.id, 40),
    severity,
    severity_label: SEV_LABEL[severity],
    type: str(a.type, 60),
    title: str(a.title, 300),
    plain: ex.plain,
    doing: ex.doing,
    first_seen: str(a.first_seen, 40),
    status: str(a.status, 20)
  };
}

function loadRemediationPlans(dir) {
  const plans = [];
  if (!dir || !fs.existsSync(dir)) return plans;
  const visit = (d, depth) => {
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, ent.name);
      if (ent.isDirectory() && depth < 2) visit(p, depth + 1);
      else if (ent.isFile() && ent.name === 'remediation-plan.json' && fs.statSync(p).size < MAX_JSON_BYTES) {
        try { plans.push(JSON.parse(fs.readFileSync(p, 'utf8'))); } catch (e) { /* unreadable plan: ignored */ }
      }
    }
  };
  visit(dir, 0);
  return plans;
}

function monitorBlock(client, stateDir, nowMs) {
  const v = history.verifyStream(stateDir, client.stream, client.monitorKey);
  const base = { stream: client.stream, key_id: keyIdOf(client.monitorKey) };
  if (v.missing || !v.entries) return { block: { ...base, verified: false, state: 'missing', label: 'Sin datos de monitoreo' }, entries: null };
  if (!v.valid) return { block: { ...base, verified: false, state: 'unverified', label: 'No verificado', problems: v.errors.length }, entries: null };
  const entries = v.parsed;
  const lastSite = lastOf(entries, e => e.kind === 'site-observation');
  const site = lastSite && lastSite.observation && lastSite.observation.site;
  const chain = site && site.tls ? ((site.tls.verified && site.tls.verified.chain) || (site.tls.unverified && site.tls.unverified.chain) || []) : [];
  const leafTo = chain[0] ? Date.parse(chain[0].valid_to) : NaN;
  const domainObs = lastSite && lastSite.observation && lastSite.observation.domain;
  let domain = null;
  if (domainObs && domainObs.rdap) {
    const r = domainObs.rdap;
    const exp = r.status === 'OBSERVED' && r.expires_at ? Date.parse(r.expires_at) : NaN;
    domain = {
      name: str(domainObs.domain, 253),
      observed: r.status === 'OBSERVED',
      registrar: r.status === 'OBSERVED' ? str(r.registrar && r.registrar.name, 120) : null,
      expires_at: Number.isFinite(exp) ? isoTime(exp) : null,
      days_left: Number.isFinite(exp) ? Math.floor((exp - nowMs) / DAY_MS) : null,
      transfer_lock: r.status === 'OBSERVED' ? r.statuses.some(s => s === 'clientTransferProhibited' || s === 'serverTransferProhibited') : null,
      dnssec: r.status === 'OBSERVED' ? r.dnssec.delegation_signed : null,
      nameservers: r.status === 'OBSERVED' ? r.nameservers.length : null,
      accepted: domainObs.accepted === true
    };
  }
  const nonVuln = ((lastSite && lastSite.alerts) || []).filter(a => a.severity !== 'INFO' && a.type !== 'new-vulnerability');
  const alerts = nonVuln.map(alertView).sort((x, y) => sevRank(y.severity.toUpperCase()) - sevRank(x.severity.toUpperCase())).slice(0, MAX_ALERTS);
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const a of alerts) if (a.severity in counts) counts[a.severity] += 1;

  const vulnEntry = lastOf(entries, e => e.observation && e.observation.vulns);
  const plans = loadRemediationPlans(client.remediationDir);
  const vulns = vulnEntry ? (vulnEntry.observation.vulns.matches || []).map(m => {
    const ids = [m.group_id].concat(m.advisory_ids || []);
    const plan = plans.find(p => p && p.advisory && ids.includes(p.advisory.group_id) && p.package === m.package);
    const severity = SEV_LC[m.severity] || 'medium';
    return {
      id: str(m.group_id, 80), package: str(m.package, 120), version: str(m.version, 60), severity, severity_label: SEV_LABEL[severity],
      summary: str(m.summary, 300), actively_exploited: !!m.kev, fixed_versions: (m.fixed_versions || []).slice(0, 3).map(x => str(x, 40)),
      fix: plan ? (plan.status === 'branch-prepared'
        ? { state: 'pending-owner-approval', label: 'Corrección preparada: espera tu aprobación', target_version: str(plan.target_version, 40), branch: str(plan.branch, 120), signed: false }
        : { state: str(plan.status, 40), label: plan.status === 'no-fix-available' ? 'Aún no existe una versión corregida' : 'Revisado', signed: false })
        : { state: 'evaluating', label: (m.fixed_versions || []).length ? 'Preparando la actualización' : 'Sin versión corregida publicada todavía', signed: false }
    };
  }).sort((x, y) => sevRank(y.severity.toUpperCase()) - sevRank(x.severity.toUpperCase())).slice(0, MAX_ALERTS) : [];

  const block = {
    ...base,
    verified: true,
    state: 'verified',
    label: 'Historial firmado verificado',
    entries: v.entries,
    head_entry_sha256: v.head_entry_sha256,
    merkle_root: v.merkle_root,
    last_check_at: lastSite ? lastSite.recorded_at : v.last_recorded_at,
    tls_valid_to: Number.isFinite(leafTo) ? isoTime(leafTo) : null,
    tls_days_left: Number.isFinite(leafTo) ? Math.floor((leafTo - nowMs) / DAY_MS) : null,
    site_up: site && site.tls && site.tls.verified ? site.tls.verified.ok === true : null,
    alerts: { counts, open: alerts },
    domain,
    vulnerabilities: { verified: !!vulnEntry, checked_at: vulnEntry ? vulnEntry.recorded_at : null, open: vulns }
  };
  return { block, entries };
}

function responseTimeBlock(client, stateDir, monitorEntries, nowMs) {
  if (!monitorEntries) return { verified: false, label: 'No verificado' };
  const shieldStream = `shield-${client.stream}`;
  let shieldEntries = [];
  let shieldVerified = null;
  if (history.listStreams(stateDir).includes(shieldStream)) {
    const s = history.verifyStream(stateDir, shieldStream, client.monitorKey);
    shieldVerified = s.valid;
    if (s.valid) shieldEntries = s.parsed;
  }
  const rt = computeResponseTimes({ monitorEntries, shieldEntries, window: { from: nowMs - SLO_WINDOW_DAYS * DAY_MS, to: nowMs + 1 } });
  if (shieldVerified === false) rt.shield = { verified: false, label: 'No verificado' };
  return { verified: true, window_days: SLO_WINDOW_DAYS, ...rt };
}

function sealBlock(client, sealDir, nowMs) {
  const file = sealDir ? path.join(sealDir, 'v1', `${originFileName(client.site)}.json`) : null;
  if (!file || !fs.existsSync(file)) return { verified: null, state: 'NONE', label: SEAL_LABEL.NONE };
  let env;
  try {
    if (fs.statSync(file).size > MAX_JSON_BYTES) throw new Error('too large');
    env = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) { return { verified: false, state: 'NOT_VERIFIED', label: SEAL_LABEL.NOT_VERIFIED }; }
  const v = verifySealStatement(env, { authorityPublicKeyPem: client.authorityKey, site: client.site, now: nowMs });
  if (!v.valid) return { verified: false, state: 'NOT_VERIFIED', label: SEAL_LABEL.NOT_VERIFIED, problems: v.errors.length };
  const st = v.statement;
  const vurl = st.authority && typeof st.authority.verification_url === 'string' && /^https:\/\/[^\s"'<>]+$/.test(st.authority.verification_url) ? st.authority.verification_url : null;
  return {
    verified: true,
    state: st.status,
    label: SEAL_LABEL[st.status],
    level: st.gate ? str(st.gate.level, 4) : null,
    issued_at: st.issued_at,
    expires_at: st.expires_at,
    sequence: st.sequence,
    statement_sha256: v.statement_sha256,
    key_id: keyIdOf(client.authorityKey),
    verification_url: vurl,
    reasons: (st.reasons || []).map(r => ({ code: str(r, 40), text: reasonText(r) })),
    gate: st.gate ? { level: str(st.gate.level, 4), commit: str(st.gate.commit, 64), certificate_expires_at: str(st.gate.certificate_expires_at, 40) } : null
  };
}

function reportsBlock(client, reportsDir, clientOut) {
  const dir = reportsDir ? path.join(reportsDir, client.id) : null;
  const items = [];
  const releases = [];
  if (!dir || !fs.existsSync(dir)) return { items, releases };
  const byMonth = new Map();
  for (const name of fs.readdirSync(dir).filter(n => n.endsWith('.json')).sort()) {
    const file = path.join(dir, name);
    let env;
    try { if (fs.statSync(file).size > MAX_JSON_BYTES) throw new Error('size'); env = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { items.push({ file: str(name, 120), verified: false, label: 'No verificado' }); continue; }
    const v = verifyMonthlyReport(env, client.reportKey);
    const doc = v.valid ? v.document : null;
    const htmlFile = file.replace(/\.json$/, '.html');
    const html = fs.existsSync(htmlFile) ? fs.readFileSync(htmlFile, 'utf8') : null;
    let month = null;
    try { if (doc) { monthPeriod(doc.month); month = doc.month; } } catch (e) { month = null; }
    const ok = !!doc && month !== null && doc.site === client.site && html !== null && html.includes(v.payload_sha256);
    if (!ok) { items.push({ file: str(name, 120), month, verified: false, label: 'No verificado' }); continue; }
    const prev = byMonth.get(month);
    if (prev && Date.parse(prev.doc.generated_at) >= Date.parse(doc.generated_at)) continue;
    byMonth.set(month, { doc, env, html, sha: v.payload_sha256, keyId: v.key_id });
  }
  for (const [month, r] of Array.from(byMonth.entries()).sort((a, b) => b[0].localeCompare(a[0]))) {
    fs.mkdirSync(path.join(clientOut, 'reports'), { recursive: true });
    fs.writeFileSync(path.join(clientOut, 'reports', `${month}.json`), JSON.stringify(r.env, null, 2) + '\n');
    fs.writeFileSync(path.join(clientOut, 'reports', `${month}.html`), r.html);
    items.push({ month, label: str(r.doc.period && r.doc.period.label, 40), overall: r.doc.overall, overall_label: REPORT_OVERALL[r.doc.overall] || r.doc.overall, verified: true, payload_sha256: r.sha, key_id: r.keyId, html: `reports/${month}.html`, json: `reports/${month}.json` });
    for (const rel of r.doc.releases || []) releases.push({ decided_at: str(rel.decided_at, 40), decision: str(rel.gate_state, 40), decision_label: DECISION_ES[rel.gate_state] || str(rel.gate_state, 40), level: str(rel.gate_level, 4), commit: str(rel.commit, 64), certificate_verified: rel.certificate_verified === true, source_report: month });
  }
  items.sort((a, b) => String(b.month || '').localeCompare(String(a.month || '')));
  const seen = new Set();
  const rel = releases.filter(r => { const k = `${r.decided_at}|${r.commit}|${r.decision}`; if (seen.has(k)) return false; seen.add(k); return true; })
    .sort((a, b) => Date.parse(b.decided_at) - Date.parse(a.decided_at)).slice(0, 8);
  return { items, releases: rel };
}

function overallOf(s) {
  const m = s.monitor;
  const crit = (m.verified && (m.alerts.counts.critical > 0 || m.vulnerabilities.open.some(v => v.severity === 'critical') || (m.tls_days_left !== null && m.tls_days_left <= 0) || (m.domain && m.domain.days_left !== null && m.domain.days_left <= 7))) || s.seal.state === 'SUSPENDED';
  if (crit) return 'critical';
  if (m.verified === false && m.state !== 'missing') return 'unverified';
  if (s.seal.verified === false || s.reports.some(r => r.verified === false)) return 'unverified';
  if (m.state === 'missing' || s.seal.state === 'NONE' || s.seal.state === 'ATTENTION') return 'attention';
  if (m.alerts.counts.high > 0 || m.vulnerabilities.open.some(v => v.severity === 'high') || (m.tls_days_left !== null && m.tls_days_left < 14) || (m.domain && m.domain.days_left !== null && m.domain.days_left < 30)) return 'attention';
  return 'ok';
}

/** Builds the status document of one client (also writes its verified report copies). */
function buildClientStatus(client, dirs, nowMs, clientOut) {
  const mon = monitorBlock(client, dirs.stateDir, nowMs);
  const status = {
    schema: PANEL_STATUS_SCHEMA,
    client: { name: client.name, site: client.site, time_zone: client.timeZone },
    generated_at: isoTime(nowMs),
    poll_seconds: 60,
    overall: null,
    seal: sealBlock(client, dirs.sealDir, nowMs),
    monitor: mon.block,
    response_time: responseTimeBlock(client, dirs.stateDir, mon.entries, nowMs),
    releases: null,
    reports: null
  };
  if (!mon.block.verified) { mon.block.alerts = { counts: { critical: 0, high: 0, medium: 0, low: 0 }, open: [] }; mon.block.vulnerabilities = { verified: false, open: [] }; mon.block.domain = null; mon.block.tls_days_left = null; }
  const rep = reportsBlock(client, dirs.reportsDir, clientOut);
  status.reports = rep.items;
  status.releases = { latest_approved: status.seal.verified ? status.seal.gate : null, items: rep.releases };
  const level = overallOf(status);
  status.overall = { level, label: OVERALL[level].label, text: OVERALL[level].text };
  const { generated_at: _g, ...rest } = status;
  status.content_sha256 = sha256(canonicalize(rest));
  return status;
}

/**
 * Builds the whole panel. Returns { manifest, results: [{id, slug, dir, status}] }.
 * @param {{clientsPath, stateDir, sealDir?, reportsDir?, outDir, now?, rotateSlugs?}} opts
 */
function buildPanel(opts) {
  const { renderClientPage, renderLanding, PANEL_JS, PANEL_CSS } = require('./render');
  const nowMs = opts.now === undefined || opts.now === null ? Date.now() : (typeof opts.now === 'function' ? opts.now() : Number(opts.now));
  if (!Number.isFinite(nowMs)) throw new PanelError('invalid clock');
  if (!opts.stateDir || !fs.existsSync(opts.stateDir) || !fs.statSync(opts.stateDir).isDirectory()) throw new PanelError(`--state-dir not found: ${opts.stateDir}`);
  for (const [k, flag] of [['sealDir', '--seal-dir'], ['reportsDir', '--reports-dir']]) if (opts[k] && (!fs.existsSync(opts[k]) || !fs.statSync(opts[k]).isDirectory())) throw new PanelError(`${flag} not found: ${opts[k]}`);
  const clients = loadClients(opts.clientsPath);
  const outDir = path.resolve(opts.outDir);
  const publicDir = path.join(outDir, 'public');
  const manifestPath = path.join(outDir, 'operator-manifest.json');
  const old = readManifest(manifestPath);
  const oldSlugs = new Map((old ? old.clients : []).map(c => [c.id, c.slug]));
  fs.mkdirSync(publicDir, { recursive: true });

  const used = new Set();
  const results = [];
  for (const client of clients) {
    let slug = !opts.rotateSlugs && oldSlugs.get(client.id);
    if (!slug || used.has(slug)) do { slug = generateSlug(); } while (used.has(slug));
    used.add(slug);
    const dir = path.join(publicDir, slug);
    fs.rmSync(dir, { recursive: true, force: true });
    fs.mkdirSync(dir, { recursive: true });
    const status = buildClientStatus(client, opts, nowMs, dir);
    fs.writeFileSync(path.join(dir, 'panel.js'), PANEL_JS);
    fs.writeFileSync(path.join(dir, 'panel.css'), PANEL_CSS);
    fs.writeFileSync(path.join(dir, 'status.json'), JSON.stringify(status, null, 2) + '\n');
    fs.writeFileSync(path.join(dir, 'index.html'), renderClientPage(status));
    results.push({ id: client.id, slug, dir, status });
  }
  // Remove folders of slugs that are no longer assigned (removed client / rotated slug).
  for (const s of oldSlugs.values()) if (!used.has(s) && SLUG_RE.test(s)) fs.rmSync(path.join(publicDir, s), { recursive: true, force: true });
  fs.writeFileSync(path.join(publicDir, 'index.html'), renderLanding());
  fs.writeFileSync(path.join(publicDir, 'robots.txt'), 'User-agent: *\nDisallow: /\n');
  const manifest = {
    schema: MANIFEST_SCHEMA,
    generated_at: isoTime(nowMs),
    warning: 'OPERATOR ONLY. Never deploy this file: it maps clients to their private panel paths. Serve only ./public, behind authentication.',
    clients: results.map(r => ({ id: r.id, name: r.status.client.name, site: r.status.client.site, slug: r.slug, path: `/${r.slug}/`, overall: r.status.overall.level, unverified_blocks: unverifiedBlocks(r.status) }))
  };
  writeFileAtomic(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 0o600);
  return { manifest, manifestPath, publicDir, results };
}

function unverifiedBlocks(status) {
  const out = [];
  if (status.monitor.verified === false) out.push(`monitor:${status.monitor.state}`);
  if (status.seal.verified === false) out.push('seal');
  for (const r of status.reports) if (!r.verified) out.push(`report:${r.month || r.file}`);
  return out;
}

module.exports = {
  PANEL_STATUS_SCHEMA, CLIENTS_SCHEMA, MANIFEST_SCHEMA, SLUG_RE, PanelError, SEAL_LABEL, OVERALL,
  generateSlug, loadClients, buildClientStatus, buildPanel, unverifiedBlocks
};
