/**
 * Castle Gate — monthly client report ("Reporte mensual de protección").
 *
 * Produces (1) a self-contained, print-friendly HTML report in plain Spanish for a non-technical
 * client and (2) its signed JSON twin (DSSE, payloadType application/vnd.castle-gate.monthly-report+json,
 * Ed25519 over RFC 8785). The HTML footer prints the twin's payload SHA-256 and signing key id,
 * so anyone can check that the page shows exactly the signed data. Nothing is sent anywhere.
 *
 * Every string that comes from inputs (page titles, alert texts, package names, ids...) is
 * HTML-escaped; numbers used in markup are computed and clamped here.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { verifyAssuranceArtifact } = require('../verifier/castle-verify');
const { loadHistory, normalizeHistory, HistoryError } = require('./monitor-history');
const { signEnvelope, verifyEnvelope } = require('../seal/envelope');
const { verifySealStatement, reasonText } = require('../seal/statement');
const { guardianSvg } = require('../brand/guardian');
const { responseTimesFromState } = require('../monitor/slo');
const monitorHistory = require('../monitor/history');
const {
  REPORT_PAYLOAD_TYPE, normalizeOrigin, parseTime, escapeHtml, loadPublicKeyPem, isoTime, resolveNowMs, keyIdOf
} = require('../seal/common');

const REPORT_SCHEMA = 'castle-gate/monthly-report/v1';
const DAY_MS = 86400000;
const MONTH_RE = /^(\d{4})-(0[1-9]|1[0-2])$/;
const MONTHS_ES = ['enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'septiembre', 'octubre', 'noviembre', 'diciembre'];
const SEV_ES = { critical: 'Crítica', high: 'Alta', medium: 'Media', low: 'Baja' };
const SECURITY_HEADERS = {
  'content-security-policy': 'Política de contenido (CSP)',
  'strict-transport-security': 'HTTPS estricto (HSTS)',
  'x-frame-options': 'Protección contra incrustación',
  'x-content-type-options': 'Protección de tipos de archivo',
  'referrer-policy': 'Privacidad del referente',
  'permissions-policy': 'Permisos del navegador'
};

/** What Castle Gate checks, in plain words (mapped to CQS control families). */
const CONTROLS_ES = [
  { area: 'Seguridad', items: [
    'Que el sitio use conexión cifrada (HTTPS) con un certificado válido y que redirija siempre a HTTPS.',
    'Cabeceras de seguridad del navegador: política de contenido, HTTPS estricto, protección contra incrustación, tipos de archivo, privacidad y permisos.',
    'Defensas contra ataques comunes: inyección de código, scripts maliciosos, cookies seguras, contraseñas bien guardadas y sesiones.',
    'Que no haya contraseñas, llaves ni secretos expuestos en el código, y que los errores no muestren detalles internos.',
    'Protección contra abuso: límites de peticiones y bots.'
  ] },
  { area: 'Componentes y procedencia', items: [
    'Que las librerías que usa el sitio no tengan vulnerabilidades conocidas (incluidas las explotadas activamente).',
    'Que cada versión publicada venga del código revisado, con firma digital y registro de procedencia.'
  ] },
  { area: 'Monitoreo continuo', items: [
    'Que el sitio esté en línea y su certificado HTTPS no esté por vencer.',
    'Cambios inesperados en archivos, scripts o cabeceras del sitio publicado.'
  ] },
  { area: 'Velocidad', items: [
    'Tiempo de carga, rapidez de respuesta y estabilidad visual (Core Web Vitals).',
    'Imágenes optimizadas, compresión, caché y protocolos modernos.'
  ] },
  { area: 'Accesibilidad y experiencia', items: [
    'Que cualquier persona pueda usar el sitio: estructura clara, teclado, contraste, textos alternativos y formularios con etiquetas.',
    'Que se vea y funcione bien en el celular, con botones cómodos de tocar y mensajes de error claros.'
  ] },
  { area: 'Presencia en buscadores', items: [
    'Títulos, descripciones, mapa del sitio, instrucciones para buscadores y datos para redes sociales.'
  ] },
  { area: 'Confiabilidad', items: [
    'Páginas de error propias y señales de salud del servicio.'
  ] }
];

function monthPeriod(month) {
  const m = MONTH_RE.exec(String(month || ''));
  if (!m) throw new HistoryError('--month must be YYYY-MM.');
  const y = Number(m[1]);
  const mo = Number(m[2]) - 1;
  return { start: Date.UTC(y, mo, 1), end: Date.UTC(y, mo + 1, 1), label: `${MONTHS_ES[mo]} de ${y}` };
}

function inPeriod(ms, p) { return ms !== null && ms >= p.start && ms < p.end; }

function fmtDate(iso, withTime = false) {
  const t = typeof iso === 'number' ? iso : parseTime(iso);
  if (t === null || t === undefined || !Number.isFinite(t)) return '—';
  const d = new Date(t);
  const base = `${d.getUTCDate()} ${MONTHS_ES[d.getUTCMonth()].slice(0, 3)} ${d.getUTCFullYear()}`;
  if (!withTime) return base;
  return `${base}, ${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')} UTC`;
}

function round1(n) { return Math.round(n * 10) / 10; }

function median(nums) {
  if (!nums.length) return null;
  const s = nums.slice().sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

function str(v, max = 300) {
  if (v === undefined || v === null) return null;
  const s = String(v);
  return s.length > max ? `${s.slice(0, max)}…` : s;
}

function loadCertificates(dir, gatePublicKeyPem, period, project) {
  const out = [];
  const notes = [];
  if (!dir) return { certificates: out, notes };
  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) throw new HistoryError(`Certificates directory not found: ${dir}`);
  for (const name of fs.readdirSync(dir).filter(n => n.endsWith('.json')).sort()) {
    const file = path.join(dir, name);
    let cert;
    try { cert = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { notes.push(`${name}: no es JSON.`); continue; }
    const issued = parseTime(cert && cert.issued_at);
    if (!inPeriod(issued, period)) continue;
    if (project && !(cert.target_system && cert.target_system.name === project)) continue;
    // Authenticity at issuance time (an old certificate is not "invalid" just because it expired later).
    const res = verifyAssuranceArtifact({ artifactPath: file, artifactType: 'release-certificate', publicKeyPem: gatePublicKeyPem, now: issued });
    out.push({
      decided_at: cert.issued_at,
      gate_state: res.status === 'VALID' ? 'PASSED' : 'NO_VERIFICADO',
      gate_level: str(cert.governance && cert.governance.gate_level, 8),
      commit: str(cert.target_system && cert.target_system.commit_sha, 64),
      certificate_id: str(cert.certificate_id, 120),
      certificate_verified: res.status === 'VALID',
      source: 'certificate'
    });
    if (res.status !== 'VALID') notes.push(`${name}: la firma del certificado no se pudo verificar.`);
  }
  return { certificates: out, notes };
}

function diffMaps(before, after) {
  const changes = [];
  const a = before || {};
  const b = after || {};
  for (const k of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
    if (!(k in a)) changes.push({ key: k, change: 'added', before: null, after: str(b[k], 200) });
    else if (!(k in b)) changes.push({ key: k, change: 'removed', before: str(a[k], 200), after: null });
    else if (String(a[k]) !== String(b[k])) changes.push({ key: k, change: 'changed', before: str(a[k], 200), after: str(b[k], 200) });
  }
  return changes;
}

/** Builds the report data (the exact payload that is signed). */
function buildMonthlyReportData(opts) {
  const origin = normalizeOrigin(opts.site);
  const period = monthPeriod(opts.month);
  const nowMs = resolveNowMs(opts.now);
  if (nowMs === null) throw new HistoryError('Invalid clock.');
  const doc = loadHistory(opts.historyPath);
  if (doc.site && normalizeOrigin(doc.site) !== origin) throw new HistoryError(`History is for ${doc.site}, not ${origin}.`);
  const h = normalizeHistory(doc, origin);

  // Availability & TLS
  const monthObs = h.observations.filter(o => inPeriod(parseTime(o.observed_at), period));
  const withAvail = monthObs.filter(o => o.availability && typeof o.availability.up === 'boolean');
  const up = withAvail.filter(o => o.availability.up).length;
  const lastObs = [...h.observations].reverse().find(o => parseTime(o.observed_at) < period.end) || null;
  const tlsTo = lastObs && lastObs.tls ? parseTime(lastObs.tls.valid_to) : null;
  const availability = {
    checks: withAvail.length,
    up,
    percent: withAvail.length ? round1((up / withAvail.length) * 100) : null,
    last_check_at: lastObs ? lastObs.observed_at : null,
    page_title: lastObs ? str(lastObs.title, 200) : null,
    tls_valid_to: tlsTo !== null ? isoTime(tlsTo) : null,
    tls_days_remaining: tlsTo !== null ? Math.floor((tlsTo - nowMs) / DAY_MS) : null,
    tls_issuer: lastObs && lastObs.tls ? str(lastObs.tls.issuer, 120) : null
  };

  // Header & integrity changes (baseline = last observation before the month)
  const headerChanges = [];
  const integrityChanges = [];
  let base = null;
  for (const o of h.observations) {
    const t = parseTime(o.observed_at);
    if (t >= period.end) break;
    if (base && t >= period.start) {
      for (const c of diffMaps(base.headers, o.headers)) headerChanges.push({ at: o.observed_at, header: str(c.key, 80), change: c.change, before: c.before, after: c.after });
      for (const c of diffMaps(base.integrity, o.integrity)) integrityChanges.push({ at: o.observed_at, resource: str(c.key, 200), change: c.change, before: c.before, after: c.after });
    }
    base = o;
  }
  const latestHeaders = (lastObs && lastObs.headers) || {};
  const missingHeaders = lastObs ? Object.keys(SECURITY_HEADERS).filter(k => !(k in latestHeaders) &&
    !(k === 'x-frame-options' && /frame-ancestors/i.test(String(latestHeaders['content-security-policy'] || '')))) : [];

  // Releases
  const certs = loadCertificates(opts.certificatesDir, opts.gatePublicKeyPem, period, opts.project);
  const releases = certs.certificates.slice();
  for (const g of h.gate_decisions) {
    if (!inPeriod(parseTime(g.decided_at), period)) continue;
    const dup = releases.find(r => r.source === 'certificate' && r.commit && r.commit === g.commit && g.gate_state === 'PASSED');
    if (dup) continue;
    releases.push({
      decided_at: g.decided_at, gate_state: str(g.gate_state, 40), gate_level: str(g.gate_level, 8),
      commit: str(g.commit, 64), certificate_id: null, certificate_verified: false, summary: str(g.summary, 300), source: 'decision'
    });
  }
  releases.sort((a, b) => parseTime(a.decided_at) - parseTime(b.decided_at));

  // Vulnerabilities
  const vulnView = v => {
    const found = parseTime(v.found_at);
    const fixed = parseTime(v.fixed_at);
    return {
      id: str(v.id, 80), package: str(v.package, 120), severity: v.severity, title: str(v.title, 300),
      found_at: v.found_at, fixed_at: fixed !== null ? v.fixed_at : null,
      days_to_fix: fixed !== null && found !== null ? round1(Math.max(0, fixed - found) / DAY_MS) : null
    };
  };
  const vFound = h.vulnerabilities.filter(v => inPeriod(parseTime(v.found_at), period)).map(vulnView);
  const vFixed = h.vulnerabilities.filter(v => inPeriod(parseTime(v.fixed_at), period)).map(vulnView);
  const vOpen = h.vulnerabilities.filter(v => parseTime(v.found_at) < period.end && !(parseTime(v.fixed_at) !== null && parseTime(v.fixed_at) < period.end)).map(vulnView);
  const ttf = vFixed.map(v => v.days_to_fix).filter(n => n !== null);

  // Alerts overlapping the month
  const alerts = h.alerts.filter(a => {
    const o = parseTime(a.opened_at);
    const r = parseTime(a.resolved_at);
    return o < period.end && (r === null || r >= period.start);
  }).map(a => {
    const o = parseTime(a.opened_at);
    const r = parseTime(a.resolved_at);
    const resolved = r !== null && r < period.end;
    return {
      id: str(a.id, 80), severity: a.severity, kind: str(a.kind, 80), title: str(a.title, 300),
      opened_at: a.opened_at, resolved_at: resolved ? a.resolved_at : null,
      resolution: resolved ? str(a.resolution, 500) : null,
      hours_open: resolved ? round1((r - o) / 3600000) : null
    };
  }).sort((x, y) => parseTime(x.opened_at) - parseTime(y.opened_at));

  // Seal
  let seal = { state: 'NONE', level: null, expires_at: null, statement_sha256: null, reasons: [] };
  if (opts.sealEnvelope) {
    const v = verifySealStatement(opts.sealEnvelope, { authorityPublicKeyPem: opts.authorityPublicKeyPem, site: origin, now: nowMs });
    seal = {
      state: v.effective_status,
      level: v.valid && v.statement.gate ? v.statement.gate.level : null,
      expires_at: v.valid ? v.statement.expires_at : null,
      statement_sha256: v.statement_sha256,
      reasons: v.valid ? v.statement.reasons.slice() : []
    };
  }

  // Response time (detection -> alert), from the VERIFIED signed monitor history (optional input).
  // Field contract: castle-gate/monitor/slo.js; null when no signed history was supplied.
  let responseTime = null;
  if (opts.monitorStateDir) {
    if (!opts.monitorPublicKeyPem) throw new HistoryError('--monitor-state needs --monitor-key (the monitor public key).');
    const stream = opts.monitorStream || monitorHistory.streamFor(origin);
    responseTime = responseTimesFromState(opts.monitorStateDir, stream, opts.monitorPublicKeyPem, { from: period.start, to: period.end });
  }

  // Overall status & recommendations
  const openCritAlerts = alerts.filter(a => !a.resolved_at && a.severity === 'critical').length;
  const openHighAlerts = alerts.filter(a => !a.resolved_at && a.severity === 'high').length;
  const openCritVulns = vOpen.filter(v => v.severity === 'critical').length;
  const openHighVulns = vOpen.filter(v => v.severity === 'high').length;
  const recs = [];
  if (responseTime && !responseTime.verified) recs.push('El historial firmado del monitoreo no se pudo verificar; los tiempos de respuesta no se muestran.');
  if (!h.integrity.chain_ok) recs.push('El historial de monitoreo tiene registros que no cuadran. Lo revisaremos y te confirmaremos si hubo algún problema.');
  if (seal.state === 'SUSPENDED' || seal.state === 'NOT_VERIFIED') recs.push('El sello no está activo. Hay que atender los puntos pendientes para recuperarlo.');
  if (openCritAlerts || openCritVulns) recs.push('Hay problemas críticos abiertos: conviene corregirlos de inmediato.');
  if (openHighVulns || vOpen.length) recs.push(`Actualizar las librerías con vulnerabilidades pendientes (${vOpen.length} abierta${vOpen.length === 1 ? '' : 's'}).`);
  if (availability.tls_days_remaining !== null && availability.tls_days_remaining < 30) recs.push(`Renovar el certificado HTTPS: vence en ${Math.max(0, availability.tls_days_remaining)} días.`);
  if (availability.percent !== null && availability.percent < 99.5) recs.push('Revisar el hospedaje: el sitio estuvo fuera de línea más de lo recomendable.');
  if (missingHeaders.length) recs.push(`Activar las protecciones del navegador que faltan: ${missingHeaders.map(k => SECURITY_HEADERS[k]).join(', ')}.`);
  if (integrityChanges.length) recs.push('Confirmar que los cambios de archivos detectados este mes fueron publicaciones autorizadas.');
  if (!releases.length) recs.push('No hubo publicaciones evaluadas este mes; cualquier cambio al sitio debe pasar por Castle Gate antes de publicarse.');
  if (!recs.length) recs.push('Todo en orden. Mantener las actualizaciones al día y publicar siempre a través de Castle Gate.');

  let overall = 'OK';
  if (!h.integrity.chain_ok || openCritAlerts || openCritVulns || seal.state === 'SUSPENDED' || seal.state === 'NOT_VERIFIED' ||
      (availability.tls_days_remaining !== null && availability.tls_days_remaining <= 0)) overall = 'CRITICAL';
  else if (openHighAlerts || openHighVulns || seal.state === 'ATTENTION' || seal.state === 'NONE' ||
      (availability.tls_days_remaining !== null && availability.tls_days_remaining < 14) ||
      (availability.percent !== null && availability.percent < 99)) overall = 'ATTENTION';

  return {
    schema: REPORT_SCHEMA,
    site: origin,
    month: opts.month,
    period: { start: isoTime(period.start), end: isoTime(period.end), label: period.label },
    generated_at: isoTime(nowMs),
    overall,
    seal,
    history_integrity: h.integrity,
    availability,
    releases,
    vulnerabilities: {
      found: vFound, fixed: vFixed, open: vOpen,
      mean_days_to_fix: ttf.length ? round1(ttf.reduce((a, b) => a + b, 0) / ttf.length) : null,
      median_days_to_fix: ttf.length ? round1(median(ttf)) : null
    },
    changes: { headers: headerChanges, integrity: integrityChanges, missing_security_headers: missingHeaders },
    alerts,
    response_time: responseTime,
    controls: CONTROLS_ES,
    recommendations: recs,
    notes: certs.notes
  };
}

// ---------------------------------------------------------------------------------------------
// HTML rendering
// ---------------------------------------------------------------------------------------------

const OVERALL_ES = {
  OK: { title: 'Todo en orden', text: 'Tu sitio estuvo protegido y bajo vigilancia durante el mes.', cls: 'ok' },
  ATTENTION: { title: 'Requiere atención', text: 'Tu sitio está bajo vigilancia, pero hay puntos que conviene atender pronto.', cls: 'warn' },
  CRITICAL: { title: 'Atención urgente', text: 'Detectamos problemas importantes que deben corregirse cuanto antes.', cls: 'bad' }
};
const SEAL_ES = {
  PROTECTED: 'Sello activo: «Protegido por Castle Gate»',
  ATTENTION: 'Sello en revisión',
  SUSPENDED: 'Sello suspendido',
  NOT_VERIFIED: 'Sello no verificado',
  NONE: 'Sin sello emitido'
};
const DECISION_ES = { PASSED: 'Aprobada', BLOCKED: 'Bloqueada', REQUIRES_REMEDIATION: 'Requiere correcciones', EVIDENCE_PENDING: 'Faltan pruebas', CONDITIONAL: 'Condicionada', NO_VERIFICADO: 'Firma no verificada' };
const CHANGE_ES = { added: 'Se agregó', removed: 'Se quitó', changed: 'Cambió' };

const e = escapeHtml;

function tile(label, value, hint) {
  return `<div class="tile"><div class="tl">${e(label)}</div><div class="tv">${e(value)}</div>${hint ? `<div class="th">${e(hint)}</div>` : ''}</div>`;
}

function table(headers, rows, empty) {
  if (!rows.length) return `<p class="empty">${e(empty)}</p>`;
  return `<table><thead><tr>${headers.map(x => `<th scope="col">${e(x)}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
}

function plural(n, one, many) { return `${n} ${n === 1 ? one : many}`; }

function rtValue(rt) {
  if (!rt.verified) return 'No verificado';
  return rt.monitor.p95_seconds === null ? 'Sin eventos' : `${rt.monitor.p95_seconds} s`;
}

function rtHint(rt) {
  if (!rt.verified) return 'historial firmado no verificable';
  const m = rt.monitor;
  const sh = rt.shield;
  const mon = m.samples ? `p50 ${m.p50_seconds} s · p95 ${m.p95_seconds} s (meta < ${m.target_seconds} s)` : `meta < ${m.target_seconds} s`;
  return sh.samples ? `${mon} · escudo p95 ${sh.p95_seconds} s` : mon;
}

function sev(s) { return `<span class="sev sev-${e(s)}">${e(SEV_ES[s] || s)}</span>`; }

function renderMonthlyReportHtml(data, twin) {
  const o = OVERALL_ES[data.overall];
  const a = data.availability;
  const v = data.vulnerabilities;
  const pct = a.percent === null ? 0 : Math.min(100, Math.max(0, Number(a.percent)));
  const sealLine = `${SEAL_ES[data.seal.state] || 'Sello'}${data.seal.level ? ` · nivel ${data.seal.level}` : ''}`;

  const releaseRows = data.releases.map(r => [
    e(fmtDate(r.decided_at, true)),
    `<span class="dec dec-${r.gate_state === 'PASSED' ? 'ok' : 'bad'}">${e(DECISION_ES[r.gate_state] || r.gate_state)}</span>`,
    e(r.gate_level || '—'),
    `<code>${e(r.commit ? String(r.commit).slice(0, 12) : '—')}</code>`,
    e(r.certificate_verified ? 'Certificado firmado y verificado' : (r.summary || 'Registro del monitoreo'))
  ]);
  const vulnRows = [...v.found.map(x => ({ ...x, _k: 'found' })), ...v.fixed.filter(f => !v.found.some(x => x.id === f.id)).map(x => ({ ...x, _k: 'fixed' }))]
    .map(x => [
      `<code>${e(x.id)}</code>`, e(x.package || '—'), sev(x.severity), e(x.title || '—'), e(fmtDate(x.found_at)),
      x.fixed_at ? e(`${fmtDate(x.fixed_at)} (${x.days_to_fix} días)`) : '<span class="pend">Pendiente</span>'
    ]);
  const alertRows = data.alerts.map(x => [
    sev(x.severity), e(x.title || x.id), e(fmtDate(x.opened_at, true)),
    x.resolved_at ? e(`${fmtDate(x.resolved_at, true)} · ${x.hours_open} h`) : '<span class="pend">Abierta</span>',
    e(x.resolution || '—')
  ]);
  const headerRows = data.changes.headers.map(x => [e(fmtDate(x.at, true)), e(SECURITY_HEADERS[x.header] ? `${SECURITY_HEADERS[x.header]} (${x.header})` : x.header), e(CHANGE_ES[x.change]), `<code>${e(x.change === 'removed' ? x.before : x.after)}</code>`]);
  const integRows = data.changes.integrity.map(x => [e(fmtDate(x.at, true)), `<code>${e(x.resource)}</code>`, e(CHANGE_ES[x.change])]);

  const tlsValue = a.tls_days_remaining === null ? '—' : `${a.tls_days_remaining} días`;
  const ttf = v.median_days_to_fix === null ? '—' : `${v.median_days_to_fix} días`;

  return `<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="robots" content="noindex">
<title>Reporte mensual · ${e(new URL(data.site).host)} · ${e(data.period.label)}</title>
<style>
:root{--bg:#0b0b0b;--fg:#f2efe6;--mut:#a9a294;--card:#141414;--line:#262626;--gold:#c9a227;--goldt:#e2c15a;--ok:#4caf7a;--warn:#d69e2e;--bad:#e05252}
@media (prefers-color-scheme: light){:root{--bg:#faf8f1;--fg:#1b1b1b;--mut:#55524a;--card:#ffffff;--line:#e6e0cf;--gold:#a8851a;--goldt:#6b5200;--ok:#1f7a4a;--warn:#8a5a00;--bad:#a12828}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
main{max-width:920px;margin:0 auto;padding:40px 22px 24px}
header.top{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;border-bottom:1px solid var(--line);padding-bottom:18px;margin-bottom:26px}
.brand{display:flex;align-items:center;gap:10px;color:var(--goldt);font-weight:650;letter-spacing:.02em}
h1{font-size:1.7rem;margin:6px 0 0;line-height:1.2}h2{font-size:1.15rem;margin:34px 0 12px;color:var(--goldt)}
.sub{color:var(--mut)}
.hero{display:flex;gap:18px;align-items:center;background:var(--card);border:1px solid var(--line);border-left:5px solid var(--ok);border-radius:16px;padding:20px 22px}
.hero.warn{border-left-color:var(--warn)}.hero.bad{border-left-color:var(--bad)}
.hero h2{margin:0;color:var(--fg);font-size:1.35rem}.hero p{margin:4px 0 0;color:var(--mut)}
.seal{display:inline-block;margin-top:10px;padding:4px 12px;border:1px solid var(--gold);border-radius:999px;color:var(--goldt);font-size:.85rem}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:18px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 16px}
.tl{color:var(--mut);font-size:.82rem}.tv{font-size:1.5rem;font-weight:650;margin-top:2px}.th{color:var(--mut);font-size:.8rem}
.bar{height:8px;background:var(--line);border-radius:99px;overflow:hidden;margin-top:8px}.bar span{display:block;height:100%;background:var(--gold)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden;font-size:.9rem}
th,td{text-align:left;padding:9px 12px;border-top:1px solid var(--line);vertical-align:top}th{border-top:0;color:var(--mut);font-weight:600;font-size:.8rem;text-transform:uppercase;letter-spacing:.04em}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.82rem;word-break:break-all}
.sev{display:inline-block;padding:1px 8px;border-radius:99px;font-size:.78rem;border:1px solid currentColor}
.sev-critical{color:var(--bad)}.sev-high{color:var(--warn)}.sev-medium{color:var(--goldt)}.sev-low{color:var(--mut)}
.dec-ok{color:var(--ok);font-weight:600}.dec-bad{color:var(--bad);font-weight:600}.pend{color:var(--warn);font-weight:600}
.empty{color:var(--mut);background:var(--card);border:1px dashed var(--line);border-radius:12px;padding:12px 14px}
ul.recs{padding-left:20px}ul.recs li{margin:6px 0}
.controls{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
.controls section{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 16px}
.controls h3{margin:0 0 6px;font-size:.95rem}.controls ul{margin:0;padding-left:18px;color:var(--mut);font-size:.9rem}
footer{margin-top:40px;border-top:1px solid var(--line);padding-top:14px;color:var(--mut);font-size:.8rem}
.warnbox{border:1px solid var(--bad);color:var(--bad);border-radius:12px;padding:10px 14px;margin-top:12px}
@media print{:root{--bg:#fff;--fg:#000;--mut:#444;--card:#fff;--line:#bbb;--goldt:#6b5200}body{font-size:11.5pt}main{max-width:none;padding:0}
h2{break-after:avoid}table,.tile,.hero,.controls section{break-inside:avoid}a{color:inherit;text-decoration:none}}
</style>
</head>
<body>
<main>
<header class="top">
<div><div class="brand">${guardianSvg({ size: 40, idPrefix: 'cg-report-mark' })}Castle Gate · Guardia</div>
<h1>Reporte mensual de protección</h1>
<div class="sub">${e(data.site)} · ${e(data.period.label)}</div></div>
<div class="sub">Generado el ${e(fmtDate(data.generated_at, true))}</div>
</header>

<section class="hero ${o.cls}" aria-label="Resumen">
<div><h2>${e(o.title)}</h2><p>${e(o.text)}</p><span class="seal">${e(sealLine)}</span>
${a.page_title ? `<p>Página revisada: «${e(a.page_title)}»</p>` : ''}</div>
</section>
${data.history_integrity.chain_ok ? '' : `<div class="warnbox" role="alert">El historial de monitoreo tiene ${e(data.history_integrity.errors.length)} inconsistencia(s); los datos afectados deben tomarse con cautela.</div>`}

<div class="tiles">
${tile('Disponibilidad', a.percent === null ? '—' : `${a.percent}%`, `${a.up} de ${a.checks} revisiones en línea`)}
${tile('Certificado HTTPS', tlsValue, a.tls_valid_to ? `vence el ${fmtDate(a.tls_valid_to)}` : 'sin dato')}
${tile('Publicaciones evaluadas', String(data.releases.length), plural(data.releases.filter(r => r.gate_state === 'PASSED').length, 'aprobada', 'aprobadas'))}
${tile('Vulnerabilidades', plural(v.fixed.length, 'corregida', 'corregidas'), `${plural(v.found.length, 'detectada', 'detectadas')} · ${plural(v.open.length, 'pendiente', 'pendientes')}`)}
${tile('Tiempo para corregir', ttf, 'mediana del mes')}
${tile('Alertas', String(data.alerts.length), plural(data.alerts.filter(x => !x.resolved_at).length, 'abierta', 'abiertas'))}
${data.response_time ? tile('Tiempo de respuesta', rtValue(data.response_time), rtHint(data.response_time)) : ''}
</div>
<div class="bar" role="img" aria-label="Disponibilidad ${e(a.percent === null ? 'sin datos' : `${a.percent} por ciento`)}"><span style="width:${pct}%"></span></div>

<h2>Recomendaciones</h2>
<ul class="recs">${data.recommendations.map(r => `<li>${e(r)}</li>`).join('')}</ul>
${data.seal.reasons.length ? `<p class="sub">Motivos del estado del sello: ${data.seal.reasons.map(r => e(reasonText(r))).join(' ')}</p>` : ''}

<h2>Publicaciones evaluadas</h2>
<p class="sub">Cada versión nueva del sitio pasa por Castle Gate antes de publicarse. Solo las aprobadas reciben certificado firmado.</p>
${table(['Fecha', 'Decisión', 'Nivel', 'Versión', 'Detalle'], releaseRows, 'No hubo publicaciones evaluadas este mes.')}

<h2>Vulnerabilidades</h2>
<p class="sub">Fallas de seguridad conocidas en componentes que usa tu sitio, y cuánto tardamos en corregirlas.</p>
${table(['Identificador', 'Componente', 'Gravedad', 'Descripción', 'Detectada', 'Corregida'], vulnRows, 'No se detectaron vulnerabilidades este mes.')}

<h2>Alertas y cómo se resolvieron</h2>
${table(['Gravedad', 'Alerta', 'Abierta', 'Resuelta', 'Qué se hizo'], alertRows, 'Sin alertas este mes.')}

<h2>Cambios detectados en el sitio publicado</h2>
<p class="sub">Vigilamos que nadie cambie las protecciones ni los archivos del sitio sin que lo sepamos.</p>
${table(['Fecha', 'Protección', 'Cambio', 'Valor'], headerRows, 'Las protecciones del navegador no cambiaron.')}
<div style="height:10px"></div>
${table(['Fecha', 'Archivo', 'Cambio'], integRows, 'No hubo cambios inesperados en los archivos vigilados.')}

<h2>Qué revisa Castle Gate</h2>
<div class="controls">
${data.controls.map(c => `<section><h3>${e(c.area)}</h3><ul>${c.items.map(i => `<li>${e(i)}</li>`).join('')}</ul></section>`).join('\n')}
</div>

<footer>
<p>Este reporte tiene un gemelo en JSON firmado digitalmente (Ed25519) con los mismos datos. Para comprobar que nadie lo modificó:<br>
<code>castle-gate report verify --report ${e(twin.fileName)} --key llave-publica.pem</code></p>
<p>Huella SHA-256 del reporte firmado: <code>${e(twin.payload_sha256)}</code><br>Clave de firma: <code>${e(twin.key_id)}</code></p>
<p>Fechas en UTC. Periodo: ${e(fmtDate(data.period.start))} – ${e(fmtDate(Date.parse(data.period.end) - 1))}. Castle Gate · Grupo Castillo.</p>
</footer>
</main>
</body>
</html>
`;
}

/**
 * Builds, signs and writes the report pair. Returns { html_path, json_path, payload_sha256, key_id, data }.
 */
function writeMonthlyReport(opts) {
  if (!opts.privateKeyPem) throw new HistoryError('A signing key (--key) is required: the report twin is always signed.');
  const data = buildMonthlyReportData(opts);
  const envelope = signEnvelope(data, opts.privateKeyPem, REPORT_PAYLOAD_TYPE);
  const pub = loadPublicKeyPem(opts.privateKeyPem);
  const check = verifyEnvelope(envelope, pub, REPORT_PAYLOAD_TYPE);
  if (!check.valid) throw new HistoryError(`Self-verification failed: ${check.error}`);
  const htmlPath = path.resolve(opts.outPath);
  const jsonPath = htmlPath.replace(/\.html?$/i, '') + '.json';
  const html = renderMonthlyReportHtml(data, { fileName: path.basename(jsonPath), payload_sha256: check.payload_sha256, key_id: keyIdOf(pub) });
  fs.mkdirSync(path.dirname(htmlPath), { recursive: true });
  fs.writeFileSync(jsonPath, JSON.stringify(envelope, null, 2) + '\n');
  fs.writeFileSync(htmlPath, html);
  return { html_path: htmlPath, json_path: jsonPath, payload_sha256: check.payload_sha256, key_id: keyIdOf(pub), data };
}

function verifyMonthlyReport(envelope, publicKeyPem) {
  const res = verifyEnvelope(envelope, publicKeyPem, REPORT_PAYLOAD_TYPE);
  if (res.valid && res.document.schema !== REPORT_SCHEMA) return { valid: false, error: 'Not a Castle Gate monthly report.' };
  return res;
}

module.exports = {
  REPORT_SCHEMA,
  CONTROLS_ES,
  buildMonthlyReportData,
  renderMonthlyReportHtml,
  writeMonthlyReport,
  verifyMonthlyReport,
  monthPeriod
};
