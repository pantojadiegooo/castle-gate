/**
 * Castle Gate client panel — HTML rendering (static, self-contained, Spanish, plain words).
 *
 * Security of the page itself:
 *   - strict CSP (meta): default-src 'none'; scripts/styles only from the panel's own origin,
 *     connect-src 'self' for status.json, no inline script or style anywhere, Trusted Types enforced;
 *   - panel.js and panel.css are loaded with Subresource Integrity (sha384);
 *   - EVERY value is HTML-escaped; values used in attributes come from fixed allowlists;
 *   - no third-party request of any kind (fonts, images, analytics).
 * Headers that a <meta> cannot set (frame-ancestors, X-Content-Type-Options, cache policy) and
 * authentication are the hosting's job: see docs/PANEL.md.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { escapeHtml: e } = require('../seal/common');
const { guardianSvg } = require('../brand/guardian');

const PANEL_JS = fs.readFileSync(path.join(__dirname, 'assets', 'panel.js'), 'utf8');
const PANEL_CSS = fs.readFileSync(path.join(__dirname, 'assets', 'panel.css'), 'utf8');
const sri = (s) => `sha384-${crypto.createHash('sha384').update(s, 'utf8').digest('base64')}`;
const PANEL_JS_SRI = sri(PANEL_JS);
const PANEL_CSS_SRI = sri(PANEL_CSS);

const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'none'; object-src 'none'; media-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types 'none'";
const LEVELS = new Set(['ok', 'attention', 'critical', 'unverified']);
const SEAL_STATES = new Set(['PROTECTED', 'ATTENTION', 'SUSPENDED', 'NOT_VERIFIED', 'NONE']);
const SEVS = new Set(['critical', 'high', 'medium', 'low', 'info']);

function fmt(iso, tz) {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return '—';
  try {
    return new Intl.DateTimeFormat('es-MX', { timeZone: tz, day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }).format(new Date(t));
  } catch (err) { return new Date(t).toISOString(); }
}

function fmtDay(iso, tz) {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return '—';
  try { return new Intl.DateTimeFormat('es-MX', { timeZone: tz, day: 'numeric', month: 'long', year: 'numeric' }).format(new Date(t)); } catch (err) { return new Date(t).toISOString().slice(0, 10); }
}

const days = (n) => (typeof n === 'number' ? `${n} ${n === 1 ? 'día' : 'días'}` : '—');
const short = (h, n = 16) => (h ? `${String(h).slice(0, n)}…` : '—');
const state = (v) => (v === true ? '<span class="state" data-v="yes">Verificado</span>' : v === false ? '<span class="state" data-v="no">No verificado</span>' : '<span class="state" data-v="na">Sin datos</span>');

function notVerified(what) {
  return `<div class="nv" role="status"><strong>No verificado</strong>${e(what)} no coincide con su firma digital o no se pudo comprobar, así que no lo mostramos. El equipo ya fue avisado.</div>`;
}

function timeEl(iso, tz, bind) {
  if (!iso || !Number.isFinite(Date.parse(iso))) return '—';
  return `<time datetime="${e(iso)}" data-ago${bind ? ` data-bind-time="${e(bind)}"` : ''} title="${e(fmt(iso, tz))}">${e(fmt(iso, tz))}</time>`;
}

function sealCard(s, tz) {
  const st = SEAL_STATES.has(s.state) ? s.state : 'NOT_VERIFIED';
  let body;
  if (s.verified === false) body = notVerified('El sello publicado');
  else if (st === 'NONE') body = '<p class="muted">Todavía no hay un sello emitido para tu sitio. Se emite cuando una versión aprobada por Castle Gate está publicada y vigilada.</p>';
  else {
    body = `<div class="big" data-bind-level="seal" data-level="${st === 'PROTECTED' ? 'ok' : st === 'ATTENTION' ? 'attention' : 'critical'}"><span data-bind="seal.label">${e(s.label)}</span></div>
<dl class="kv"><dt>Nivel</dt><dd>${e(s.level || '—')}</dd><dt>Emitido</dt><dd>${e(fmt(s.issued_at, tz))}</dd><dt>Vence</dt><dd>${e(fmt(s.expires_at, tz))}</dd><dt>Huella</dt><dd><code>${e(short(s.statement_sha256, 24))}</code></dd></dl>
${s.reasons && s.reasons.length ? `<ul class="list">${s.reasons.map(r => `<li>${e(r.text)}</li>`).join('')}</ul>` : ''}
${s.verification_url ? `<p class="muted"><a href="${e(s.verification_url)}" rel="noopener noreferrer">Ver la verificación pública del sello</a></p>` : ''}`;
  }
  return `<section class="card" aria-labelledby="h-seal"><h2 id="h-seal">Sello ${state(s.verified)}</h2>${body}</section>`;
}

function monitorCard(m, tz) {
  let body;
  if (!m.verified) body = m.state === 'missing' ? '<p class="empty" data-bind="monitor.label">Sin datos de monitoreo todavía.</p>' : notVerified('El historial de vigilancia');
  else {
    body = `<div class="big">${timeEl(m.last_check_at, tz, 'monitor.last_check_at')}</div><p class="muted">Última revisión de tu sitio</p>
<dl class="kv"><dt>Candado HTTPS</dt><dd><span data-bind="monitor.tls_days_left">${e(days(m.tls_days_left))}</span> restantes</dd>
<dt>Registros firmados</dt><dd>${e(m.entries)}</dd><dt>Raíz Merkle</dt><dd><code>${e(short(m.merkle_root, 20))}</code></dd><dt>Clave</dt><dd><code>${e(m.key_id)}</code></dd></dl>`;
  }
  return `<section class="card" aria-labelledby="h-mon"><h2 id="h-mon">Vigilancia ${state(m.verified ? true : (m.state === 'missing' ? null : false))}</h2>${body}</section>`;
}

function alertsCard(m, tz) {
  let body;
  if (!m.verified) body = m.state === 'missing' ? '<p class="empty">Sin datos todavía.</p>' : notVerified('La lista de alertas');
  else {
    const c = m.alerts.counts;
    const chips = ['critical', 'high', 'medium', 'low'].map(k => `<div class="chip ${k}"><b data-bind="alerts.${k}">${e(c[k])}</b><span>${e({ critical: 'Críticas', high: 'Altas', medium: 'Medias', low: 'Bajas' }[k])}</span></div>`).join('');
    const items = m.alerts.open.map(a => `<li><span class="sev ${SEVS.has(a.severity) ? a.severity : 'medium'}">${e(a.severity_label)}</span><span class="plain">${e(a.plain)}</span>
<div class="doing">${e(a.doing)}</div>
<details><summary>Detalle técnico</summary><p>${e(a.title)}</p><p>Desde ${timeEl(a.first_seen, tz)} · <code>${e(a.type)}</code></p></details></li>`).join('');
    body = `<div class="chips" role="group" aria-label="Alertas abiertas por gravedad">${chips}</div>${items ? `<ul class="list">${items}</ul>` : '<p class="empty">Sin alertas abiertas. El guardia sigue vigilando.</p>'}`;
  }
  return `<section class="card wide" aria-labelledby="h-alerts"><h2 id="h-alerts">Alertas abiertas ${state(m.verified ? true : (m.state === 'missing' ? null : false))}</h2>${body}</section>`;
}

function domainCard(m, tz) {
  let body;
  if (!m.verified) body = m.state === 'missing' ? '<p class="empty">Sin datos todavía.</p>' : notVerified('La información del dominio');
  else if (!m.domain) body = '<p class="empty">La vigilancia del registro del dominio aún no está activada.</p>';
  else {
    const d = m.domain;
    const yn = (v) => (v === true ? 'Activado' : v === false ? 'No activado' : '—');
    body = d.observed ? `<div class="big"><span data-bind="domain.days_left">${e(days(d.days_left))}</span></div><p class="muted">para que venza ${e(d.name)} (${e(fmtDay(d.expires_at, tz))})</p>
<dl class="kv"><dt>Registrador</dt><dd>${e(d.registrar || '—')}</dd><dt>Candado de transferencia</dt><dd>${e(yn(d.transfer_lock))}</dd><dt>DNSSEC</dt><dd>${e(yn(d.dnssec))}</dd><dt>Estado aceptado</dt><dd>${e(d.accepted ? 'Sí' : 'Cambio pendiente de revisar')}</dd></dl>`
      : `<p class="empty">El registro de ${e(d.name)} no se pudo consultar en la última revisión; se reintenta en la siguiente.</p>`;
  }
  return `<section class="card" aria-labelledby="h-dom"><h2 id="h-dom">Dominio ${state(m.verified && m.domain ? true : (m.verified || m.state === 'missing' ? null : false))}</h2>${body}</section>`;
}

function vulnCard(m) {
  let body;
  if (!m.verified) body = m.state === 'missing' ? '<p class="empty">Sin datos todavía.</p>' : notVerified('La lista de vulnerabilidades');
  else if (!m.vulnerabilities.verified) body = '<p class="empty">La vigilancia de librerías aún no está activada.</p>';
  else if (!m.vulnerabilities.open.length) body = '<p class="empty">Ninguna librería de tu sitio tiene fallas conocidas.</p>';
  else {
    body = `<ul class="list">${m.vulnerabilities.open.map(v => `<li><span class="sev ${SEVS.has(v.severity) ? v.severity : 'medium'}">${e(v.severity_label)}</span><span class="plain">${e(v.package)} ${e(v.version)}</span>${v.actively_exploited ? ' <span class="sev critical">Explotada activamente</span>' : ''}
<div class="doing">${e(v.fix.label)}${v.fix.target_version ? ` (versión ${e(v.fix.target_version)})` : ''}. Nada se publica sin tu aprobación.</div>
<details><summary>Detalle técnico</summary><p><code>${e(v.id)}</code> — ${e(v.summary)}</p>${v.fix.branch ? `<p>Rama local preparada: <code>${e(v.fix.branch)}</code> (plan sin firma, informativo)</p>` : ''}</details></li>`).join('')}</ul>`;
  }
  return `<section class="card" aria-labelledby="h-vuln"><h2 id="h-vuln">Vulnerabilidades y correcciones ${state(m.verified && m.vulnerabilities.verified ? true : (m.verified || m.state === 'missing' ? null : false))}</h2>${body}</section>`;
}

function releasesCard(r, sealVerified, tz) {
  const latest = r.latest_approved ? `<p class="muted">Versión aprobada vigente: nivel ${e(r.latest_approved.level)} · <code>${e(short(r.latest_approved.commit, 12))}</code>${r.latest_approved.certificate_expires_at ? ` · aprobación vigente hasta ${e(fmtDay(r.latest_approved.certificate_expires_at, tz))}` : ''}</p>` : '';
  const items = r.items.map(x => `<li><span class="sev ${x.decision === 'PASSED' ? 'low' : 'high'}">${e(x.decision_label)}</span> ${e(fmt(x.decided_at, tz))} · nivel ${e(x.level || '—')} · <code>${e(short(x.commit, 12))}</code>${x.certificate_verified ? ' · certificado firmado' : ''}</li>`).join('');
  return `<section class="card" aria-labelledby="h-rel"><h2 id="h-rel">Publicaciones y decisiones ${state(r.items.length || r.latest_approved ? true : (sealVerified === false ? false : null))}</h2>${latest}${items ? `<ul class="list">${items}</ul>` : '<p class="empty">Aún no hay publicaciones evaluadas en los reportes firmados.</p>'}</section>`;
}

function rtCard(rt) {
  let body;
  if (!rt.verified) body = notVerified('El historial de tiempos de respuesta');
  else {
    const one = (label, x) => {
      if (x.verified === false) return `<div><strong>${e(label)}</strong><p class="muted">No verificado</p></div>`;
      const met = x.met === true ? '<span class="met-yes">Dentro de la meta</span>' : x.met === false ? '<span class="met-no">Fuera de la meta</span>' : '<span class="met-na">Sin eventos</span>';
      return `<div><strong>${e(label)}</strong><p class="big">${e(x.p95_seconds === null ? '—' : `${x.p95_seconds} s`)}</p><p class="muted">p95 · p50 ${e(x.p50_seconds === null ? '—' : `${x.p50_seconds} s`)} · meta &lt; ${e(x.target_seconds)} s · ${e(x.samples)} evento(s)</p><p>${met}</p></div>`;
    };
    body = `<div class="rt">${one('Vigilancia del sitio', rt.monitor)}${one('Escudo en tiempo real', rt.shield)}</div><p class="muted">Tiempo entre que el guardia detecta algo y queda registrada la alerta firmada (últimos ${e(rt.window_days)} días).</p>`;
  }
  return `<section class="card" aria-labelledby="h-rt"><h2 id="h-rt">Tiempo de respuesta ${state(rt.verified)}</h2>${body}</section>`;
}

function reportsCard(list) {
  const items = list.map(r => (r.verified
    ? `<li><a href="${e(r.html)}">Reporte de ${e(r.label || r.month)}</a> · ${e(r.overall_label)}<details><summary>Huella del gemelo firmado</summary><p>SHA-256 <code>${e(r.payload_sha256)}</code><br>Clave <code>${e(r.key_id)}</code> · <a href="${e(r.json)}">JSON firmado</a></p></details></li>`
    : `<li><span class="sev info">No verificado</span> ${e(r.month || r.file || 'reporte')}: la firma no coincide; no se publica.</li>`)).join('');
  return `<section class="card" aria-labelledby="h-rep"><h2 id="h-rep">Reportes mensuales ${state(list.length ? list.every(r => r.verified) : null)}</h2>${items ? `<ul class="list">${items}</ul>` : '<p class="empty">El primer reporte mensual aparecerá aquí.</p>'}</section>`;
}

function renderClientPage(s) {
  const tz = s.client.time_zone;
  const level = LEVELS.has(s.overall.level) ? s.overall.level : 'unverified';
  const host = new URL(s.client.site).host;
  return `<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta http-equiv="Content-Security-Policy" content="${CSP}">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow, noarchive">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#000000">
<title>Panel Castle Gate · ${e(host)}</title>
<link rel="stylesheet" href="panel.css" integrity="${PANEL_CSS_SRI}">
<script src="panel.js" integrity="${PANEL_JS_SRI}" defer></script>
</head>
<body data-site="${e(s.client.site)}" data-content-sha256="${e(s.content_sha256)}">
<a class="skip" href="#main">Saltar al contenido</a>
<div class="wrap">
<header class="top">
<div class="mark">${guardianSvg({ size: 84, idPrefix: 'cg-panel-mark', title: 'Guardia dragón de Castle Gate', desc: 'Escudo dorado con una cabeza de dragón: este sitio está vigilado por Castle Gate.' })}</div>
<div class="brand">Castle Gate · Guardia</div>
<h1>${e(s.client.name)}</h1>
<div class="site">${e(s.client.site)}</div>
<div class="watch"><span class="dot" aria-hidden="true"></span>Sitio vigilado por Castle Gate</div>
</header>
<main id="main">
<section class="hero" aria-live="polite">
<span class="pill" data-bind-level="overall" data-level="${level}"><span data-bind="overall.label">${e(s.overall.label)}</span></span>
<p data-bind="overall.text">${e(s.overall.text)}</p>
<p class="live"><span data-bind="live.state">Datos verificados al generar el panel</span> · generado ${timeEl(s.generated_at, tz, 'generated_at')}</p>
</section>
<div class="banner" data-role="update-banner" hidden role="status">Hay novedades en tu panel. <button type="button" data-role="reload">Actualizar</button></div>
<div class="grid">
${sealCard(s.seal, tz)}
${monitorCard(s.monitor, tz)}
${alertsCard(s.monitor, tz)}
${domainCard(s.monitor, tz)}
${vulnCard(s.monitor)}
${releasesCard(s.releases, s.seal.verified, tz)}
${rtCard(s.response_time)}
${reportsCard(s.reports)}
</div>
</main>
<footer>
<p>Cada dato de este panel se comprobó con su firma digital (Ed25519) antes de mostrarse. Lo que no se pudo comprobar aparece como «No verificado», nunca en verde.</p>
<p>Castle Gate nunca publica, revierte ni cambia tu sitio por su cuenta: vigila, registra la evidencia y prepara correcciones que tú apruebas. Horario: ${e(tz)}. Castle Gate · Grupo Castillo.</p>
</footer>
</div>
</body>
</html>
`;
}

function renderLanding() {
  return `<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'">
<meta name="robots" content="noindex, nofollow"><meta name="referrer" content="no-referrer"><title>Castle Gate</title></head>
<body><p>Castle Gate. Usa el enlace privado de tu panel.</p></body></html>
`;
}

module.exports = { renderClientPage, renderLanding, PANEL_JS, PANEL_CSS, PANEL_JS_SRI, PANEL_CSS_SRI, CSP };
