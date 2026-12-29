/**
 * Castle Gate Seal — static public verification page (served from the AUTHORITY origin at
 * /v/<host>.html). It is only generated for a statement that verifies; every value is escaped.
 */

'use strict';

const { escapeHtml } = require('./common');
const { reasonText } = require('./statement');

const STATUS_COPY = {
  PROTECTED: { title: 'Protegido por Castle Gate', text: 'Este sitio aprobó la evaluación de Castle Gate y está bajo monitoreo continuo sin alertas críticas.', cls: 'ok' },
  ATTENTION: { title: 'En revisión', text: 'Castle Gate detectó algo que necesita atención. El sitio sigue en monitoreo.', cls: 'warn' },
  SUSPENDED: { title: 'Protección suspendida', text: 'En este momento el sitio no cumple las condiciones del sello. No lo consideres protegido.', cls: 'bad' }
};

function fmtDate(iso) {
  const d = new Date(iso);
  if (!Number.isFinite(d.getTime())) return String(iso);
  return d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
}

function row(label, value, mono = false) {
  return `<div class="row"><dt>${escapeHtml(label)}</dt><dd${mono ? ' class="mono"' : ''}>${escapeHtml(value)}</dd></div>`;
}

/**
 * @param {Object} p { envelope, statement, statement_sha256 } from a VALID verification
 */
function renderVerificationPage(p) {
  const st = p.statement;
  const copy = STATUS_COPY[st.status];
  const rows = [
    row('Sitio', st.site.origin),
    row('Estado', copy.title),
    row('Nivel de Castle Gate', st.gate ? st.gate.level : '—'),
    row('Último lanzamiento aprobado', st.gate ? `${st.gate.certificate_id} (commit ${String(st.gate.commit).slice(0, 12)})` : '—'),
    row('Huella del certificado', st.gate ? st.gate.certificate_digest : '—', true),
    row('Última revisión del sitio', st.monitoring ? fmtDate(st.monitoring.observed_at) : '—'),
    row('Huella de la revisión', st.monitoring ? st.monitoring.observation_hash : '—', true),
    row('Alertas abiertas', st.monitoring ? `críticas ${st.monitoring.open_alerts.critical} · altas ${st.monitoring.open_alerts.high} · medias ${st.monitoring.open_alerts.medium} · bajas ${st.monitoring.open_alerts.low}` : '—'),
    row('Emitido', fmtDate(st.issued_at)),
    row('Válido hasta', fmtDate(st.expires_at)),
    row('Secuencia', String(st.sequence)),
    row('Clave de la autoridad', st.authority.key_id, true),
    row('Huella del sello (SHA-256)', p.statement_sha256, true),
    row('Registro de transparencia', `${st.transparency.log_id} · entrada ${st.transparency.index}`, true)
  ].join('\n');
  const reasons = st.reasons.length
    ? `<h2>Motivos</h2><ul>${st.reasons.map(r => `<li>${escapeHtml(reasonText(r))}</li>`).join('')}</ul>`
    : '';
  const envelopeJson = JSON.stringify(p.envelope, null, 2);

  return `<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Verificación Castle Gate · ${escapeHtml(st.site.host)}</title>
<style>
:root{--bg:#0b0b0b;--fg:#f2efe6;--mut:#b9b2a0;--card:#141414;--line:#2a2a2a;--gold:#c9a227;--ok:#c9a227;--warn:#d69e2e;--bad:#e05252}
@media (prefers-color-scheme: light){:root{--bg:#faf8f1;--fg:#1b1b1b;--mut:#4d4a42;--card:#fff;--line:#e4dfcf;--gold:#7a5d00;--ok:#7a5d00;--warn:#8a5a00;--bad:#a12828}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:760px;margin:0 auto;padding:40px 20px}
.badge{display:flex;gap:14px;align-items:center;border:1px solid var(--line);border-left:4px solid var(--gold);background:var(--card);border-radius:14px;padding:18px 20px}
.badge.warn{border-left-color:var(--warn)}.badge.bad{border-left-color:var(--bad)}
.badge h1{margin:0;font-size:1.35rem}.badge p{margin:4px 0 0;color:var(--mut)}
dl{margin:24px 0;border:1px solid var(--line);border-radius:14px;background:var(--card);overflow:hidden}
.row{display:grid;grid-template-columns:minmax(150px,240px) 1fr;gap:12px;padding:10px 16px;border-top:1px solid var(--line)}
.row:first-child{border-top:0}dt{color:var(--mut)}dd{margin:0;word-break:break-word}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85rem}
.note{color:var(--mut);font-size:.95rem}.expired{display:none;color:var(--bad);font-weight:600}
pre{white-space:pre-wrap;word-break:break-all;font-size:.75rem;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px}
@media print{body{background:#fff;color:#000}.badge,dl{border-color:#999}}
</style>
</head>
<body>
<main>
<div class="badge ${copy.cls}" role="status">
<svg width="40" height="40" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 1.8 3.6 5v6.2c0 5.2 3.6 9.9 8.4 11 4.8-1.1 8.4-5.8 8.4-11V5L12 1.8z" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>
<div><h1>${escapeHtml(copy.title)}</h1><p>${escapeHtml(copy.text)}</p>
<p class="expired" id="expired" data-expires="${escapeHtml(st.expires_at)}">Esta verificación ya venció: no consideres el sitio protegido hasta que se renueve.</p></div>
</div>
${reasons}
<dl>
${rows}
</dl>
<p class="note">El sello solo es válido en <strong>${escapeHtml(st.site.origin)}</strong>. Si lo ves en otro dominio, es una copia. Esta página la publica la autoridad de sellos de Castle Gate; revisa que la dirección del navegador sea la de la autoridad.</p>
<p class="note">Cualquiera puede comprobarlo sin conexión: <code>castle-gate seal verify --statement sello.json --authority-key autoridad.pem --site ${escapeHtml(st.site.origin)} --log registro.jsonl</code></p>
<details><summary>Documento firmado</summary><pre>${escapeHtml(envelopeJson)}</pre></details>
</main>
<script>(function(){var e=document.getElementById('expired');var t=Date.parse(e.getAttribute('data-expires'));if(!(t>Date.now())){e.style.display='block';}})();</script>
</body>
</html>
`;
}

module.exports = { renderVerificationPage, STATUS_COPY };
