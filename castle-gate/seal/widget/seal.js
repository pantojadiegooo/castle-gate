/*! Castle Gate seal widget v1 — "Protegido por Castle Gate". No dependencies.
 *
 * Embed (only the script served by the seal authority, never a self-hosted copy):
 *   <div data-castle-seal></div>
 *   <script src="https://seal.grupocastillo.lat/v1/seal.js" defer></script>
 *
 * What it checks, in the visitor's browser, before it ever shows "Protegido":
 *   1. fetches /v1/<host>.json from the AUTHORITY origin pinned below (no cookies, no referrer);
 *   2. verifies the Ed25519 signature (WebCrypto) over the DSSE PAE of the payload with the
 *      authority key pinned below — keys in the document are never used;
 *   3. the statement is bound to exactly this page's origin (location.origin);
 *   4. it is not expired, not issued in the future, and lives at most 48 h;
 *   5. its sequence is not older than one this browser already saw for this site (anti-rollback).
 * Anything else — no WebCrypto/Ed25519, network error, bad signature, other origin, expired —
 * renders "No verificado". PROTECTED is never shown for something that could not be verified.
 *
 * The AUTHORITY / KEY constants are filled in by `castle-gate seal widget`. Unbuilt copies
 * (placeholders still present) always render "No verificado".
 *
 * Variant "guardian" (`seal widget --style guardian`): the expanded view — a larger card with the
 * Castle Gate dragon-guard mark and "Sitio vigilado por Castle Gate" (only for a statement that
 * verified). The verification logic is identical for every variant.
 */
(function () {
  'use strict';

  var AUTHORITY = '__CASTLE_SEAL_AUTHORITY__';
  var AUTHORITY_KEY = '__CASTLE_SEAL_KEY__';       // raw Ed25519 public key, base64url
  var AUTHORITY_KEY_ID = '__CASTLE_SEAL_KEY_ID__'; // "ed25519:<16 hex>"
  var VARIANT = '__CASTLE_SEAL_VARIANT__';         // "default" | "guardian"
  var GUARDIAN = '__CASTLE_SEAL_GUARDIAN__';       // dragon-guard mark paths (guardian variant)
  var PAYLOAD_TYPE = 'application/vnd.castle-gate.seal-statement+json';
  var STATEMENT_TYPE = 'https://grupocastillo.lat/castle-gate/seal-statement/v1';
  var MAX_VALIDITY_MS = 48 * 3600 * 1000;
  var SKEW_MS = 5 * 60 * 1000;
  var FETCH_TIMEOUT_MS = 8000;
  var MAX_DOC_CHARS = 65536;
  var VERSION = '1.0.0';

  var w = window;
  var d = w.document;
  var currentScript = d.currentScript;

  function configured() {
    return /^https:\/\/[a-z0-9.-]+(:\d+)?$/.test(AUTHORITY) &&
      /^[A-Za-z0-9_-]{43}$/.test(AUTHORITY_KEY) &&
      /^ed25519:[0-9a-f]{16}$/.test(AUTHORITY_KEY_ID);
  }

  function b64ToBytes(s, urlSafe) {
    if (typeof s !== 'string' || s.length === 0) return null;
    if (urlSafe) {
      if (!/^[A-Za-z0-9_-]+$/.test(s)) return null;
      s = s.replace(/-/g, '+').replace(/_/g, '/');
      while (s.length % 4) s += '=';
    } else if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s)) {
      return null;
    }
    var bin;
    try { bin = w.atob(s); } catch (e) { return null; }
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function asciiBytes(str) {
    var out = new Uint8Array(str.length);
    for (var i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0x7f;
    return out;
  }

  function concat(parts) {
    var len = 0, i;
    for (i = 0; i < parts.length; i++) len += parts[i].length;
    var out = new Uint8Array(len), off = 0;
    for (i = 0; i < parts.length; i++) { out.set(parts[i], off); off += parts[i].length; }
    return out;
  }

  // DSSE pre-authentication encoding: "DSSEv1 <len(type)> <type> <len(body)> <body>"
  function pae(type, body) {
    return concat([asciiBytes('DSSEv1 ' + type.length + ' ' + type + ' ' + body.length + ' '), body]);
  }

  function utf8(bytes) {
    if (typeof w.TextDecoder === 'function') return new w.TextDecoder('utf-8', { fatal: true }).decode(bytes);
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return decodeURIComponent(escape(s));
  }

  function parseIso(v) {
    if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/.test(v)) return null;
    var t = Date.parse(v);
    return isFinite(t) ? t : null;
  }

  function fail(reason) { return { ok: false, reason: reason }; }

  function hostFile(host) { return String(host).replace(':', '_'); }

  function seqKey(origin) { return 'castle-seal-seq:' + origin; }

  function readSeq(origin) {
    try { var v = w.localStorage.getItem(seqKey(origin)); return v ? parseInt(v, 10) || 0 : 0; } catch (e) { return 0; }
  }

  function writeSeq(origin, seq) {
    try { w.localStorage.setItem(seqKey(origin), String(seq)); } catch (e) { /* storage unavailable */ }
  }

  /**
   * Verifies a seal envelope for a page origin. Resolves { ok, statement } or { ok:false, reason }.
   * Never rejects.
   */
  function verifyEnvelope(env, origin, nowMs) {
    return new Promise(function (resolve) {
      if (!configured()) return resolve(fail('widget-not-configured'));
      var subtle = w.crypto && w.crypto.subtle;
      if (!subtle || typeof subtle.importKey !== 'function' || typeof subtle.verify !== 'function') {
        return resolve(fail('webcrypto-unavailable'));
      }
      if (!env || typeof env !== 'object' || env.payloadType !== PAYLOAD_TYPE ||
          !env.signatures || env.signatures.length !== 1 || !env.signatures[0]) {
        return resolve(fail('malformed'));
      }
      var payload = b64ToBytes(env.payload, false);
      var sig = b64ToBytes(env.signatures[0].sig, false);
      var key = b64ToBytes(AUTHORITY_KEY, true);
      if (!payload || !sig || sig.length !== 64 || !key || key.length !== 32) return resolve(fail('malformed'));

      subtle.importKey('raw', key, { name: 'Ed25519' }, false, ['verify'])
        .then(function (k) { return subtle.verify({ name: 'Ed25519' }, k, sig, pae(PAYLOAD_TYPE, payload)); })
        .then(function (valid) {
          if (valid !== true) return resolve(fail('bad-signature'));
          var st;
          try { st = JSON.parse(utf8(payload)); } catch (e) { return resolve(fail('malformed')); }
          if (!st || st._type !== STATEMENT_TYPE) return resolve(fail('malformed'));
          if (!st.site || st.site.origin !== origin) return resolve(fail('other-origin'));
          if (!st.authority || st.authority.key_id !== AUTHORITY_KEY_ID) return resolve(fail('other-authority'));
          var iss = parseIso(st.issued_at), exp = parseIso(st.expires_at);
          if (iss === null || exp === null) return resolve(fail('malformed'));
          if (iss - nowMs > SKEW_MS) return resolve(fail('future'));
          if (exp <= nowMs) return resolve(fail('expired'));
          if (exp <= iss || exp - iss > MAX_VALIDITY_MS) return resolve(fail('too-long'));
          if (typeof st.sequence !== 'number' || st.sequence % 1 !== 0 || st.sequence < 1) return resolve(fail('malformed'));
          if (st.sequence < readSeq(origin)) return resolve(fail('rollback'));
          if (st.status !== 'PROTECTED' && st.status !== 'ATTENTION' && st.status !== 'SUSPENDED') return resolve(fail('malformed'));
          if (st.status === 'PROTECTED' && (!st.gate || !/^C[1-6]$/.test(String(st.gate.level)) ||
              st.gate.decision !== 'PASSED' || !st.monitoring || (st.reasons && st.reasons.length))) {
            return resolve(fail('malformed'));
          }
          writeSeq(origin, st.sequence);
          resolve({ ok: true, statement: st });
        }, function () { resolve(fail('ed25519-unsupported')); });
    });
  }

  function fetchStatement(host) {
    if (typeof w.fetch !== 'function') return Promise.reject(new Error('no fetch'));
    var url = AUTHORITY + '/v1/' + encodeURIComponent(hostFile(host)) + '.json';
    var req = w.fetch(url, {
      method: 'GET', mode: 'cors', credentials: 'omit', cache: 'no-store',
      redirect: 'error', referrerPolicy: 'no-referrer'
    }).then(function (r) {
      if (!r || !r.ok) throw new Error('http');
      return r.text();
    }).then(function (t) {
      if (typeof t !== 'string' || t.length > MAX_DOC_CHARS) throw new Error('size');
      return JSON.parse(t);
    });
    var timeout = new Promise(function (_, reject) { w.setTimeout(function () { reject(new Error('timeout')); }, FETCH_TIMEOUT_MS); });
    return Promise.race([req, timeout]);
  }

  function ago(fromMs, nowMs) {
    var h = Math.floor(Math.max(0, nowMs - fromMs) / 3600000);
    if (h < 1) return 'hace menos de 1 hora';
    if (h === 1) return 'hace 1 hora';
    if (h < 48) return 'hace ' + h + ' horas';
    return 'hace ' + Math.floor(h / 24) + ' días';
  }

  var STYLE =
    ':host{all:initial;display:inline-block}' +
    '.s{display:inline-flex;align-items:center;gap:8px;box-sizing:border-box;min-height:40px;padding:6px 12px 6px 8px;' +
    'border-radius:999px;border:1px solid #c9a227;background:#0d0d0d;color:#f4f1e8;text-decoration:none;' +
    'font:500 13px/1.25 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;letter-spacing:.01em}' +
    'a.s:focus-visible{outline:2px solid #c9a227;outline-offset:2px}' +
    'a.s:hover{background:#161616}' +
    '.i{width:22px;height:22px;flex:none}' +
    '.t strong{font-weight:650;color:#e2c15a}' +
    '.d{color:#bdb6a4}' +
    '.n{border-color:#6b6b6b;color:#d0d0d0}' +
    '.a{border-color:#b7791f}' +
    '.x{border-color:#9b2c2c}' +
    '.s.gx{border-radius:16px;gap:12px;min-height:64px;padding:10px 18px 10px 10px}' +
    '.gx .i{width:44px;height:44px}.gx .t{display:flex;flex-direction:column;gap:2px}' +
    '.gx .w{color:#bdb6a4;font-size:11px;letter-spacing:.08em;text-transform:uppercase}' +
    '@keyframes cgw{0%,100%{filter:drop-shadow(0 0 0 rgba(201,162,39,0))}50%{filter:drop-shadow(0 0 6px rgba(201,162,39,.6))}}' +
    '@media (prefers-reduced-motion:no-preference){.gx.p .i{animation:cgw 3.2s ease-in-out infinite}}' +
    '@media (prefers-color-scheme: light){.s{background:#fffdf6;color:#1b1b1b}a.s:hover{background:#f7f1dc}' +
    '.t strong{color:#6b5200}.d{color:#4a4a4a}.n{color:#333;border-color:#8a8a8a}}';

  var SHIELD = 'M12 1.8 3.6 5v6.2c0 5.2 3.6 9.9 8.4 11 4.8-1.1 8.4-5.8 8.4-11V5L12 1.8z';
  var CHECK = 'm7.6 12.2 3 3 5.8-6';

  function svgIcon(color, withCheck) {
    var ns = 'http://www.w3.org/2000/svg';
    var svg = d.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('class', 'i');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    var p = d.createElementNS(ns, 'path');
    p.setAttribute('d', SHIELD);
    p.setAttribute('fill', 'none');
    p.setAttribute('stroke', color);
    p.setAttribute('stroke-width', '1.6');
    p.setAttribute('stroke-linejoin', 'round');
    svg.appendChild(p);
    if (withCheck) {
      var c = d.createElementNS(ns, 'path');
      c.setAttribute('d', CHECK);
      c.setAttribute('fill', 'none');
      c.setAttribute('stroke', color);
      c.setAttribute('stroke-width', '2');
      c.setAttribute('stroke-linecap', 'round');
      c.setAttribute('stroke-linejoin', 'round');
      svg.appendChild(c);
    }
    return svg;
  }

  function guardianMode() {
    return VARIANT === 'guardian' && Object.prototype.toString.call(GUARDIAN) === '[object Array]' && GUARDIAN.length > 0;
  }

  /** The dragon-guard mark, drawn from the pinned path list (text-free, no external request). */
  function guardianIcon(color) {
    var ns = 'http://www.w3.org/2000/svg';
    var svg = d.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 64 64');
    svg.setAttribute('class', 'i');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    for (var i = 0; i < GUARDIAN.length; i++) {
      var g = GUARDIAN[i];
      if (!g || typeof g.d !== 'string' || !/^[MLHVCZ0-9 .,-]+$/i.test(g.d)) continue;
      var p = d.createElementNS(ns, 'path');
      p.setAttribute('d', g.d);
      if (g.kind === 'fill') {
        p.setAttribute('fill', color);
      } else {
        p.setAttribute('fill', 'none');
        p.setAttribute('stroke', color);
        p.setAttribute('stroke-width', g.kind === 'shield' ? '2.6' : '1.9');
        p.setAttribute('stroke-linecap', 'round');
        p.setAttribute('stroke-linejoin', 'round');
      }
      svg.appendChild(p);
    }
    return svg;
  }

  function mount(host) {
    var root = host;
    if (host.attachShadow) {
      try { root = host.shadowRoot || host.attachShadow({ mode: 'open' }); } catch (e) { root = host; }
    }
    while (root.firstChild) root.removeChild(root.firstChild);
    var style = d.createElement('style');
    style.textContent = STYLE;
    root.appendChild(style);
    return root;
  }

  /** Renders a verification result into a host element (text only — never innerHTML). */
  function render(host, result, nowMs) {
    var root = mount(host);
    var st = result && result.ok ? result.statement : null;
    var state = 'unverified';
    var el, title, detail, label, color = '#8a8a8a', check = false;

    if (st && st.status === 'PROTECTED') {
      state = 'protected';
      var seen = parseIso(st.monitoring && st.monitoring.observed_at) || parseIso(st.issued_at);
      title = 'Protegido por Castle Gate';
      detail = st.gate.level + ' · verificado ' + ago(seen, nowMs);
      label = 'Protegido por Castle Gate, nivel ' + st.gate.level + ', verificado ' + ago(seen, nowMs) + '. Abrir la verificación pública.';
      color = '#c9a227';
      check = true;
    } else if (st && st.status === 'ATTENTION') {
      state = 'attention';
      title = 'Castle Gate';
      detail = 'En revisión';
      label = 'Castle Gate: el sitio está en revisión. Abrir la verificación pública.';
      color = '#d69e2e';
    } else if (st && st.status === 'SUSPENDED') {
      state = 'suspended';
      title = 'Castle Gate';
      detail = 'Protección suspendida';
      label = 'Castle Gate: la protección de este sitio está suspendida. Abrir la verificación pública.';
      color = '#c53030';
    } else {
      title = 'Castle Gate';
      detail = 'No verificado';
      label = 'Sello de Castle Gate no verificado para este sitio.';
    }

    if (st) {
      // The link is built from the pinned authority and this page's host — never from the document.
      el = d.createElement('a');
      el.setAttribute('href', AUTHORITY + '/v/' + encodeURIComponent(hostFile(w.location.host)) + '.html');
      el.setAttribute('target', '_blank');
      el.setAttribute('rel', 'noopener noreferrer');
    } else {
      el = d.createElement('span');
      el.setAttribute('role', 'img');
    }
    var guardian = guardianMode();
    el.setAttribute('class', 's ' + (guardian ? 'gx ' : '') + (state === 'protected' ? 'p' : state === 'attention' ? 'a' : state === 'suspended' ? 'x' : 'n'));
    el.setAttribute('aria-label', guardian && st ? 'Sitio vigilado por Castle Gate. ' + label : label);
    el.appendChild(guardian ? guardianIcon(color) : svgIcon(color, check));
    var text = d.createElement('span');
    text.setAttribute('class', 't');
    var strong = d.createElement('strong');
    strong.textContent = title;
    var sep = d.createElement('span');
    sep.setAttribute('class', 'd');
    sep.textContent = ' · ' + detail;
    text.appendChild(strong);
    text.appendChild(sep);
    if (guardian && st) {
      var watch = d.createElement('span');
      watch.setAttribute('class', 'w');
      watch.textContent = 'Sitio vigilado por Castle Gate';
      text.appendChild(watch);
    }
    el.appendChild(text);
    root.appendChild(el);
    host.setAttribute('data-castle-seal-state', state);
    if (guardian) host.setAttribute('data-castle-seal-variant', 'guardian');
    if (result && !result.ok) host.setAttribute('data-castle-seal-reason', result.reason);
    return state;
  }

  function hosts() {
    var list = d.querySelectorAll('[data-castle-seal]');
    if (list.length) return Array.prototype.slice.call(list);
    var el = d.createElement('div');
    el.setAttribute('data-castle-seal', '');
    if (currentScript && currentScript.parentNode) currentScript.parentNode.insertBefore(el, currentScript.nextSibling);
    else if (d.body) d.body.appendChild(el);
    return [el];
  }

  function run() {
    var nowMs = Date.now();
    var loc = w.location;
    var origin = loc && loc.origin;
    var targets = hosts();
    var p;
    if (!configured() || typeof origin !== 'string' || origin.indexOf('https://') !== 0) {
      p = Promise.resolve(fail(configured() ? 'insecure-page' : 'widget-not-configured'));
    } else {
      p = fetchStatement(loc.host).then(
        function (env) { return verifyEnvelope(env, origin, nowMs); },
        function () { return fail('unreachable'); }
      );
    }
    return p.then(function (result) {
      var state = 'unverified';
      for (var i = 0; i < targets.length; i++) state = render(targets[i], result, nowMs);
      return { state: state, reason: result.ok ? null : result.reason, statement: result.ok ? result.statement : null };
    }, function () {
      for (var i = 0; i < targets.length; i++) render(targets[i], fail('error'), nowMs);
      return { state: 'unverified', reason: 'error', statement: null };
    });
  }

  var ready = new Promise(function (resolve) {
    function go() { run().then(resolve); }
    if (d.readyState === 'loading') d.addEventListener('DOMContentLoaded', go);
    else go();
  });

  try {
    Object.defineProperty(w, 'CastleSeal', {
      value: Object.freeze({ version: VERSION, ready: ready, verifyEnvelope: verifyEnvelope }),
      configurable: false, writable: false
    });
  } catch (e) { /* already defined: keep the first instance */ }
})();
