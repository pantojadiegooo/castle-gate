/*! Castle Gate client panel — live updates. No dependencies, no third-party requests.
 *
 * Every 60 s (paused while the tab is hidden) it fetches ./status.json from its OWN folder
 * (same origin, no redirects, no cache), checks the schema and that the document belongs to this
 * page's site, and updates the live fields with textContent only (never innerHTML). When the
 * content changed beyond the live fields, it shows "Hay novedades" with a button to reload.
 * The page is fully readable without JavaScript.
 */
(function () {
  'use strict';

  var POLL_MS = 60000;
  var MAX_CHARS = 1048576;
  var SCHEMA = 'castle-gate/panel-status/v1';
  var LEVELS = ['ok', 'attention', 'critical', 'unverified'];
  var SEAL_STATES = ['PROTECTED', 'ATTENTION', 'SUSPENDED', 'NOT_VERIFIED', 'NONE'];
  var d = document;
  var body = d.body;
  var site = body.getAttribute('data-site');
  var digest = body.getAttribute('data-content-sha256');
  var timer = null;
  var lastOkMs = Date.now();

  function each(selector, fn) {
    var list = d.querySelectorAll(selector);
    for (var i = 0; i < list.length; i++) fn(list[i]);
  }

  function setText(key, value) {
    each('[data-bind="' + key + '"]', function (el) { el.textContent = value === null || value === undefined ? '—' : String(value); });
  }

  function setLevel(key, value, allowed) {
    if (allowed.indexOf(value) === -1) return;
    each('[data-bind-level="' + key + '"]', function (el) { el.setAttribute('data-level', value); });
  }

  function ago(iso) {
    var t = Date.parse(iso);
    if (!isFinite(t)) return '—';
    var s = Math.max(0, Math.round((Date.now() - t) / 1000));
    if (s < 60) return 'hace unos segundos';
    var m = Math.round(s / 60);
    if (m < 60) return 'hace ' + m + ' min';
    var h = Math.round(m / 60);
    if (h < 48) return 'hace ' + h + (h === 1 ? ' hora' : ' horas');
    return 'hace ' + Math.round(h / 24) + ' días';
  }

  function tickAgo() {
    each('time[data-ago]', function (el) { el.textContent = ago(el.getAttribute('datetime')); });
    each('[data-bind="live.state"]', function (el) {
      el.textContent = Date.now() - lastOkMs > 3 * POLL_MS ? 'Sin conexión con el panel · reintentando' : 'En vivo · se actualiza cada minuto';
    });
  }

  function setTime(key, iso) {
    each('time[data-bind-time="' + key + '"]', function (el) {
      if (typeof iso !== 'string' || !isFinite(Date.parse(iso))) return;
      el.setAttribute('datetime', iso);
      el.textContent = ago(iso);
    });
  }

  function days(n) { return typeof n === 'number' ? n + (n === 1 ? ' día' : ' días') : '—'; }

  function apply(s) {
    var m = s.monitor || {};
    setLevel('overall', s.overall && s.overall.level, LEVELS);
    setText('overall.label', s.overall && s.overall.label);
    setText('overall.text', s.overall && s.overall.text);
    setLevel('seal', s.seal && s.seal.state, SEAL_STATES);
    setText('seal.label', s.seal && s.seal.label);
    if (m.verified) {
      setTime('monitor.last_check_at', m.last_check_at);
      setText('monitor.tls_days_left', days(m.tls_days_left));
      var c = (m.alerts && m.alerts.counts) || {};
      setText('alerts.critical', c.critical);
      setText('alerts.high', c.high);
      setText('alerts.medium', c.medium);
      setText('alerts.low', c.low);
      if (m.domain) setText('domain.days_left', days(m.domain.days_left));
    } else {
      setText('monitor.label', m.label || 'No verificado');
    }
    setTime('generated_at', s.generated_at);
    if (typeof s.content_sha256 === 'string' && s.content_sha256 !== digest) {
      each('[data-role="update-banner"]', function (el) { el.hidden = false; });
    }
  }

  function poll() {
    if (typeof window.fetch !== 'function') return;
    window.fetch('status.json', { method: 'GET', cache: 'no-store', credentials: 'same-origin', redirect: 'error', headers: { Accept: 'application/json' } })
      .then(function (r) { if (!r.ok) throw new Error('http'); return r.text(); })
      .then(function (t) {
        if (typeof t !== 'string' || t.length > MAX_CHARS) throw new Error('size');
        var s = JSON.parse(t);
        if (!s || s.schema !== SCHEMA || !s.client || s.client.site !== site) throw new Error('foreign');
        lastOkMs = Date.now();
        apply(s);
      })
      .catch(function () { /* keep the last verified build on screen; the live line says it */ })
      .then(tickAgo);
  }

  function schedule() {
    if (timer) window.clearInterval(timer);
    timer = d.hidden ? null : window.setInterval(poll, POLL_MS);
  }

  each('[data-role="reload"]', function (el) { el.addEventListener('click', function () { window.location.reload(); }); });
  d.addEventListener('visibilitychange', function () { schedule(); if (!d.hidden) poll(); });
  body.setAttribute('data-js', 'on');
  tickAgo();
  window.setInterval(tickAgo, 30000);
  schedule();
})();
