/**
 * Castle Shield — adapter for self-hosted Node sites (node:http or Express-style middleware) and a
 * minimal event collector endpoint.
 *
 *   const shield = createShield({ site, secret, config, trustProxyHops: 0, sink })
 *   app.use(shield.middleware)                       // Express / Connect: (req, res, next)
 *   http.createServer(shield.wrap(handler))          // plain node:http
 *   shield.recordAuthFailure(req, account) / recordAuthSuccess(req, account) / checkDecoyField(body, req)
 *   shield.unblock(ip)                               // operator undo (also clears local state)
 *
 * Here the engine runs IN the process (state in memory), so decisions are immediate. Enforcement
 * happens only in mode "enforce": BLOCK => 403; CHALLENGE => 429 on POSTs to login paths only (a
 * self-hosted site cannot show a platform challenge, so page views are never refused for a
 * CHALLENGE). Every event is also sealed (HMAC) and handed to `sink` for the collector / ingest.
 *
 *   createCollectorHandler({ site, secrets, outFile }) => (req, res) accepting POSTed envelopes,
 *   verifying them and appending accepted ones (with received_at) to a JSONL file for `shield ingest`.
 */

'use strict';

const fs = require('fs');
const crypto = require('crypto');
const { createEngine } = require('./engine');
const sig = require('./signals');
const events = require('./events');
const { parseIp } = require('./ip');
const { NOT_FOUND_HTML } = require('./middleware-gen');

function createShield(opts) {
  const site = String(opts.site || '').toLowerCase();
  if (!events.HOST_RE.test(site)) throw new Error('createShield: site must be a host name');
  const secret = events.checkSecret(opts.secret);
  const config = { ...(opts.config || {}), site };
  delete config.maxNewBlocksPerRun;
  if (opts.mode) config.mode = opts.mode;
  const engine = createEngine(config);
  const now = opts.now || Date.now;
  const hops = Number.isInteger(opts.trustProxyHops) && opts.trustProxyHops > 0 ? opts.trustProxyHops : 0;
  const loginPaths = new Set((opts.loginPaths || config.loginPaths || []).map(sig.normalizePath));
  const honeypot = sig.compileHoneypots(engine.config.honeypot);
  const sink = typeof opts.sink === 'function' ? opts.sink : null;
  const onDecision = typeof opts.onDecision === 'function' ? opts.onDecision : null;
  const decoyField = config.decoyField || null;

  /** Client IP: the socket address, or the hops-th address from the right of X-Forwarded-For when the
   * operator declares that many trusted proxies in front (never the left-most, client-controlled one). */
  function clientIp(req) {
    let addr = req.socket && req.socket.remoteAddress;
    if (hops) {
      const xff = String(req.headers['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
      if (xff.length >= hops) addr = xff[xff.length - hops];
    }
    const p = parseIp(addr || '');
    return p ? p.canonical : null;
  }

  function fieldsFor(req, type, extra) {
    const u = new URL(req.url || '/', 'http://local');
    const h = req.headers || {};
    const f = { v: 1, id: crypto.randomUUID(), site, ts: new Date(now()).toISOString(), type, ip: clientIp(req), source: 'node-handler', method: String(req.method || 'GET').toUpperCase().slice(0, 10), path: u.pathname.slice(0, 2048), ua: String(h['user-agent'] || '').slice(0, 512), h: { accept: h.accept !== undefined, accept_language: h['accept-language'] !== undefined } };
    const qk = Array.from(new Set(Array.from(u.searchParams.keys()))).slice(0, 20).map(k => k.slice(0, 64));
    if (qk.length) f.query_keys = qk;
    if (h['sec-ch-ua']) f.h.sec_ch_ua = String(h['sec-ch-ua']).slice(0, 256);
    if (h['sec-fetch-mode']) f.h.sec_fetch_mode = String(h['sec-fetch-mode']).slice(0, 32);
    return Object.assign(f, extra || {});
  }

  function record(fields) {
    if (!fields.ip) return null;
    const d = engine.process(fields);
    if (sink) { try { const r = sink(events.sealEvent(fields, secret)); if (r && typeof r.catch === 'function') r.catch(() => {}); } catch (e) { /* the site never fails because of telemetry */ } }
    if (onDecision && !d.duplicate) { try { onDecision(d); } catch (e) { /* ignore */ } }
    return d;
  }

  function verdictFor(ipAddr) {
    const t = now();
    const b = engine.state.blocks[ipAddr];
    if (b && b.until_ms > t) return 'BLOCK';
    const c = engine.state.challenges[ipAddr];
    if (c && c.until_ms > t) return 'CHALLENGE';
    return 'ALLOW';
  }

  /** Returns true when the shield answered the request itself. */
  function handle(req, res) {
    const u = new URL(req.url || '/', 'http://local');
    const ipAddr = clientIp(req);
    const hp = honeypot(u.pathname);
    if (hp) {
      record(fieldsFor(req, 'honeypot', { hp_kind: hp.kind }));
      res.writeHead(404, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-robots-tag': 'noindex, nofollow' });
      res.end(NOT_FOUND_HTML);
      return true;
    }
    if (engine.config.mode === 'enforce' && ipAddr) {
      const v = verdictFor(ipAddr);
      if (v === 'BLOCK') { res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' }); res.end('Forbidden'); return true; }
      if (v === 'CHALLENGE' && String(req.method).toUpperCase() === 'POST' && loginPaths.has(sig.normalizePath(u.pathname))) {
        res.writeHead(429, { 'content-type': 'text/plain; charset=utf-8', 'retry-after': '900', 'cache-control': 'no-store' }); res.end('Too Many Requests'); return true;
      }
    }
    res.on('finish', () => record(fieldsFor(req, 'request', { status: res.statusCode })));
    return false;
  }

  return {
    engine,
    clientIp,
    handle,
    middleware(req, res, next) { if (!handle(req, res)) next(); },
    wrap(handler) { return (req, res) => { if (!handle(req, res)) handler(req, res); }; },
    recordAuthFailure(req, account) { return record(fieldsFor(req, 'auth_failure', { account: events.hashAccount(secret, account), method: 'POST' })); },
    recordAuthSuccess(req, account) { return record(fieldsFor(req, 'auth_success', { account: events.hashAccount(secret, account), method: 'POST' })); },
    checkDecoyField(body, req) {
      if (!decoyField || !body) return false;
      const v = typeof body.get === 'function' ? body.get(decoyField) : body[decoyField];
      if (v === undefined || v === null || String(v) === '') return false;
      if (req) record(fieldsFor(req, 'decoy_field', {}));
      return true;
    },
    unblock(ipAddr) { return engine.unblock(ipAddr, now()); },
    verdictFor
  };
}

/** Collector endpoint: POST one envelope (JSON) per request. 204 accepted, 401 bad HMAC, 400/405/413 otherwise. */
function createCollectorHandler({ site, secrets, outFile, maxBodyBytes = events.MAX_LINE_BYTES + 1024, onEvent }) {
  const list = (Array.isArray(secrets) ? secrets : [secrets]).filter(Boolean);
  list.forEach(events.checkSecret);
  const stats = { accepted: 0, rejected: 0 };
  const handler = (req, res) => {
    if (req.method !== 'POST') { res.writeHead(405, { allow: 'POST' }); res.end(); return; }
    let size = 0; const chunks = []; let tooBig = false;
    req.on('data', (c) => { size += c.length; if (size > maxBodyBytes) { tooBig = true; req.destroy(); } else chunks.push(c); });
    req.on('end', () => {
      if (tooBig) return;
      let env;
      try { env = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch (e) { stats.rejected++; res.writeHead(400); res.end(); return; }
      const o = events.openEnvelope(env, list, { site });
      if (!o.ok) { stats.rejected++; res.writeHead(/HMAC/.test(o.error) ? 401 : 400); res.end(); return; }
      const line = JSON.stringify({ v: env.v, kid: env.kid, payload: env.payload, sig: env.sig, received_at: new Date().toISOString() }) + '\n';
      if (outFile) fs.appendFileSync(outFile, line, { encoding: 'utf8', mode: 0o600 });
      stats.accepted++;
      if (onEvent) { try { onEvent(o.event, env); } catch (e) { /* ignore */ } }
      res.writeHead(204); res.end();
    });
    req.on('close', () => { if (tooBig && !res.headersSent) { stats.rejected++; try { res.writeHead(413); res.end(); } catch (e) { /* closed */ } } });
  };
  handler.stats = stats;
  return handler;
}

module.exports = { createShield, createCollectorHandler };
