/**
 * Castle Hunter — the ONLY network path of a hunt. Every safety rule that must never be bypassed by
 * a check lives here, in one function (`send`), checked before every single request:
 *
 *   1. method allow-list GET / HEAD / OPTIONS (frozen; anything else throws before a socket opens);
 *   2. kill switch: <state-dir>/STOP present => the run ends;
 *   3. the Scope of Engagement time window is still open;
 *   4. hard per-run request cap and total time cap;
 *   5. rate limit: concurrency 1 (a promise chain) and a minimum start-to-start interval
 *      (default 500 ms, never below 200 ms);
 *   6. the connection goes to the IP pinned at the start of the run (DNS is resolved ONCE; later
 *      DNS changes cannot redirect the hunt), TLS still verifies the real hostname (SNI + identity);
 *   7. same-origin absolute paths only, redirects are never followed, bodies are capped;
 *   8. automatic stop on HTTP 429 / 503, on 3 consecutive 5xx and on 3 consecutive network errors.
 *
 * Address policy: a target that resolves to a private, link-local, CGNAT, multicast, reserved or
 * unspecified address is refused (SSRF / internal-network guard). Loopback is refused too, unless the
 * programmatic/CLI option allowLoopbackForTests is set — that option is not representable in a scope
 * document (scope.js rejects unknown fields) and it never unlocks private or link-local ranges.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const dns = require('dns');
const net = require('net');
const https = require('https');

const ALLOWED_METHODS = Object.freeze(new Set(['GET', 'HEAD', 'OPTIONS']));
const MIN_INTERVAL_FLOOR_MS = 200;
const DEFAULT_INTERVAL_MS = 500;
const REQUEST_TIMEOUT_MS = 10000;
const DEFAULT_MAX_BODY = 512 * 1024;
const LOGGED_HEADERS = ['content-type', 'content-length', 'location', 'server', 'x-powered-by', 'allow', 'retry-after',
  'access-control-allow-origin', 'access-control-allow-credentials', 'access-control-allow-methods', 'x-frame-options',
  'content-security-policy', 'strict-transport-security', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'sourcemap', 'x-sourcemap'];

class HuntStop extends Error {
  constructor(reason, detail) { super(`${reason}: ${detail}`); this.name = 'HuntStop'; this.reason = reason; this.detail = detail; }
}
class TargetRefused extends Error {
  constructor(message) { super(message); this.name = 'TargetRefused'; }
}

function ipv4ToInt(ip) { return ip.split('.').reduce((a, o) => (a * 256) + Number(o), 0); }
function inV4(ip, cidr) { const [base, bits] = cidr.split('/'); const mask = bits === '0' ? 0 : (0xffffffff << (32 - Number(bits))) >>> 0; return ((ipv4ToInt(ip) & mask) >>> 0) === ((ipv4ToInt(base) & mask) >>> 0); }

/** @returns {'public'|'loopback'|'private'|'link-local'|'cgnat'|'multicast'|'reserved'|'unspecified'|'invalid'} */
function classifyAddress(ip) {
  const v = net.isIP(ip);
  if (v === 4) {
    if (inV4(ip, '127.0.0.0/8')) return 'loopback';
    if (inV4(ip, '0.0.0.0/8')) return 'unspecified';
    if (inV4(ip, '10.0.0.0/8') || inV4(ip, '172.16.0.0/12') || inV4(ip, '192.168.0.0/16')) return 'private';
    if (inV4(ip, '169.254.0.0/16')) return 'link-local';
    if (inV4(ip, '100.64.0.0/10')) return 'cgnat';
    if (inV4(ip, '224.0.0.0/4')) return 'multicast';
    if (inV4(ip, '240.0.0.0/4') || inV4(ip, '192.0.0.0/24') || inV4(ip, '192.0.2.0/24') || inV4(ip, '198.18.0.0/15') ||
        inV4(ip, '198.51.100.0/24') || inV4(ip, '203.0.113.0/24')) return 'reserved';
    return 'public';
  }
  if (v === 6) {
    const lower = ip.toLowerCase();
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(lower);
    if (mapped) return classifyAddress(mapped[1]);
    if (lower === '::1') return 'loopback';
    if (lower === '::') return 'unspecified';
    const first = parseInt(lower.split(':')[0] || '0', 16);
    if ((first & 0xfe00) === 0xfc00) return 'private';
    if ((first & 0xffc0) === 0xfe80) return 'link-local';
    if ((first & 0xff00) === 0xff00) return 'multicast';
    if (lower.startsWith('2001:db8:') || lower.startsWith('64:ff9b:') || lower.startsWith('100::')) return 'reserved';
    return 'public';
  }
  return 'invalid';
}

/**
 * Resolves a hostname ONCE and returns the address to pin. Refuses non-public addresses.
 * @param {string} hostname
 * @param {{lookup?: Function, allowLoopbackForTests?: boolean}} opts lookup(hostname) -> Promise<[{address, family}]>
 */
async function resolveAndPin(hostname, opts = {}) {
  const lookup = opts.lookup || ((h) => dns.promises.lookup(h, { all: true, verbatim: true }));
  let addrs;
  try { addrs = await lookup(hostname); } catch (e) { throw new TargetRefused(`DNS resolution of ${hostname} failed (${e.code || e.message})`); }
  if (!Array.isArray(addrs) || !addrs.length) throw new TargetRefused(`${hostname} has no addresses`);
  const classified = addrs.map(a => ({ address: String(a.address), family: a.family === 6 || a.family === 'IPv6' ? 6 : 4, class: classifyAddress(String(a.address)) }));
  const bad = classified.filter(a => a.class !== 'public' && !(a.class === 'loopback' && opts.allowLoopbackForTests));
  if (bad.length) {
    throw new TargetRefused(`${hostname} resolves to non-public address(es) ${bad.map(b => `${b.address} (${b.class})`).join(', ')}; ` +
      (bad.every(b => b.class === 'loopback') ? 'loopback targets need --allow-loopback-for-tests (test harness only)' : 'private, link-local and reserved ranges are never tested'));
  }
  const pick = classified.find(a => a.family === 4) || classified[0];
  return { hostname, pinned: pick.address, family: pick.family, all: classified };
}

/** "name=<redacted>; Path; Secure; HttpOnly; SameSite=Lax" — attribute names kept, values dropped (except SameSite). */
function redactCookie(c) {
  const parts = String(c).split(';').map(x => x.trim()).filter(Boolean);
  const name = (parts[0] || '').split('=')[0].trim().slice(0, 100);
  const attrs = parts.slice(1).map(a => { const [k, v] = a.split('='); return /^samesite$/i.test(k.trim()) ? `SameSite=${String(v || '').trim().slice(0, 10)}` : k.trim().slice(0, 30); });
  return [`${name}=<redacted>`].concat(attrs).join('; ');
}

function pickHeaders(headers) {
  const out = {};
  for (const k of LOGGED_HEADERS) if (headers[k] !== undefined) out[k] = String(headers[k]).slice(0, 300);
  if (headers['set-cookie']) out['set-cookie'] = [].concat(headers['set-cookie']).map(redactCookie);
  return out;
}

/**
 * Creates the per-run client. All requests of a run go through client.send(); they are serialized.
 * @param {{target: {hostname, port, pinned, family}, scopeWindowCheck: () => {inside:boolean}, stateDir: string,
 *          maxRequests: number, deadlineMs: number, minIntervalMs: number, ca?: string[], log: (entry) => void,
 *          now?: () => number, userAgent: string}} o
 */
function createClient(o) {
  const now = o.now || Date.now;
  const interval = Math.max(MIN_INTERVAL_FLOOR_MS, Math.round(o.minIntervalMs || DEFAULT_INTERVAL_MS));
  const state = { sent: 0, lastStart: 0, consecutive5xx: 0, consecutiveNetErr: 0, stopped: null, chain: Promise.resolve(), methods: {} };
  const stopFile = path.join(o.stateDir, 'STOP');

  function guard() {
    if (state.stopped) throw state.stopped;
    const stop = (reason, detail) => { state.stopped = new HuntStop(reason, detail); throw state.stopped; };
    if (fs.existsSync(stopFile)) stop('kill-switch', `${stopFile} present`);
    const w = o.scopeWindowCheck();
    if (!w.inside) stop('window-closed', `authorized window closed (local ${w.local})`);
    if (state.sent >= o.maxRequests) stop('request-cap', `per-run request cap ${o.maxRequests} reached`);
    if (now() >= o.deadlineMs) stop('time-cap', 'total run time cap reached');
  }

  async function sendNow(req) {
    const method = String(req.method || 'GET').toUpperCase();
    if (!ALLOWED_METHODS.has(method)) throw new Error(`method ${method} is not allowed (Castle Hunter sends only GET, HEAD, OPTIONS)`);
    const p = String(req.path || '/');
    if (!p.startsWith('/') || p.startsWith('//') || /[\s\0\\]/.test(p) || p.length > 4096) throw new Error(`refusing non same-origin path "${p}"`);
    guard();
    const wait = state.lastStart + interval - Date.now();
    if (wait > 0) await new Promise(r => setTimeout(r, wait));
    guard(); // the kill switch / window may have changed while waiting
    state.sent++;
    state.lastStart = Date.now();
    state.methods[method] = (state.methods[method] || 0) + 1;
    const t = o.target;
    const hostHeader = t.port === 443 ? t.hostname : `${t.hostname}:${t.port}`;
    const headers = { 'user-agent': o.userAgent, accept: req.accept || 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8', host: hostHeader, ...(req.headers || {}) };
    const maxBody = req.maxBody || DEFAULT_MAX_BODY;
    const startedAt = new Date(now()).toISOString();
    const res = await new Promise((resolve) => {
      let done = false;
      const finish = (r) => { if (done) return; done = true; clearTimeout(timer); resolve(r); };
      const r = https.request({
        host: t.pinned, family: t.family, port: t.port, servername: t.hostname, method, path: p, headers, agent: false,
        minVersion: 'TLSv1.2', rejectUnauthorized: true, ...(o.ca ? { ca: o.ca } : {})
      }, (resp) => {
        const chunks = []; let size = 0; let truncated = false;
        resp.on('data', (c) => {
          if (truncated) return;
          size += c.length;
          if (size > maxBody) { truncated = true; chunks.push(c.subarray(0, c.length - (size - maxBody))); resp.destroy(); finish({ status: resp.statusCode, headers: resp.headers, body: Buffer.concat(chunks), truncated: true }); return; }
          chunks.push(c);
        });
        resp.on('end', () => finish({ status: resp.statusCode, headers: resp.headers, body: Buffer.concat(chunks), truncated: false }));
        resp.on('error', (e) => finish({ status: resp.statusCode, headers: resp.headers, body: Buffer.concat(chunks), truncated, error: e }));
      });
      const timer = setTimeout(() => { r.destroy(Object.assign(new Error('request timed out'), { code: 'HUNT_TIMEOUT' })); }, REQUEST_TIMEOUT_MS);
      r.on('error', (e) => finish({ status: null, headers: {}, body: Buffer.alloc(0), error: e }));
      r.end();
    });
    const entry = {
      n: state.sent, method, path: p, family: req.family || null, check: req.check || null, started_at: startedAt,
      duration_ms: Date.now() - state.lastStart, status: res.status, bytes: res.body.length, truncated: !!res.truncated,
      request_headers: Object.fromEntries(Object.entries(req.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v).slice(0, 200)])),
      response_headers: pickHeaders(res.headers || {}),
      error: res.error && res.status === null ? { code: String(res.error.code || 'ERR'), message: String(res.error.message).slice(0, 200) } : null
    };
    o.log(entry);
    if (res.status === null) {
      state.consecutiveNetErr++;
      if (state.consecutiveNetErr >= 3) { state.stopped = new HuntStop('network-errors', '3 consecutive network errors'); }
    } else {
      state.consecutiveNetErr = 0;
      if (res.status === 429 || res.status === 503) state.stopped = new HuntStop(`http-${res.status}`, `target answered ${res.status}${res.headers['retry-after'] ? ` (Retry-After ${String(res.headers['retry-after']).slice(0, 40)})` : ''}; backing off and ending the run`);
      else if (res.status >= 500) { state.consecutive5xx++; if (state.consecutive5xx >= 3) state.stopped = new HuntStop('server-errors', '3 consecutive 5xx responses; backing off and ending the run'); }
      else state.consecutive5xx = 0;
    }
    return { ...res, path: p, method };
  }

  return {
    interval,
    stats: () => ({ sent: state.sent, methods: { ...state.methods }, stopped: state.stopped ? state.stopped.reason : null }),
    stoppedReason: () => state.stopped,
    /** Serialized: concurrency is always 1. */
    send(req) {
      const run = state.chain.then(() => sendNow(req));
      state.chain = run.catch(() => {});
      return run;
    }
  };
}

module.exports = { redactCookie, ALLOWED_METHODS, MIN_INTERVAL_FLOOR_MS, DEFAULT_INTERVAL_MS, HuntStop, TargetRefused, classifyAddress, resolveAndPin, createClient };
