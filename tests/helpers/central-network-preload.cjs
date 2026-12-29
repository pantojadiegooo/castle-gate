'use strict';
/**
 * TEST-ONLY preload (node --require) for the simulated central validate: it never ships in a
 * production code path. It
 *   - routes the fake Vercel deployment host (CASTLE_E2E_HOST, port 443/80) to the local HTTPS /
 *     plain-HTTP test servers (CASTLE_E2E_HTTPS_PORT / CASTLE_E2E_HTTP_PORT) while keeping SNI and
 *     certificate identity checks on the real host name;
 *   - refuses every other outbound connection (no real site, registry or advisory feed is called).
 */
const net = require('node:net');
const tls = require('node:tls');
const http = require('node:http');

const HOST = process.env.CASTLE_E2E_HOST;
const PORTS = { 443: Number(process.env.CASTLE_E2E_HTTPS_PORT), 80: Number(process.env.CASTLE_E2E_HTTP_PORT) };
const LOCAL = new Set(['127.0.0.1', 'localhost', '::1']);

function refuse(host) {
  return Object.assign(new Error(`test network guard: outbound connection to ${host} refused`), { code: 'ECONNREFUSED' });
}
function mapOptions(opts) {
  if (!opts || typeof opts !== 'object') return opts;
  const host = opts.host || opts.hostname;
  if (host === HOST) {
    const port = Number(opts.port || 443);
    if (!PORTS[port]) throw refuse(`${host}:${port}`);
    return { ...opts, host: '127.0.0.1', hostname: undefined, port: PORTS[port], servername: opts.servername || HOST };
  }
  if (host && !LOCAL.has(host)) throw refuse(host);
  return opts;
}

const origTls = tls.connect;
tls.connect = function patchedTlsConnect(...args) {
  if (args[0] && typeof args[0] === 'object') args[0] = mapOptions(args[0]);
  return origTls.apply(this, args);
};
const origCreate = http.Agent.prototype.createConnection;
http.Agent.prototype.createConnection = function patchedCreate(opts, cb) {
  return origCreate.call(this, mapOptions(opts), cb);
};
for (const name of ['connect', 'createConnection']) {
  const orig = net[name];
  net[name] = function patchedNet(...args) {
    if (args[0] && typeof args[0] === 'object') args[0] = mapOptions(args[0]);
    return orig.apply(this, args);
  };
}
globalThis.fetch = async (url) => { throw refuse(String(url)); };
