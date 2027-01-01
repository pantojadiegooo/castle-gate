/**
 * Castle Security & Quality Gate — Live-site sensor suite (scan --live)
 *
 * Every server runs on 127.0.0.1 inside this process (no internet). TLS uses a throwaway CA and
 * leaf generated with the `openssl` CLI and passed through --live-ca (added to, not replacing,
 * the default trust). If openssl is missing, only the TLS-positive tests are skipped.
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import net from 'node:net';
import http from 'node:http';
import http2 from 'node:http2';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { runCli, parseArgs } = require('../castle-gate/cli/bin');
const { buildScanArgs } = require('../castle-gate/cli/action');
const { canonicalize } = require('../castle-gate/crypto/canonicalizer');
const live = require('../castle-gate/evidence/live/live-site-probe');

let WORK;
let PKI = null; // { caPem, ca, leaf, key, shortLeaf, shortKey }
// Decided at load time so node:test can report the skip with its reason.
const NO_OPENSSL = (() => {
  try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); return false; } catch (e) { return 'openssl CLI not available: TLS-positive live tests skipped'; }
})();

function tmp(prefix) { return fs.mkdtempSync(path.join(WORK, prefix)); }

function makePki() {
  if (NO_OPENSSL) return;
  const dir = tmp('pki-');
  const o = (...a) => execFileSync('openssl', a, { cwd: dir, stdio: 'ignore' });
  o('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '3650',
    '-subj', '/CN=Castle Gate Live Test CA', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
  fs.writeFileSync(path.join(dir, 'ext.cnf'), 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n');
  const leaf = (name, days) => {
    o('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', `${name}.key`, '-out', `${name}.csr`, '-subj', '/CN=localhost');
    o('x509', '-req', '-in', `${name}.csr`, '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', `${name}.pem`, '-days', String(days), '-extfile', 'ext.cnf');
  };
  leaf('leaf', 365);
  leaf('short', 10);
  const r = (n) => fs.readFileSync(path.join(dir, n));
  PKI = { caPath: path.join(dir, 'ca.pem'), leaf: r('leaf.pem'), key: r('leaf.key'), shortLeaf: r('short.pem'), shortKey: r('short.key') };
}

const GOOD_HEADERS = {
  'content-security-policy': "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
  'strict-transport-security': 'max-age=63072000; includeSubDomains; preload',
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  server: 'castle-test'
};

function html(title) {
  return `<!doctype html><html><head><title>${title}</title><link rel="stylesheet" href="/_astro/style.def67890.css">` +
    `<script type="module" src="/_astro/app.abc12345.js"></script></head><body><main>${'<p>Castle Gate live sensor fixture text.</p>'.repeat(60)}</main></body></html>`;
}

/**
 * Configurable site. Options: headers (override/remove with null), notFound(body), port getter.
 */
function siteHandler(cfg = {}) {
  return (req, res) => {
    const url = new URL(req.url, 'https://localhost');
    const send = (status, type, body, extra = {}) => {
      const headers = { ...GOOD_HEADERS, 'content-type': type, ...extra, ...(cfg.headers || {}) };
      for (const [k, v] of Object.entries(headers)) if (v !== null && v !== undefined) res.setHeader(k, v);
      let buf = Buffer.from(body);
      if (/gzip/.test(String(req.headers['accept-encoding'] || '')) && cfg.compress !== false) { buf = zlib.gzipSync(buf); res.setHeader('content-encoding', 'gzip'); }
      res.setHeader('content-length', buf.length);
      res.statusCode = status;
      res.end(buf);
    };
    if (cfg.hang) return; // never answers
    if (url.pathname === '/') return send(200, 'text/html; charset=utf-8', html('home'), { 'cache-control': 'public, max-age=0, must-revalidate' });
    if (url.pathname === '/sitemap.xml') {
      const base = `https://localhost:${cfg.port()}`;
      return send(200, 'application/xml', `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${base}/</loc></url><url><loc>${base}/about</loc></url><url><loc>https://elsewhere.example/x</loc></url><url><loc>${base}/contact</loc></url></urlset>`);
    }
    if (url.pathname === '/about' || url.pathname === '/contact') return send(200, 'text/html; charset=utf-8', html(url.pathname), { 'cache-control': 'public, max-age=0, must-revalidate' });
    if (url.pathname.startsWith('/_astro/')) {
      const type = url.pathname.endsWith('.css') ? 'text/css' : 'text/javascript';
      return send(200, type, `/* asset */ ${'x'.repeat(2000)}`, { 'cache-control': cfg.assetCache || 'public, max-age=31536000, immutable' });
    }
    return send(404, 'text/html; charset=utf-8', cfg.notFound || '<!doctype html><title>Not found</title><h1>404</h1>');
  };
}

const servers = [];
function listen(server) {
  servers.push(server);
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}
async function httpsSite(cfg = {}, { short = false } = {}) {
  let port;
  const server = http2.createSecureServer({ key: short ? PKI.shortKey : PKI.key, cert: short ? PKI.shortLeaf : PKI.leaf, allowHTTP1: true },
    siteHandler({ ...cfg, port: () => port }));
  server.on('session', (s) => s.on('error', () => {}));
  port = await listen(server);
  return port;
}
async function plainHttp(handler) { return listen(http.createServer(handler)); }
async function closedPort() {
  const s = net.createServer();
  const port = await new Promise(r => s.listen(0, '127.0.0.1', () => r(s.address().port)));
  await new Promise(r => s.close(r));
  return port;
}

async function probe(port, extra = {}) {
  const opts = live.prepareLiveOptions({ live: true, siteUrl: `https://localhost:${port}/`, liveCaPath: PKI ? PKI.caPath : null, livePaths: extra.livePaths || [] });
  return live.runLiveSiteProbe({ ...opts, httpPort: extra.httpPort !== undefined ? extra.httpPort : await closedPort(), ...extra.opts });
}

function makeTarget(vercelHeaders) {
  const dir = tmp('target-');
  fs.writeFileSync(path.join(dir, 'index.js'), 'module.exports = function add(a, b) { return a + b; };\n');
  if (vercelHeaders) {
    fs.writeFileSync(path.join(dir, 'vercel.json'), JSON.stringify({ headers: [{ source: '/(.*)', headers: Object.entries(vercelHeaders).map(([key, value]) => ({ key, value })) }] }));
  }
  return dir;
}

async function scan(extraArgs, { dir, level = 'C4' } = {}) {
  const target = dir || makeTarget();
  const out = tmp('out-');
  let info = null;
  const code = await runCli(['scan', '--dir', target, '--level', level, '--offline', '--json', '--output-dir', out, ...extraArgs], {
    onScanComplete: (i) => { info = i; }
  });
  return { code, execution: info && info.execution };
}

let silence;
before(() => {
  WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-live-'));
  makePki();
  silence = { log: console.log, error: console.error };
  console.log = () => {};
  console.error = () => {};
});
after(async () => {
  console.log = silence.log;
  console.error = silence.error;
  for (const s of servers) { try { s.close(); } catch (e) { /* ignore */ } }
  fs.rmSync(WORK, { recursive: true, force: true });
});

describe('Castle Gate — live-site sensor', () => {

  describe('C1 basic certificate check (the most basic level still verifies the certificate)', () => {
    const sec011 = (execution) => execution.evidence_package.evidence['SEC-01.1'];
    const blockers = (execution) => execution.gate_decision.blockers;

    it('C1 without --live: SEC-01.1 has no evidence, so C1 cannot pass', async () => {
      const { execution } = await scan([], { level: 'C1' });
      assert.notStrictEqual(execution.gate_decision.gate_state, 'PASSED');
      assert.ok(blockers(execution).some(b => b.type === 'REQUIRED_CONTROL_UNEXECUTED' && b.controls.includes('SEC-01.1')), 'SEC-01.1 is a required C1 control');
    });

    it('C1 with a valid certificate: SEC-01.1 PASS from the live probe', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite();
      const { execution } = await scan(['--live', '--site-url', `https://localhost:${port}/`, '--live-ca', PKI.caPath], { level: 'C1' });
      assert.strictEqual(sec011(execution).status, 'PASS', sec011(execution).details);
      assert.strictEqual(sec011(execution).ingested_from, '--live');
      assert.ok(!blockers(execution).some(b => (b.controls || []).includes('SEC-01.1') || b.code === 'SEC-01.1'));
    });

    it('C1 with a certificate about to expire: SEC-01.1 FAIL blocks the release', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite({}, { short: true });
      const { execution } = await scan(['--live', '--site-url', `https://localhost:${port}/`, '--live-ca', PKI.caPath], { level: 'C1' });
      assert.strictEqual(sec011(execution).status, 'FAIL');
      assert.strictEqual(execution.gate_decision.gate_state, 'BLOCKED');
      assert.ok(blockers(execution).some(b => b.type === 'REQUIRED_CONTROL_FAILED' && b.code === 'SEC-01.1'));
    });

    it('C1 with an untrusted certificate: SEC-01.1 FAIL blocks the release', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite();
      const { execution } = await scan(['--live', '--site-url', `https://localhost:${port}/`], { level: 'C1' });
      assert.strictEqual(sec011(execution).status, 'FAIL');
      assert.strictEqual(execution.gate_decision.gate_state, 'BLOCKED');
    });
  });

  describe('1. Probe verdicts (local servers)', () => {
    it('good site => TLS, headers, caching, compression, h2 and 404 handling PASS; observation hash binds', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite();
      const redirector = await plainHttp((req, res) => { res.writeHead(301, { location: `https://localhost:${port}${req.url}` }); res.end(); });
      const r = await probe(port, { httpPort: redirector });
      for (const id of ['SEC-01.1', 'SEC-01.2', 'SEC-02.1', 'SEC-02.2', 'SEC-02.3', 'SEC-02.4', 'SEC-02.5', 'SEC-02.6', 'SEC-05.2', 'SEC-05.3', 'PER-05.1', 'PER-04.3', 'PER-04.4']) {
        assert.strictEqual(r.controls[id].status, 'PASS', `${id}: ${r.controls[id].details}`);
      }
      assert.strictEqual(r.observation.tls.alpn, 'h2');
      assert.ok(['TLSv1.2', 'TLSv1.3'].includes(r.observation.tls.protocol));
      assert.match(r.observation.tls.certificate.fingerprint_sha256, /^[0-9A-F:]{95}$/);
      assert.ok(r.observation.limits.requests_used <= 20);
      const pages = r.observation.requests.filter(q => /^page |^home$/.test(q.label)).map(q => q.url);
      assert.ok(pages.some(u => u.endsWith('/about')) && pages.some(u => u.endsWith('/contact')), 'sitemap pages observed');
      assert.ok(!r.observation.requests.some(q => q.url.includes('elsewhere.example')), 'cross-origin sitemap entries are never fetched');
      assert.strictEqual(r.sha256, crypto.createHash('sha256').update(canonicalize(r.observation)).digest('hex'));
      assert.match(r.controls['SEC-02.1'].scope, /not proof that the scanned commit is what is deployed/);
      for (const q of r.observation.requests) assert.match(q.label + q.url, /./);
    });

    it('missing HSTS => SEC-02.2 FAIL; other headers still PASS', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite({ headers: { 'strict-transport-security': null } });
      const r = await probe(port);
      assert.strictEqual(r.controls['SEC-02.2'].status, 'FAIL');
      assert.match(r.controls['SEC-02.2'].details, /strict-transport-security is not sent/);
      assert.strictEqual(r.controls['SEC-02.4'].status, 'PASS');
    });

    it('stack trace in a 404 body => SEC-05.2 FAIL with the matched snippet', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite({ notFound: 'Error: ENOENT\n    at Object.openSync (node:fs:573:18)\n    at handler (/srv/app/node_modules/express/lib/router.js:12:3)' });
      const r = await probe(port);
      assert.strictEqual(r.controls['SEC-05.2'].status, 'FAIL');
      assert.match(r.controls['SEC-05.2'].details, /node-stack-frame|node_modules-path/);
    });

    it('version disclosure, immutable HTML, missing compression and unsafe CSP fail live', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite({ compress: false, headers: { 'x-powered-by': 'Express', 'cache-control': 'public, max-age=31536000, immutable', 'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'" } });
      const r = await probe(port);
      assert.strictEqual(r.controls['SEC-05.3'].status, 'FAIL');
      assert.strictEqual(r.controls['PER-05.1'].status, 'FAIL');
      assert.strictEqual(r.controls['PER-04.3'].status, 'FAIL');
      assert.strictEqual(r.controls['SEC-02.1'].status, 'FAIL');
      assert.strictEqual(r.controls['SEC-02.3'].status, 'PASS', 'X-Frame-Options DENY still protects framing');
    });

    it('a static CSP nonce repeated across responses => SEC-02.1 FAIL', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite({ headers: { 'content-security-policy': "script-src 'nonce-abc123' 'strict-dynamic'; object-src 'none'" } });
      const r = await probe(port, { livePaths: ['/about'] });
      assert.strictEqual(r.controls['SEC-02.1'].status, 'FAIL');
      assert.match(r.controls['SEC-02.1'].details, /replayable nonce/);
    });

    it('plain HTTP answering 200 => SEC-01.2 FAIL and GB-01 when merged', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite();
      const plain = await plainHttp((req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<h1>plaintext</h1>'); });
      const r = await probe(port, { httpPort: plain });
      assert.strictEqual(r.controls['SEC-01.2'].status, 'FAIL');
      assert.match(r.controls['SEC-01.2'].details, /plaintext/);
      const scanResult = { raw_evidence: { 'SEC-01.2': { status: 'PASS', details: 'config says platform redirects' } }, gate_evidence: {} };
      live.applyLiveEvidence(scanResult, r);
      assert.strictEqual(scanResult.raw_evidence['SEC-01.2'].status, 'FAIL', 'live FAIL beats config PASS');
      assert.strictEqual(scanResult.raw_evidence['SEC-01.2'].superseded_evidence.status, 'PASS');
      assert.strictEqual(scanResult.gate_evidence['GB-01'], true);
    });

    it('temporary 302 or a redirect to another host => SEC-01.2 FAIL', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite();
      const temp = await plainHttp((req, res) => { res.writeHead(302, { location: `https://localhost:${port}/` }); res.end(); });
      const away = await plainHttp((req, res) => { res.writeHead(301, { location: 'https://evil.example/' }); res.end(); });
      assert.match((await probe(port, { httpPort: temp })).controls['SEC-01.2'].details, /TEMPORARY 302/);
      const r = await probe(port, { httpPort: away });
      assert.strictEqual(r.controls['SEC-01.2'].status, 'FAIL');
      assert.match(r.controls['SEC-01.2'].details, /leaves the audited host/);
      assert.ok(!r.observation.requests.some(q => q.url.includes('evil.example')), 'redirect target is never followed');
    });

    it('untrusted certificate (no --live-ca) => SEC-01.1 FAIL and header controls UNEXECUTED', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite();
      const r = await live.runLiveSiteProbe({ siteUrl: `https://localhost:${port}/`, paths: [], ca: null, httpPort: await closedPort() });
      assert.strictEqual(r.controls['SEC-01.1'].status, 'FAIL');
      assert.ok(r.observation.tls_unverified && r.observation.tls_unverified.certificate.subject.includes('localhost'));
      for (const id of ['SEC-02.1', 'SEC-02.2', 'SEC-05.2', 'PER-04.4']) assert.strictEqual(r.controls[id].status, 'UNEXECUTED', id);
      assert.ok(!r.observation.requests.some(q => q.url.startsWith('https:')), 'no HTTP request is sent to an unauthenticated endpoint');
    });

    it('certificate expiring within 30 days => SEC-01.1 FAIL', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite({}, { short: true });
      const r = await probe(port);
      assert.strictEqual(r.controls['SEC-01.1'].status, 'FAIL');
      assert.match(r.controls['SEC-01.1'].details, /expires in \d+(\.\d)? days/);
    });

    it('a server that hangs => UNEXECUTED within the time budget, never PASS', async () => {
      const sockets = [];
      const hang = net.createServer((s) => { sockets.push(s); s.on('error', () => {}); });
      const port = await listen(hang);
      const t0 = Date.now();
      const r = await live.runLiveSiteProbe({ siteUrl: `https://localhost:${port}/`, paths: [], ca: null, httpPort: port, timeoutMs: 300, totalTimeoutMs: 2000 });
      const elapsed = Date.now() - t0;
      for (const s of sockets) s.destroy();
      assert.ok(elapsed < 2500, `took ${elapsed} ms`);
      for (const [id, c] of Object.entries(r.controls)) assert.strictEqual(c.status, 'UNEXECUTED', id);
      assert.strictEqual(r.observation.tls.error.code, 'LIVE_TIMEOUT');
    });

    it('an https server that accepts TLS but never answers => header controls UNEXECUTED', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite({ hang: true });
      const r = await probe(port, { opts: { timeoutMs: 300, totalTimeoutMs: 3000 } });
      assert.strictEqual(r.controls['SEC-01.1'].status, 'PASS');
      for (const id of ['SEC-02.1', 'SEC-02.2', 'SEC-05.3', 'PER-05.1', 'SEC-05.2']) assert.strictEqual(r.controls[id].status, 'UNEXECUTED', id);
    });

    it('connection refused => UNEXECUTED (network errors are never a verdict)', async () => {
      const port = await closedPort();
      const r = await live.runLiveSiteProbe({ siteUrl: `https://localhost:${port}/`, paths: [], ca: null, httpPort: port });
      for (const [id, c] of Object.entries(r.controls)) assert.strictEqual(c.status, 'UNEXECUTED', id);
    });
  });

  describe('2. Merge rules', () => {
    it('live PASS never clears a native UNEXECUTED; inconclusive live only fills empty controls', () => {
      const liveRes = { controls: { 'SEC-02.2': { status: 'PASS', details: 'live ok', findings: [] }, 'PER-05.1': { status: 'UNEXECUTED', unexecuted: true, live_inconclusive: true, details: 'no asset', findings: [] }, 'SEC-05.2': { status: 'PASS', details: 'clean', findings: [] } },
        site_host: 'x', observed_at: 't', sha256: 'h', observation: { tool_version: '1' }, findings: [], size_bytes: 1 };
      const scanResult = { raw_evidence: { 'SEC-02.2': { status: 'UNEXECUTED', unexecuted: true, details: 'needs live check' }, 'PER-05.1': { status: 'PASS', details: 'config' } }, gate_evidence: {} };
      live.applyLiveEvidence(scanResult, liveRes);
      assert.strictEqual(scanResult.raw_evidence['SEC-02.2'].status, 'UNEXECUTED');
      assert.strictEqual(scanResult.raw_evidence['SEC-02.2'].live_observation.status, 'PASS');
      assert.strictEqual(scanResult.raw_evidence['PER-05.1'].status, 'PASS');
      assert.strictEqual(scanResult.raw_evidence['SEC-05.2'].ingested_from, '--live');
      assert.strictEqual(scanResult.gate_evidence.live_site.sha256, 'h');
    });

    it('stack-trace patterns', () => {
      assert.ok(live.scanStack('Traceback (most recent call last):\n  File "/app/x.py", line 3'));
      assert.ok(live.scanStack('ORA-00942: table or view does not exist'));
      assert.ok(live.scanStack('SQLSTATE[42S02]: Base table not found'));
      assert.strictEqual(live.scanStack('<h1>Page not found</h1><p>Sorry.</p>'), null);
    });
  });

  describe('3. CLI and Action', () => {
    it('--live without --site-url, flags outside scan, bad --live-path / --live-ca => exit 3', async () => {
      assert.strictEqual((await scan(['--live'])).code, 3);
      assert.strictEqual((await scan(['--live-path', '/about', '--site-url', 'https://localhost:1/'])).code, 3);
      assert.strictEqual((await scan(['--live', '--site-url', 'https://localhost:1/', '--live-path', 'https://evil.example/'])).code, 3);
      assert.strictEqual((await scan(['--live', '--site-url', 'https://localhost:1/', '--live-path', '//evil.example/x'])).code, 3);
      const notPem = path.join(tmp('ca-'), 'x.pem');
      fs.writeFileSync(notPem, 'not a certificate');
      assert.strictEqual((await scan(['--live', '--site-url', 'https://localhost:1/', '--live-ca', notPem])).code, 3);
      assert.strictEqual((await scan(['--live', '--site-url', 'http://localhost:1/'])).code, 3);
      assert.strictEqual(await runCli(['evaluate', '--evidence', notPem, '--live']), 3);
      assert.strictEqual(parseArgs(['scan', '--live=true']).errors.length, 1, 'boolean flag takes no value');
    });

    it('without --live no network request is made, even with --site-url', async () => {
      let connections = 0;
      const watcher = net.createServer((s) => { connections++; s.destroy(); });
      const port = await listen(watcher);
      const { code, execution } = await scan(['--site-url', `https://localhost:${port}/`]);
      assert.notStrictEqual(code, 3);
      assert.strictEqual(connections, 0);
      assert.strictEqual(execution.evidence_package.gate_evidence.live_site, undefined);
      for (const c of Object.values(execution.evidence_package.evidence)) assert.notStrictEqual(c && c.ingested_from, '--live');
    });

    it('scan --live: live PASS corroborates config PASS, bound in evidence and ingested_reports', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite();
      const dir = makeTarget(GOOD_HEADERS);
      const { code, execution } = await scan(['--live', '--site-url', `https://localhost:${port}/`, '--live-ca', PKI.caPath], { dir });
      assert.notStrictEqual(code, 3);
      const ev = execution.evidence_package.evidence;
      for (const id of ['SEC-02.2', 'SEC-02.4', 'SEC-02.5', 'SEC-02.6']) {
        assert.strictEqual(ev[id].status, 'PASS', `${id}: ${ev[id].details}`);
        assert.strictEqual(ev[id].ingested_from, '--live');
        assert.strictEqual(ev[id].superseded_evidence.evidence_kind, 'static_deploy_config');
      }
      assert.strictEqual(ev['SEC-01.1'].status, 'PASS');
      const ge = execution.evidence_package.gate_evidence;
      assert.strictEqual(ge.live_site.sha256, crypto.createHash('sha256').update(canonicalize(ge.live_site.observation)).digest('hex'));
      const binding = ge.ingested_reports.find(b => b.flag === '--live');
      assert.ok(binding && binding.sha256 === ge.live_site.sha256);
      assert.match(ge.live_site.scope, /not proof that the scanned commit is what is deployed/);
    });

    it('scan --live: a live FAIL beats a config PASS', { skip: NO_OPENSSL }, async () => {
      const port = await httpsSite({ headers: { 'strict-transport-security': null } });
      const dir = makeTarget(GOOD_HEADERS);
      const { execution } = await scan(['--live', '--site-url', `https://localhost:${port}/`, '--live-ca', PKI.caPath], { dir });
      const ev = execution.evidence_package.evidence;
      assert.strictEqual(ev['SEC-02.2'].status, 'FAIL');
      assert.strictEqual(ev['SEC-02.2'].superseded_evidence.status, 'PASS');
    });

    it('Action input live=true adds --live; live-path lines become --live-path', () => {
      const { argv } = buildScanArgs({ INPUT_LEVEL: 'C4', INPUT_LIVE: 'true', 'INPUT_SITE-URL': 'https://example.com', 'INPUT_LIVE-PATH': '/a\n/b\n' });
      assert.ok(argv.includes('--live'));
      assert.deepStrictEqual(argv.filter((a, i) => argv[i - 1] === '--live-path'), ['/a', '/b']);
      assert.ok(!buildScanArgs({ INPUT_LEVEL: 'C4' }).argv.includes('--live'), 'never on by default');
      assert.throws(() => buildScanArgs({ INPUT_LEVEL: 'C4', INPUT_LIVE: 'yes' }));
    });
  });
});
