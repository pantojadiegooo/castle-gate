/**
 * Castle Gate — operator-only extra request header for the live probe (--live-bypass-header).
 *
 * The header NAME comes from argv, the VALUE only from CASTLE_LIVE_BYPASS_HEADER_VALUE. It is sent
 * only over https to the exact --site-url host, never over plain http and never to another host
 * (off-host redirects are not followed), and the value never appears in the observation, the
 * control details or the CLI output. Local servers only (test CA from the openssl CLI).
 */
'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const { execFileSync } = require('node:child_process');

const live = require('../castle-gate/evidence/live/live-site-probe');
const { runCli } = require('../castle-gate/cli/bin');

const SECRET = 'bypass-value-0123456789abcdef-SECRET';
const NO_OPENSSL = (() => { try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); return false; } catch { return 'openssl CLI not available'; } })();
let WORK, PKI;
const servers = [];

function makePki(dir) {
  const o = (...a) => execFileSync('openssl', a, { cwd: dir, stdio: 'ignore' });
  o('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '30',
    '-subj', '/CN=Castle Bypass Test CA', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
  fs.writeFileSync(path.join(dir, 'ext.cnf'), 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n');
  o('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=localhost');
  o('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.pem', '-days', '200', '-extfile', 'ext.cnf');
  return { caPath: path.join(dir, 'ca.pem'), cert: fs.readFileSync(path.join(dir, 'leaf.pem')), key: fs.readFileSync(path.join(dir, 'leaf.key')) };
}
const listen = (srv, host = 'localhost') => new Promise(r => srv.listen(0, host, () => { servers.push(srv); r(srv.address().port); }));
function freePort() {
  return new Promise(r => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
}

before(() => {
  WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-bypass-'));
  if (!NO_OPENSSL) PKI = makePki(fs.mkdtempSync(path.join(WORK, 'pki-')));
});
after(() => { for (const s of servers) s.close(); fs.rmSync(WORK, { recursive: true, force: true }); });

describe('--live-bypass-header option validation', () => {
  const base = { live: true, siteUrl: 'https://preview.example.vercel.app/' };
  it('the value is read only from the environment, never from argv', () => {
    const opts = live.prepareLiveOptions({ ...base, liveBypassHeader: 'X-Vercel-Protection-Bypass' }, { [live.LIVE_BYPASS_ENV]: SECRET });
    assert.deepEqual(opts.extraHeader, { name: 'x-vercel-protection-bypass', value: SECRET });
    assert.throws(() => live.prepareLiveOptions({ ...base, liveBypassHeader: 'x-vercel-protection-bypass' }, {}), /CASTLE_LIVE_BYPASS_HEADER_VALUE/);
    // Without the flag, an environment value is never sent.
    assert.equal(live.prepareLiveOptions(base, { [live.LIVE_BYPASS_ENV]: SECRET }).extraHeader, undefined);
  });
  it('requires --live; rejects invalid, hop-by-hop or identity header names and weak values', () => {
    assert.throws(() => live.prepareLiveOptions({ liveBypassHeader: 'x-a' }, { [live.LIVE_BYPASS_ENV]: SECRET }), /requires --live/);
    for (const name of ['host', 'Cookie', 'connection', 'user-agent', 'proxy-authorization', 'content-length', 'bad header', 'x\r\ny', '']) {
      assert.throws(() => live.prepareLiveOptions({ ...base, liveBypassHeader: name }, { [live.LIVE_BYPASS_ENV]: SECRET }), /--live-bypass-header/, name);
    }
    for (const value of ['short', 'has space inside value 123', 'line\nbreak-0123456789abc', 'x'.repeat(2000)]) {
      assert.throws(() => live.prepareLiveOptions({ ...base, liveBypassHeader: 'x-bypass' }, { [live.LIVE_BYPASS_ENV]: value }), /CASTLE_LIVE_BYPASS_HEADER_VALUE/);
    }
  });
  it('redactSecret scrubs values and keys deeply', () => {
    const out = live.redactSecret({ a: `x${SECRET}y`, [SECRET]: [SECRET, 1, { b: SECRET }] }, SECRET);
    assert.ok(!JSON.stringify(out).includes(SECRET));
    assert.equal(out.a, 'x<redacted>y');
  });
  it('the CLI refuses the flag without --live and outside scan', async () => {
    const quiet = async (argv) => {
      const e = console.error, l = console.log; console.error = () => {}; console.log = () => {};
      try { return await runCli(argv); } finally { console.error = e; console.log = l; }
    };
    assert.equal(await quiet(['scan', '--dir', WORK, '--level', 'C1', '--offline', '--live-bypass-header', 'x-vercel-protection-bypass']), 3);
    assert.equal(await quiet(['verify', '--live-bypass-header', 'x-vercel-protection-bypass']), 3);
  });
});

describe('live probe sends the header only to the exact https site host', { skip: NO_OPENSSL }, () => {
  it('https requests carry it; plain http and off-host redirect targets never do; nothing leaks into evidence', async () => {
    const seen = [];
    const otherSeen = [];
    const other = await listen(https.createServer({ cert: PKI.cert, key: PKI.key }, (req, res) => { otherSeen.push(req.headers); res.end('other'); }), '127.0.0.1');
    const port = await listen(https.createServer({ cert: PKI.cert, key: PKI.key }, (req, res) => {
      seen.push({ scheme: 'https', path: req.url, value: req.headers['x-vercel-protection-bypass'] || null });
      if (req.url === '/away') { res.writeHead(302, { location: `https://127.0.0.1:${other}/landing?echo=${SECRET}` }); res.end(); return; }
      res.writeHead(req.url === '/' ? 200 : 404, { 'content-type': 'text/html', 'x-echo': req.headers['x-vercel-protection-bypass'] || '' });
      res.end(`<html><body><a href="/away">away</a>${req.headers['x-vercel-protection-bypass'] || ''}</body></html>`);
    }));
    const plainSeen = [];
    const plain = await listen(http.createServer((req, res) => { plainSeen.push(req.headers['x-vercel-protection-bypass'] || null); res.writeHead(308, { location: `https://localhost:${port}/` }); res.end(); }));
    const opts = live.prepareLiveOptions({ live: true, siteUrl: `https://localhost:${port}/`, livePaths: ['/away'], liveCaPath: PKI.caPath, liveBypassHeader: 'x-vercel-protection-bypass' },
      { [live.LIVE_BYPASS_ENV]: SECRET });
    const r = await live.runLiveSiteProbe({ ...opts, httpPort: plain });
    assert.ok(seen.length >= 2);
    assert.ok(seen.every(s => s.value === SECRET), JSON.stringify(seen));
    assert.deepEqual(plainSeen, [null]);
    assert.equal(otherSeen.length, 0, 'an off-host redirect target must never be contacted');
    const everything = JSON.stringify({ controls: r.controls, observation: r.observation, findings: r.findings });
    assert.ok(!everything.includes(SECRET), 'secret leaked into the live evidence');
    assert.deepEqual(r.observation.extra_request_header, { name: 'x-vercel-protection-bypass', value: '<redacted>', value_source: 'env:CASTLE_LIVE_BYPASS_HEADER_VALUE', sent_to: `https://localhost:${port}` });
  });

  it('without the flag no extra header is sent', async () => {
    const seen = [];
    const port = await listen(https.createServer({ cert: PKI.cert, key: PKI.key }, (req, res) => { seen.push(req.headers['x-vercel-protection-bypass'] || null); res.end('<html></html>'); }));
    const opts = live.prepareLiveOptions({ live: true, siteUrl: `https://localhost:${port}/`, liveCaPath: PKI.caPath }, { [live.LIVE_BYPASS_ENV]: SECRET });
    const r = await live.runLiveSiteProbe({ ...opts, httpPort: await freePort() });
    assert.ok(seen.length > 0 && seen.every(v => v === null));
    assert.equal(r.observation.extra_request_header, undefined);
  });
});
