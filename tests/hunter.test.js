/**
 * Castle Hunter suite (castle-gate hunter ...).
 *
 * Everything runs on 127.0.0.1 inside this process: a deliberately VULNERABLE HTTPS site, a HARDENED
 * HTTPS site (with SPA-style 200 fallback to catch false positives), a 429 site and a 5xx site, all
 * served with a throwaway CA from the `openssl` CLI; an injected DNS stub; temporary git
 * repositories with a local bare "origin" (to prove nothing is pushed). No request leaves the host.
 */

'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const https = require('node:https');
const { execFileSync } = require('node:child_process');

const hunter = require('../castle-gate/hunter');
const { runCli } = require('../castle-gate/cli/bin');
const { parseHunterArgs } = require('../castle-gate/cli/hunter-cmd');
const { generateKeyPair, saveKeyPair } = require('../castle-gate/crypto/signing-key');
const { signPayload } = require('../castle-gate/crypto/signer');
const { ApproverTrustRing } = require('../castle-gate/policy/approver-trust-ring');

const NO_TOOLS = (() => {
  try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); execFileSync('git', ['--version'], { stdio: 'ignore' }); return false; } catch (e) { return 'openssl or git not available'; }
})();

let WORK; let PKI; let OP; let DEV; let RING; let RING_FILE; let OP_KEYFILE; let OP_PUBFILE; let CLIENT_AUTH; let CLIENT_AUTH_FILE;
const ALL_REQUESTS = [];
const servers = [];
const LOOKUP = async () => [{ address: '127.0.0.1', family: 4 }];

function makePki() {
  const dir = fs.mkdtempSync(path.join(WORK, 'pki-'));
  const o = (...a) => execFileSync('openssl', a, { cwd: dir, stdio: 'ignore' });
  o('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '3650',
    '-subj', '/CN=Castle Hunter Test CA', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
  fs.writeFileSync(path.join(dir, 'ext.cnf'), 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n');
  o('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=localhost');
  o('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.pem', '-days', '365', '-extfile', 'ext.cnf');
  const r = (n) => fs.readFileSync(path.join(dir, n));
  return { caPath: path.join(dir, 'ca.pem'), ca: r('ca.pem').toString(), cert: r('leaf.pem'), key: r('leaf.key') };
}

/** HTTPS server on 127.0.0.1 that records every request (method, url, headers, arrival time). */
function serve(handler) {
  const log = [];
  const server = https.createServer({ key: PKI.key, cert: PKI.cert }, (req, res) => {
    const rec = { method: req.method, url: req.url, headers: req.headers, t: Date.now() };
    log.push(rec); ALL_REQUESTS.push(rec);
    handler(req, res, log);
  });
  servers.push(server);
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ port: server.address().port, log, host: `localhost:${server.address().port}` })));
}

const HTML = (body, head = '') => `<!doctype html><html><head><title>Test</title>${head}</head><body>${body}</body></html>`;

function vulnerableHandler(req, res) {
  const u = new URL(req.url, 'https://localhost');
  const send = (status, type, body, extra = {}) => {
    res.statusCode = status;
    res.setHeader('content-type', type);
    res.setHeader('server', 'Apache/2.4.29 (Ubuntu)');
    if (req.headers.origin) { res.setHeader('access-control-allow-origin', req.headers.origin); res.setHeader('access-control-allow-credentials', 'true'); }
    for (const [k, v] of Object.entries(extra)) res.setHeader(k, v);
    res.end(body);
  };
  if (req.method === 'OPTIONS') return send(204, 'text/plain', '', { allow: 'GET, HEAD, OPTIONS, TRACE' });
  const p = u.pathname;
  if (p === '/') {
    for (const k of ['next', 'url', 'redirect', 'redirect_uri', 'return', 'returnTo', 'continue', 'dest', 'goto', 'r']) {
      const v = u.searchParams.get(k);
      if (k === 'next' && v && /^https?:\/\//.test(v)) return send(302, 'text/html', '', { location: v });
    }
    const q = u.searchParams.get('q');
    const canonical = req.headers['x-forwarded-host'] || req.headers.host;
    return send(200, 'text/html; charset=utf-8', HTML(
      `<h1>Vulnerable</h1>${q !== null ? `<p>Results for ${q}</p>` : ''}<img src="http://cdn.example.test/logo.png"><script src="http://cdn.example.test/widget.js"></script>` +
      '<script src="/js/jquery-1.12.4.min.js"></script><script src="/js/app.js"></script>', `<link rel="canonical" href="https://${canonical}/">`),
    { 'set-cookie': 'sessionid=abc123secret; Path=/' });
  }
  const files = {
    '/.env': ['text/plain', 'DB_PASSWORD=supersecret\nAPI_KEY=abc\nNODE_ENV=production\n'],
    '/.git/HEAD': ['text/plain', 'ref: refs/heads/main\n'],
    '/.git/config': ['text/plain', '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://user:token@example.test/x/y.git\n'],
    '/backup.zip': ['application/zip', Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(64, 1)])],
    '/.DS_Store': ['application/octet-stream', Buffer.concat([Buffer.from([0, 0, 0, 1]), Buffer.from('Bud1'), Buffer.alloc(64)])],
    '/server-status': ['text/html', HTML('<h1>Apache Server Status for localhost (via 127.0.0.1)</h1><dl><dt>Server uptime: 3 days</dt></dl>')],
    '/js/jquery-1.12.4.min.js': ['application/javascript', '/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n!function(){}();\n'],
    '/js/app.js': ['application/javascript', 'console.log("app");\n//# sourceMappingURL=app.js.map\n'],
    '/js/app.js.map': ['application/json', JSON.stringify({ version: 3, file: 'app.js', sources: ['src/app.ts', 'src/secret-admin.ts'], sourcesContent: ['const a = 1;', 'const b = 2;'], mappings: 'AAAA' })],
    '/uploads/': ['text/html', '<html><head><title>Index of /uploads/</title></head><body><h1>Index of /uploads/</h1><a href="a.pdf">a.pdf</a><a href="b.pdf">b.pdf</a></body></html>'],
    '/wp-login.php': ['text/html', HTML('<form method="post"><input name="log"><input type="password" name="pwd"></form>')]
  };
  if (files[p]) return send(200, files[p][0], files[p][1]);
  let decoded;
  try { decoded = decodeURIComponent(p); } catch (e) { return send(500, 'text/plain', `Internal error\n${e.stack}`); }
  return send(404, 'text/html', HTML(`<p>Not found: ${decoded}</p>`));
}

function hardenedHandler(req, res) {
  const u = new URL(req.url, 'https://localhost');
  const base = {
    'strict-transport-security': 'max-age=63072000; includeSubDomains', 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY',
    'content-security-policy': "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    'referrer-policy': 'strict-origin-when-cross-origin', 'permissions-policy': 'camera=(), microphone=(), geolocation=()'
  };
  for (const [k, v] of Object.entries(base)) res.setHeader(k, v);
  if (req.method === 'OPTIONS') { res.statusCode = 204; res.setHeader('allow', 'GET, HEAD, OPTIONS'); return res.end(); }
  if (u.pathname === '/.well-known/security.txt') { res.setHeader('content-type', 'text/plain'); return res.end('Contact: mailto:security@example.test\nExpires: 2030-01-01T00:00:00.000Z\n'); }
  if (u.pathname === '/js/app.js') { res.setHeader('content-type', 'application/javascript'); return res.end('console.log("ok");\n'); }
  // SPA fallback: every other path answers 200 with the same index page (false-positive trap).
  res.setHeader('content-type', 'text/html; charset=utf-8');
  res.setHeader('set-cookie', 'sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax');
  res.end(HTML('<h1>Hardened</h1><script src="/js/app.js"></script>'));
}

function dnsStub(dangling) {
  const nx = () => Object.assign(new Error('nx'), { code: 'ENOTFOUND' });
  const nodata = () => Object.assign(new Error('nodata'), { code: 'ENODATA' });
  return {
    resolve4: async (n) => { if (n === 'gone-app.herokuapp.com') throw nx(); if (n === 'live-app.herokuapp.com') return ['203.0.113.10']; throw nodata(); },
    resolve6: async (n) => { if (n === 'gone-app.herokuapp.com') throw nx(); throw nodata(); },
    resolveCname: async (n) => { if (n === 'shop.client.test') return [dangling ? 'gone-app.herokuapp.com' : 'live-app.herokuapp.com']; throw nodata(); },
    resolveNs: async () => { throw nodata(); }, resolveMx: async () => { throw nodata(); }, resolveTxt: async () => { throw nodata(); }, resolveCaa: async () => { throw nodata(); }
  };
}

function scopeFor(hosts, extra = {}) {
  const now = extra.now || Date.now();
  return hunter.scope.createScope({
    client: extra.client || 'Cliente Prueba', hosts, families: extra.families || 'all', subdomains: extra.subdomains || ['shop.client.test'],
    window: extra.window || { start: '00:00', end: '24:00', time_zone: 'UTC' }, expiresDays: extra.expiresDays || 30,
    limits: { max_requests_per_second: 5, max_requests_per_run: 300, max_run_seconds: 600, ...(extra.limits || {}) },
    clientAuthorizationBytes: CLIENT_AUTH, privateKeyPem: (extra.key || OP).privateKeyPem, now
  });
}

const stateDir = () => fs.mkdtempSync(path.join(WORK, 'state-'));
const types = (report, family) => report.findings.filter(f => !family || f.family === family).map(f => f.type);
const git = (cwd, ...a) => execFileSync('git', a, { cwd, encoding: 'utf8' }).trim();

describe('Castle Hunter', { skip: NO_TOOLS }, () => {
  let VULN; let HARD; let VULN_REPORT; let HARD_REPORT; let VULN_STATE; let FIX_REPO; let BARE; let VULN_T0; let VULN_T1;

  before(async () => {
    WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-hunter-test-'));
    PKI = makePki();
    OP = generateKeyPair(); DEV = generateKeyPair();
    const validity = { valid_from: '2020-01-01T00:00:00.000Z', valid_until: '2099-01-01T00:00:00.000Z' };
    RING = new ApproverTrustRing([
      { public_key_pem: OP.publicKeyPem, identity: { name: 'Operador GC', role: 'SECURITY_OFFICER' }, validity },
      { public_key_pem: DEV.publicKeyPem, identity: { name: 'Dev GC', role: 'DEVELOPER' }, validity }
    ], { trust_ring_id: 'TR-HUNTER-TEST' });
    RING_FILE = path.join(WORK, 'ring.json'); RING.saveToFile(RING_FILE);
    const saved = saveKeyPair(OP, path.join(WORK, 'keys'), 'operator'); OP_KEYFILE = saved.privateKeyPath; OP_PUBFILE = saved.publicKeyPath;
    CLIENT_AUTH = Buffer.from('Autorización firmada por el cliente para pruebas no destructivas (fixture)\n');
    CLIENT_AUTH_FILE = path.join(WORK, 'client-authorization.pdf'); fs.writeFileSync(CLIENT_AUTH_FILE, CLIENT_AUTH);
    VULN = await serve(vulnerableHandler);
    HARD = await serve(hardenedHandler);

    // Site repository with a local bare origin (proves nothing is pushed).
    BARE = path.join(WORK, 'origin.git'); execFileSync('git', ['init', '-q', '--bare', BARE]);
    FIX_REPO = path.join(WORK, 'site-repo'); fs.mkdirSync(FIX_REPO);
    git(FIX_REPO, 'init', '-q', '-b', 'main');
    fs.writeFileSync(path.join(FIX_REPO, 'index.html'), HTML('<h1>Sitio</h1>'));
    fs.writeFileSync(path.join(FIX_REPO, 'vercel.json'), JSON.stringify({ cleanUrls: true }, null, 2) + '\n');
    git(FIX_REPO, 'add', '-A'); git(FIX_REPO, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '-m', 'init');
    git(FIX_REPO, 'remote', 'add', 'origin', BARE); git(FIX_REPO, 'push', '-q', 'origin', 'main');

    VULN_STATE = stateDir();
    VULN_T0 = Date.now();
    VULN_REPORT = await hunter.runHunt({ scope: scopeFor([VULN.host]), trustRing: RING, stateDir: VULN_STATE, privateKeyPem: OP.privateKeyPem, lookup: LOOKUP,
      allowLoopbackForTests: true, ca: [PKI.ca], dnsResolver: dnsStub(true), fixRepos: { [VULN.host]: FIX_REPO }, gateLevel: 'C2' });
    VULN_T1 = Date.now();
    HARD_REPORT = await hunter.runHunt({ scope: scopeFor([HARD.host]), trustRing: RING, stateDir: stateDir(), privateKeyPem: OP.privateKeyPem, lookup: LOOKUP,
      allowLoopbackForTests: true, ca: [PKI.ca], dnsResolver: dnsStub(false) });
  });

  after(() => {
    for (const s of servers) s.close();
    if (WORK) fs.rmSync(WORK, { recursive: true, force: true });
  });

  describe('Scope of Engagement (authorization registry)', () => {
    it('a correctly signed scope validates; the operator must hold SECURITY_OFFICER', () => {
      const s = scopeFor(['client.example']);
      const v = hunter.scope.validateScope(s, { trustRing: RING });
      assert.strictEqual(v.valid, true, v.reason);
      assert.strictEqual(s.client_authorization.sha256.length, 64);
      const dev = hunter.scope.validateScope(scopeFor(['client.example'], { key: DEV }), { trustRing: RING });
      assert.strictEqual(dev.valid, false); assert.match(dev.reason, /cannot authorize security testing/);
    });

    it('forged, re-targeted, unknown-key and expired scopes are refused', () => {
      const s = scopeFor(['client.example']);
      const forged = { ...s, hosts: ['client.example', 'victim.example'] };
      assert.match(hunter.scope.validateScope(forged, { trustRing: RING }).reason, /does not verify/);
      const stranger = generateKeyPair();
      assert.match(hunter.scope.validateScope(scopeFor(['client.example'], { key: stranger }), { trustRing: RING }).reason, /does not verify/);
      const old = scopeFor(['client.example'], { now: Date.now() - 10 * 86400000, expiresDays: 5 });
      assert.match(hunter.scope.validateScope(old, { trustRing: RING }).reason, /expired/);
      assert.throws(() => scopeFor(['client.example'], { expiresDays: 366 }), /expires-days/);
    });

    it('a scope cannot carry test-only switches, IP literals or implicit wildcards', () => {
      const { signature, ...payload } = scopeFor(['client.example']);
      const evil = { ...payload, allow_loopback_for_tests: true };
      const signed = { ...evil, signature: { algorithm: 'ed25519', signature_base64: signPayload(evil, OP.privateKeyPem).signature_base64 } };
      assert.match(hunter.scope.validateScope(signed, { trustRing: RING }).reason, /unknown field "allow_loopback_for_tests"/);
      assert.throws(() => scopeFor(['127.0.0.1']), /invalid host/);
      assert.throws(() => scopeFor(['*.client.example']), /invalid host/);
      const s = hunter.scope.createScope({ client: 'X', hosts: ['client.example'], wildcardHosts: ['*.client.example'], families: ['cors'], window: { start: '01:00', end: '05:00', time_zone: 'America/Mexico_City' }, expiresDays: 30, clientAuthorizationBytes: CLIENT_AUTH, privateKeyPem: OP.privateKeyPem });
      assert.strictEqual(hunter.scope.hostInScope(s, 'shop.client.example'), true);
      assert.strictEqual(hunter.scope.hostInScope(s, 'client.example.evil.test'), false);
      assert.strictEqual(hunter.scope.hostInScope(s, 'other.example'), false);
      assert.strictEqual(s.limits.max_requests_per_second, 2, 'default rate is 2 req/s (>= 500 ms between requests)');
    });

    it('time windows honour the IANA zone and cross midnight', () => {
      const w = { start: '01:00', end: '05:00', time_zone: 'America/Mexico_City' };
      assert.strictEqual(hunter.scope.windowStatus(w, Date.parse('2026-12-29T08:30:00Z')).inside, true); // 02:30 CDMX
      assert.strictEqual(hunter.scope.windowStatus(w, Date.parse('2026-12-29T18:00:00Z')).inside, false); // 12:00 CDMX
      const night = { start: '22:00', end: '04:00', time_zone: 'UTC' };
      assert.strictEqual(hunter.scope.windowStatus(night, Date.parse('2026-12-29T23:10:00Z')).inside, true);
      assert.strictEqual(hunter.scope.windowStatus(night, Date.parse('2026-12-29T03:59:00Z')).inside, true);
      assert.strictEqual(hunter.scope.windowStatus(night, Date.parse('2026-12-29T12:00:00Z')).inside, false);
    });
  });

  describe('refusals happen before any request', () => {
    it('refuses a host that is not in the scope', async () => {
      const before = VULN.log.length;
      await assert.rejects(hunter.runHunt({ scope: scopeFor([HARD.host]), targets: [VULN.host], trustRing: RING, stateDir: stateDir(), privateKeyPem: OP.privateKeyPem, lookup: LOOKUP, allowLoopbackForTests: true, ca: [PKI.ca] }),
        (e) => e instanceof hunter.HuntRefused && /not authorized/.test(e.message));
      assert.strictEqual(VULN.log.length, before);
    });

    it('refuses forged and expired scopes', async () => {
      const before = ALL_REQUESTS.length;
      const forged = { ...scopeFor([VULN.host]), families: ['cors'] };
      await assert.rejects(hunter.runHunt({ scope: forged, trustRing: RING, stateDir: stateDir(), privateKeyPem: OP.privateKeyPem, lookup: LOOKUP, allowLoopbackForTests: true, ca: [PKI.ca] }), /does not verify/);
      const expired = scopeFor([VULN.host], { now: Date.now() - 10 * 86400000, expiresDays: 5 });
      await assert.rejects(hunter.runHunt({ scope: expired, trustRing: RING, stateDir: stateDir(), privateKeyPem: OP.privateKeyPem, lookup: LOOKUP, allowLoopbackForTests: true, ca: [PKI.ca] }), /expired/);
      await assert.rejects(hunter.runHunt({ scope: scopeFor([VULN.host]), clientAuthorizationBytes: Buffer.from('other document'), trustRing: RING, stateDir: stateDir(), privateKeyPem: OP.privateKeyPem, lookup: LOOKUP, allowLoopbackForTests: true, ca: [PKI.ca] }), /client authorization document does not match/);
      assert.strictEqual(ALL_REQUESTS.length, before);
    });

    it('refuses outside the authorized window (01:00-05:00 America/Mexico_City at 12:00) and logs the refusal', async () => {
      const t0 = Date.now();
      const s = scopeFor([VULN.host], { window: { start: '01:00', end: '05:00', time_zone: 'America/Mexico_City' }, now: t0 });
      const noon = (() => { const d = new Date(t0); d.setUTCHours(18, 0, 0, 0); if (d.getTime() < t0) d.setUTCDate(d.getUTCDate() + 1); return d.getTime(); })();
      const before = ALL_REQUESTS.length; const sd = stateDir();
      await assert.rejects(hunter.runHunt({ scope: s, trustRing: RING, stateDir: sd, privateKeyPem: OP.privateKeyPem, lookup: LOOKUP, allowLoopbackForTests: true, ca: [PKI.ca], now: () => noon }), /outside the authorized window/);
      assert.strictEqual(ALL_REQUESTS.length, before);
      const v = hunter.verifyLogs(sd, OP.publicKeyPem);
      assert.strictEqual(v.valid, true); assert.deepStrictEqual(v.streams.map(x => x.stream), ['hunter-refusals']);
    });

    it('refuses private, link-local and (without the test flag) loopback addresses', async () => {
      const before = ALL_REQUESTS.length;
      const s = scopeFor([VULN.host]);
      const run = (lookup, flag) => hunter.runHunt({ scope: s, trustRing: RING, stateDir: stateDir(), privateKeyPem: OP.privateKeyPem, lookup, allowLoopbackForTests: flag, ca: [PKI.ca] });
      await assert.rejects(run(LOOKUP, false), /loopback targets need --allow-loopback-for-tests/);
      await assert.rejects(run(async () => [{ address: '10.0.0.5', family: 4 }], true), /10\.0\.0\.5 \(private\)/);
      await assert.rejects(run(async () => [{ address: '169.254.169.254', family: 4 }], true), /link-local/);
      await assert.rejects(run(async () => [{ address: '203.0.113.9', family: 4 }, { address: 'fd00::1', family: 6 }], true), /private/);
      await assert.rejects(run(async () => [{ address: '::ffff:192.168.1.1', family: 6 }], true), /private/);
      assert.strictEqual(ALL_REQUESTS.length, before);
      assert.strictEqual(hunter.client.classifyAddress('8.8.8.8'), 'public');
      assert.strictEqual(hunter.client.classifyAddress('100.64.1.1'), 'cgnat');
    });
  });

  describe('test families: vulnerable vs hardened', () => {
    const EXPECT = {
      'sensitive-files': ['exposed-env-file', 'exposed-git-config', 'exposed-git-head', 'exposed-backup-archive', 'exposed-ds-store', 'exposed-server-status', 'exposed-source-map'],
      'security-txt': ['missing-security-txt'], 'directory-listing': ['directory-listing'], 'admin-panels': ['admin-panel'], 'open-redirect': ['open-redirect'],
      'reflected-input': ['reflected-input'], cors: ['cors-reflection-credentials'], clickjacking: ['clickjacking'],
      'security-headers': ['missing-hsts', 'missing-csp', 'missing-nosniff', 'missing-referrer-policy', 'missing-permissions-policy'],
      'mixed-content': ['mixed-content-active', 'mixed-content-passive'], cookies: ['cookie-insecure'], 'verbose-errors': ['verbose-error'],
      'outdated-libraries': ['outdated-library'], 'http-methods': ['trace-method-advertised'], 'host-header': ['host-header-reflection'], 'subdomain-takeover': ['subdomain-takeover-candidate']
    };
    it('every family is catalogued with OWASP/CWE references', () => {
      for (const id of hunter.FAMILY_IDS) { assert.ok(EXPECT[id], `test expectation for ${id}`); assert.ok(hunter.FAMILIES[id].refs.some(r => /CWE-\d+/.test(r) || /RFC/.test(r)), id); }
    });
    for (const [family, expected] of Object.entries(EXPECT)) {
      it(`${family}: detected on the vulnerable site, silent on the hardened site`, () => {
        const got = types(VULN_REPORT, family);
        for (const t of expected) assert.ok(got.includes(t), `${family}: expected ${t}, got ${JSON.stringify(got)}`);
        assert.deepStrictEqual(types(HARD_REPORT, family), [], `${family}: false positive on hardened site`);
        assert.strictEqual(HARD_REPORT.summary.coverage[HARD.host][family], 'EXECUTED');
      });
    }
    it('library signatures use [introduced, fixed) ranges', () => {
      const d = (t) => hunter.signatures.detectLibraries(t, 'banner')[0];
      assert.strictEqual(d('/*! jQuery v3.4.1 | (c)').vulnerable, true);
      assert.strictEqual(d('/*! jQuery v3.5.0 | (c)').vulnerable, false);
      assert.strictEqual(d('Bootstrap v4.1.0 (https://getbootstrap.com/)').vulnerable, true);
      assert.strictEqual(d('Bootstrap v4.3.1 (https://getbootstrap.com/)').vulnerable, false);
      assert.strictEqual(d('Bootstrap v3.4.1 (https://getbootstrap.com/)').vulnerable, false);
      assert.strictEqual(d('/** @license DOMPurify 3.1.2 */').vulnerable, true);
      assert.strictEqual(d('/** @license DOMPurify 3.1.3 */').vulnerable, false);
    });
    it('the hardened run has no finding at all and the vulnerable run exits 1', () => {
      assert.deepStrictEqual(HARD_REPORT.findings, []);
      assert.strictEqual(hunter.exitCodeFor(HARD_REPORT), 0);
      assert.strictEqual(hunter.exitCodeFor(VULN_REPORT), 1);
    });
    it('evidence is redacted (no secret values, cookie values or credentials)', () => {
      const text = JSON.stringify(VULN_REPORT.findings) + fs.readFileSync(path.join(VULN_STATE, 'streams', VULN_REPORT.run_stream, 'history.jsonl'), 'utf8');
      assert.ok(!text.includes('supersecret')); assert.ok(!text.includes('abc123secret')); assert.ok(!text.includes('user:token'));
      const env = VULN_REPORT.findings.find(f => f.type === 'exposed-env-file');
      assert.deepStrictEqual(env.evidence.variable_names, ['DB_PASSWORD', 'API_KEY', 'NODE_ENV']);
      for (const f of VULN_REPORT.findings) { assert.ok(f.recommendation, f.type); assert.ok(f.references.length, f.type); }
    });
    it('open-redirect and host-header markers live under .invalid and are never contacted', () => {
      const or = VULN_REPORT.findings.find(f => f.type === 'open-redirect');
      assert.match(or.evidence.location_host, /\.invalid$/);
      assert.ok(VULN.log.some(r => /\.invalid/.test(decodeURIComponent(r.url))));
    });
  });

  describe('request discipline', () => {
    it('never sends anything but GET, HEAD or OPTIONS (asserted on the servers)', () => {
      assert.ok(ALL_REQUESTS.length > 40);
      for (const r of ALL_REQUESTS) assert.ok(['GET', 'HEAD', 'OPTIONS'].includes(r.method), `${r.method} ${r.url}`);
      assert.ok(VULN.log.some(r => r.method === 'OPTIONS'));
      assert.ok(!VULN.log.some(r => r.method === 'TRACE'));
    });
    it('the client refuses other methods before opening a socket', async () => {
      const c = hunter.client.createClient({ target: { hostname: 'localhost', port: VULN.port, pinned: '127.0.0.1', family: 4 }, stateDir: stateDir(), maxRequests: 5, deadlineMs: Date.now() + 60000, minIntervalMs: 200, ca: [PKI.ca], log: () => {}, scopeWindowCheck: () => ({ inside: true }), userAgent: 't' });
      const before = VULN.log.length;
      for (const m of ['POST', 'PUT', 'DELETE', 'TRACE', 'PATCH']) await assert.rejects(c.send({ method: m, path: '/' }), /not allowed/);
      await assert.rejects(c.send({ path: '//evil.example/' }), /same-origin/);
      assert.strictEqual(VULN.log.length, before);
    });
    it('respects the rate limit with concurrency 1 (start-to-start >= 200 ms at 5 req/s)', () => {
      const hunt = VULN.log.filter(r => r.t >= VULN_T0 && r.t <= VULN_T1);
      assert.ok(hunt.length >= 30, `requests in the hunt: ${hunt.length}`);
      const gaps = hunt.slice(1).map((r, i) => r.t - hunt[i].t);
      assert.ok(Math.min(...gaps) >= 185, `min gap ${Math.min(...gaps)} ms`);
      assert.strictEqual(VULN_REPORT.summary.requests_sent, hunt.length);
    });
    it('stops on 429 and logs the back-off', async () => {
      const s429 = await serve((req, res, log) => { res.statusCode = log.length > 2 ? 429 : 200; res.setHeader('retry-after', '120'); res.setHeader('content-type', 'text/html'); res.end(HTML('x')); });
      const r = await hunter.runHunt({ scope: scopeFor([s429.host]), trustRing: RING, stateDir: stateDir(), privateKeyPem: OP.privateKeyPem, lookup: LOOKUP, allowLoopbackForTests: true, ca: [PKI.ca] });
      assert.strictEqual(r.summary.stopped, 'http-429');
      assert.strictEqual(s429.log.length, 3);
      assert.strictEqual(hunter.exitCodeFor(r), 2);
    });
    it('stops after 3 consecutive 5xx', async () => {
      const s5 = await serve((req, res) => { res.statusCode = 502; res.end('bad gateway'); });
      const r = await hunter.runHunt({ scope: scopeFor([s5.host]), trustRing: RING, stateDir: stateDir(), privateKeyPem: OP.privateKeyPem, lookup: LOOKUP, allowLoopbackForTests: true, ca: [PKI.ca] });
      assert.strictEqual(r.summary.stopped, 'server-errors');
      assert.strictEqual(s5.log.length, 3);
    });
    it('the kill switch stops a running hunt before the next request and blocks new hunts', async () => {
      const sd = stateDir(); const before = HARD.log.length; let n = 0;
      const r = await hunter.runHunt({ scope: scopeFor([HARD.host]), trustRing: RING, stateDir: sd, privateKeyPem: OP.privateKeyPem, lookup: LOOKUP, allowLoopbackForTests: true, ca: [PKI.ca], dnsResolver: dnsStub(false),
        onRequest: () => { n++; if (n === 4) hunter.engageKillSwitch(sd, 'test'); } });
      assert.strictEqual(r.summary.stopped, 'kill-switch');
      assert.strictEqual(HARD.log.length - before, 4);
      await assert.rejects(hunter.runHunt({ scope: scopeFor([HARD.host]), trustRing: RING, stateDir: sd, privateKeyPem: OP.privateKeyPem, lookup: LOOKUP, allowLoopbackForTests: true, ca: [PKI.ca] }), /kill switch engaged/);
      assert.strictEqual(HARD.log.length - before, 4);
    });
  });

  describe('signed run log', () => {
    it('every request and finding is in a verifying hash chain', () => {
      const v = hunter.verifyLogs(VULN_STATE, OP.publicKeyPem);
      assert.strictEqual(v.valid, true, JSON.stringify(v.errors));
      const lines = fs.readFileSync(path.join(VULN_STATE, 'streams', VULN_REPORT.run_stream, 'history.jsonl'), 'utf8').trim().split('\n').map(l => JSON.parse(l).entry);
      assert.strictEqual(lines[0].kind, 'run-start'); assert.strictEqual(lines[lines.length - 1].kind, 'run-end');
      assert.strictEqual(lines.filter(l => l.kind === 'request').length, VULN_REPORT.summary.requests_sent);
      assert.strictEqual(lines.filter(l => l.kind === 'finding').length, VULN_REPORT.findings.length);
      assert.ok(lines.some(l => l.kind === 'fix-prepared')); assert.ok(lines.some(l => l.kind === 'lesson-proposed'));
      assert.ok(v.streams.some(s => s.stream.startsWith('hunter-index-')));
    });
    it('detects modification, deletion and truncation', () => {
      const copy = fs.mkdtempSync(path.join(WORK, 'tamper-')); fs.cpSync(VULN_STATE, copy, { recursive: true });
      const file = path.join(copy, 'streams', VULN_REPORT.run_stream, 'history.jsonl');
      const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
      const rec = JSON.parse(lines[3]); rec.entry.observation.status = 200 + (rec.entry.observation.status === 200 ? 1 : 0); lines[3] = JSON.stringify(rec);
      fs.writeFileSync(file, lines.join('\n') + '\n');
      const v = hunter.verifyLogs(copy, OP.publicKeyPem);
      assert.strictEqual(v.valid, false); assert.ok(v.errors.some(e => /modified|signature/.test(e)));
      const orig = fs.readFileSync(path.join(VULN_STATE, 'streams', VULN_REPORT.run_stream, 'history.jsonl'), 'utf8').trim().split('\n');
      fs.writeFileSync(file, orig.slice(0, -1).join('\n') + '\n');
      assert.ok(hunter.verifyLogs(copy, OP.publicKeyPem).errors.some(e => /truncation|rollback/.test(e)));
      fs.writeFileSync(file, orig.filter((_, i) => i !== 5).join('\n') + '\n');
      assert.ok(hunter.verifyLogs(copy, OP.publicKeyPem).errors.some(e => /chain broken|gap/.test(e)));
    });
  });

  describe('fix preparation', () => {
    it('creates a LOCAL branch that changes only vercel.json, scans it and pushes nothing', () => {
      const fx = VULN_REPORT.fixes.find(f => f.host === VULN.host);
      assert.ok(fx && fx.branches.length === 1, JSON.stringify(fx));
      const b = fx.branches[0];
      assert.strictEqual(b.branch, 'castle-hunter/fix-http-headers'); assert.strictEqual(b.status, 'branch-prepared');
      assert.deepStrictEqual(git(FIX_REPO, 'diff', '--name-only', 'main', b.branch).split('\n'), ['vercel.json']);
      const vj = JSON.parse(git(FIX_REPO, 'show', `${b.branch}:vercel.json`));
      assert.strictEqual(vj.cleanUrls, true, 'existing settings are kept');
      const keys = vj.headers[0].headers.map(h => h.key);
      for (const k of ['Strict-Transport-Security', 'X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy', 'X-Frame-Options', 'Content-Security-Policy', 'Content-Security-Policy-Report-Only']) assert.ok(keys.includes(k), k);
      assert.match(vj.headers[0].headers.find(h => h.key === 'Content-Security-Policy').value, /upgrade-insecure-requests/);
      assert.ok(b.gate_scan && b.gate_scan.gate_state, 'Castle Gate scan ran on the prepared tree');
      assert.ok(fs.existsSync(path.join(VULN_STATE, 'runs', VULN_REPORT.run_stream, 'fixes', `fix-http-headers-${VULN.host.replace(/[^a-z0-9.-]+/gi, '-')}`, 'PR-DESCRIPTION.md')));
      assert.strictEqual(git(FIX_REPO, 'config', `branch.${b.branch}.pushRemote`), 'castle-hunter-no-push');
      assert.strictEqual(git(FIX_REPO, 'symbolic-ref', '--short', 'HEAD'), 'main');
      assert.strictEqual(git(FIX_REPO, 'status', '--porcelain'), '');
      assert.strictEqual(fx.owner_checkout_untouched, true);
      assert.ok(!git(BARE, 'for-each-ref', '--format=%(refname)').includes('castle-hunter'), 'nothing reached the remote');
      assert.ok(fx.remediation_plan && fs.readFileSync(fx.remediation_plan, 'utf8').includes('exposed-env-file'), 'code findings get a remediation plan');
      assert.ok(fx.plan_only.some(p => p.group === 'security-txt'), 'security.txt is not invented without a contact');
    });
    it('patchVercelJson only adds or tightens and refuses legacy routes', () => {
      const r = hunter.fixes.patchVercelJson(JSON.stringify({ headers: [{ source: '/(.*)', headers: [{ key: 'Content-Security-Policy', value: "default-src 'self'; frame-ancestors 'self'" }] }] }), [{ fix: { kind: 'vercel-headers', headers: {}, csp_directives: { 'frame-ancestors': ["'none'"], 'object-src': ["'none'"] } } }]);
      const csp = JSON.parse(r.text).headers[0].headers[0].value;
      assert.match(csp, /frame-ancestors 'self'/); assert.match(csp, /object-src 'none'/);
      assert.match(hunter.fixes.patchVercelJson(JSON.stringify({ routes: [] }), [{ fix: { kind: 'vercel-headers', headers: { 'X-Frame-Options': 'DENY' } } }]).error, /legacy "routes"/);
    });
  });

  describe('learning loop (tighten-only lessons)', () => {
    it('proposes signed lessons once per expectation and exports only approved ones', async () => {
      const list = hunter.lessons.listLessons(VULN_STATE, OP.publicKeyPem);
      assert.ok(list.length >= 10);
      assert.ok(list.every(l => l.status === 'proposed'));
      assert.ok(list.some(l => l.expectation.kind === 'require-header' && l.expectation.header === 'strict-transport-security'));
      assert.ok(list.some(l => l.expectation.kind === 'forbid-public-path' && l.expectation.path === '/.env'));
      assert.ok(!list.some(l => l.learned_from.finding_type === 'admin-panel'), 'INFO findings teach nothing');
      assert.ok(list.some(l => l.expectation.kind === 'forbid-library-below' && l.expectation.library === 'jquery' && l.expectation.version === '3.5.0'), 'library lessons carry the first fixed version');
      // A second run with the same findings proposes nothing new.
      const again = await hunter.runHunt({ scope: scopeFor([VULN.host], { families: ['security-headers'] }), trustRing: RING, stateDir: VULN_STATE, privateKeyPem: OP.privateKeyPem, lookup: LOOKUP, allowLoopbackForTests: true, ca: [PKI.ca] });
      assert.deepStrictEqual(again.lessons_proposed, []);
      assert.throws(() => hunter.lessons.exportExpectations({ stateDir: VULN_STATE, privateKeyPem: OP.privateKeyPem, approve: [] }), /no approve-all/);
      const hsts = list.find(l => l.expectation.header === 'strict-transport-security');
      const doc = hunter.lessons.exportExpectations({ stateDir: VULN_STATE, privateKeyPem: OP.privateKeyPem, approve: [hsts.lesson_id] });
      const exp = hunter.lessons.loadExpectations(doc, RING);
      assert.deepStrictEqual(exp.map(e => e.header), ['strict-transport-security']);
      const loosen = { ...doc, expectations: [{ kind: 'allow-missing-header', header: 'strict-transport-security' }] };
      assert.throws(() => hunter.lessons.loadExpectations(loosen, RING), /does not verify|non-tightening/);
      const { signature, ...p } = loosen;
      const resigned = { ...p, signature: { algorithm: 'ed25519', signature_base64: signPayload(p, OP.privateKeyPem).signature_base64 } };
      assert.throws(() => hunter.lessons.loadExpectations(resigned, RING), /non-tightening/);
      const merged = hunter.lessons.mergeTightenOnly(exp, [{ kind: 'forbid-directory-listing' }, { kind: 'allow-everything' }]);
      assert.strictEqual(merged.length, 2);
      const check = hunter.lessons.checkRepoAgainstExpectations(FIX_REPO, exp);
      assert.strictEqual(check.failed.length, 1, 'main branch has no HSTS yet');
    });
  });

  describe('CLI (castle-gate hunter ...)', () => {
    it('strict arguments: unknown flags, misplaced flags and bad values exit 3', async () => {
      assert.strictEqual(await runCli(['hunter', 'run', '--scope', 'x', '--trust-ring', 'y', '--state-dir', 'z', '--key', 'k', '--turbo']), 3);
      assert.strictEqual(await runCli(['hunter', 'stop', '--state-dir', 'z', '--allow-loopback-for-tests']), 3);
      assert.strictEqual(await runCli(['hunter', 'nope']), 3);
      assert.ok(parseHunterArgs(['authorize', '--max-rps', '50']).errors.some(e => /between 0.05 and 5/.test(e)));
      assert.ok(parseHunterArgs(['run', '--fix-repo', 'host=relative/path']).errors.some(e => /absolute path/.test(e)));
    });
    it('authorize -> run -> verify-log -> stop end to end', async () => {
      const sd = stateDir(); const scopeFile = path.join(WORK, `scope-${Date.now()}.json`);
      assert.strictEqual(await runCli(['hunter', 'authorize', '--key', OP_KEYFILE, '--trust-ring', RING_FILE, '--client', 'Cliente CLI', '--host', HARD.host,
        '--families', 'security-headers,clickjacking,cookies', '--window', '00:00-24:00', '--time-zone', 'UTC', '--expires-days', '30', '--max-rps', '5',
        '--client-authorization', CLIENT_AUTH_FILE, '--out', scopeFile]), 0);
      const base = ['hunter', 'run', '--scope', scopeFile, '--trust-ring', RING_FILE, '--state-dir', sd, '--key', OP_KEYFILE, '--ca', PKI.caPath, '--client-authorization', CLIENT_AUTH_FILE];
      const before = HARD.log.length;
      assert.strictEqual(await runCli(base), 3, 'loopback refused without the test flag');
      assert.strictEqual(HARD.log.length, before);
      assert.strictEqual(await runCli(base.concat(['--family', 'cors', '--allow-loopback-for-tests'])), 3, 'family outside the scope');
      assert.strictEqual(await runCli(base.concat(['--allow-loopback-for-tests'])), 0);
      assert.ok(HARD.log.length > before);
      assert.strictEqual(await runCli(['hunter', 'verify-log', '--state-dir', sd, '--pubkey', OP_PUBFILE]), 0);
      assert.strictEqual(await runCli(['hunter', 'stop', '--state-dir', sd, '--reason', 'cliente pidió pausa']), 0);
      const n = HARD.log.length;
      assert.strictEqual(await runCli(base.concat(['--allow-loopback-for-tests'])), 3);
      assert.strictEqual(HARD.log.length, n);
      const stream = fs.readdirSync(path.join(sd, 'streams')).find(s => s.startsWith('hunt-'));
      const f = path.join(sd, 'streams', stream, 'history.jsonl');
      fs.writeFileSync(f, fs.readFileSync(f, 'utf8').replace('"GET"', '"PUT"'));
      assert.strictEqual(await runCli(['hunter', 'verify-log', '--state-dir', sd, '--pubkey', OP_PUBFILE]), 1);
      assert.strictEqual(await runCli(['hunter', 'lessons', '--state-dir', VULN_STATE, '--pubkey', OP_PUBFILE]), 0);
    });
  });
});
