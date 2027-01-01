'use strict';
// Observe job: commit-bound Vercel deployment discovery, bypass cookie, pinned Lighthouse runs and
// CrUX query. Mock servers and fake tools only: no real Vercel, Google or npm call.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const observe = require('./observe.cjs');

const SHA = 'a'.repeat(40), OTHER = 'b'.repeat(40);
const PROJECT = 'prj_Castle123', TEAM = 'team_Castle456', TOKEN = 'vercel_token_0123456789abcdef';
const meta = (sha = SHA, extra = {}) => ({ githubCommitSha: sha, githubOrg: 'pantojadiegooo', githubRepo: 'servicios-castillo', ...extra });
const dep = (uid, url, extra = {}) => ({ uid, url, projectId: PROJECT, readyState: 'READY', state: 'READY', target: null, created: 1000, meta: meta(), ...extra });

function tmp(t) { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'observe-test-')); t.after(() => fs.rmSync(d, { recursive: true, force: true })); return d; }

async function mockVercel(t, handler) {
  const requests = [];
  const srv = http.createServer((req, res) => {
    requests.push({ url: new URL(req.url, 'http://x'), auth: req.headers.authorization });
    const { status = 200, body } = handler(new URL(req.url, 'http://x'));
    res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body));
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  t.after(() => srv.close());
  return { apiBase: 'http://127.0.0.1:' + srv.address().port, requests };
}
const find = (apiBase, extra = {}) => observe.findDeployment({ sha: SHA, projectId: PROJECT, teamId: TEAM, token: TOKEN, apiBase, ...extra });

test('picks the READY deployment built from exactly this commit (production staged wins over preview)', async t => {
  const { apiBase, requests } = await mockVercel(t, () => ({ body: { deployments: [
    dep('dpl_preview1', 'servicios-castillo-git-feat.vercel.app', { created: 3000 }),
    dep('dpl_prod1', 'servicios-castillo-abc123.vercel.app', { target: 'production', created: 2000 }),
    dep('dpl_other', 'servicios-castillo-zzz.vercel.app', { meta: meta(OTHER), target: 'production', created: 4000 })
  ] } }));
  const r = await find(apiBase);
  assert.equal(r.status, 'READY');
  assert.equal(r.id, 'dpl_prod1');
  assert.equal(r.url, 'https://servicios-castillo-abc123.vercel.app');
  assert.equal(r.target, 'production');
  assert.deepEqual(r.rejected, [{ id: 'dpl_other', reasons: ['meta.githubCommitSha mismatch'] }]);
  const q = requests[0].url;
  assert.equal(q.pathname, '/v7/deployments');
  assert.equal(q.searchParams.get('sha'), SHA);
  assert.equal(q.searchParams.get('projectId'), PROJECT);
  assert.equal(q.searchParams.get('teamId'), TEAM);
  assert.equal(q.searchParams.get('state'), 'READY');
  assert.equal(requests[0].auth, 'Bearer ' + TOKEN);
  assert.ok(!q.search.includes(TOKEN));
});

test('rejects mismatched meta (other repo, fork, other project, non-vercel URL, not READY) => pending', async t => {
  const { apiBase } = await mockVercel(t, () => ({ body: { deployments: [
    dep('dpl_a', 'x.vercel.app', { meta: meta(SHA, { githubRepo: 'otro-repo' }) }),
    dep('dpl_b', 'y.vercel.app', { meta: meta(SHA, { githubOrg: 'atacante' }) }),
    dep('dpl_c', 'z.vercel.app', { meta: meta(SHA, { githubCommitOrg: 'fork-owner' }) }),
    dep('dpl_d', 'w.vercel.app', { projectId: 'prj_Other' }),
    dep('dpl_e', 'evil.example.com'),
    dep('dpl_f', 'v.vercel.app', { readyState: 'BUILDING', state: 'BUILDING' }),
    dep('dpl_g', 'u.vercel.app', { meta: {} })
  ] } }));
  const r = await find(apiBase);
  assert.equal(r.status, 'PENDING');
  assert.equal(r.rejected.length, 7);
  assert.match(r.reason, /merge_commit_sha/);
});

test('no READY deployment => pending; API errors and bad configuration throw (recorded as ERROR)', async t => {
  const empty = await mockVercel(t, () => ({ body: { deployments: [] } }));
  assert.equal((await find(empty.apiBase)).status, 'PENDING');
  const denied = await mockVercel(t, () => ({ status: 403, body: { error: { code: 'forbidden' } } }));
  await assert.rejects(find(denied.apiBase), /HTTP 403/);
  const malformed = await mockVercel(t, () => ({ body: { nope: true } }));
  await assert.rejects(find(malformed.apiBase), /no deployments array/);
  await assert.rejects(find(empty.apiBase, { token: '' }), /VERCEL_TOKEN/);
  await assert.rejects(find(empty.apiBase, { projectId: 'servicios' }), /CASTLE_VERCEL_PROJECT_ID/);
  await assert.rejects(find(empty.apiBase, { sha: 'HEAD' }), /Invalid commit SHA/);
  assert.equal(empty.requests.length, 1);
});

test('the deployment step records ERROR instead of failing when configuration is missing', async t => {
  const dir = tmp(t);
  await observe.main('deployment', SHA, { CASTLE_OBSERVE_DIR: dir, PATH: process.env.PATH });
  const d = JSON.parse(fs.readFileSync(path.join(dir, 'deployment.json'), 'utf8'));
  assert.equal(d.status, 'ERROR');
  assert.equal(d.sha, SHA);
  assert.equal(observe.readDeployment(dir, SHA), null);
});

test('bypass cookie: header goes to the deployment host only and only the cookie pair is kept', async t => {
  let got;
  const srv = http.createServer((req, res) => {
    got = req.headers;
    res.writeHead(307, { location: '/', 'set-cookie': ['_vercel_jwt=eyJhbGciOi.payload.sig; Path=/; HttpOnly; Secure; SameSite=Lax', 'bad cookie=no'] }); res.end();
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  t.after(() => srv.close());
  const cookie = await observe.bypassCookie({ origin: 'http://127.0.0.1:' + srv.address().port, secret: 'S'.repeat(32), request: http.request });
  assert.equal(cookie, '_vercel_jwt=eyJhbGciOi.payload.sig');
  assert.equal(got['x-vercel-protection-bypass'], 'S'.repeat(32));
  assert.equal(got['x-vercel-set-bypass-cookie'], 'true');
});

test('Lighthouse runs use a 0600 extra-headers file that is deleted, and secrets are scrubbed from every LHR', t => {
  const dir = tmp(t);
  const ORIGIN = 'https://servicios-castillo-abc123.vercel.app';
  const cookie = '_vercel_jwt=JWT-VALUE-0123456789abcdef';
  const spy = path.join(dir, 'spy.jsonl');
  const fake = path.join(dir, 'fake-lighthouse.cjs');
  fs.writeFileSync(fake, `
    const fs = require('fs');
    const arg = n => process.argv.find(a => a.startsWith(n + '=')).slice(n.length + 1);
    const headersFile = arg('--extra-headers');
    const st = fs.statSync(headersFile);
    const headers = JSON.parse(fs.readFileSync(headersFile, 'utf8'));
    fs.appendFileSync(${JSON.stringify(spy)}, JSON.stringify({ file: headersFile, mode: st.mode & 0o777, headers, url: process.argv[2] }) + '\\n');
    const n = fs.readFileSync(${JSON.stringify(spy)}, 'utf8').trim().split('\\n').length;
    const lhr = { lighthouseVersion: '13.9.1', gatherMode: 'navigation', fetchTime: new Date().toISOString(),
      requestedUrl: '${ORIGIN}/', mainDocumentUrl: '${ORIGIN}/', finalDisplayedUrl: n === 3 ? 'https://vercel.com/login' : '${ORIGIN}/',
      configSettings: { formFactor: 'mobile', extraHeaders: headers }, runWarnings: ['cookie ' + headers.Cookie], audits: {} };
    fs.writeFileSync(arg('--output-path'), JSON.stringify(lhr));`);
  const out = path.join(dir, 'observe', 'lighthouse');
  const r = observe.runLighthouse({ origin: ORIGIN, cookie, cli: fake, outDir: out, env: { PATH: process.env.PATH } });
  const calls = fs.readFileSync(spy, 'utf8').trim().split('\n').map(l => JSON.parse(l));
  assert.equal(calls.length, 3);
  for (const c of calls) {
    assert.equal(c.mode, 0o600);
    assert.deepEqual(c.headers, { Cookie: cookie });
    assert.equal(c.url, ORIGIN + '/');
    assert.equal(fs.existsSync(c.file), false, 'extra-headers file must be deleted');
  }
  assert.equal(r.reports.length, 2);
  assert.deepEqual(r.failures, [{ run: 3, reason: 'finalDisplayedUrl left the deployment origin' }]);
  for (const name of fs.readdirSync(out)) {
    const text = fs.readFileSync(path.join(out, name), 'utf8');
    assert.ok(!text.includes('JWT-VALUE-0123456789abcdef'), name);
    assert.match(text, /<redacted>/);
  }
  assert.throws(() => observe.runLighthouse({ origin: 'https://evil.example', cookie, cli: fake, outDir: out }), /deployment origin/);
});

test('Lighthouse install is verified against the pinned version and registry integrity', t => {
  assert.match(observe.LIGHTHOUSE_VERSION, /^\d+\.\d+\.\d+$/);
  assert.match(observe.LIGHTHOUSE_INTEGRITY, /^sha512-[A-Za-z0-9+/]{86}==$/);
  const prefix = tmp(t);
  const nm = path.join(prefix, 'node_modules');
  fs.mkdirSync(path.join(nm, 'lighthouse', 'cli'), { recursive: true });
  fs.writeFileSync(path.join(nm, 'lighthouse', 'cli', 'index.js'), '');
  fs.writeFileSync(path.join(nm, 'lighthouse', 'package.json'), JSON.stringify({ version: observe.LIGHTHOUSE_VERSION }));
  const lock = integrity => fs.writeFileSync(path.join(nm, '.package-lock.json'), JSON.stringify({ packages: { 'node_modules/lighthouse': { version: observe.LIGHTHOUSE_VERSION, integrity } } }));
  lock('sha512-tampered');
  assert.throws(() => observe.verifyLighthouseInstall(prefix), /integrity/);
  lock(observe.LIGHTHOUSE_INTEGRITY);
  assert.equal(observe.verifyLighthouseInstall(prefix), path.join(nm, 'lighthouse', 'cli', 'index.js'));
});

test('CrUX: no key => SKIPPED; key only in a header; NOT_FOUND kept; record for another origin rejected', async () => {
  assert.equal((await observe.queryCrux({ apiKey: '' })).status, 'SKIPPED');
  let seen;
  const reply = (status, body) => async (url, init) => { seen = { url, init }; return { ok: status < 300, status, json: async () => body }; };
  const nf = await observe.queryCrux({ apiKey: 'KEY-123', fetchImpl: reply(404, { error: { code: 404, status: 'NOT_FOUND' } }) });
  assert.equal(nf.outcome, 'NOT_FOUND');
  assert.ok(!String(seen.url).includes('KEY-123'));
  assert.equal(seen.init.headers['X-Goog-Api-Key'], 'KEY-123');
  assert.deepEqual(JSON.parse(seen.init.body), { origin: observe.PRODUCTION_ORIGIN, formFactor: 'PHONE' });
  const wrong = await observe.queryCrux({ apiKey: 'K', fetchImpl: reply(200, { record: { key: { origin: 'https://evil.example' } } }) });
  assert.equal(wrong.status, 'ERROR');
  const err = await observe.queryCrux({ apiKey: 'K', fetchImpl: reply(429, { error: { code: 429 } }) });
  assert.equal(err.status, 'ERROR');
});
