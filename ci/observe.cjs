'use strict';
/**
 * Castle Gate Central — "observe" job: commit-bound evidence about the DEPLOYED candidate.
 *
 * Runs in its own job, never in the job that builds untrusted code. Each operation is a separate
 * workflow step so every secret reaches only the step that needs it:
 *   deployment <sha>   VERCEL_TOKEN (read-only)   -> observe/deployment.json
 *   bypass-cookie      CASTLE_LIVE_BYPASS_HEADER_VALUE -> $CASTLE_OBSERVE_PRIVATE/cookie (0600)
 *   install-lighthouse (no secret)                -> pinned lighthouse in a temp prefix
 *   lighthouse         (no secret; reads the cookie file, deletes it) -> observe/lighthouse/*.json
 *   crux               CRUX_API_KEY (optional)    -> observe/crux/record.json
 * Every failure is recorded and the step exits 0: missing evidence never becomes a PASS, it
 * leaves the controls UNEXECUTED so the engine yields EVIDENCE_PENDING (fail-closed).
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const REPO = 'pantojadiegooo/servicios-castillo';
const PRODUCTION_ORIGIN = 'https://grupocastillo.lat';
const LIGHTHOUSE_VERSION = '13.9.1';
// dist.integrity of lighthouse@13.9.1 on registry.npmjs.org (published 2026-12-19).
const LIGHTHOUSE_INTEGRITY = 'sha512-cEGMFiVFQeiSaqTgvt1zRTyqzU8hnbo6tsxBvrCW8ZxEHkieH9EuEvWrbkU/d51aYYJNcj8SfaI67/cGeF1s0A==';
const LIGHTHOUSE_RUNS = 3;
const BYPASS_HEADER = 'x-vercel-protection-bypass';
const BYPASS_ENV = 'CASTLE_LIVE_BYPASS_HEADER_VALUE';
const VERCEL_API = 'https://api.vercel.com';
const CRUX_ENDPOINT = 'https://chromeuxreport.googleapis.com/v1/records:queryRecord';
const SCHEMA = 'castle-gate/observe/v1';
const isSha = x => typeof x === 'string' && /^[a-f0-9]{40}$/.test(x);
const sha256 = buf => crypto.createHash('sha256').update(buf).digest('hex');
const VERCEL_HOST = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.vercel\.app$/;

/** https://<one-label>.vercel.app with no path, query, credentials or port; null otherwise. */
function deploymentOrigin(host) {
  if (typeof host !== 'string') return null;
  const h = host.replace(/^https:\/\//, '').toLowerCase();
  if (!VERCEL_HOST.test(h)) return null;
  return 'https://' + h;
}

function redact(value, secrets) {
  const list = secrets.filter(s => typeof s === 'string' && s.length >= 8);
  const walk = v => {
    if (typeof v === 'string') return list.reduce((acc, s) => acc.split(s).join('<redacted>'), v);
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [walk(k), walk(x)]));
    return v;
  };
  return walk(value);
}

function writeJson(file, data, mode = 0o644) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(data, null, 2) + '\n', { mode });
}

// -----------------------------------------------------------------------------------------------
// 1. Commit-bound deployment discovery (Vercel REST, read-only token)
// -----------------------------------------------------------------------------------------------

/**
 * Finds the READY Vercel deployment built from exactly `sha` for the project.
 * Only deployments whose meta.githubCommitSha === sha and whose githubOrg/githubRepo are the
 * site repository are accepted. Production (staged) wins over preview; newest wins otherwise.
 * @returns {Promise<{status:'READY'|'PENDING', ...}>} throws on API/transport errors
 */
async function findDeployment({ sha, projectId, teamId, token, fetchImpl = fetch, apiBase = VERCEL_API, repo = REPO }) {
  if (!isSha(sha)) throw new Error('Invalid commit SHA');
  if (!/^prj_[A-Za-z0-9]{1,64}$/.test(projectId || '')) throw new Error('CASTLE_VERCEL_PROJECT_ID is missing or invalid');
  if (teamId && !/^team_[A-Za-z0-9]{1,64}$/.test(teamId)) throw new Error('CASTLE_VERCEL_TEAM_ID is invalid');
  if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{16,256}$/.test(token)) throw new Error('VERCEL_TOKEN is missing or malformed');
  const [org, name] = repo.split('/');
  const q = new URLSearchParams({ projectId, sha, state: 'READY', limit: '20' });
  if (teamId) q.set('teamId', teamId);
  const res = await fetchImpl(apiBase + '/v7/deployments?' + q, {
    method: 'GET', redirect: 'error', signal: AbortSignal.timeout(20000),
    headers: { Authorization: 'Bearer ' + token, Accept: 'application/json', 'User-Agent': 'Castle-Gate-Central' }
  });
  if (!res.ok) throw new Error('Vercel API rejected list deployments (HTTP ' + res.status + ')');
  const body = await res.json();
  if (!body || !Array.isArray(body.deployments)) throw new Error('Vercel API returned no deployments array');
  const rejected = [];
  const accepted = [];
  for (const d of body.deployments) {
    const meta = d && typeof d.meta === 'object' && d.meta ? d.meta : {};
    const why = [];
    if (d?.projectId !== undefined && d.projectId !== projectId) why.push('projectId mismatch');
    if ((d?.readyState ?? d?.state) !== 'READY') why.push('not READY');
    if (meta.githubCommitSha !== sha) why.push('meta.githubCommitSha mismatch');
    if (meta.githubOrg !== org) why.push('meta.githubOrg mismatch');
    if (meta.githubRepo !== name) why.push('meta.githubRepo mismatch');
    if (meta.githubCommitOrg !== undefined && meta.githubCommitOrg !== org) why.push('fork commit (meta.githubCommitOrg)');
    if (meta.githubCommitRepo !== undefined && meta.githubCommitRepo !== name) why.push('fork commit (meta.githubCommitRepo)');
    const url = deploymentOrigin(d?.url);
    if (!url) why.push('url is not a *.vercel.app deployment host');
    if (typeof d?.uid !== 'string' || !/^dpl_[A-Za-z0-9]{1,64}$/.test(d.uid)) why.push('invalid deployment id');
    if (why.length) { rejected.push({ id: typeof d?.uid === 'string' ? d.uid.slice(0, 80) : null, reasons: why }); continue; }
    accepted.push({ id: d.uid, url, target: d.target === 'production' ? 'production' : 'preview', created: Number(d.created ?? d.createdAt) || 0 });
  }
  accepted.sort((a, b) => (a.target === b.target ? b.created - a.created : a.target === 'production' ? -1 : 1));
  if (!accepted.length) {
    return { status: 'PENDING', reason: 'No READY Vercel deployment built from exactly this commit (expected for merge_commit_sha candidates).', rejected };
  }
  return { status: 'READY', ...accepted[0], rejected };
}

// -----------------------------------------------------------------------------------------------
// 2. Bypass cookie for Lighthouse (deployment-scoped; the project-wide secret never reaches Chrome)
// -----------------------------------------------------------------------------------------------

/** One GET to the exact deployment host with the bypass header; returns "name=value; ..." cookies. */
function bypassCookie({ origin, secret, request = https.request, timeoutMs = 15000 }) {
  return new Promise((resolve, reject) => {
    const u = new URL(origin);
    const req = request({
      method: 'GET', host: u.hostname, port: u.port || 443, path: '/', agent: false, servername: u.hostname,
      headers: { Host: u.host, [BYPASS_HEADER]: secret, 'x-vercel-set-bypass-cookie': 'true', 'User-Agent': 'Castle-Gate-Central', Connection: 'close' }
    }, res => {
      res.resume();
      const raw = res.headers['set-cookie'] || [];
      const cookies = (Array.isArray(raw) ? raw : [raw]).map(c => String(c).split(';')[0].trim())
        .filter(c => /^[A-Za-z0-9_.-]{1,64}=[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]{1,4096}$/.test(c));
      resolve(cookies.join('; '));
    });
    req.setTimeout(timeoutMs, () => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));
    req.on('error', reject);
    req.end();
  });
}

// -----------------------------------------------------------------------------------------------
// 3. Lighthouse (pinned version, 3 mobile navigation runs)
// -----------------------------------------------------------------------------------------------

function installLighthouse(prefix, { npm = 'npm', env = process.env } = {}) {
  fs.mkdirSync(prefix, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(prefix, 'package.json'), '{"private":true}\n');
  const r = spawnSync(npm, ['install', '--no-save', '--ignore-scripts', '--no-audit', '--no-fund',
    '--registry=https://registry.npmjs.org', 'lighthouse@' + LIGHTHOUSE_VERSION], {
    cwd: prefix, encoding: 'utf8', timeout: 300000, maxBuffer: 16 * 1024 * 1024,
    env: { PATH: env.PATH, HOME: prefix, npm_config_cache: path.join(prefix, '.npm-cache'), HTTPS_PROXY: env.HTTPS_PROXY, HTTP_PROXY: env.HTTP_PROXY, NODE_EXTRA_CA_CERTS: env.NODE_EXTRA_CA_CERTS }
  });
  if (r.error || r.status !== 0) throw new Error('npm install lighthouse@' + LIGHTHOUSE_VERSION + ' failed');
  return verifyLighthouseInstall(prefix);
}

/** The installed package must be exactly the pinned version with the pinned registry integrity. */
function verifyLighthouseInstall(prefix) {
  const pkg = JSON.parse(fs.readFileSync(path.join(prefix, 'node_modules', 'lighthouse', 'package.json'), 'utf8'));
  if (pkg.version !== LIGHTHOUSE_VERSION) throw new Error('Installed lighthouse is not ' + LIGHTHOUSE_VERSION);
  const lock = JSON.parse(fs.readFileSync(path.join(prefix, 'node_modules', '.package-lock.json'), 'utf8'));
  const entry = lock.packages && lock.packages['node_modules/lighthouse'];
  if (!entry || entry.version !== LIGHTHOUSE_VERSION || entry.integrity !== LIGHTHOUSE_INTEGRITY)
    throw new Error('lighthouse integrity does not match the pinned registry integrity');
  const cli = path.join(prefix, 'node_modules', 'lighthouse', 'cli', 'index.js');
  if (!fs.statSync(cli).isFile()) throw new Error('lighthouse CLI missing');
  return cli;
}

/** Minimal acceptance of one LHR (the engine re-validates strictly). Returns null or the reason. */
function lhrProblem(lhr, origin) {
  if (!lhr || typeof lhr !== 'object') return 'not a JSON object';
  if (lhr.runtimeError && lhr.runtimeError.code !== 'NO_ERROR') return 'runtimeError ' + String(lhr.runtimeError.code).slice(0, 80);
  if (lhr.gatherMode !== 'navigation') return 'not a navigation run';
  if (lhr.configSettings?.formFactor !== 'mobile') return 'not a mobile run';
  for (const k of ['requestedUrl', 'mainDocumentUrl', 'finalDisplayedUrl']) {
    let u;
    try { u = new URL(lhr[k]); } catch { return k + ' missing'; }
    if (u.origin !== origin) return k + ' left the deployment origin';
  }
  return null;
}

/**
 * Runs Lighthouse `runs` times against the deployment origin with --extra-headers taken from a
 * 0600 temp file (deleted afterwards). Secrets are scrubbed from every LHR before it is kept.
 */
function runLighthouse({ origin, cookie, cli, outDir, runs = LIGHTHOUSE_RUNS, env = process.env, node = process.execPath, timeoutMs = 240000 }) {
  if (deploymentOrigin(origin) !== origin) throw new Error('Lighthouse target is not a deployment origin');
  fs.mkdirSync(outDir, { recursive: true });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-lh-'));
  const headersFile = path.join(tmp, 'extra-headers.json');
  const reports = [];
  const failures = [];
  try {
    fs.writeFileSync(headersFile, JSON.stringify(cookie ? { Cookie: cookie } : {}), { mode: 0o600, flag: 'wx' });
    for (let i = 1; i <= runs; i++) {
      const out = path.join(tmp, 'run-' + i + '.json');
      const r = spawnSync(node, [cli, origin + '/', '--output=json', '--output-path=' + out, '--extra-headers=' + headersFile,
        '--form-factor=mobile', '--quiet', '--max-wait-for-load=45000', '--chrome-flags=--headless=new'], {
        cwd: tmp, encoding: 'utf8', timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024,
        env: { PATH: env.PATH, HOME: tmp, TMPDIR: tmp, CHROME_PATH: env.CHROME_PATH, HTTPS_PROXY: env.HTTPS_PROXY, HTTP_PROXY: env.HTTP_PROXY, NO_PROXY: env.NO_PROXY }
      });
      let lhr = null;
      try { lhr = JSON.parse(fs.readFileSync(out, 'utf8')); } catch { /* no report */ }
      const problem = r.error || r.status !== 0 ? 'lighthouse exited ' + (r.status ?? r.error?.code) : lhrProblem(lhr, origin);
      if (problem) { failures.push({ run: i, reason: problem }); continue; }
      const secrets = cookie ? [cookie, ...cookie.split('; ').map(c => c.slice(c.indexOf('=') + 1))] : [];
      const clean = redact(lhr, secrets);
      const text = JSON.stringify(clean);
      if (secrets.some(s => s.length >= 8 && text.includes(s))) { failures.push({ run: i, reason: 'redaction failed' }); continue; }
      const name = 'run-' + i + '.json';
      fs.writeFileSync(path.join(outDir, name), text);
      reports.push({ file: 'lighthouse/' + name, sha256: sha256(Buffer.from(text)), fetchTime: clean.fetchTime, lighthouseVersion: clean.lighthouseVersion });
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  return { reports, failures };
}

// -----------------------------------------------------------------------------------------------
// 4. CrUX field data (production origin; key via header, never in the URL)
// -----------------------------------------------------------------------------------------------

async function queryCrux({ origin = PRODUCTION_ORIGIN, apiKey, fetchImpl = fetch, endpoint = CRUX_ENDPOINT }) {
  if (!apiKey) return { status: 'SKIPPED', reason: 'CRUX_API_KEY not configured: PER-01.2/PER-02.2/PER-03.2 stay UNEXECUTED.' };
  const res = await fetchImpl(endpoint, {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(20000),
    headers: { 'Content-Type': 'application/json', 'X-Goog-Api-Key': apiKey, 'User-Agent': 'Castle-Gate-Central' },
    body: JSON.stringify({ origin, formFactor: 'PHONE' })
  });
  let body = null;
  try { body = await res.json(); } catch { /* invalid */ }
  if (res.status === 404 && body?.error && (body.error.status === 'NOT_FOUND' || body.error.code === 404)) {
    return { status: 'OK', outcome: 'NOT_FOUND', origin, body: { error: { code: 404, status: 'NOT_FOUND', message: 'chrome ux report data not found' } } };
  }
  if (!res.ok) return { status: 'ERROR', reason: 'CrUX API HTTP ' + res.status };
  if (!body?.record || body.record.key?.origin !== origin) return { status: 'ERROR', reason: 'CrUX record is not for ' + origin };
  return { status: 'OK', outcome: 'RECORD', origin, body: { record: body.record } };
}

// -----------------------------------------------------------------------------------------------
// CLI
// -----------------------------------------------------------------------------------------------

function observeDir(env = process.env) { return path.resolve(env.CASTLE_OBSERVE_DIR || 'observe'); }
function privateDir(env = process.env) {
  const d = env.CASTLE_OBSERVE_PRIVATE || path.join(env.RUNNER_TEMP || os.tmpdir(), 'castle-observe-private');
  fs.mkdirSync(d, { recursive: true, mode: 0o700 });
  return d;
}
function readDeployment(dir, sha) {
  try {
    const d = JSON.parse(fs.readFileSync(path.join(dir, 'deployment.json'), 'utf8'));
    return d.schema === SCHEMA && d.sha === sha && d.status === 'READY' && deploymentOrigin(d.url) === d.url ? d : null;
  } catch { return null; }
}
const safeReason = e => String(e && e.message || e).replace(/[A-Za-z0-9_-]{24,}/g, '<redacted>').slice(0, 200);

async function main(cmd, sha, env = process.env) {
  if (!isSha(sha)) throw new Error('Invalid commit SHA');
  const dir = observeDir(env);
  fs.mkdirSync(dir, { recursive: true });
  if (cmd === 'deployment') {
    let out;
    try {
      out = await findDeployment({ sha, projectId: env.CASTLE_VERCEL_PROJECT_ID, teamId: env.CASTLE_VERCEL_TEAM_ID || '', token: env.VERCEL_TOKEN });
    } catch (e) { out = { status: 'ERROR', reason: safeReason(e) }; }
    writeJson(path.join(dir, 'deployment.json'), { schema: SCHEMA, sha, observed_at: new Date().toISOString(), ...out });
    console.log('Deployment for', sha + ':', out.status, out.url || out.reason);
    return;
  }
  const dep = readDeployment(dir, sha);
  if (cmd === 'bypass-cookie') {
    const file = path.join(privateDir(env), 'cookie');
    fs.rmSync(file, { force: true });
    if (!dep || !env[BYPASS_ENV]) { console.log('No bypass cookie: ' + (!dep ? 'no deployment' : BYPASS_ENV + ' not configured')); return; }
    try {
      const cookie = await bypassCookie({ origin: dep.url, secret: env[BYPASS_ENV] });
      if (cookie) fs.writeFileSync(file, cookie, { mode: 0o600, flag: 'wx' });
      console.log(cookie ? 'Bypass cookie obtained for ' + dep.url : 'Vercel set no bypass cookie');
    } catch (e) { console.log('Bypass cookie failed: ' + safeReason(e)); }
    return;
  }
  if (cmd === 'install-lighthouse') {
    const prefix = path.join(privateDir(env), 'lighthouse');
    try { installLighthouse(prefix, { env }); console.log('lighthouse@' + LIGHTHOUSE_VERSION + ' installed and verified'); }
    catch (e) { fs.rmSync(prefix, { recursive: true, force: true }); console.log('Lighthouse install failed: ' + safeReason(e)); }
    return;
  }
  if (cmd === 'lighthouse') {
    const priv = privateDir(env);
    const cookieFile = path.join(priv, 'cookie');
    let record;
    try {
      const cookie = fs.existsSync(cookieFile) ? fs.readFileSync(cookieFile, 'utf8') : '';
      fs.rmSync(cookieFile, { force: true });
      if (!dep) record = { status: 'SKIPPED', reason: 'No READY deployment for this commit.' };
      else if (!cookie) record = { status: 'SKIPPED', reason: 'No deployment-scoped bypass cookie (secret ' + BYPASS_ENV + ' missing or rejected).' };
      else {
        const cli = verifyLighthouseInstall(path.join(priv, 'lighthouse'));
        const r = runLighthouse({ origin: dep.url, cookie, cli, outDir: path.join(dir, 'lighthouse'), env });
        record = { status: r.reports.length === LIGHTHOUSE_RUNS ? 'OK' : (r.reports.length ? 'PARTIAL' : 'FAILED'), version: LIGHTHOUSE_VERSION, url: dep.url, ...r };
      }
    } catch (e) { record = { status: 'FAILED', reason: safeReason(e) }; }
    finally { fs.rmSync(cookieFile, { force: true }); }
    writeJson(path.join(dir, 'lighthouse.json'), { schema: SCHEMA, sha, ...record });
    console.log('Lighthouse:', record.status, record.reason || '');
    return;
  }
  if (cmd === 'crux') {
    let r;
    try { r = await queryCrux({ apiKey: env.CRUX_API_KEY }); } catch (e) { r = { status: 'ERROR', reason: safeReason(e) }; }
    const record = { schema: SCHEMA, sha, status: r.status, origin: PRODUCTION_ORIGIN, outcome: r.outcome || null, reason: r.reason || null, queried_at: new Date().toISOString() };
    if (r.status === 'OK') {
      const text = JSON.stringify(r.body);
      fs.mkdirSync(path.join(dir, 'crux'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'crux', 'record.json'), text);
      Object.assign(record, { file: 'crux/record.json', sha256: sha256(Buffer.from(text)) });
    }
    writeJson(path.join(dir, 'crux.json'), record);
    console.log('CrUX:', record.status, record.outcome || record.reason || '');
    return;
  }
  throw new Error('Unknown observe operation');
}

module.exports = { findDeployment, deploymentOrigin, bypassCookie, installLighthouse, verifyLighthouseInstall, runLighthouse, lhrProblem,
  queryCrux, redact, main, readDeployment, SCHEMA, PRODUCTION_ORIGIN, LIGHTHOUSE_VERSION, LIGHTHOUSE_INTEGRITY, LIGHTHOUSE_RUNS, BYPASS_HEADER, BYPASS_ENV };
if (require.main === module) {
  const [cmd, sha] = process.argv.slice(2);
  main(cmd, sha).then(() => { process.exitCode = 0; }).catch(e => { console.error(safeReason(e)); process.exitCode = 1; });
}
