'use strict';
/**
 * End-to-end simulation of the central validate step (ci/release-bridge.cjs validate) on the
 * static Astro fixture, with every evidence source the observe job produces:
 *   - a local HTTPS (HTTP/2 + HTTP/1.1) server serving the built site as the "Vercel deployment"
 *     https://<label>.vercel.app (routed locally by a TEST-ONLY preload, test CA via
 *     NODE_EXTRA_CA_CERTS) that REQUIRES the protection-bypass header, plus a plain-HTTP 308;
 *   - three synthetic Lighthouse 13 mobile LHRs, a CrUX NOT_FOUND record for the production origin;
 *   - an operator trust ring + signed manual attestations for ACC-02.2 / ACC-03.2 and, because
 *     Lighthouse 13 no longer ships the font-size / tap-targets audits, UX-01.2 / UX-02.1.
 * The trusted policy config is the production one with the fixture's routes (the fixture is not
 * the servicios-castillo route set).
 * No real network: the preload refuses every connection except the local test servers.
 */
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync, spawn } = require('node:child_process');

const bridge = require('./release-bridge.cjs');
const observe = require('./observe.cjs');
const fixture = require('../tests/helpers/static-astro-fixture.cjs');
const { ApproverTrustRing } = require('../castle-gate/policy/approver-trust-ring');
const { signPayload } = require('../castle-gate/crypto/signer');
const { deriveKeyId } = require('../castle-gate/crypto/signing-key');
const ma = require('../castle-gate/policy/manual-attestation');

const REPO = 'pantojadiegooo/servicios-castillo';
const HOST = 'servicios-castillo-e2e0castle.vercel.app';
const ORIGIN = 'https://' + HOST;
const SECRET = 'bypass-' + crypto.randomBytes(16).toString('hex');
const PRELOAD = path.join(__dirname, '..', 'tests', 'helpers', 'central-network-preload.cjs');
const DAY = 86400000;
const NO_TOOLS = (() => {
  try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); execFileSync('git', ['--version'], { stdio: 'ignore' }); return false; }
  catch { return 'openssl or git not available'; }
})();

const SITE = path.join(__dirname, '..', 'tests', 'helpers', 'central-e2e-site.cjs');
let WORK, CA, server, httpsPort, httpPort, dist, seenLog;
const seenRequests = () => fs.readFileSync(seenLog, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));

function pki(dir) {
  const o = (...a) => execFileSync('openssl', a, { cwd: dir, stdio: 'ignore' });
  o('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '30',
    '-subj', '/CN=Castle Central E2E CA', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
  fs.writeFileSync(path.join(dir, 'ext.cnf'), `subjectAltName=DNS:${HOST}\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n`);
  o('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=' + HOST);
  o('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.pem', '-days', '200', '-extfile', 'ext.cnf');
  return { ca: path.join(dir, 'ca.pem'), cert: path.join(dir, 'leaf.pem'), key: path.join(dir, 'leaf.key') };
}

function lhr(i) {
  const audit = (id, score, extra = {}) => ({ id, score, scoreDisplayMode: 'binary', ...extra });
  const metric = (id, v) => ({ id, score: 1, scoreDisplayMode: 'numeric', numericValue: v });
  return {
    lighthouseVersion: observe.LIGHTHOUSE_VERSION, requestedUrl: ORIGIN + '/', mainDocumentUrl: ORIGIN + '/', finalDisplayedUrl: ORIGIN + '/',
    fetchTime: new Date(Date.now() - (i + 1) * 60000).toISOString(), gatherMode: 'navigation',
    configSettings: { formFactor: 'mobile', throttlingMethod: 'simulate', extraHeaders: { Cookie: '<redacted>' },
      throttling: { rttMs: 150, throughputKbps: 1638.4, cpuSlowdownMultiplier: 4, requestLatencyMs: 562.5, downloadThroughputKbps: 1474.56 } },
    // Lighthouse 13: no tap-targets / font-size / uses-http2 audits are assumed.
    audits: {
      'largest-contentful-paint': metric('largest-contentful-paint', 1700 + i * 40),
      'cumulative-layout-shift': metric('cumulative-layout-shift', 0.01),
      'total-blocking-time': metric('total-blocking-time', 60 + i),
      'uses-text-compression': audit('uses-text-compression', 1, { scoreDisplayMode: 'metricSavings' }),
      'color-contrast': audit('color-contrast', 1),
      'target-size': audit('target-size', 1),
      'viewport': audit('viewport', 1),
      'errors-in-console': audit('errors-in-console', 1, { details: { items: [] } })
    }
  };
}

function keypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  return { priv: privateKey.export({ type: 'pkcs8', format: 'pem' }), pub: publicKey.export({ type: 'spki', format: 'pem' }) };
}
function operatorDir(sha) {
  const dir = fs.mkdtempSync(path.join(WORK, 'operator-'));
  const qa = keypair();
  new ApproverTrustRing([{ public_key_pem: qa.pub, identity: { name: 'QA Lead', role: 'QA_LEAD' },
    validity: { valid_from: new Date(Date.now() - DAY).toISOString(), valid_until: new Date(Date.now() + 90 * DAY).toISOString() } }],
  { trust_ring_id: 'RING-E2E' }).saveToFile(path.join(dir, 'trust-ring.json'));
  const att = control => {
    const payload = { schema: ma.ATTESTATION_SCHEMA, attestation_id: 'ATT-' + control.replace(/\W/g, '_') + '-e2e', control_id: control, result: 'PASS',
      scope: { target_name: REPO, commit_sha: sha }, method: 'keyboard + screen reader walkthrough of the deployment',
      reviewed_at: new Date(Date.now() - 60000).toISOString(), expires_at: new Date(Date.now() + 30 * DAY).toISOString(), reviewer: { key_id: deriveKeyId(qa.pub) } };
    return { ...payload, signature: { algorithm: 'ed25519', signature_base64: signPayload(payload, qa.priv).signature_base64 } };
  };
  fs.mkdirSync(path.join(dir, 'attestations'));
  fs.writeFileSync(path.join(dir, 'attestations', 'servicios-castillo.json'), JSON.stringify(['ACC-02.2', 'ACC-03.2', 'UX-01.2', 'UX-02.1'].map(att), null, 2));
  return dir;
}

/** The candidate as prepare() leaves it: source checkout, rendered dist and state.json. */
function preparedWork(evidence) {
  const work = fs.mkdtempSync(path.join(WORK, 'work-'));
  const src = fixture.makeStaticAstroSource();
  fs.cpSync(src, path.join(work, 'source'), { recursive: true });
  fs.rmSync(src, { recursive: true, force: true });
  const source = path.join(work, 'source');
  // A dependency-free lockfile so the engine's OSV audit is conclusive without network.
  fs.writeFileSync(path.join(source, 'package.json'), JSON.stringify({ name: 'sitio-astro', version: '1.0.0', private: true, type: 'module', scripts: { build: 'astro build' } }, null, 2));
  fs.writeFileSync(path.join(source, 'package-lock.json'), JSON.stringify({ name: 'sitio-astro', version: '1.0.0', lockfileVersion: 3, requires: true, packages: { '': { name: 'sitio-astro', version: '1.0.0' } } }, null, 2));
  const git = (...a) => execFileSync('git', ['-C', source, '-c', 'user.name=E2E', '-c', 'user.email=e2e@example.invalid', '-c', 'commit.gpgsign=false', ...a], { encoding: 'utf8' }).trim();
  git('init', '-q'); git('add', '-A'); git('commit', '-q', '-m', 'candidate');
  const sha = git('rev-parse', 'HEAD');
  fs.cpSync(dist, path.join(work, 'work', 'dist'), { recursive: true });
  // What prepare() leaves in ci-result/: the build manifest and the dependency delta.
  require('./provenance.cjs').manifest(evidence, path.join(work, 'work', 'dist'));
  const baseline = path.join(work, 'previous.json');
  fs.writeFileSync(baseline, '{"lockfileVersion":3,"packages":{"":{}}}');
  execFileSync(process.execPath, [path.join(__dirname, 'inventory.cjs'), baseline, path.join(source, 'package-lock.json'), path.join(evidence, 'dependency-delta.json')]);
  fs.writeFileSync(path.join(work, 'state.json'), JSON.stringify({ schema: 1, commit: sha, ok: true, reason: null, dependencyAudit: { critical: 0, high: 0 }, auditPassed: true, auditReason: null }));
  return { work, sha };
}

function observation(sha, { lighthouse = true } = {}) {
  const dir = fs.mkdtempSync(path.join(WORK, 'observe-'));
  const w = (rel, data) => { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), data); return crypto.createHash('sha256').update(data).digest('hex'); };
  w('deployment.json', JSON.stringify({ schema: observe.SCHEMA, sha, status: 'READY', url: ORIGIN, id: 'dpl_E2Ecastle01', target: 'preview' }));
  if (lighthouse) {
    const reports = [1, 2, 3].map(i => ({ file: `lighthouse/run-${i}.json`, sha256: w(`lighthouse/run-${i}.json`, JSON.stringify(lhr(i))) }));
    w('lighthouse.json', JSON.stringify({ schema: observe.SCHEMA, sha, status: 'OK', version: observe.LIGHTHOUSE_VERSION, url: ORIGIN, reports }));
  } else {
    w('lighthouse.json', JSON.stringify({ schema: observe.SCHEMA, sha, status: 'FAILED', reason: 'lighthouse exited 1' }));
  }
  const crux = JSON.stringify({ error: { code: 404, status: 'NOT_FOUND', message: 'chrome ux report data not found' } });
  w('crux.json', JSON.stringify({ schema: observe.SCHEMA, sha, status: 'OK', origin: observe.PRODUCTION_ORIGIN, outcome: 'NOT_FOUND', file: 'crux/record.json', sha256: w('crux/record.json', crux) }));
  return dir;
}

function simulate({ lighthouse }) {
  const evidence = fs.mkdtempSync(path.join(WORK, 'ci-result-'));
  const { work, sha } = preparedWork(evidence);
  fs.writeFileSync(seenLog, '');
  const env = { PATH: process.env.PATH, HOME: os.tmpdir(), GITHUB_RUN_ID: '777', GITHUB_RUN_ATTEMPT: '1', CASTLE_LIVE_BYPASS_HEADER_VALUE: SECRET,
    VERCEL_TOKEN: 'must-not-reach-the-engine-0123456789', CRUX_API_KEY: 'must-not-reach-the-engine-key' };
  const config = path.join(WORK, 'policy-' + crypto.randomBytes(4).toString('hex') + '.json');
  fs.writeFileSync(config, JSON.stringify({ ...require('./production-policy.json'), required_routes: ['404', 'contacto', 'index', 'servicios'] }));
  const code = bridge.validate(sha, {
    config,
    env, work, evidence, observeDir: observation(sha, { lighthouse }), operatorDir: operatorDir(sha), core: 'c'.repeat(40),
    nodeArgs: ['--require', PRELOAD],
    engineEnv: { NODE_EXTRA_CA_CERTS: CA, CASTLE_E2E_HOST: HOST, CASTLE_E2E_HTTPS_PORT: String(httpsPort), CASTLE_E2E_HTTP_PORT: String(httpPort) }
  });
  const result = JSON.parse(fs.readFileSync(path.join(evidence, 'result.json'), 'utf8'));
  const log = fs.readFileSync(path.join(evidence, 'engine-summary.log'), 'utf8');
  return { code, sha, result, log, evidence, seen: seenRequests() };
}

function allFiles(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(e => e.isDirectory() ? allFiles(path.join(dir, e.name)) : [path.join(dir, e.name)]);
}

before(async () => {
  if (NO_TOOLS) return;
  WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-central-e2e-'));
  const p = pki(fs.mkdtempSync(path.join(WORK, 'pki-')));
  CA = p.ca;
  dist = fixture.makeRenderedSite();
  seenLog = path.join(WORK, 'seen.jsonl');
  fs.writeFileSync(seenLog, '');
  server = spawn(process.execPath, [SITE], { stdio: ['ignore', 'pipe', 'inherit'],
    env: { PATH: process.env.PATH, E2E_DIST: dist, E2E_CERT: p.cert, E2E_KEY: p.key, E2E_ORIGIN: ORIGIN, E2E_SECRET: SECRET, E2E_SEEN_LOG: seenLog } });
  const ports = await new Promise((resolve, reject) => {
    let buf = '';
    server.stdout.on('data', d => { buf += d; if (buf.includes('\n')) resolve(JSON.parse(buf)); });
    server.once('exit', c => reject(new Error('test site exited ' + c)));
  });
  httpsPort = ports.https; httpPort = ports.http;
});
after(() => {
  if (server) server.kill();
  if (WORK && !process.env.KEEP_E2E) fs.rmSync(WORK, { recursive: true, force: true });
  if (dist) fs.rmSync(dist, { recursive: true, force: true });
});

test('legitimate candidate with every evidence source reaches C4 PASSED (>= 90% applicable, all security/data executed)', { skip: NO_TOOLS, timeout: 300000 }, () => {
  const { code, result, log, evidence, seen } = simulate({ lighthouse: true });
  assert.equal(result.gate?.state, 'PASSED', log.split('\n').filter(l => /EVIDENCE|COVERAGE|LIVE|ATTEST|INGEST|CLI ERROR/.test(l)).join('\n'));
  assert.equal(code, 0, result.reason);
  assert.equal(result.conclusion, 'success');
  assert.ok(result.gate.applicable_coverage_ratio >= 0.9, String(result.gate.applicable_coverage_ratio));
  assert.deepEqual(result.gate.security_data_missing, []);
  assert.equal(result.observation.deployment.url, ORIGIN);
  assert.equal(result.observation.lighthouse.runs, 3);
  assert.equal(result.observation.lighthouse.report_sha256.length, 3);
  assert.equal(result.observation.crux.outcome, 'NOT_FOUND');
  assert.match(result.operator.trust_ring, /^[a-f0-9]{64}$/);
  assert.match(result.operator.attestations, /^[a-f0-9]{64}$/);
  // The bypass header reached only the exact https host; never plain http; never any evidence file.
  assert.ok(seen.some(s => s.scheme === 'https' && s.bypass === SECRET));
  assert.ok(seen.filter(s => s.scheme === 'https').every(s => s.bypass === SECRET));
  assert.ok(seen.filter(s => s.scheme === 'http').length > 0);
  assert.ok(seen.filter(s => s.scheme === 'http').every(s => s.bypass === null));
  for (const f of allFiles(evidence)) assert.ok(!fs.readFileSync(f).includes(SECRET), f);
  for (const f of allFiles(evidence)) assert.ok(!fs.readFileSync(f).includes('must-not-reach-the-engine'), f);
  assert.match(log, /\[ATTEST\] ATT-ACC_02_2-e2e ACC-02\.2 PASS/);
  console.log(`# e2e applicable coverage ${(result.gate.applicable_coverage_ratio * 100).toFixed(1)}% (measured ${result.gate.measured_weight} / applicable ${result.gate.applicable_weight}; N/A excluded ${result.gate.na_excluded_weight}); unmeasured: ${result.gate.unmeasured_controls.join(', ') || 'none'}`);
});

test('the same candidate without Lighthouse stays EVIDENCE_PENDING with a coverage plan (never PASS)', { skip: NO_TOOLS, timeout: 300000 }, () => {
  const { code, result, log } = simulate({ lighthouse: false });
  assert.equal(code, 1);
  assert.equal(result.conclusion, 'failure');
  assert.equal(result.gate.state, 'EVIDENCE_PENDING');
  assert.equal(result.evidencePending, true);
  assert.match(result.reason, /Evidence pending/);
  assert.equal(result.observation.lighthouse.status, 'FAILED');
  assert.ok(result.gate.unmeasured_controls.includes('PER-01.1'));
  assert.match(log, /\[COVERAGE PLAN\] {3}--lighthouse .*PER-01\.1/);
  assert.ok(!log.includes(SECRET));
  const summary = bridge.stepSummary('a'.repeat(40), result);
  assert.match(summary, /Cobertura aplicable: \*\*\d+\.\d%\*\* \(mínimo 90\.0%\)/);
});
