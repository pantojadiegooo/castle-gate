/**
 * Castle Security & Quality Gate — Signed manual-review attestations + rendered route set.
 *
 * Attestations are honored only from an operator --attestations file, with an operator
 * --trust-ring, when the signature verifies against a reviewer whose role covers the control,
 * inside a <= 90-day window, bound to the scanned project and commit, for a manual-eligible
 * control. An attestation never overrides an automated FAIL.
 * All fixtures are synthetic and written by the test (no network).
 */

'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const { runCli } = require('../castle-gate/cli/bin');
const { buildScanArgs } = require('../castle-gate/cli/action');
const { ApproverTrustRing } = require('../castle-gate/policy/approver-trust-ring');
const { signPayload } = require('../castle-gate/crypto/signer');
const { deriveKeyId } = require('../castle-gate/crypto/signing-key');
const ma = require('../castle-gate/policy/manual-attestation');
const { loadCastleGateConfig } = require('../castle-gate/config/config-loader');
const { DomSemanticsProbe } = require('../castle-gate/analyzers/dom-semantics-probe');
const renderedPages = require('../castle-gate/analyzers/rendered-pages');

const PROJECT = 'grupo-castillo/demo-site';
const COMMIT = 'a'.repeat(40);
const DAY = 24 * 60 * 60 * 1000;
let WORK;

function tmp(prefix) { return fs.mkdtempSync(path.join(WORK, prefix)); }

function keypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  return {
    priv: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    pub: publicKey.export({ type: 'spki', format: 'pem' })
  };
}

const QA = keypair();        // QA_LEAD: covers ACC / UX
const DEV = keypair();       // DEVELOPER: covers nothing eligible
const SECO = keypair();      // SECURITY_OFFICER: covers SEC and everything below
const OUTSIDER = keypair();  // not in the ring

function ringFile(dir) {
  const ring = new ApproverTrustRing([
    { public_key_pem: QA.pub, identity: { name: 'QA Lead', role: 'QA_LEAD' }, validity: { valid_from: new Date(Date.now() - 30 * DAY).toISOString(), valid_until: new Date(Date.now() + 300 * DAY).toISOString() } },
    { public_key_pem: DEV.pub, identity: { name: 'Dev', role: 'DEVELOPER' }, validity: { valid_from: new Date(Date.now() - 30 * DAY).toISOString(), valid_until: new Date(Date.now() + 300 * DAY).toISOString() } },
    { public_key_pem: SECO.pub, identity: { name: 'Sec', role: 'SECURITY_OFFICER' }, validity: { valid_from: new Date(Date.now() - 30 * DAY).toISOString(), valid_until: new Date(Date.now() + 300 * DAY).toISOString() } }
  ], { trust_ring_id: 'RING-TEST' });
  const p = path.join(dir, 'ring.json');
  ring.saveToFile(p);
  return p;
}

/** Signs an attestation by hand so tests can forge every field (including bad windows). */
function att({ control = 'ACC-02.2', result = 'PASS', key = QA, project = PROJECT, commit = COMMIT, reviewedAt = Date.now() - 60 * 1000,
  days = 30, naReason, keyIdOverride, extra = {}, scope } = {}) {
  const payload = {
    schema: ma.ATTESTATION_SCHEMA,
    attestation_id: `ATT-${control.replace(/[^A-Za-z0-9]/g, '_')}-${crypto.randomBytes(6).toString('hex')}`,
    control_id: control,
    result,
    scope: scope || { target_name: project, commit_sha: commit },
    method: 'keyboard walkthrough on Chrome 131 + NVDA',
    reviewed_at: new Date(reviewedAt).toISOString(),
    expires_at: new Date(reviewedAt + days * DAY).toISOString(),
    reviewer: { key_id: keyIdOverride || deriveKeyId(key.pub) },
    ...extra
  };
  if (naReason !== undefined) payload.na_reason = naReason;
  return { ...payload, signature: { algorithm: 'ed25519', signature_base64: signPayload(payload, key.priv).signature_base64 } };
}

function makeTarget(files = {}) {
  const dir = tmp('target-');
  fs.writeFileSync(path.join(dir, 'index.js'), 'module.exports = function add(a, b) { return a + b; };\n');
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

function controlOf(execution, id) {
  for (const d of execution.cqs_result.domains) for (const sub of d.subcriteria) for (const c of sub.controls) if (c.control_id === id) return c;
  return undefined;
}

async function quiet(fn) {
  const origError = console.error, origLog = console.log, origWrite = process.stdout.write;
  const errors = [];
  console.error = (...a) => { errors.push(a.join(' ')); };
  console.log = () => {};
  process.stdout.write = () => true;
  try { return { value: await fn(), errors }; } finally { console.error = origError; console.log = origLog; process.stdout.write = origWrite; }
}

async function scan(extra, { dir, commit = COMMIT, project = PROJECT } = {}) {
  const target = dir || makeTarget();
  const out = tmp('out-');
  let info = null;
  const argv = ['scan', '--dir', target, '--level', 'C4', '--offline', '--output-dir', out, '--project', project];
  if (commit) argv.push('--commit', commit);
  const { value: code, errors } = await quiet(() => runCli(argv.concat(extra), { onScanComplete: (i) => { info = i; } }));
  return { code, errors, execution: info && info.execution };
}

function writeAtts(dir, list, name = 'attestations.json') {
  const p = path.join(dir, name);
  fs.writeFileSync(p, JSON.stringify(list, null, 2));
  return p;
}

before(() => { WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-manual-')); });
after(() => { fs.rmSync(WORK, { recursive: true, force: true }); });

describe('1. Signed manual attestations (scan --attestations)', () => {
  it('a valid signed attestation turns an unmeasurable control into PASS with bound evidence', async () => {
    const dir = tmp('valid-');
    const ring = ringFile(dir);
    const a = att();
    const file = writeAtts(dir, [a]);
    const fileSha = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
    const { code, execution, errors } = await scan(['--trust-ring', ring, '--attestations', file]);
    assert.notEqual(code, 3, errors.join('\n'));
    const c = controlOf(execution, 'ACC-02.2');
    assert.equal(c.status, 'PASS');
    const ev = execution.evidence_package.evidence['ACC-02.2'];
    assert.equal(ev.evidence_kind, 'signed_manual_attestation');
    assert.equal(ev.reviewer_key_id, deriveKeyId(QA.pub));
    assert.match(ev.method, /NVDA/);
    assert.match(ev.attestation_sha256, /^[0-9a-f]{64}$/);
    const ge = execution.evidence_package.gate_evidence;
    assert.equal(ge.manual_attestations.honored.length, 1);
    assert.equal(ge.manual_attestations.rejected.length, 0);
    assert.equal(ge.manual_attestations.file.sha256, fileSha);
    assert.ok(ge.ingested_reports.some(r => r.flag === '--attestations' && r.sha256 === fileSha));
  });

  it('N/A needs a non-empty na_reason and becomes an evidence-based N/A', async () => {
    const dir = tmp('na-');
    const ring = ringFile(dir);
    const good = att({ control: 'UX-02.1', result: 'N/A', naReason: 'Site has no interactive touch targets besides native links (reviewed at 320px).' });
    const bad = att({ control: 'UX-02.2', result: 'N/A' });
    const { execution } = await scan(['--trust-ring', ring, '--attestations', writeAtts(dir, [good, bad])]);
    assert.equal(controlOf(execution, 'UX-02.1').status, 'N/A');
    assert.match(execution.evidence_package.evidence['UX-02.1'].na_reason, /touch targets/);
    const rej = execution.evidence_package.gate_evidence.manual_attestations.rejected;
    assert.ok(rej.some(r => r.control_id === 'UX-02.2' && /na_reason/.test(r.reason)));
    assert.notEqual(controlOf(execution, 'UX-02.2').status, 'N/A');
  });

  it('rejects wrong key, key outside the ring, role mismatch, bad windows, scope mismatches and ineligible controls', async () => {
    const dir = tmp('reject-');
    const ring = ringFile(dir);
    const tampered = att({ control: 'ACC-03.2' });
    tampered.method = 'nothing was actually reviewed';
    const cases = {
      'wrong key (tampered payload)': tampered,
      'not in ring': att({ control: 'ACC-03.2', key: OUTSIDER }),
      'role mismatch (DEVELOPER on ACC)': att({ control: 'ACC-03.2', key: DEV }),
      'role mismatch (QA_LEAD on SEC)': att({ control: 'SEC-03.1', key: QA }),
      'expired': att({ control: 'ACC-03.2', reviewedAt: Date.now() - 40 * DAY, days: 30 }),
      'longer than 90 days': att({ control: 'ACC-03.2', days: 91 }),
      'future reviewed_at': att({ control: 'ACC-03.2', reviewedAt: Date.now() + DAY }),
      'commit mismatch': att({ control: 'ACC-03.2', commit: 'b'.repeat(40) }),
      'short commit': att({ control: 'ACC-03.2', commit: 'a'.repeat(12) }),
      'project mismatch': att({ control: 'ACC-03.2', project: 'evil/other-site' }),
      'control not eligible': att({ control: 'SEC-04.1', key: SECO }),
      'claimed key_id lies': att({ control: 'ACC-03.2', keyIdOverride: deriveKeyId(SECO.pub) }),
      'unknown field': att({ control: 'ACC-03.2', extra: { override: true } }),
      'site scope without a rendered build': att({ control: 'ACC-03.2', scope: { target_name: PROJECT, site_url: 'https://example.com', content_digest: 'sha256:' + '0'.repeat(64) } })
    };
    const list = Object.values(cases);
    list.push({ ...att({ control: 'ACC-03.2' }), signature: undefined });
    const { code, execution, errors } = await scan(['--trust-ring', ring, '--attestations', writeAtts(dir, list), '--site-url', 'https://example.com']);
    assert.notEqual(code, 3, errors.join('\n'));
    const summary = execution.evidence_package.gate_evidence.manual_attestations;
    assert.equal(summary.honored.length, 0, JSON.stringify(summary.honored));
    assert.equal(summary.rejected.length, list.length);
    const reasons = summary.rejected.map(r => r.reason).join('\n');
    for (const re of [/does not verify/, /role "DEVELOPER"/, /role "QA_LEAD"/, /expired/, /maximum of 90 days/, /in the future/,
      /does not match the scanned commit/, /40-hex/, /does not match the scanned project/, /not eligible/, /reviewer.key_id/, /unknown field/, /rendered build/, /signature/]) {
      assert.match(reasons, re);
    }
    assert.ok(errors.some(e => e.startsWith('[ATTEST REJECTED]')), 'rejections are printed to stderr');
    for (const id of ['ACC-03.2', 'SEC-03.1', 'SEC-04.1']) assert.notEqual(execution.evidence_package.evidence[id]?.evidence_kind, 'signed_manual_attestation', id);
    assert.notEqual(controlOf(execution, 'ACC-03.2').status, 'PASS');
  });

  it('a commit-scoped attestation is rejected when the scan has no --commit', async () => {
    const dir = tmp('nocommit-');
    const { execution } = await scan(['--trust-ring', ringFile(dir), '--attestations', writeAtts(dir, [att()])], { commit: null });
    assert.match(execution.evidence_package.gate_evidence.manual_attestations.rejected[0].reason, /no --commit/);
    assert.notEqual(controlOf(execution, 'ACC-02.2').status, 'PASS');
  });

  it('an attestation file committed inside the scanned repository is never discovered without the flag', async () => {
    const dir = tmp('inrepo-');
    const ring = ringFile(dir);
    const target = makeTarget({ 'attestations.json': JSON.stringify([att()]), '.castle/attestations.json': JSON.stringify([att()]) });
    const { execution } = await scan(['--trust-ring', ring], { dir: target });
    assert.equal(execution.evidence_package.gate_evidence.manual_attestations, undefined);
    assert.notEqual(controlOf(execution, 'ACC-02.2').status, 'PASS');
    assert.notEqual(execution.evidence_package.evidence['ACC-02.2']?.evidence_kind, 'signed_manual_attestation');
  });

  it('an attestation PASS never overrides an automated sensor FAIL (conflict recorded)', async () => {
    const dir = tmp('conflict-');
    const ring = ringFile(dir);
    const target = makeTarget({
      'public/index.html': '<!doctype html><html lang="es"><head><title>Demo</title><meta name="description" content="Demo"><meta name="viewport" content="width=device-width"><style>a:focus{outline:none}</style></head><body><header></header><main><h1>Demo</h1><a href="/">Inicio</a></main><footer></footer></body></html>'
    });
    const { execution } = await scan(['--trust-ring', ring, '--attestations', writeAtts(dir, [att()])], { dir: target });
    assert.equal(controlOf(execution, 'ACC-02.2').status, 'FAIL');
    const summary = execution.evidence_package.gate_evidence.manual_attestations;
    assert.ok(summary.conflicts.some(c => c.control_id === 'ACC-02.2' && c.kind === 'sensor_fail_not_overridden'));
    assert.equal(summary.honored[0].applied, false);
  });

  it('merge rules (unit): FAIL stands, manual FAIL wins over sensor PASS, UNEXECUTED is filled', () => {
    const dir = tmp('unit-');
    const trustRing = require('../castle-gate/policy/approver-trust-ring').resolveApproverTrustRing(ringFile(dir));
    const scanResult = { raw_evidence: {
      'ACC-02.2': { status: 'FAIL', details: 'sensor' },
      'ACC-03.2': { status: 'PASS', details: 'sensor' },
      'UX-01.2': { status: 'UNEXECUTED', unexecuted: true }
    }, gate_evidence: { ingested_reports: [{ flag: '--sarif', sha256: 'x' }] } };
    const loaded = { entries: [att(), att({ control: 'ACC-03.2', result: 'FAIL' }), att({ control: 'UX-01.2' })],
      binding: { flag: '--attestations', path: '/x', sha256: 'f'.repeat(64), size_bytes: 1 } };
    const summary = ma.applyManualAttestations(scanResult, loaded, { trustRing, projectName: PROJECT, commitSha: COMMIT });
    assert.equal(scanResult.raw_evidence['ACC-02.2'].status, 'FAIL');
    assert.equal(scanResult.raw_evidence['ACC-02.2'].details, 'sensor');
    assert.equal(scanResult.raw_evidence['ACC-03.2'].status, 'FAIL');
    assert.equal(scanResult.raw_evidence['ACC-03.2'].evidence_kind, 'signed_manual_attestation');
    assert.equal(scanResult.raw_evidence['UX-01.2'].status, 'PASS');
    assert.equal(summary.conflicts.length, 1);
    assert.equal(scanResult.gate_evidence.ingested_reports.length, 2, 'existing report bindings are kept');
  });

  it('site-scoped attestations bind to --site-url and the digest of the rendered build', () => {
    const dir = tmp('site-');
    const trustRing = require('../castle-gate/policy/approver-trust-ring').resolveApproverTrustRing(ringFile(dir));
    const site = path.join(dir, 'dist');
    fs.mkdirSync(site);
    fs.writeFileSync(path.join(site, 'index.html'), '<!doctype html><title>x</title>');
    const digest = ma.computeSiteContentDigest(site);
    const scope = { target_name: PROJECT, site_url: 'https://example.com', content_digest: digest };
    const run = (renderedDir, siteUrl) => {
      const scanResult = { raw_evidence: {}, gate_evidence: {} };
      return ma.applyManualAttestations(scanResult, { entries: [att({ scope })], binding: { path: '/x', sha256: '0', size_bytes: 1 } },
        { trustRing, projectName: PROJECT, siteUrl, renderedDir });
    };
    assert.equal(run(site, 'https://example.com/').honored.length, 1);
    assert.match(run(site, 'https://other.example.com').rejected[0].reason, /does not match --site-url/);
    fs.writeFileSync(path.join(site, 'index.html'), '<!doctype html><title>changed</title>');
    assert.match(run(site, 'https://example.com').rejected[0].reason, /content_digest does not match/);
  });

  it('--attestations without --trust-ring, a malformed file or a missing file => exit 3', async () => {
    const dir = tmp('exit3-');
    const ring = ringFile(dir);
    const file = writeAtts(dir, [att()]);
    assert.equal((await scan(['--attestations', file])).code, 3);
    assert.equal((await scan(['--trust-ring', ring, '--attestations', writeAtts(dir, { not: 'an array' }, 'obj.json')])).code, 3);
    assert.equal((await scan(['--trust-ring', ring, '--attestations', writeAtts(dir, [], 'empty.json')])).code, 3);
    fs.writeFileSync(path.join(dir, 'junk.json'), 'not json');
    assert.equal((await scan(['--trust-ring', ring, '--attestations', path.join(dir, 'junk.json')])).code, 3);
    assert.equal((await scan(['--trust-ring', ring, '--attestations', path.join(dir, 'missing.json')])).code, 3);
    assert.equal((await quiet(() => runCli(['verify', '--attestations', file]))).value, 3);
  });

  it('the GitHub Action passes attestations only together with a trust ring', () => {
    const env = { INPUT_LEVEL: 'C4', INPUT_ATTESTATIONS: '/ops/att.json', 'INPUT_TRUST-RING': '/ops/ring.json' };
    const { argv } = buildScanArgs(env);
    assert.deepEqual(argv.slice(argv.indexOf('--trust-ring'), argv.indexOf('--trust-ring') + 4), ['--trust-ring', '/ops/ring.json', '--attestations', '/ops/att.json']);
    assert.throws(() => buildScanArgs({ INPUT_LEVEL: 'C4', INPUT_ATTESTATIONS: '/ops/att.json' }), /trust-ring/);
  });
});

describe('2. castle-gate attest', () => {
  it('round-trip: attest signs, appends, and the scan honors it', async () => {
    const dir = tmp('attest-');
    const ring = ringFile(dir);
    const key = path.join(dir, 'qa.pem');
    fs.writeFileSync(key, QA.priv, { mode: 0o600 });
    const out = path.join(dir, 'reviews.json');
    const base = ['attest', '--control', 'ACC-02.2', '--result', 'PASS', '--method', 'keyboard walkthrough on Chrome 131 + NVDA',
      '--commit', COMMIT, '--project', PROJECT, '--key', key, '--expires-days', '30', '--output', out];
    assert.equal((await quiet(() => runCli(base))).value, 0);
    assert.equal((await quiet(() => runCli(['attest', '--control', 'ACC-03.2', '--result', 'PASS', '--method', 'contrast picker on focus rings and icons',
      '--commit', COMMIT, '--project', PROJECT, '--key', key, '--expires-days', '14', '--output', out]))).value, 0);
    const written = JSON.parse(fs.readFileSync(out, 'utf8'));
    assert.equal(written.length, 2);
    assert.equal(written[0].reviewer.key_id, deriveKeyId(QA.pub));
    assert.equal(written[0].scope.commit_sha, COMMIT);
    const { execution } = await scan(['--trust-ring', ring, '--attestations', out]);
    assert.equal(controlOf(execution, 'ACC-02.2').status, 'PASS');
    assert.equal(controlOf(execution, 'ACC-03.2').status, 'PASS');
    assert.equal(execution.evidence_package.gate_evidence.manual_attestations.honored.length, 2);
  });

  it('strict arguments: missing scope, ineligible control, > 90 days, N/A without reason, public key, stray flags => exit 3', async () => {
    const dir = tmp('attest-strict-');
    const key = path.join(dir, 'qa.pem');
    const pub = path.join(dir, 'qa.pub.pem');
    fs.writeFileSync(key, QA.priv, { mode: 0o600 });
    fs.writeFileSync(pub, QA.pub);
    const out = path.join(dir, 'r.json');
    const ok = ['--control', 'ACC-02.2', '--result', 'PASS', '--method', 'm', '--commit', COMMIT, '--project', PROJECT, '--key', key, '--expires-days', '30', '--output', out];
    const set = (flag, value) => { const a = ok.slice(); a[a.indexOf(flag) + 1] = value; return a; };
    const drop = (flag) => { const a = ok.slice(); a.splice(a.indexOf(flag), 2); return a; };
    for (const argv of [
      drop('--commit'), drop('--method'), drop('--output'), drop('--key'), drop('--expires-days'),
      set('--control', 'SEC-04.1'), set('--expires-days', '91'), set('--result', 'MAYBE'), set('--result', 'N/A'),
      set('--commit', 'abc123'), set('--key', pub), ok.concat(['--level', 'C4']), ok.concat(['--trust-ring', key]),
      ok.concat(['--site-url', 'https://example.com']), ok.concat(['--bogus'])
    ]) {
      assert.equal((await quiet(() => runCli(['attest', ...argv]))).value, 3, argv.join(' '));
    }
    assert.equal(fs.existsSync(out), false);
    assert.equal((await quiet(() => runCli(['scan', '--control', 'ACC-02.2']))).value, 3, 'attest-only flags are rejected elsewhere');
  });
});

describe('3. Rendered route set (DomSemanticsProbe)', () => {
  const PAGE = '<!doctype html><html lang="es"><head><title>Inicio</title><meta content="Sitio" name="description"><meta name="viewport" content="width=device-width"></head><body><header></header><main><h1>Inicio</h1><h2>Servicios</h2><img alt="Logo"></main><footer></footer></body></html>';

  function site(pages, srcPages = []) {
    const source = tmp('site-');
    const dist = path.join(source, 'dist');
    for (const p of pages) { fs.mkdirSync(path.dirname(path.join(dist, p)), { recursive: true }); fs.writeFileSync(path.join(dist, p), PAGE); }
    for (const p of srcPages) { fs.mkdirSync(path.dirname(path.join(source, 'src/pages', p)), { recursive: true }); fs.writeFileSync(path.join(source, 'src/pages', p), '<Layout />'); }
    return { source, dist };
  }
  function runProbe(source, dist, options = {}) {
    const before = process.env.CASTLE_RENDERED_DIR;
    process.env.CASTLE_RENDERED_DIR = dist;
    try { return new DomSemanticsProbe().run(source, options); } finally {
      if (before === undefined) delete process.env.CASTLE_RENDERED_DIR; else process.env.CASTLE_RENDERED_DIR = before;
    }
  }

  it('no required_routes: the route set is derived from the build (no false FAIL for another site)', () => {
    const { source, dist } = site(['index.html', 'about/index.html', 'blog.html'], ['index.astro', 'about.astro', 'blog.md', '_draft.astro', 'posts/[slug].astro']);
    const r = runProbe(source, dist);
    assert.equal(r.scanned_files_count, 3);
    for (const [id, c] of Object.entries(r.controls)) assert.equal(c.status, 'PASS', id);
    assert.ok(r.controls['ACC-04.3'], 'ARIA validity is reported under ACC-04.3');
    assert.equal(r.controls['ACC-04.1'], undefined, 'ACC-04.1 (image alt) is not mislabeled as ARIA');
  });

  it('no required_routes and no src/pages: only the root document is required', () => {
    const { source, dist } = site(['index.html']);
    assert.equal(runProbe(source, dist).controls['ACC-01.1'].status, 'PASS');
    fs.rmSync(path.join(dist, 'index.html'));
    fs.writeFileSync(path.join(dist, 'other.html'), PAGE);
    assert.equal(runProbe(source, dist).controls['ACC-01.1'].status, 'FAIL');
  });

  it('configured required_routes with a missing page => FAIL naming the route', () => {
    const { source, dist } = site(['index.html', 'contacto.html']);
    const ok = runProbe(source, dist, { requiredRoutes: ['index', 'contacto'] });
    assert.equal(ok.controls['ACC-01.1'].status, 'PASS');
    const bad = runProbe(source, dist, { requiredRoutes: ['index', 'contacto', 'servicios/care'] });
    for (const id of ['ACC-01.1', 'ACC-04.3', 'SEO-02.1']) assert.equal(bad.controls[id].status, 'FAIL', id);
    assert.match(bad.controls['ACC-01.1'].details, /servicios\/care/);
    assert.equal(runProbe(source, dist, { requiredRoutes: ['../etc/passwd'] }).controls['ACC-01.1'].status, 'FAIL', 'invalid route config fails closed');
  });

  it('production policy carries the servicios-castillo baseline; the target repository may only ADD routes', () => {
    const prodPath = path.join(__dirname, '..', 'ci', 'production-policy.json');
    const prod = JSON.parse(fs.readFileSync(prodPath, 'utf8'));
    assert.deepEqual(prod.required_routes, Array.from(renderedPages.SERVICIOS_CASTILLO_ROUTES));

    const target = tmp('cfg-');
    fs.writeFileSync(path.join(target, '.castlegaterc.json'), JSON.stringify({ required_routes: ['index', 'extra/page'] }));
    const merged = loadCastleGateConfig(target, prodPath);
    for (const r of prod.required_routes) assert.ok(merged.required_routes.includes(r), r);
    assert.ok(merged.required_routes.includes('extra/page'), 'target may add a route');

    fs.writeFileSync(path.join(target, '.castlegaterc.json'), JSON.stringify({ required_routes: [] }));
    assert.equal(loadCastleGateConfig(target, prodPath).required_routes.length, prod.required_routes.length, 'an empty target list removes nothing');
    fs.writeFileSync(path.join(target, '.castlegaterc.json'), JSON.stringify({ required_routes: ['../../x'] }));
    const bad = loadCastleGateConfig(target, prodPath);
    assert.equal(bad.required_routes.length, prod.required_routes.length);
    assert.ok(bad._config_source.warnings.some(w => /required_routes/.test(w)));

    // Target-only: its routes are a tightening on top of the derived set.
    const onlyTarget = tmp('cfg-only-');
    fs.writeFileSync(path.join(onlyTarget, '.castlegaterc.json'), JSON.stringify({ required_routes: ['contacto'] }));
    assert.deepEqual(loadCastleGateConfig(onlyTarget).required_routes, ['contacto']);

    const badOp = path.join(tmp('cfg-op-'), 'op.json');
    fs.writeFileSync(badOp, JSON.stringify({ required_routes: 'index' }));
    assert.throws(() => loadCastleGateConfig(target, badOp), /required_routes/);
  });
});
