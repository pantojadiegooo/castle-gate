'use strict';
/**
 * Castle Gate — verifiable seal ("Protegido por Castle Gate") and monthly client report.
 * Offline: no network; the widget runs in jsdom with WebCrypto from node:crypto.
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { webcrypto } = require('node:crypto');
const { JSDOM } = require('jsdom');

const fx = require('./helpers/seal-fixtures.cjs');
const seal = require('../castle-gate/seal');
const tlog = require('../castle-gate/seal/transparency-log');
const report = require('../castle-gate/reports/monthly-report');
const { runCli } = require('../castle-gate/cli/bin');

const ORIGIN = 'https://cliente.example';
const AUTHORITY = 'https://seal.grupocastillo.lat';
const H = 3600000;

let WORK;
let K;

function dir(name) {
  const d = path.join(WORK, name);
  fs.mkdirSync(d, { recursive: true });
  return d;
}

/** Issues a statement in a fresh directory. */
function issue(name, { monitorOverrides = {}, signMonitor = true, now, validityHours, site = ORIGIN, logPath, certOpts } = {}) {
  const d = dir(name);
  const certPath = path.join(d, 'cert.json');
  fx.writeCertificate(certPath, K.gate, certOpts);
  return seal.issueSealStatement({
    site,
    certificatePath: certPath,
    gatePublicKeyPem: K.gate.pubPem,
    monitorState: fx.monitorState(site, signMonitor ? K.monitor : null, monitorOverrides),
    monitorPublicKeyPem: K.monitor.pubPem,
    authorityPrivateKeyPem: K.authority.privPem,
    logPath: logPath || path.join(d, 'log.jsonl'),
    authorityBaseUrl: AUTHORITY,
    validityHours,
    now
  });
}

function verify(envelope, opts = {}) {
  return seal.verifySealStatement(envelope, { authorityPublicKeyPem: K.authority.pubPem, site: ORIGIN, ...opts });
}

function reencode(envelope, mutate) {
  const st = JSON.parse(Buffer.from(envelope.payload, 'base64').toString('utf8'));
  mutate(st);
  return { ...envelope, payload: Buffer.from(require('../castle-gate/crypto/canonicalizer').canonicalize(st)).toString('base64') };
}

async function quiet(fn) {
  const log = console.log;
  const err = console.error;
  const out = [];
  console.log = (...a) => out.push(a.join(' '));
  console.error = (...a) => out.push(a.join(' '));
  try { return { code: await fn(), out: out.join('\n') }; } finally { console.log = log; console.error = err; }
}

before(() => {
  WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-seal-'));
  K = fx.makeKeys(WORK);
});

after(() => {
  fs.rmSync(WORK, { recursive: true, force: true });
});

describe('seal statements', () => {
  it('issue + verify round trip yields a PROTECTED, logged statement', () => {
    const res = issue('roundtrip');
    assert.equal(res.status, 'PROTECTED');
    assert.deepEqual(res.reasons, []);
    assert.equal(res.statement.site.origin, ORIGIN);
    assert.equal(res.statement.gate.level, 'C4');
    assert.equal(res.statement.gate.commit, fx.COMMIT);
    assert.match(res.statement.monitoring.observation_hash, /^sha256:/);
    assert.equal(res.statement.sequence, 1);
    assert.equal(res.statement.authority.key_id, K.authority.keyId);
    const lifetime = Date.parse(res.statement.expires_at) - Date.parse(res.statement.issued_at);
    assert.ok(lifetime > 0 && lifetime <= 48 * H);
    const v = verify(res.envelope, { logPath: path.join(WORK, 'roundtrip', 'log.jsonl') });
    assert.equal(v.valid, true, v.errors.join('; '));
    assert.equal(v.effective_status, 'PROTECTED');
    assert.equal(v.inclusion.included, true);
  });

  it('expired statement => invalid', () => {
    const res = issue('expired');
    const v = verify(res.envelope, { now: Date.parse(res.statement.expires_at) + 1000 });
    assert.equal(v.valid, false);
    assert.equal(v.effective_status, 'NOT_VERIFIED');
    assert.ok(v.errors.some(e => /expired/.test(e)));
  });

  it('wrong origin (copied seal) => invalid', () => {
    const res = issue('origin');
    for (const site of ['https://copia.example', 'https://www.cliente.example', 'https://cliente.example:8443']) {
      const v = verify(res.envelope, { site });
      assert.equal(v.valid, false, site);
      assert.ok(v.errors.some(e => /copied seal/.test(e)));
    }
    assert.throws(() => seal.normalizeOrigin('http://cliente.example'), /https/);
    assert.throws(() => seal.normalizeOrigin('https://cliente.example/path'), /path/);
    assert.throws(() => seal.normalizeOrigin('https://127.0.0.1'), /DNS name/);
  });

  it('tampered payload, signature, key or envelope => invalid', () => {
    const res = issue('tamper');
    const forgedOrigin = reencode(res.envelope, st => { st.site = { origin: 'https://copia.example', host: 'copia.example' }; });
    assert.equal(seal.verifySealStatement(forgedOrigin, { authorityPublicKeyPem: K.authority.pubPem, site: 'https://copia.example' }).valid, false);
    const extended = reencode(res.envelope, st => { st.expires_at = new Date(Date.now() + 47 * H).toISOString(); });
    assert.equal(verify(extended).valid, false);
    const sig = Buffer.from(res.envelope.signatures[0].sig, 'base64');
    sig[5] ^= 1;
    assert.equal(verify({ ...res.envelope, signatures: [{ ...res.envelope.signatures[0], sig: sig.toString('base64') }] }).valid, false);
    assert.equal(verify({ ...res.envelope, payloadType: 'application/vnd.in-toto+json' }).valid, false);
    assert.equal(verify({ ...res.envelope, extra: 1 }).valid, false);
    assert.equal(verify({ ...res.envelope, signatures: [res.envelope.signatures[0], res.envelope.signatures[0]] }).valid, false);
    // Correctly signed, but by another key (e.g. a self-made "authority").
    assert.equal(seal.verifySealStatement(res.envelope, { authorityPublicKeyPem: K.monitor.pubPem, site: ORIGIN }).valid, false);
    const forged = seal.envelope.signEnvelope(res.statement, K.monitor.privPem, seal.SEAL_PAYLOAD_TYPE);
    assert.equal(verify(forged).valid, false);
    // Non-canonical payload bytes with a valid signature are rejected too.
    const loose = Buffer.from(JSON.stringify(res.statement, null, 1));
    const signedLoose = { payloadType: seal.SEAL_PAYLOAD_TYPE, payload: loose.toString('base64'), signatures: [{ keyid: 'x', sig: require('node:crypto').sign(null, require('../castle-gate/crypto/dsse').createPAE(seal.SEAL_PAYLOAD_TYPE, loose), K.authority.privPem).toString('base64') }] };
    assert.ok(verify(signedLoose).errors.some(e => /canonical/.test(e)));
  });

  it('ineligible inputs never produce PROTECTED', () => {
    const blocked = issue('blocked', { monitorOverrides: { latest_gate_decision: { gate_state: 'BLOCKED', gate_level: 'C4', decided_at: new Date().toISOString(), commit: fx.COMMIT } } });
    assert.equal(blocked.status, 'SUSPENDED');
    assert.ok(blocked.reasons.includes('GATE_NOT_PASSED'));
    const critical = issue('critical', { monitorOverrides: { open_alerts: [{ id: 'A1', severity: 'critical', title: 'Script inyectado', opened_at: new Date().toISOString() }] } });
    assert.equal(critical.status, 'SUSPENDED');
    assert.ok(critical.reasons.includes('OPEN_CRITICAL_ALERT'));
    const unsigned = issue('unsigned', { signMonitor: false });
    assert.equal(unsigned.status, 'SUSPENDED');
    assert.ok(unsigned.reasons.includes('MONITOR_INVALID'));
    const otherCommit = issue('commit', { certOpts: { commit: 'b'.repeat(40) } });
    assert.equal(otherCommit.status, 'SUSPENDED');
    assert.ok(otherCommit.reasons.includes('GATE_COMMIT_MISMATCH'));
    const stale = issue('stale', { monitorOverrides: { latest_observation: { hash: 'sha256:' + 'cd'.repeat(32), observed_at: new Date(Date.now() - 30 * H).toISOString() } } });
    assert.equal(stale.status, 'SUSPENDED');
    const high = issue('high', { monitorOverrides: { open_alerts: [{ id: 'A2', severity: 'high', title: 'CSP retirada' }] } });
    assert.equal(high.status, 'ATTENTION');
    // Suspended statements are still signed, logged and verifiable — as SUSPENDED.
    const v = verify(blocked.envelope);
    assert.equal(v.valid, true);
    assert.equal(v.effective_status, 'SUSPENDED');
    // A BLOCKED certificate cannot even be produced, and a bad gate key never verifies one.
    const badKey = seal.issueSealStatement({
      site: ORIGIN, certificatePath: path.join(WORK, 'blocked', 'cert.json'), gatePublicKeyPem: K.monitor.pubPem,
      monitorState: fx.monitorState(ORIGIN, K.monitor), monitorPublicKeyPem: K.monitor.pubPem,
      authorityPrivateKeyPem: K.authority.privPem, logPath: path.join(WORK, 'blocked', 'log.jsonl')
    });
    assert.equal(badKey.status, 'SUSPENDED');
    assert.ok(badKey.reasons.includes('CERT_INVALID'));
    assert.throws(() => issue('toolong', { validityHours: 49 }), /48/);
  });

  it('CLI: issue refuses PROTECTED for an ineligible site (exit 1), verify, strict flags (exit 3)', async () => {
    const d = dir('cli');
    fx.writeCertificate(path.join(d, 'cert.json'), K.gate);
    fs.writeFileSync(path.join(d, 'mon.json'), JSON.stringify(fx.monitorState(ORIGIN, K.monitor)));
    fs.writeFileSync(path.join(d, 'mon-bad.json'), JSON.stringify(fx.monitorState(ORIGIN, K.monitor, { open_alerts: [{ id: 'X', severity: 'critical' }] })));
    const base = ['seal', 'issue', '--site', ORIGIN, '--cert', path.join(d, 'cert.json'), '--gate-key', K.gate.pub,
      '--monitor-key', K.monitor.pub, '--key', K.authority.priv, '--log', path.join(d, 'log.jsonl')];
    let r = await quiet(() => runCli([...base, '--monitor', path.join(d, 'mon.json'), '--out', path.join(d, 'ok.json'), '--publish-dir', path.join(d, 'pub')]));
    assert.equal(r.code, 0, r.out);
    assert.ok(fs.existsSync(path.join(d, 'pub', 'v1', 'cliente.example.json')));
    assert.ok(fs.existsSync(path.join(d, 'pub', 'v', 'cliente.example.html')));
    r = await quiet(() => runCli([...base, '--monitor', path.join(d, 'mon-bad.json'), '--out', path.join(d, 'bad.json')]));
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /PROTECTED was NOT issued/);
    const vargs = ['seal', 'verify', '--authority-key', K.authority.pub, '--log', path.join(d, 'log.jsonl')];
    assert.equal((await quiet(() => runCli([...vargs, '--statement', path.join(d, 'ok.json'), '--site', ORIGIN]))).code, 0);
    assert.equal((await quiet(() => runCli([...vargs, '--statement', path.join(d, 'bad.json'), '--site', ORIGIN]))).code, 1);
    assert.equal((await quiet(() => runCli([...vargs, '--statement', path.join(d, 'ok.json'), '--site', 'https://copia.example']))).code, 1);
    assert.equal((await quiet(() => runCli([...vargs, '--statement', path.join(d, 'ok.json'), '--site', ORIGIN, '--status', 'PROTECTED']))).code, 3);
    assert.equal((await quiet(() => runCli([...base, '--monitor', path.join(d, 'mon.json'), '--out', path.join(d, 'x.json'), '--valid-hours', '72']))).code, 3);
    assert.equal((await quiet(() => runCli(['seal', 'forge']))).code, 3);
    assert.equal((await quiet(() => runCli(['seal', 'verify', '--statement']))).code, 3);
    const page = path.join(d, 'page.html');
    assert.equal((await quiet(() => runCli(['seal', 'page', '--statement', path.join(d, 'ok.json'), '--authority-key', K.authority.pub, '--site', ORIGIN, '--out', page]))).code, 0);
    const html = fs.readFileSync(page, 'utf8');
    assert.match(html, /Protegido por Castle Gate/);
    assert.match(html, /cliente\.example/);
  });
});

describe('transparency log', () => {
  it('chains entries, increments the per-origin sequence and proves inclusion', () => {
    const d = dir('log');
    const logPath = path.join(d, 'log.jsonl');
    const a = issue('log-a', { logPath });
    const b = issue('log-b', { logPath, site: 'https://otro.example' });
    const c = issue('log-c', { logPath });
    assert.equal(a.statement.sequence, 1);
    assert.equal(b.statement.sequence, 1);
    assert.equal(c.statement.sequence, 2);
    assert.equal(c.statement.transparency.index, 2);
    const state = tlog.loadLog(logPath, K.authority.pubPem);
    assert.equal(state.ok, true, state.errors.join('; '));
    assert.equal(state.entries.length, 3);
    const inc = verify(a.envelope, { logPath });
    assert.equal(inc.valid, true);
    assert.equal(inc.inclusion.superseded_by, 2);
    // A validly signed statement that was never logged fails inclusion.
    const unlogged = issue('log-x');
    assert.equal(verify(unlogged.envelope, { logPath }).valid, false);
  });

  it('detects edits, deletions, truncation and unsigned appends', () => {
    const d = dir('log-tamper');
    const logPath = path.join(d, 'log.jsonl');
    const a = issue('lt-a', { logPath });
    issue('lt-b', { logPath });
    const original = fs.readFileSync(logPath, 'utf8');
    const lines = original.trim().split('\n');

    const edited = JSON.parse(lines[0]);
    edited.status = 'SUSPENDED';
    fs.writeFileSync(logPath, [require('../castle-gate/crypto/canonicalizer').canonicalize(edited), lines[1]].join('\n') + '\n');
    assert.equal(verify(a.envelope, { logPath }).valid, false);

    fs.writeFileSync(logPath, lines[1] + '\n');
    assert.equal(verify(a.envelope, { logPath }).valid, false);

    fs.writeFileSync(logPath, lines[0] + '\n');
    let st = tlog.loadLog(logPath, K.authority.pubPem);
    assert.equal(st.ok, false);
    assert.ok(st.errors.some(e => /size/.test(e)));

    fs.writeFileSync(logPath, original);
    assert.equal(tlog.loadLog(logPath, K.authority.pubPem).ok, true);
    fs.unlinkSync(tlog.headPathFor(logPath));
    assert.equal(tlog.loadLog(logPath, K.authority.pubPem).ok, false);
    // A tampered log is refused at issuance time as well.
    assert.throws(() => issue('lt-c', { logPath }), /transparency log failed verification/);
  });
});

// ---------------------------------------------------------------------------------------------
// Browser widget (jsdom + node:crypto.webcrypto)
// ---------------------------------------------------------------------------------------------

function widgetSource() {
  return seal.widget.buildWidgetSource({ authorityOrigin: AUTHORITY, authorityPublicKeyPem: K.authority.pubPem }).source;
}

async function runWidget({ pageUrl = `${ORIGIN}/contacto`, envelope, source = widgetSource(), crypto = webcrypto, storage } = {}) {
  const dom = new JSDOM('<!doctype html><html><body><footer><div data-castle-seal></div></footer></body></html>', { url: pageUrl, runScripts: 'outside-only' });
  const w = dom.window;
  Object.defineProperty(w, 'crypto', { value: crypto, configurable: true });
  w.TextDecoder = TextDecoder;
  const fetched = [];
  w.fetch = async (url, init) => {
    fetched.push({ url, init });
    return { ok: Boolean(envelope), text: async () => JSON.stringify(envelope) };
  };
  if (storage) for (const [k, v] of Object.entries(storage)) w.localStorage.setItem(k, v);
  w.eval(source);
  const result = await w.CastleSeal.ready;
  const host = w.document.querySelector('[data-castle-seal]');
  const root = host.shadowRoot || host;
  const badge = root.querySelector('.s');
  return { w, result, host, badge, text: badge.textContent, fetched };
}

describe('seal widget (seal.js)', () => {
  it('valid statement on its own origin => "Protegido por Castle Gate · C4"', async () => {
    const res = issue('w-ok');
    const r = await runWidget({ envelope: res.envelope });
    assert.equal(r.result.state, 'protected', r.result.reason);
    assert.equal(r.host.getAttribute('data-castle-seal-state'), 'protected');
    assert.match(r.text, /Protegido por Castle Gate · C4 · verificado hace 2 horas/);
    assert.match(r.badge.getAttribute('aria-label'), /Protegido por Castle Gate, nivel C4/);
    assert.equal(r.badge.tagName, 'A');
    assert.equal(r.badge.getAttribute('href'), `${AUTHORITY}/v/cliente.example.html`);
    assert.equal(r.badge.getAttribute('rel'), 'noopener noreferrer');
    assert.equal(r.fetched.length, 1);
    assert.equal(r.fetched[0].url, `${AUTHORITY}/v1/cliente.example.json`);
    assert.equal(r.fetched[0].init.credentials, 'omit');
    assert.equal(r.fetched[0].init.referrerPolicy, 'no-referrer');
    assert.equal(r.w.localStorage.getItem(`castle-seal-seq:${ORIGIN}`), '1');
  });

  it('copied seal on another domain => "No verificado" even with the real statement', async () => {
    const res = issue('w-copy');
    const r = await runWidget({ pageUrl: 'https://copia.example/', envelope: res.envelope });
    assert.equal(r.result.state, 'unverified');
    assert.equal(r.result.reason, 'other-origin');
    assert.match(r.text, /No verificado/);
    assert.doesNotMatch(r.text, /Protegido/);
    assert.equal(r.badge.tagName, 'SPAN');
    assert.equal(r.badge.getAttribute('href'), null);
  });

  it('fails closed: no WebCrypto, tampering, expiry, rollback, unbuilt widget, http page, network error', async () => {
    const res = issue('w-fail');
    let r = await runWidget({ envelope: res.envelope, crypto: {} });
    assert.equal(r.result.reason, 'webcrypto-unavailable');
    assert.match(r.text, /No verificado/);

    const brokenSubtle = { subtle: { importKey: () => Promise.reject(new Error('NotSupportedError')), verify: () => Promise.resolve(true) } };
    r = await runWidget({ envelope: res.envelope, crypto: brokenSubtle });
    assert.equal(r.result.state, 'unverified');

    r = await runWidget({ envelope: reencode(res.envelope, st => { st.gate.level = 'C6'; }) });
    assert.equal(r.result.reason, 'bad-signature');

    const other = seal.envelope.signEnvelope(res.statement, K.monitor.privPem, seal.SEAL_PAYLOAD_TYPE);
    r = await runWidget({ envelope: other });
    assert.equal(r.result.reason, 'bad-signature');

    r = await runWidget({ envelope: res.envelope, storage: { [`castle-seal-seq:${ORIGIN}`]: '5' } });
    assert.equal(r.result.reason, 'rollback');

    const tmpl = fs.readFileSync(seal.widget.TEMPLATE_PATH, 'utf8');
    r = await runWidget({ envelope: res.envelope, source: tmpl });
    assert.equal(r.result.reason, 'widget-not-configured');

    r = await runWidget({ envelope: res.envelope, pageUrl: 'http://cliente.example/' });
    assert.equal(r.result.reason, 'insecure-page');

    r = await runWidget({ envelope: null });
    assert.equal(r.result.reason, 'unreachable');
    assert.match(r.text, /No verificado/);

    const exp = await r.w.CastleSeal.verifyEnvelope(res.envelope, ORIGIN, Date.parse(res.statement.expires_at) + 1);
    assert.equal(exp.ok, false);
    assert.equal(exp.reason, 'expired');
  });

  it('SUSPENDED statement renders "Protección suspendida", never "Protegido"', async () => {
    const res = issue('w-susp', { monitorOverrides: { open_alerts: [{ id: 'C', severity: 'critical' }] } });
    const r = await runWidget({ envelope: res.envelope });
    assert.equal(r.result.state, 'suspended');
    assert.match(r.text, /Protección suspendida/);
    assert.doesNotMatch(r.text, /Protegido/);
  });
});

// ---------------------------------------------------------------------------------------------
// Monthly report
// ---------------------------------------------------------------------------------------------

describe('monthly report', () => {
  const month = new Date().toISOString().slice(0, 7);

  function setup(name) {
    const d = dir(name);
    fx.writeHistoryDir(path.join(d, 'history'), ORIGIN, month);
    fs.mkdirSync(path.join(d, 'certs'));
    fx.writeCertificate(path.join(d, 'certs', 'cert-1.json'), K.gate);
    return d;
  }

  it('renders all sections from fixtures, escapes hostile input and its signed twin verifies', () => {
    const d = setup('report');
    const sealRes = issue('report-seal');
    const res = report.writeMonthlyReport({
      site: ORIGIN, month, historyPath: path.join(d, 'history'), certificatesDir: path.join(d, 'certs'),
      gatePublicKeyPem: K.gate.pubPem, privateKeyPem: K.report.privPem, outPath: path.join(d, 'out', 'reporte.html'),
      sealEnvelope: sealRes.envelope, authorityPublicKeyPem: K.authority.pubPem
    });
    const html = fs.readFileSync(res.html_path, 'utf8');
    for (const section of ['Reporte mensual de protección', 'Recomendaciones', 'Publicaciones evaluadas', 'Vulnerabilidades',
      'Alertas y cómo se resolvieron', 'Cambios detectados en el sitio publicado', 'Qué revisa Castle Gate', 'Disponibilidad', 'Certificado HTTPS']) {
      assert.ok(html.includes(section), `missing section ${section}`);
    }
    assert.match(html, /Sello activo: «Protegido por Castle Gate» · nivel C4/);
    // Hostile page title and alert text are escaped; the report contains no script at all.
    assert.ok(!/<script/i.test(html), 'report must not contain <script');
    assert.ok(!html.includes('<img src=x'), 'alert HTML must be escaped');
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(html.includes('&lt;img src=x onerror=alert(2)&gt;'));
    assert.match(html, /default-src 'none'/);
    // Data
    const data = res.data;
    assert.equal(data.availability.checks, 4);
    assert.equal(data.availability.up, 3);
    assert.equal(data.availability.percent, 75);
    assert.equal(data.releases.length, 2);
    assert.deepEqual(data.releases.map(r => r.gate_state).sort(), ['BLOCKED', 'PASSED']);
    assert.equal(data.vulnerabilities.fixed.length, 1);
    assert.equal(data.vulnerabilities.median_days_to_fix, 2);
    assert.equal(data.vulnerabilities.open.length, 1);
    assert.equal(data.alerts.length, 2);
    assert.ok(data.changes.headers.some(c => c.header === 'content-security-policy' && c.change === 'added'));
    assert.equal(data.changes.integrity.length, 2);
    assert.equal(data.history_integrity.chain_ok, true);
    assert.equal(data.seal.state, 'PROTECTED');
    // Signed twin
    const twin = JSON.parse(fs.readFileSync(res.json_path, 'utf8'));
    const v = report.verifyMonthlyReport(twin, K.report.pubPem);
    assert.equal(v.valid, true, v.error);
    assert.equal(v.payload_sha256, res.payload_sha256);
    assert.ok(html.includes(res.payload_sha256), 'footer must print the twin SHA-256');
    assert.deepEqual(v.document, JSON.parse(JSON.stringify(data)));
    const tampered = reencode(twin, doc => { doc.overall = 'OK'; });
    assert.equal(report.verifyMonthlyReport(tampered, K.report.pubPem).valid, false);
    assert.equal(report.verifyMonthlyReport(twin, K.gate.pubPem).valid, false);
    // A seal statement signature can never pass as a report and vice versa (payloadType is signed).
    assert.equal(report.verifyMonthlyReport({ ...twin, payloadType: seal.SEAL_PAYLOAD_TYPE }, K.report.pubPem).valid, false);
  });

  it('flags a broken history chain and works through the CLI (strict flags)', async () => {
    const d = setup('report-cli');
    const obsFile = path.join(d, 'history', 'observations.jsonl');
    const lines = fs.readFileSync(obsFile, 'utf8').trim().split('\n');
    const o = JSON.parse(lines[2]);
    o.availability.up = true; // rewrite history: hide the outage
    lines[2] = JSON.stringify(o);
    fs.writeFileSync(obsFile, lines.join('\n') + '\n');
    const args = ['report', 'monthly', '--site', ORIGIN, '--month', month, '--history', path.join(d, 'history'),
      '--certificates', path.join(d, 'certs'), '--gate-key', K.gate.pub, '--key', K.report.priv, '--out', path.join(d, 'r.html')];
    let r = await quiet(() => runCli(args));
    assert.equal(r.code, 0, r.out);
    const twin = JSON.parse(fs.readFileSync(path.join(d, 'r.json'), 'utf8'));
    const doc = JSON.parse(Buffer.from(twin.payload, 'base64').toString('utf8'));
    assert.equal(doc.history_integrity.chain_ok, false);
    assert.equal(doc.overall, 'CRITICAL');
    assert.match(fs.readFileSync(path.join(d, 'r.html'), 'utf8'), /inconsistencia/);
    r = await quiet(() => runCli(['report', 'verify', '--report', path.join(d, 'r.json'), '--key', K.report.pub]));
    assert.equal(r.code, 0, r.out);
    assert.equal((await quiet(() => runCli([...args, '--send-to', 'x@example.com']))).code, 3);
    assert.equal((await quiet(() => runCli(['report', 'monthly', '--site', ORIGIN]))).code, 3);
    assert.equal((await quiet(() => runCli(args.map(a => (a === month ? '2026-13' : a))))).code, 3);
    assert.equal((await quiet(() => runCli(['report', 'yearly']))).code, 3);
  });
});
