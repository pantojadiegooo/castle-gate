'use strict';
/**
 * Castle Gate — client panel, domain & DNS watch (RDAP + e-mail security), dragon-guard identity,
 * security.txt and response-time SLO. Offline: RDAP/DNS come from fixtures, the panel's live
 * script runs in jsdom, nothing is fetched from the internet, deployed or sent.
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const net = require('node:net');
const { webcrypto } = require('node:crypto');
const { JSDOM } = require('jsdom');

const fx = require('./helpers/seal-fixtures.cjs');
const dw = require('../castle-gate/monitor/domain-watch');
const slo = require('../castle-gate/monitor/slo');
const history = require('../castle-gate/monitor/history');
const { normalizeConfig } = require('../castle-gate/monitor/site-observer');
const { BASELINE_SCHEMA } = require('../castle-gate/monitor/baseline');
const { signPayload } = require('../castle-gate/crypto/signer');
const { canonicalHash } = require('../castle-gate/crypto/canonicalizer');
const seal = require('../castle-gate/seal');
const report = require('../castle-gate/reports/monthly-report');
const panel = require('../castle-gate/panel');
const render = require('../castle-gate/panel/render');
const guardian = require('../castle-gate/brand/guardian');
const { runCli } = require('../castle-gate/cli/bin');

const DAY = 86400000;
const AUTHORITY = 'https://seal.grupocastillo.lat';
const SITE_A = 'https://cerrajeria.example';
const SITE_B = 'https://novaura.example';
const EVIL = '<img src=x onerror=alert(1)>';
let WORK; let K;

const tmp = (p) => fs.mkdtempSync(path.join(WORK, p));

async function quiet(fn) {
  // Never touch process.stdout.write: node:test reports through it.
  const log = console.log; const err = console.error; const out = [];
  console.log = (...a) => out.push(a.join(' '));
  console.error = (...a) => out.push(a.join(' '));
  try { return { code: await fn(), out: out.join('\n') }; } finally { console.log = log; console.error = err; }
}

before(() => {
  WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-panel-'));
  K = fx.makeKeys(WORK);
});
after(() => { fs.rmSync(WORK, { recursive: true, force: true }); });

// ---------------------------------------------------------------------------------------------
// RDAP / DNS fixtures
// ---------------------------------------------------------------------------------------------

const BOOTSTRAP = {
  version: '1.0', publication: '2026-12-01T00:00:00Z',
  services: [
    [['mx'], ['https://rdap.mx/']],
    [['lat'], ['https://rdap.centralnic.com/lat/']],
    [['com', 'net'], ['https://rdap.verisign.com/com/v1/']]
  ]
};

function vcard(fn, extra = []) { return ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', fn], ...extra]]; }

function rdapDoc({ domain = 'cliente.com.mx', registrar = 'Registrador Uno', iana = '1001', statuses = ['client transfer prohibited', 'client delete prohibited'], ns = ['ns1.dns-uno.mx', 'ns2.dns-uno.mx'], expiresInDays = 200, now = Date.now(), dnssec = true, registrant = { fn: 'Cliente SA', email: 'dueno@cliente.com.mx' } } = {}) {
  return {
    objectClassName: 'domain', ldhName: domain, status: statuses,
    nameservers: ns.map(n => ({ objectClassName: 'nameserver', ldhName: n.toUpperCase() })),
    secureDNS: { delegationSigned: dnssec, dsData: dnssec ? [{ keyTag: 12345, algorithm: 13, digestType: 2, digest: 'AB'.repeat(32) }] : [] },
    events: [
      { eventAction: 'registration', eventDate: new Date(now - 900 * DAY).toISOString() },
      { eventAction: 'expiration', eventDate: new Date(now + expiresInDays * DAY + 3600000).toISOString() },
      { eventAction: 'last changed', eventDate: new Date(now - 30 * DAY).toISOString() }
    ],
    entities: [
      { objectClassName: 'entity', roles: ['registrar'], publicIds: [{ type: 'IANA Registrar ID', identifier: iana }], vcardArray: vcard(registrar), entities: [{ objectClassName: 'entity', roles: ['abuse'], vcardArray: vcard('Abuse') }] },
      { objectClassName: 'entity', roles: ['registrant'], vcardArray: vcard(registrant.fn, [['email', {}, 'text', registrant.email], ['org', {}, 'text', registrant.fn]]) }
    ]
  };
}

function emailDns(domain, { dmarc = 'v=DMARC1; p=reject; rua=mailto:dmarc@' + domain, mx = [{ priority: 10, exchange: 'mx1.correo.mx.' }], dkim = 'v=DKIM1; k=rsa; p=MIIBIjANBgkq', sts = true } = {}) {
  const dns = {
    [`MX ${domain}`]: mx,
    [`TXT ${domain}`]: [['v=spf1 include:_spf.correo.mx -all'], ['google-site-verification=abc']],
    [`TXT _smtp._tls.${domain}`]: [['v=TLSRPTv1; rua=mailto:tls@', domain]]
  };
  if (dmarc) dns[`TXT _dmarc.${domain}`] = [[dmarc]];
  if (dkim) dns[`TXT s1._domainkey.${domain}`] = [[dkim]];
  if (sts) dns[`TXT _mta-sts.${domain}`] = [['v=STSv1; id=20261201']];
  return dns;
}

function fixture({ domain = 'cliente.com.mx', rdap = {}, email = {}, policyMode = 'enforce' } = {}) {
  return {
    bootstrap: BOOTSTRAP,
    rdap: { [`https://rdap.mx/domain/${domain}`]: rdapDoc({ domain, ...rdap }) },
    dns: emailDns(domain, email),
    mta_sts_policies: { [domain]: `version: STSv1\nmode: ${policyMode}\nmx: mx1.correo.mx\nmax_age: 604800\n` }
  };
}

async function watch(fix, previousEntries = [], extra = {}) {
  return dw.runDomainWatch({ provider: dw.fixtureProvider(fix), domain: 'cliente.com.mx', dkimSelectors: ['s1'], previousEntries, ...extra });
}
const asEntry = (obs) => ({ observation: { domain: obs } });
const types = (alerts) => alerts.map(a => `${a.type}:${a.severity}`);

describe('domain & DNS watch (RDAP + e-mail security)', () => {
  it('bootstrap, status mapping and registrable domain', () => {
    assert.deepEqual(dw.bootstrapLookup(BOOTSTRAP, 'cliente.com.mx'), { tld: 'mx', base: 'https://rdap.mx/' });
    assert.equal(dw.bootstrapLookup(BOOTSTRAP, 'marca.lat').base, 'https://rdap.centralnic.com/lat/');
    assert.equal(dw.bootstrapLookup(BOOTSTRAP, 'x.example'), null);
    assert.equal(dw.eppStatus('client transfer prohibited'), 'clientTransferProhibited');
    assert.equal(dw.eppStatus('pending transfer'), 'pendingTransfer');
    assert.equal(dw.registrableDomain('www.cliente.com.mx'), 'cliente.com.mx');
    assert.equal(dw.registrableDomain('shop.grupocastillo.lat'), 'grupocastillo.lat');
    assert.throws(() => dw.registrableDomain('localhost'), /--rdap-domain/);
  });

  it('first observation is accepted (trust on first use) and raises no drift alert', async () => {
    const r = await watch(fixture());
    assert.equal(r.observation.rdap.status, 'OBSERVED');
    assert.equal(r.observation.email.status, 'OBSERVED');
    assert.equal(r.observation.accepted, true);
    assert.match(r.observation.accepted_reason, /first-observation/);
    assert.equal(r.observation.rdap.registrar.iana_id, '1001');
    assert.deepEqual(r.observation.rdap.nameservers, ['ns1.dns-uno.mx', 'ns2.dns-uno.mx']);
    assert.ok(r.observation.rdap.statuses.includes('clientTransferProhibited'));
    assert.equal(r.observation.rdap.dnssec.delegation_signed, true);
    assert.equal(r.observation.rdap.contacts.registrant.redacted, false);
    assert.ok(!JSON.stringify(r.observation).includes('dueno@cliente.com.mx'), 'contact e-mail is fingerprinted, never stored');
    assert.equal(r.observation.email.records.MTA_STS_POLICY.mode, 'enforce');
    assert.deepEqual(r.alerts, []);
  });

  it('registrar change => CRITICAL, keeps alerting until the operator accepts it', async () => {
    const first = await watch(fixture());
    const moved = fixture({ rdap: { registrar: 'Otro Registrador', iana: '2002' } });
    const r1 = await watch(moved, [asEntry(first.observation)]);
    assert.ok(types(r1.alerts).includes('domain-registrar-changed:CRITICAL'), types(r1.alerts).join());
    assert.equal(r1.observation.accepted, false);
    const r2 = await watch(moved, [asEntry(first.observation), asEntry(r1.observation)]);
    assert.ok(types(r2.alerts).includes('domain-registrar-changed:CRITICAL'), 'must not heal by itself');
    const ack = await watch(moved, [asEntry(first.observation), asEntry(r2.observation)], { accept: true });
    assert.equal(ack.observation.accepted, true);
    const r3 = await watch(moved, [asEntry(first.observation), asEntry(ack.observation)]);
    assert.deepEqual(r3.alerts, []);
  });

  it('transfer-lock removal => CRITICAL; danger status => CRITICAL', async () => {
    const first = await watch(fixture());
    const r = await watch(fixture({ rdap: { statuses: ['client delete prohibited', 'pending transfer'] } }), [asEntry(first.observation)]);
    const t = types(r.alerts);
    assert.ok(t.includes('domain-transfer-lock-removed:CRITICAL'), t.join());
    assert.ok(t.includes('domain-status-danger:CRITICAL'), t.join());
    assert.ok(!t.some(x => x.startsWith('domain-transfer-lock-absent')), 'removal is reported once, as CRITICAL');
    const never = await watch(fixture({ rdap: { statuses: ['active'] } }));
    assert.ok(types(never.alerts).includes('domain-transfer-lock-absent:MEDIUM'));
    const again = await watch(fixture({ rdap: { statuses: ['active'] } }), [asEntry(never.observation)]);
    assert.ok(types(again.alerts).includes('domain-transfer-lock-absent:MEDIUM'), 'posture alert persists');
  });

  it('name-server change => CRITICAL; DNSSEC turned off => HIGH', async () => {
    const first = await watch(fixture());
    const r = await watch(fixture({ rdap: { ns: ['ns1.atacante.net', 'ns2.dns-uno.mx'], dnssec: false } }), [asEntry(first.observation)]);
    const t = types(r.alerts);
    assert.ok(t.includes('domain-nameservers-changed:CRITICAL'), t.join());
    assert.ok(t.includes('domain-dnssec-disabled:HIGH'), t.join());
    const ns = r.alerts.find(a => a.type === 'domain-nameservers-changed');
    assert.deepEqual(ns.evidence.added, ['ns1.atacante.net']);
  });

  it('domain expiry tiers 60/30/14/7 days and expired', async () => {
    const cases = [[61, null], [59, 'LOW'], [29, 'MEDIUM'], [13, 'HIGH'], [6, 'CRITICAL'], [-2, 'CRITICAL']];
    for (const [d, sev] of cases) {
      const r = await watch(fixture({ rdap: { expiresInDays: d } }));
      const a = r.alerts.find(x => x.type === 'domain-expiry');
      if (sev === null) assert.equal(a, undefined, `${d} days`);
      else { assert.equal(a && a.severity, sev, `${d} days`); if (d < 0) assert.match(a.title, /EXPIRED/); }
    }
  });

  it('e-mail security: DMARC removed, MX changed, DKIM removed, MTA-STS downgraded => alerts', async () => {
    const first = await watch(fixture());
    const r = await watch(fixture({ email: { dmarc: null, mx: [{ priority: 10, exchange: 'mail.otro.net.' }], dkim: null }, policyMode: 'testing' }), [asEntry(first.observation)]);
    const byTitle = (re) => r.alerts.find(a => re.test(a.title));
    assert.equal(byTitle(/DMARC record removed/).severity, 'HIGH');
    assert.equal(byTitle(/DMARC record removed/).type, 'email-security-drift');
    assert.equal(r.alerts.find(a => a.type === 'mx-changed').severity, 'HIGH');
    assert.equal(byTitle(/DKIM selector s1 removed/).severity, 'HIGH');
    assert.equal(byTitle(/MTA-STS mode downgraded/).severity, 'HIGH');
    assert.equal(r.observation.accepted, false);
  });

  it('contact change alerts only when the registry does not redact it; unknown TLD is UNEXECUTED', async () => {
    const first = await watch(fixture());
    const r = await watch(fixture({ rdap: { registrant: { fn: 'Otra Persona', email: 'nuevo@gmail.com' } } }), [asEntry(first.observation)]);
    assert.ok(types(r.alerts).includes('domain-contact-changed:HIGH'));
    const red = await watch(fixture({ rdap: { registrant: { fn: 'REDACTED FOR PRIVACY', email: 'REDACTED FOR PRIVACY' } } }));
    assert.equal(red.observation.rdap.contacts.registrant.redacted, true);
    const r2 = await watch(fixture({ rdap: { registrant: { fn: 'REDACTED FOR PRIVACY', email: 'REDACTED FOR PRIVACY' } } }), [asEntry(red.observation)]);
    assert.ok(!r2.alerts.some(a => a.type === 'domain-contact-changed'));
    const un = await dw.runDomainWatch({ provider: dw.fixtureProvider(fixture()), domain: 'cliente.example', previousEntries: [] });
    assert.equal(un.observation.rdap.status, 'UNEXECUTED');
    assert.equal(un.observation.accepted, false);
  });

  it('monitor run --rdap-fixture records the domain watch in the signed history (CLI wiring)', async () => {
    const d = tmp('mon-');
    const port = await new Promise((resolve) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); }); });
    const site = `https://localhost:${port}`;
    const obs = { schema: 'castle-gate/monitor-observation/v1', site_url: `${site}/`, site_host: `localhost:${port}`, observed_at: new Date().toISOString(), finished_at: new Date().toISOString(), tool_version: 'test', config: normalizeConfig({}), tls: { verified: { ok: true, authorized: true, chain: [] }, unverified: null }, cqs_controls: {}, pages: [], resources: [], script_inventory: [], dns: null, ct: { status: 'UNEXECUTED' }, blocklist: { status: 'UNEXECUTED' }, coverage: {}, notes: [] };
    const b = { schema: BASELINE_SCHEMA, site_url: obs.site_url, created_at: new Date().toISOString(), tool_version: 'test', config: obs.config, observation_sha256: canonicalHash(obs), observation: obs };
    const sig = signPayload(b, K.monitor.privPem);
    fs.writeFileSync(path.join(d, 'baseline.json'), JSON.stringify({ baseline: b, signature_base64: sig.signature_base64, key_id: sig.key_id }));
    const fixFile = path.join(d, 'rdap.json');
    const args = (f) => ['monitor', 'run', '--site-url', site, '--baseline', path.join(d, 'baseline.json'), '--state-dir', path.join(d, 'state'), '--key', K.monitor.priv,
      '--skip', 'http', '--skip', 'dns', '--skip', 'ct', '--skip', 'blocklist', '--rdap-fixture', f, '--rdap-domain', 'cliente.com.mx', '--dkim-selector', 's1'];
    fs.writeFileSync(fixFile, JSON.stringify(fixture()));
    let r = await quiet(() => runCli(args(fixFile)));
    assert.equal(r.code, 1, r.out); // site unreachable (HIGH) — not a CLI error
    fs.writeFileSync(fixFile, JSON.stringify(fixture({ rdap: { ns: ['ns1.atacante.net', 'ns2.atacante.net'] } })));
    r = await quiet(() => runCli(args(fixFile)));
    assert.equal(r.code, 1, r.out);
    const v = history.verifyStream(path.join(d, 'state'), `localhost_${port}`, K.monitor.pubPem);
    assert.equal(v.valid, true, v.errors.join('; '));
    assert.equal(v.parsed[0].observation.domain.accepted, true);
    assert.equal(v.parsed[1].observation.domain.accepted, false);
    assert.ok(v.parsed[1].alerts.some(a => a.type === 'domain-nameservers-changed' && a.severity === 'CRITICAL' && a.status === 'new'));
    // strict flags
    assert.equal((await quiet(() => runCli(args(fixFile).concat(['--rdap'])))).code, 3);
    assert.equal((await quiet(() => runCli(['monitor', 'run', '--site-url', site, '--baseline', 'x', '--state-dir', 'y', '--key', 'z', '--rdap-domain', 'a.mx']))).code, 3);
  });
});

// ---------------------------------------------------------------------------------------------
// Panel fixtures: signed history, seal, reports
// ---------------------------------------------------------------------------------------------

function siteObservation(nowMs, { tlsDays = 40, finishedAgoMs = 2000 } = {}) {
  return {
    schema: 'castle-gate/monitor-run/v1',
    baseline: { created_at: new Date(nowMs - 10 * DAY).toISOString(), observation_sha256: 'a'.repeat(64) },
    site: { observed_at: new Date(nowMs - finishedAgoMs - 9000).toISOString(), finished_at: new Date(nowMs - finishedAgoMs).toISOString(), tls: { verified: { ok: true, authorized: true, chain: [{ valid_to: new Date(nowMs + tlsDays * DAY + 3600000).toISOString(), issuer: 'CN=R11' }] } } },
    vulns: { matches: [{ key: 'lodash@4.17.20|GHSA-p6mc', group_id: 'GHSA-p6mc-m468-83gw', advisory_ids: ['CVE-2020-8203'], package: 'lodash', version: '4.17.20', severity: 'HIGH', summary: `Prototype pollution ${EVIL}`, fixed_versions: ['4.17.21'], kev: false }] },
    resolved_alerts: []
  };
}

function alert(type, severity, title, nowIso) {
  return { schema: 'castle-gate/monitor-alert/v1', dedup_key: `${type}:x`, type, severity, title, evidence: {}, standards: [], recommended_action: null, auto_action: 'none', site: 'x', first_seen: nowIso, last_seen: nowIso, occurrences: 1, status: 'new', id: crypto.randomBytes(8).toString('hex') };
}

async function setupPanelInputs() {
  const root = tmp('panel-');
  const stateDir = path.join(root, 'state');
  const nowMs = Date.now();
  // Client A: verified history with a malicious alert title, a domain watch and a shield stream.
  const dom = (await watch(fixture())).observation;
  const obsA = { ...siteObservation(nowMs), domain: dom };
  const iso = new Date(nowMs).toISOString();
  history.appendEntry(stateDir, 'cerrajeria.example', { kind: 'site-observation', observation: obsA, alerts: [alert('header-weakened', 'HIGH', `CSP weakened ${EVIL}`, iso), alert('new-vulnerability', 'HIGH', 'lodash', iso), alert('ct-new-certificate', 'INFO', 'info', iso)] }, K.monitor.privPem, { now: () => nowMs });
  for (const ago of [1500, 900, 2500]) {
    history.appendEntry(stateDir, 'shield-cerrajeria.example', { kind: 'shield-event', observation: { schema: slo.SHIELD_EVENT_SCHEMA, detected_at: new Date(nowMs - ago).toISOString(), event_type: 'brute-force-login' }, alerts: [] }, K.monitor.privPem, { now: () => nowMs });
  }
  // Client B: history that is tampered after signing.
  history.appendEntry(stateDir, 'novaura.example', { kind: 'site-observation', observation: siteObservation(nowMs), alerts: [] }, K.monitor.privPem, { now: () => nowMs });
  const hb = path.join(stateDir, 'streams', 'novaura.example', 'history.jsonl');
  fs.writeFileSync(hb, fs.readFileSync(hb, 'utf8').replace('"tool_version":null', '"tool_version":"x"'));

  // Seal for A, published as `seal issue --publish-dir` would.
  const sealDir = path.join(root, 'seals');
  fs.mkdirSync(path.join(sealDir, 'v1'), { recursive: true });
  fx.writeCertificate(path.join(root, 'cert.json'), K.gate);
  const sealed = seal.issueSealStatement({ site: SITE_A, certificatePath: path.join(root, 'cert.json'), gatePublicKeyPem: K.gate.pubPem, monitorState: fx.monitorState(SITE_A, K.monitor), monitorPublicKeyPem: K.monitor.pubPem, authorityPrivateKeyPem: K.authority.privPem, logPath: path.join(root, 'log.jsonl'), authorityBaseUrl: AUTHORITY });
  fs.writeFileSync(path.join(sealDir, 'v1', 'cerrajeria.example.json'), JSON.stringify(sealed.envelope));

  // Monthly report for A (signed twin + HTML) with the response time of the signed history.
  const month = new Date(nowMs).toISOString().slice(0, 7);
  fx.writeHistoryDir(path.join(root, 'mh'), SITE_A, month);
  fs.mkdirSync(path.join(root, 'certs'), { recursive: true });
  fx.writeCertificate(path.join(root, 'certs', 'c1.json'), K.gate);
  const reportsDir = path.join(root, 'reports');
  const rep = report.writeMonthlyReport({ site: SITE_A, month, historyPath: path.join(root, 'mh'), certificatesDir: path.join(root, 'certs'), gatePublicKeyPem: K.gate.pubPem, privateKeyPem: K.report.privPem, outPath: path.join(reportsDir, 'cerrajeria', `${month}.html`), sealEnvelope: sealed.envelope, authorityPublicKeyPem: K.authority.pubPem, monitorStateDir: stateDir, monitorPublicKeyPem: K.monitor.pubPem });
  // A forged report for B (signed with the wrong key) must be shown as "No verificado".
  report.writeMonthlyReport({ site: SITE_B, month, historyPath: (fx.writeHistoryDir(path.join(root, 'mhb'), SITE_B, month), path.join(root, 'mhb')), certificatesDir: path.join(root, 'certs'), gatePublicKeyPem: K.gate.pubPem, privateKeyPem: K.monitor.privPem, outPath: path.join(reportsDir, 'novaura', `${month}.html`) });

  const keysDir = path.join(root, 'keys');
  fs.mkdirSync(keysDir);
  for (const k of ['monitor', 'authority', 'report']) fs.copyFileSync(K[k].pub, path.join(keysDir, `${k}.pem`));
  const clients = { schema: panel.CLIENTS_SCHEMA, clients: [
    { id: 'cerrajeria', name: `Cerrajería Milán <script>alert(1)</script>`, site: SITE_A, monitor_key: 'keys/monitor.pem', seal_authority_key: 'keys/authority.pem', report_key: 'keys/report.pem' },
    { id: 'novaura', name: 'Nova Aura', site: SITE_B, monitor_key: 'keys/monitor.pem', seal_authority_key: 'keys/authority.pem', report_key: 'keys/report.pem' }
  ] };
  fs.writeFileSync(path.join(root, 'clients.json'), JSON.stringify(clients, null, 2));
  return { root, stateDir, sealDir, reportsDir, month, rep, nowMs, out: path.join(root, 'out') };
}

function buildArgs(p, extra = []) {
  return ['panel', 'build', '--clients', path.join(p.root, 'clients.json'), '--state-dir', p.stateDir, '--seal-dir', p.sealDir, '--reports-dir', p.reportsDir, '--out', p.out].concat(extra);
}

function loadClientOut(p, id) {
  const m = JSON.parse(fs.readFileSync(path.join(p.out, 'operator-manifest.json'), 'utf8'));
  const c = m.clients.find(x => x.id === id);
  const dir = path.join(p.out, 'public', c.slug);
  return { manifest: m, entry: c, dir, html: fs.readFileSync(path.join(dir, 'index.html'), 'utf8'), status: JSON.parse(fs.readFileSync(path.join(dir, 'status.json'), 'utf8')) };
}

describe('client panel (castle-gate panel build)', () => {
  let P;
  before(async () => {
    P = await setupPanelInputs();
    const r = await quiet(() => runCli(buildArgs(P)));
    assert.equal(r.code, 1, `a client has an unverified block => exit 1\n${r.out}`);
  });

  it('builds one private folder per client with distinct random slugs and an operator-only manifest', () => {
    const a = loadClientOut(P, 'cerrajeria');
    const b = loadClientOut(P, 'novaura');
    assert.match(a.entry.slug, panel.SLUG_RE);
    assert.match(b.entry.slug, panel.SLUG_RE);
    assert.notEqual(a.entry.slug, b.entry.slug);
    for (const f of ['index.html', 'status.json', 'panel.js', 'panel.css']) assert.ok(fs.existsSync(path.join(a.dir, f)), f);
    assert.ok(!fs.existsSync(path.join(P.out, 'public', 'operator-manifest.json')), 'manifest must live outside public/');
    assert.equal(fs.statSync(path.join(P.out, 'operator-manifest.json')).mode & 0o077, 0, 'manifest is private to the operator');
    const landing = fs.readFileSync(path.join(P.out, 'public', 'index.html'), 'utf8');
    assert.ok(!landing.includes(a.entry.slug) && !landing.includes('cerrajeria'), 'landing page must not list clients');
    assert.match(fs.readFileSync(path.join(P.out, 'public', 'robots.txt'), 'utf8'), /Disallow: \//);
  });

  it('slugs are stable across builds and rotate on request (old folders removed)', async () => {
    const before1 = loadClientOut(P, 'cerrajeria').entry.slug;
    await quiet(() => runCli(buildArgs(P)));
    assert.equal(loadClientOut(P, 'cerrajeria').entry.slug, before1);
    await quiet(() => runCli(buildArgs(P, ['--rotate-slugs'])));
    const after1 = loadClientOut(P, 'cerrajeria').entry.slug;
    assert.notEqual(after1, before1);
    assert.ok(!fs.existsSync(path.join(P.out, 'public', before1)));
    assert.equal(panel.generateSlug().length, 26);
  });

  it('status.json follows the documented schema and carries verified data only', () => {
    const { status: s, html } = loadClientOut(P, 'cerrajeria');
    assert.equal(s.schema, panel.PANEL_STATUS_SCHEMA);
    for (const k of ['client', 'generated_at', 'poll_seconds', 'overall', 'seal', 'monitor', 'response_time', 'releases', 'reports', 'content_sha256']) assert.ok(k in s, k);
    assert.equal(s.poll_seconds, 60);
    assert.ok(['ok', 'attention', 'critical', 'unverified'].includes(s.overall.level));
    assert.equal(s.overall.level, 'attention'); // one HIGH alert + one HIGH vulnerability
    assert.equal(s.seal.verified, true);
    assert.equal(s.seal.state, 'PROTECTED');
    assert.equal(s.seal.level, 'C4');
    assert.equal(s.monitor.verified, true);
    assert.ok(s.monitor.tls_days_left === 40 || s.monitor.tls_days_left === 39, String(s.monitor.tls_days_left));
    assert.deepEqual(s.monitor.alerts.counts, { critical: 0, high: 1, medium: 0, low: 0 });
    assert.equal(s.monitor.alerts.open[0].type, 'header-weakened');
    assert.ok(s.monitor.alerts.open[0].plain && s.monitor.alerts.open[0].doing);
    assert.equal(s.monitor.domain.name, 'cliente.com.mx');
    assert.equal(s.monitor.domain.transfer_lock, true);
    assert.equal(s.monitor.vulnerabilities.open[0].package, 'lodash');
    assert.equal(s.monitor.vulnerabilities.open[0].fix.state, 'evaluating');
    assert.equal(s.response_time.verified, true);
    assert.equal(s.response_time.monitor.p50_seconds, 2);
    assert.equal(s.response_time.monitor.target_seconds, 60);
    assert.equal(s.response_time.monitor.met, true);
    assert.equal(s.response_time.shield.samples, 3);
    assert.equal(s.response_time.shield.p50_seconds, 1.5);
    assert.equal(s.response_time.shield.p95_seconds, 2.5);
    assert.equal(s.response_time.shield.target_seconds, 5);
    assert.equal(s.reports.length, 1);
    assert.equal(s.reports[0].verified, true);
    assert.equal(s.reports[0].payload_sha256, P.rep.payload_sha256);
    assert.ok(html.includes(P.rep.payload_sha256), 'signed-twin hash shown in the panel');
    assert.ok(fs.existsSync(path.join(loadClientOut(P, 'cerrajeria').dir, s.reports[0].html)));
    assert.match(s.content_sha256, /^[0-9a-f]{64}$/);
  });

  it('tampered monitor history => "No verificado" for that block, never green', () => {
    const { status: s, html, entry } = loadClientOut(P, 'novaura');
    assert.equal(s.monitor.verified, false);
    assert.equal(s.monitor.state, 'unverified');
    assert.equal(s.monitor.tls_days_left, null);
    assert.deepEqual(s.monitor.alerts.open, []);
    assert.equal(s.response_time.verified, false);
    assert.notEqual(s.overall.level, 'ok');
    assert.equal(s.overall.level, 'unverified');
    assert.ok(entry.unverified_blocks.includes('monitor:unverified'));
    assert.equal(s.reports[0].verified, false, 'report signed with the wrong key');
    assert.ok(!fs.existsSync(path.join(loadClientOut(P, 'novaura').dir, 'reports')), 'unverified report is not published');
    const dom = new JSDOM(html).window.document;
    const mon = dom.getElementById('h-mon').closest('section');
    assert.match(mon.textContent, /No verificado/);
    assert.ok(!mon.querySelector('[data-level="ok"]'));
    assert.equal(dom.querySelector('.pill').getAttribute('data-level'), 'unverified');
  });

  it('escapes every input (malicious alert text, client name, advisory summary)', () => {
    const { html, status } = loadClientOut(P, 'cerrajeria');
    assert.ok(!html.includes(EVIL), 'raw HTML from an alert must never reach the page');
    assert.ok(!html.includes('<script>alert(1)</script>'));
    assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
    assert.ok(html.includes('Cerrajería Milán &lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.equal(status.client.name, 'Cerrajería Milán <script>alert(1)</script>'); // JSON data; rendered with textContent only
    const doc = new JSDOM(html).window.document;
    assert.equal(doc.querySelectorAll('img').length, 0);
  });

  it('strict CSP, no inline script or style, SRI on panel.js/panel.css, no third-party URL', () => {
    const { html, dir } = loadClientOut(P, 'cerrajeria');
    const doc = new JSDOM(html).window.document;
    const csp = doc.querySelector('meta[http-equiv="Content-Security-Policy"]').getAttribute('content');
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /script-src 'self'(;|$)/);
    assert.match(csp, /style-src 'self'(;|$)/);
    assert.match(csp, /connect-src 'self'/);
    assert.match(csp, /require-trusted-types-for 'script'/);
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/);
    const scripts = Array.from(doc.querySelectorAll('script'));
    assert.equal(scripts.length, 1);
    assert.equal(scripts[0].getAttribute('src'), 'panel.js');
    assert.equal(scripts[0].textContent.trim(), '');
    const sri = (f) => `sha384-${crypto.createHash('sha384').update(fs.readFileSync(path.join(dir, f))).digest('base64')}`;
    assert.equal(scripts[0].getAttribute('integrity'), sri('panel.js'));
    assert.equal(doc.querySelector('link[rel="stylesheet"]').getAttribute('integrity'), sri('panel.css'));
    assert.equal(doc.querySelectorAll('style').length, 0);
    assert.equal(doc.querySelectorAll('[style]').length, 0);
    for (const el of doc.querySelectorAll('*')) for (const a of el.getAttributeNames()) assert.ok(!/^on/i.test(a), `inline handler ${a}`);
    const urls = Array.from(doc.querySelectorAll('[href],[src]')).map(el => el.getAttribute('href') || el.getAttribute('src'));
    for (const u of urls) assert.ok(!/^https?:/i.test(u) || u.startsWith(AUTHORITY), `unexpected external URL ${u}`);
    assert.ok(doc.querySelector('header svg[role="img"] title'), 'guardian mark in the header');
    assert.equal(doc.documentElement.getAttribute('lang'), 'es');
  });

  it('panel.js polls its own status.json and updates in place with text only', async () => {
    const { html, dir, status } = loadClientOut(P, 'cerrajeria');
    const dom = new JSDOM(html, { url: 'https://panel.grupocastillo.lat/x/', runScripts: 'outside-only', pretendToBeVisual: true });
    const w = dom.window;
    const calls = [];
    const intervals = [];
    w.setInterval = (fn, ms) => { intervals.push({ fn, ms }); return intervals.length; };
    w.clearInterval = () => {};
    const changed = JSON.parse(JSON.stringify(status));
    changed.overall = { level: 'critical', label: `Atención urgente ${EVIL}`, text: 'x' };
    changed.monitor.alerts.counts.critical = 3;
    changed.content_sha256 = 'f'.repeat(64);
    w.fetch = async (url, init) => { calls.push({ url, init }); return { ok: true, text: async () => JSON.stringify(changed) }; };
    w.eval(fs.readFileSync(path.join(dir, 'panel.js'), 'utf8'));
    const poll = intervals.find(i => i.ms === 60000);
    assert.ok(poll, 'polls every 60 s');
    poll.fn();
    await new Promise(r => setTimeout(r, 20));
    assert.equal(calls[0].url, 'status.json');
    assert.equal(calls[0].init.credentials, 'same-origin');
    assert.equal(calls[0].init.redirect, 'error');
    const d = w.document;
    assert.equal(d.querySelector('.pill').getAttribute('data-level'), 'critical');
    assert.equal(d.querySelector('[data-bind="overall.label"]').textContent, `Atención urgente ${EVIL}`);
    assert.equal(d.querySelectorAll('img').length, 0, 'text only, never parsed as HTML');
    assert.equal(d.querySelector('[data-bind="alerts.critical"]').textContent, '3');
    assert.equal(d.querySelector('[data-role="update-banner"]').hidden, false);
    // A status.json for another site is ignored.
    const other = { ...changed, client: { ...changed.client, site: 'https://otro.example' }, overall: { level: 'ok', label: 'Todo en orden', text: '' } };
    w.fetch = async () => ({ ok: true, text: async () => JSON.stringify(other) });
    poll.fn();
    await new Promise(r => setTimeout(r, 20));
    assert.equal(d.querySelector('.pill').getAttribute('data-level'), 'critical');
  });

  it('rejects bad clients files and strict flags', async () => {
    const bad = path.join(P.root, 'bad-clients.json');
    fs.writeFileSync(bad, JSON.stringify({ schema: panel.CLIENTS_SCHEMA, clients: [{ id: 'x', name: 'X', site: SITE_A, monitor_key: 'keys/monitor.pem', seal_authority_key: 'keys/authority.pem', report_key: 'keys/report.pem', password: 'no' }] }));
    let r = await quiet(() => runCli(['panel', 'build', '--clients', bad, '--state-dir', P.stateDir, '--out', path.join(P.root, 'o2')]));
    assert.equal(r.code, 3);
    assert.match(r.out, /unknown key/);
    r = await quiet(() => runCli(['panel', 'build', '--clients', 'a', '--state-dir', 'b', '--out', 'c', '--bogus']));
    assert.equal(r.code, 3);
    r = await quiet(() => runCli(['panel', 'build', '--state-dir', 'b', '--out', 'c']));
    assert.equal(r.code, 3);
    r = await quiet(() => runCli(['panel', 'nope']));
    assert.equal(r.code, 3);
  });
});

// ---------------------------------------------------------------------------------------------
// Dragon guard, notice, security.txt, monthly report
// ---------------------------------------------------------------------------------------------

describe('guardia dragón, notice and security.txt', () => {
  it('guardian SVG is valid XML and accessible (role, title, desc, aria-labelledby)', () => {
    const svg = guardian.guardianSvg({ size: 64, background: true, standalone: true });
    const doc = new JSDOM(svg, { contentType: 'image/svg+xml' }).window.document;
    assert.equal(doc.getElementsByTagName('parsererror').length, 0);
    const root = doc.documentElement;
    assert.equal(root.tagName, 'svg');
    assert.equal(root.getAttribute('role'), 'img');
    const ids = root.getAttribute('aria-labelledby').split(' ');
    for (const id of ids) assert.ok(doc.getElementById(id), id);
    assert.match(doc.getElementById(ids[0]).textContent, /Guardia dragón/);
    assert.equal(doc.getElementsByTagName('path').length, guardian.GUARDIAN_PATHS.length);
    for (const p of doc.getElementsByTagName('path')) assert.ok(/#c9a227/i.test(p.getAttribute('fill') + p.getAttribute('stroke')));
    const deco = guardian.guardianSvg({ decorative: true });
    assert.match(deco, /aria-hidden="true"/);
    assert.doesNotMatch(deco, /<title/);
    assert.doesNotMatch(guardian.guardianSvg({ title: '<x>' }), /<x>/);
  });

  it('seal widget --style guardian: expanded card with the mark, only for a verified statement', async () => {
    const d = tmp('wg-');
    fx.writeCertificate(path.join(d, 'cert.json'), K.gate);
    const res = seal.issueSealStatement({ site: SITE_A, certificatePath: path.join(d, 'cert.json'), gatePublicKeyPem: K.gate.pubPem, monitorState: fx.monitorState(SITE_A, K.monitor), monitorPublicKeyPem: K.monitor.pubPem, authorityPrivateKeyPem: K.authority.privPem, logPath: path.join(d, 'log.jsonl'), authorityBaseUrl: AUTHORITY });
    const src = seal.widget.buildWidgetSource({ authorityOrigin: AUTHORITY, authorityPublicKeyPem: K.authority.pubPem, style: 'guardian' }).source;
    const run = async (pageUrl) => {
      const dom = new JSDOM('<!doctype html><body><div data-castle-seal></div></body>', { url: pageUrl, runScripts: 'outside-only' });
      Object.defineProperty(dom.window, 'crypto', { value: webcrypto, configurable: true });
      dom.window.TextDecoder = TextDecoder;
      dom.window.fetch = async () => ({ ok: true, text: async () => JSON.stringify(res.envelope) });
      dom.window.eval(src);
      const out = await dom.window.CastleSeal.ready;
      const host = dom.window.document.querySelector('[data-castle-seal]');
      return { out, host, badge: (host.shadowRoot || host).querySelector('.s') };
    };
    const ok = await run(`${SITE_A}/`);
    assert.equal(ok.out.state, 'protected');
    assert.equal(ok.host.getAttribute('data-castle-seal-variant'), 'guardian');
    assert.match(ok.badge.getAttribute('class'), /\bgx\b/);
    assert.match(ok.badge.textContent, /Protegido por Castle Gate · C4 · verificado/);
    assert.match(ok.badge.textContent, /Sitio vigilado por Castle Gate/);
    assert.equal(ok.badge.querySelectorAll('svg path').length, guardian.GUARDIAN_PATHS.length);
    const copy = await run('https://copia.example/');
    assert.equal(copy.out.state, 'unverified');
    assert.match(copy.badge.textContent, /No verificado/);
    assert.doesNotMatch(copy.badge.textContent, /vigilado/);
    assert.throws(() => seal.widget.buildWidgetSource({ authorityOrigin: AUTHORITY, authorityPublicKeyPem: K.authority.pubPem, style: 'dragon' }), /Unknown widget style/);
    const outDir = path.join(d, 'w');
    let r = await quiet(() => runCli(['seal', 'widget', '--authority', AUTHORITY, '--authority-key', K.authority.pub, '--out-dir', outDir, '--style', 'guardian']));
    assert.equal(r.code, 0, r.out);
    assert.ok(fs.existsSync(path.join(outDir, 'guardian.svg')));
    r = await quiet(() => runCli(['seal', 'widget', '--authority', AUTHORITY, '--authority-key', K.authority.pub, '--out-dir', outDir, '--style', 'x']));
    assert.equal(r.code, 3);
  });

  it('notice snippet links to the public verification page, no script or style', async () => {
    const f = path.join(tmp('nt-'), 'aviso.html');
    const r = await quiet(() => runCli(['panel', 'notice', '--site', SITE_A, '--authority', AUTHORITY, '--out', f]));
    assert.equal(r.code, 0, r.out);
    const html = fs.readFileSync(f, 'utf8');
    const a = new JSDOM(html).window.document.querySelector('a.castle-gate-vigilado');
    assert.equal(a.getAttribute('href'), `${AUTHORITY}/v/cerrajeria.example.html`);
    assert.equal(a.getAttribute('rel'), 'noopener noreferrer');
    assert.match(a.textContent, /Sitio vigilado por Castle Gate/);
    assert.doesNotMatch(html, /<script|style=/i);
  });

  it('security.txt (RFC 9116): required fields valid; contact must come from the operator', async () => {
    const d = tmp('st-');
    const f = path.join(d, 'security.txt');
    let r = await quiet(() => runCli(['panel', 'securitytxt', '--site', SITE_A, '--contact', 'seguridad@grupocastillo.lat', '--contact', 'https://grupocastillo.lat/seguridad', '--expires', '180d', '--policy', 'https://grupocastillo.lat/politica', '--out', f]));
    assert.equal(r.code, 0, r.out);
    const parsed = panel.securityTxt.parseSecurityTxt(fs.readFileSync(f, 'utf8'));
    assert.deepEqual(parsed.errors, []);
    assert.deepEqual(parsed.fields.Contact, ['mailto:seguridad@grupocastillo.lat', 'https://grupocastillo.lat/seguridad']);
    assert.equal(parsed.fields.Expires.length, 1);
    assert.match(parsed.fields.Expires[0], /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    const exp = Date.parse(parsed.fields.Expires[0]);
    assert.ok(exp > Date.now() && exp - Date.now() <= 366 * DAY);
    assert.deepEqual(parsed.fields.Canonical, [`${SITE_A}/.well-known/security.txt`]);
    assert.deepEqual(parsed.fields['Preferred-Languages'], ['es, en']);
    assert.deepEqual(parsed.fields.Policy, ['https://grupocastillo.lat/politica']);
    r = await quiet(() => runCli(['panel', 'securitytxt', '--site', SITE_A, '--expires', '30d', '--out', f]));
    assert.equal(r.code, 3, 'no contact => refused');
    assert.throws(() => panel.securityTxt.buildSecurityTxt({ site: SITE_A, contacts: ['http://inseguro.example'], expires: '30d' }), /Contact/);
    assert.throws(() => panel.securityTxt.buildSecurityTxt({ site: SITE_A, contacts: ['a@b.mx'], expires: '400d' }), /one year/);
    assert.throws(() => panel.securityTxt.buildSecurityTxt({ site: SITE_A, contacts: ['a@b.mx'], expires: '2020-01-01' }), /future/);
    assert.throws(() => panel.securityTxt.buildSecurityTxt({ site: SITE_A, contacts: ['a@b.mx\nContact: mailto:x@evil.example'], expires: '30d' }), /single/);
  });

  it('monthly report: dragon-guard header and response_time from the verified signed history', async () => {
    const p = await setupPanelInputs();
    const html = fs.readFileSync(p.rep.html_path, 'utf8');
    assert.match(html, /<svg[^>]+role="img"[^>]+aria-labelledby="cg-report-mark-t cg-report-mark-d"/);
    assert.match(html, /Guardia dragón de Castle Gate/);
    const rt = p.rep.data.response_time;
    assert.equal(rt.verified, true);
    assert.equal(rt.monitor.samples, 1);
    assert.equal(rt.monitor.p50_seconds, 2);
    assert.equal(rt.monitor.p95_seconds, 2);
    assert.equal(rt.shield.p95_seconds, 2.5);
    assert.match(html, /Tiempo de respuesta/);
    // Unverifiable signed history => no numbers, flagged.
    const bad = report.buildMonthlyReportData({ site: SITE_B, month: p.month, historyPath: path.join(p.root, 'mhb'), now: Date.now(), monitorStateDir: p.stateDir, monitorPublicKeyPem: K.monitor.pubPem });
    assert.equal(bad.response_time.verified, false);
    assert.equal(bad.response_time.monitor, undefined);
    // Percentiles (nearest rank) and targets.
    assert.equal(slo.percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 95), 10);
    assert.equal(slo.percentile([1, 2, 3, 4], 50), 2);
    assert.deepEqual(slo.SLO_TARGETS, { monitor: 60, shield: 5 });
  });
});
