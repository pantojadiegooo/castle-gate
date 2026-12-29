/**
 * Castle Security & Quality Gate — Operator Report Ingestion Suite
 *
 * Lighthouse LHR, CrUX queryRecord and SARIF 2.1.0 reports are only read from operator flags,
 * validated strictly (malformed / wrong host / wrong commit / duplicate => exit 3), mapped to CQS
 * controls and bound into the signed evidence by SHA-256. Missing or stale reports never PASS.
 * All fixtures are synthetic and written by the test (no network).
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const gate = require('../castle-gate/index');
const { runCli, parseArgs } = require('../castle-gate/cli/bin');
const { buildScanArgs } = require('../castle-gate/cli/action');
const { mapDependencyAuditToControl, assessLockfileIntegrity } = require('../castle-gate/evidence/ingestion/dependency-controls');

const SITE = 'https://example.com';
let WORK;

function tmp(prefix) {
  return fs.mkdtempSync(path.join(WORK, prefix));
}

function writeJson(dir, name, obj) {
  const p = path.join(dir, name);
  fs.writeFileSync(p, typeof obj === 'string' ? obj : JSON.stringify(obj));
  return p;
}

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

function makeTarget() {
  const dir = tmp('target-');
  fs.writeFileSync(path.join(dir, 'index.js'), 'module.exports = function add(a, b) { return a + b; };\n');
  return dir;
}

function audit(id, score, extra = {}) {
  return { id, score, scoreDisplayMode: 'binary', ...extra };
}

function metric(id, numericValue) {
  return { id, score: 1, scoreDisplayMode: 'numeric', numericValue };
}

/** Minimal valid Lighthouse 12 navigation LHR. */
function lhr({ lcp = 1800, cls = 0.02, tbt = 90, url = `${SITE}/`, fetchTime = new Date().toISOString(), throttlingMethod = 'simulate', audits = {}, ...top } = {}) {
  return {
    lighthouseVersion: '12.2.1',
    requestedUrl: url,
    mainDocumentUrl: url,
    finalDisplayedUrl: url,
    fetchTime,
    gatherMode: 'navigation',
    configSettings: { formFactor: 'mobile', throttlingMethod, throttling: { rttMs: 150, throughputKbps: 1638.4, cpuSlowdownMultiplier: 4, requestLatencyMs: 562.5, downloadThroughputKbps: 1474.56 } },
    audits: {
      'largest-contentful-paint': metric('largest-contentful-paint', lcp),
      'cumulative-layout-shift': metric('cumulative-layout-shift', cls),
      'total-blocking-time': metric('total-blocking-time', tbt),
      'uses-text-compression': audit('uses-text-compression', 1, { scoreDisplayMode: 'metricSavings' }),
      'color-contrast': audit('color-contrast', 1),
      'target-size': audit('target-size', 1),
      'viewport': audit('viewport', 1),
      'errors-in-console': audit('errors-in-console', 1, { details: { items: [] } }),
      ...audits
    },
    ...top
  };
}

function controlStatus(execution, id) {
  for (const d of execution.cqs_result.domains) {
    for (const sub of d.subcriteria) {
      for (const c of sub.controls) if (c.control_id === id) return c.status;
    }
  }
  return undefined;
}

async function scan(extraArgs, { level = 'C4', dir } = {}) {
  const target = dir || makeTarget();
  const out = tmp('out-');
  let info = null;
  const code = await runCli(['scan', '--dir', target, '--level', level, '--offline', '--json', '--output-dir', out, ...extraArgs], {
    onScanComplete: (i) => { info = i; }
  });
  return { code, info, out, execution: info && info.execution };
}

function sarifLog(driver, results, extraRun = {}) {
  return { $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{ tool: { driver }, results, ...extraRun }] };
}

const SEMGREP_DRIVER = {
  name: 'Semgrep OSS',
  semanticVersion: '1.90.0',
  rules: [
    { id: 'javascript.express.security.audit.xss.direct-response-write', defaultConfiguration: { level: 'error' }, properties: { tags: ['CWE-79: Improper Neutralization of Input During Web Page Generation (\'Cross-site Scripting\')', 'OWASP-A03:2021 - Injection'] } },
    { id: 'javascript.sequelize.security.audit.sequelize-injection-express', defaultConfiguration: { level: 'error' }, properties: { tags: ['CWE-89: Improper Neutralization of Special Elements used in an SQL Command (\'SQL Injection\')', 'OWASP-A03:2021 - Injection'] } }
  ]
};
const GITLEAKS_DRIVER = { name: 'gitleaks', semanticVersion: '8.18.4', rules: [{ id: 'aws-access-token', shortDescription: { text: 'AWS access token' } }] };

let silence;
before(() => {
  WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-ingest-'));
  // The CLI prints its report; keep the test output readable.
  silence = { log: console.log, error: console.error };
  console.log = () => {};
  console.error = () => {};
});
after(() => {
  console.log = silence.log;
  console.error = silence.error;
  fs.rmSync(WORK, { recursive: true, force: true });
});

describe('Castle Gate — operator report ingestion', () => {

  describe('1. Lighthouse LHR', () => {
    it('good runs => lab PER controls PASS (median of runs); INP uses the documented TBT proxy', async () => {
      const dir = tmp('lhr-good-');
      writeJson(dir, 'run1.json', lhr({ lcp: 1700 }));
      writeJson(dir, 'run2.json', lhr({ lcp: 1900 }));
      writeJson(dir, 'run3.json', lhr({ lcp: 6000 })); // outlier: the median ignores it
      const { code, execution } = await scan(['--lighthouse', dir, '--site-url', SITE]);
      assert.notStrictEqual(code, 3);
      for (const id of ['PER-01.1', 'PER-02.1', 'PER-03.1', 'PER-04.3', 'ACC-03.1', 'UX-02.2']) {
        assert.strictEqual(controlStatus(execution, id), 'PASS', id);
      }
      const raw = execution.evidence_package.evidence;
      assert.strictEqual(raw['PER-01.1'].numeric_value, 1900);
      assert.match(raw['PER-02.1'].details, /Total Blocking Time is used as the lab proxy/);
      assert.strictEqual(raw['PER-02.1'].proxy_metric, 'total-blocking-time');
      // target-size passing (24px) does not prove the 48px Castle standard; no uses-http2 audit in LH12.
      assert.notStrictEqual(controlStatus(execution, 'UX-02.1'), 'PASS');
      assert.strictEqual(controlStatus(execution, 'PER-04.4'), 'UNEXECUTED');
    });

    it('slow LCP => PER-01.1 FAIL', async () => {
      const dir = tmp('lhr-slow-');
      const p = writeJson(dir, 'slow.json', lhr({ lcp: 5200 }));
      const { execution } = await scan(['--lighthouse', p, '--site-url', SITE]);
      assert.strictEqual(controlStatus(execution, 'PER-01.1'), 'FAIL');
      assert.match(execution.evidence_package.evidence['PER-01.1'].details, /poor/);
    });

    it('LCP between 2.5s and 4s follows the registry (non-compliant => FAIL)', async () => {
      const p = writeJson(tmp('lhr-ni-'), 'ni.json', lhr({ lcp: 3100 }));
      const { execution } = await scan(['--lighthouse', p, '--site-url', SITE]);
      assert.strictEqual(controlStatus(execution, 'PER-01.1'), 'FAIL');
    });

    it('stale report => UNEXECUTED (never PASS)', async () => {
      const p = writeJson(tmp('lhr-stale-'), 'stale.json', lhr({ fetchTime: new Date(Date.now() - 48 * 36e5).toISOString() }));
      const { execution } = await scan(['--lighthouse', p, '--site-url', SITE]);
      for (const id of ['PER-01.1', 'PER-02.1', 'PER-03.1']) assert.strictEqual(controlStatus(execution, id), 'UNEXECUTED', id);
      assert.match(execution.evidence_package.evidence['PER-01.1'].details, /stale/);
      // A larger operator max age accepts the same report.
      const again = await scan(['--lighthouse', p, '--site-url', SITE, '--report-max-age-hours', '72']);
      assert.strictEqual(controlStatus(again.execution, 'PER-01.1'), 'PASS');
    });

    it('unthrottled lab run (throttlingMethod "provided") is not lab evidence => UNEXECUTED', async () => {
      const p = writeJson(tmp('lhr-unthrottled-'), 'fast.json', lhr({ throttlingMethod: 'provided' }));
      const { execution } = await scan(['--lighthouse', p, '--site-url', SITE]);
      assert.strictEqual(controlStatus(execution, 'PER-01.1'), 'UNEXECUTED');
      assert.strictEqual(controlStatus(execution, 'ACC-03.1'), 'PASS');
    });

    it('host mismatch, missing --site-url, http URLs, runtimeError and duplicates => exit 3', async () => {
      const dir = tmp('lhr-bad-');
      const good = writeJson(dir, 'good.json', lhr());
      const other = writeJson(dir, 'other.json', lhr({ url: 'https://attacker.example.net/' }));
      const plain = writeJson(dir, 'plain.json', lhr({ url: 'http://example.com/' }));
      const failed = writeJson(dir, 'failed.json', lhr({ runtimeError: { code: 'NO_FCP', message: 'no paint' } }));
      const old = writeJson(dir, 'old.json', lhr({ lighthouseVersion: '9.6.8' }));
      const dup = path.join(dir, 'dup.json');
      fs.copyFileSync(good, dup);
      assert.strictEqual((await scan(['--lighthouse', other, '--site-url', SITE])).code, 3);
      assert.strictEqual((await scan(['--lighthouse', good])).code, 3);
      assert.strictEqual((await scan(['--lighthouse', plain, '--site-url', SITE])).code, 3);
      assert.strictEqual((await scan(['--lighthouse', failed, '--site-url', SITE])).code, 3);
      assert.strictEqual((await scan(['--lighthouse', old, '--site-url', SITE])).code, 3);
      assert.strictEqual((await scan(['--lighthouse', good, '--lighthouse', dup, '--site-url', SITE])).code, 3);
      assert.strictEqual((await scan(['--lighthouse', good, '--site-url', 'http://example.com'])).code, 3);
      assert.strictEqual((await scan(['--lighthouse', writeJson(dir, 'junk.json', '{not json'), '--site-url', SITE])).code, 3);
    });

    it('a console error with a server stack trace => SEC-05.2 FAIL (never PASS from Lighthouse)', async () => {
      const leak = { description: 'Uncaught Error: boom\n    at handler (/app/server/routes.js:12:9)', source: 'exception' };
      const p = writeJson(tmp('lhr-leak-'), 'leak.json', lhr({ audits: { 'errors-in-console': audit('errors-in-console', 0, { details: { items: [leak] } }) } }));
      const { execution } = await scan(['--lighthouse', p, '--site-url', SITE]);
      assert.strictEqual(controlStatus(execution, 'SEC-05.2'), 'FAIL');
      const clean = await scan(['--lighthouse', writeJson(tmp('lhr-clean-'), 'c.json', lhr()), '--site-url', SITE]);
      assert.notStrictEqual(controlStatus(clean.execution, 'SEC-05.2'), 'PASS');
    });
  });

  describe('2. CrUX field data', () => {
    it('NOT_FOUND => field controls N/A ("insufficient real-user traffic in CrUX")', async () => {
      const p = writeJson(tmp('crux-nf-'), 'crux.json', { error: { code: 404, message: 'chrome ux report data not found', status: 'NOT_FOUND' } });
      const { execution } = await scan(['--crux', p, '--site-url', SITE]);
      for (const id of ['PER-01.2', 'PER-02.2', 'PER-03.2']) assert.strictEqual(controlStatus(execution, id), 'N/A', id);
      assert.match(execution.evidence_package.evidence['PER-01.2'].na_reason, /insufficient real-user traffic in CrUX/);
    });

    it('record p75 vs Core Web Vitals thresholds; wrong origin => exit 3', async () => {
      const d = new Date(Date.now() - 2 * 864e5);
      const day = { year: d.getUTCFullYear(), month: d.getUTCMonth() + 1, day: d.getUTCDate() };
      const record = (origin) => ({
        record: {
          key: { origin },
          metrics: {
            largest_contentful_paint: { percentiles: { p75: 2100 } },
            interaction_to_next_paint: { percentiles: { p75: 350 } },
            cumulative_layout_shift: { percentiles: { p75: '0.04' } }
          },
          collectionPeriod: { firstDate: { year: 2020, month: 1, day: 1 }, lastDate: day }
        }
      });
      const dir = tmp('crux-rec-');
      const { execution } = await scan(['--crux', writeJson(dir, 'ok.json', record(SITE)), '--site-url', SITE]);
      assert.strictEqual(controlStatus(execution, 'PER-01.2'), 'PASS');
      assert.strictEqual(controlStatus(execution, 'PER-02.2'), 'FAIL');
      assert.strictEqual(controlStatus(execution, 'PER-03.2'), 'PASS');
      assert.strictEqual((await scan(['--crux', writeJson(dir, 'other.json', record('https://other.example.org')), '--site-url', SITE])).code, 3);
      assert.strictEqual((await scan(['--crux', writeJson(dir, 'shape.json', { foo: 1 }), '--site-url', SITE])).code, 3);
    });
  });

  describe('3. SARIF 2.1.0', () => {
    it('gitleaks SARIF with one result => SEC-05.1 FAIL, GB-02 triggered, BLOCKED', async () => {
      const p = writeJson(tmp('sarif-leak-'), 'gitleaks.sarif', sarifLog(GITLEAKS_DRIVER, [{
        ruleId: 'aws-access-token', level: 'error', message: { text: 'AWS key AKIA... found' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'config.js' }, region: { startLine: 3 } } }]
      }]));
      const { code, execution } = await scan(['--sarif', p], { level: 'C1' });
      assert.strictEqual(code, 1);
      assert.strictEqual(execution.gate_decision.gate_state, 'BLOCKED');
      const gb02 = execution.cqs_result.gate_breakers.evaluated_gates.find(g => g.code === 'GB-02');
      assert.strictEqual(gb02.triggered, true);
      assert.strictEqual(controlStatus(execution, 'SEC-05.1'), 'FAIL');
      // The secret itself is never copied into findings.
      assert.ok(!JSON.stringify(execution.bound_evidence).includes('AKIA...'));
    });

    it('Semgrep: zero results with XSS/injection rules => PASS; error-level XSS => FAIL + GB-03; empty ruleset proves nothing', async () => {
      const dir = tmp('sarif-semgrep-');
      const clean = await scan(['--sarif', writeJson(dir, 'clean.sarif', sarifLog(SEMGREP_DRIVER, []))]);
      assert.strictEqual(controlStatus(clean.execution, 'SEC-04.2'), 'PASS');
      assert.notStrictEqual(controlStatus(clean.execution, 'SEC-04.1'), 'FAIL');

      const xss = await scan(['--sarif', writeJson(dir, 'xss.sarif', sarifLog(SEMGREP_DRIVER, [{ ruleId: SEMGREP_DRIVER.rules[0].id, ruleIndex: 0, level: 'error', message: { text: 'reflected XSS' } }]))]);
      assert.strictEqual(controlStatus(xss.execution, 'SEC-04.2'), 'FAIL');
      assert.strictEqual(xss.execution.cqs_result.gate_breakers.evaluated_gates.find(g => g.code === 'GB-03').triggered, true);

      const empty = await scan(['--sarif', writeJson(dir, 'empty.sarif', sarifLog({ name: 'Semgrep OSS', rules: [] }, []))]);
      assert.strictEqual(controlStatus(empty.execution, 'SEC-04.2'), 'UNEXECUTED');
    });

    it('malformed SARIF => exit 3', async () => {
      const dir = tmp('sarif-bad-');
      assert.strictEqual((await scan(['--sarif', writeJson(dir, 'v2.sarif', { version: '2.0.0', runs: [] })])).code, 3);
      assert.strictEqual((await scan(['--sarif', writeJson(dir, 'nodriver.sarif', { version: '2.1.0', runs: [{ tool: {}, results: [] }] })])).code, 3);
      assert.strictEqual((await scan(['--sarif', writeJson(dir, 'results.sarif', { version: '2.1.0', runs: [{ tool: { driver: { name: 'gitleaks' } }, results: {} }] })])).code, 3);
      assert.strictEqual((await scan(['--sarif', writeJson(dir, 'unknown.sarif', sarifLog({ name: 'SomeLinter', rules: [] }, []))])).code, 3);
      assert.strictEqual((await scan(['--sarif', writeJson(dir, 'junk.sarif', 'not json at all')])).code, 3);
      assert.strictEqual((await scan(['--sarif', path.join(dir, 'missing.sarif')])).code, 3);
    });
  });

  describe('4. Fail-closed defaults, binding and CLI strictness', () => {
    it('reports not given => ingested controls UNEXECUTED (never PASS)', async () => {
      const { execution } = await scan([]);
      for (const id of ['PER-01.1', 'PER-01.2', 'PER-02.1', 'PER-02.2', 'PER-03.1', 'PER-03.2', 'PER-04.4', 'SEC-04.2']) {
        assert.strictEqual(controlStatus(execution, id), 'UNEXECUTED', id);
      }
      assert.deepStrictEqual(execution.evidence_package.gate_evidence.ingested_reports, []);
      assert.notStrictEqual(execution.gate_decision.gate_state, 'PASSED');
    });

    it('report SHA-256 + flag are bound into the evidence package, signed evidence.json and reevaluation package', async () => {
      const dir = tmp('bind-');
      const lh = writeJson(dir, 'lhr.json', lhr());
      const sarif = writeJson(dir, 'gitleaks.sarif', sarifLog(GITLEAKS_DRIVER, []));
      const crux = writeJson(dir, 'crux.json', { error: { code: 404, status: 'NOT_FOUND', message: 'not found' } });
      const keys = gate.generateKeyPair();
      const keyPath = path.join(dir, 'k.pem');
      fs.writeFileSync(keyPath, keys.privateKeyPem, { mode: 0o600 });
      const { execution, out, info } = await scan(['--lighthouse', lh, '--crux', crux, '--sarif', sarif, '--site-url', SITE, '--key', keyPath]);
      const expected = new Map([[sha256File(lh), '--lighthouse'], [sha256File(sarif), '--sarif'], [sha256File(crux), '--crux']]);
      const check = (reports, where) => {
        assert.strictEqual(reports.length, 3, where);
        for (const r of reports) assert.strictEqual(expected.get(r.sha256), r.flag, `${where}: ${r.flag}`);
      };
      check(execution.evidence_package.gate_evidence.ingested_reports, 'evidence package');
      const evidenceFile = JSON.parse(fs.readFileSync(path.join(out, 'evidence.json'), 'utf8'));
      check(evidenceFile.gate_evidence.ingested_reports, 'evidence.json');
      const pkg = JSON.parse(fs.readFileSync(info.reevaluation_package_path, 'utf8'));
      check(pkg.gate_evidence.ingested_reports, 'reevaluation package');
      assert.strictEqual(pkg.integrity.signed, true);
    });

    it('strict flags: bad values and ingestion flags outside scan exit 3', async () => {
      const lh = writeJson(tmp('flags-'), 'lhr.json', lhr());
      assert.strictEqual((await scan(['--lighthouse'])).code, 3);
      assert.strictEqual((await scan(['--lighthouse', lh, '--site-url'])).code, 3);
      assert.strictEqual((await scan(['--lighthouse', lh, '--site-url', SITE, '--report-max-age-hours', 'soon'])).code, 3);
      assert.strictEqual((await scan(['--lighthouse', lh, '--site-url', SITE, '--report-max-age-hours', '0'])).code, 3);
      assert.strictEqual((await scan(['--crux', lh, '--crux', lh, '--site-url', SITE])).code, 3);
      assert.strictEqual(await runCli(['evaluate', '--evidence', lh, '--level', 'C1', '--lighthouse', lh]), 3);
      assert.strictEqual(await runCli(['verify', '--cert', lh, '--sarif', lh, '--sarif', `${lh}.2`]), 3);
      assert.deepStrictEqual(parseArgs(['scan', '--sarif', 'a.sarif', '--sarif', 'b.sarif']).sarifPaths, ['a.sarif', 'b.sarif']);
    });

    it('GitHub Action inputs map to the ingestion flags', () => {
      const { argv } = buildScanArgs({ INPUT_LEVEL: 'C4', INPUT_LIGHTHOUSE: 'lhr/', INPUT_CRUX: 'crux.json', INPUT_SARIF: 'semgrep.sarif\ngitleaks.sarif', 'INPUT_SITE-URL': SITE, 'INPUT_REPORT-MAX-AGE-HOURS': '12' });
      const joined = argv.join(' ');
      assert.match(joined, /--lighthouse lhr\//);
      assert.match(joined, /--crux crux\.json/);
      assert.match(joined, /--sarif semgrep\.sarif --sarif gitleaks\.sarif/);
      assert.match(joined, /--site-url https:\/\/example\.com/);
      assert.match(joined, /--report-max-age-hours 12/);
      assert.throws(() => buildScanArgs({ INPUT_LEVEL: 'C4', INPUT_SARIF: '--key=evil' }), /may not start with "-"/);
    });
  });

  describe('5. Dependency audit => MNT-02.x', () => {
    it('maps dependency_audit status to MNT-02.2 (INCONCLUSIVE never passes)', () => {
      assert.strictEqual(mapDependencyAuditToControl({ status: 'PASS', tool: 'OSV.dev' }).status, 'PASS');
      assert.strictEqual(mapDependencyAuditToControl({ status: 'FAIL', tool: 'OSV.dev', reason: '2 advisories' }).status, 'FAIL');
      const na = mapDependencyAuditToControl({ status: 'N/A', reason: 'No dependency manifest found in the scanned target.' });
      assert.strictEqual(na.status, 'N/A');
      assert.match(na.na_reason, /No dependency manifest/);
      assert.strictEqual(mapDependencyAuditToControl({ status: 'INCONCLUSIVE', reason: 'offline' }).status, 'UNEXECUTED');
      assert.strictEqual(mapDependencyAuditToControl({ status: 'UNEXECUTED' }).status, 'UNEXECUTED');
      assert.strictEqual(mapDependencyAuditToControl(null).status, 'UNEXECUTED');
    });

    it('MNT-02.1 lockfile integrity: hashes, pinned git, floating specs, unsupported lockfiles', () => {
      const mk = (pkg, lock, extra) => {
        const d = tmp('lock-');
        fs.writeFileSync(path.join(d, 'package.json'), JSON.stringify(pkg));
        if (lock) fs.writeFileSync(path.join(d, 'package-lock.json'), JSON.stringify(lock));
        if (extra) for (const [n, c] of Object.entries(extra)) fs.writeFileSync(path.join(d, n), c);
        return d;
      };
      const integrity = 'sha512-' + Buffer.alloc(64, 1).toString('base64');
      const good = { lockfileVersion: 3, packages: { '': { name: 'x' }, 'node_modules/a': { version: '1.0.0', resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz', integrity } } };
      assert.strictEqual(assessLockfileIntegrity(mk({ dependencies: { a: '^1.0.0' } }, good)).status, 'PASS');

      const noHash = { lockfileVersion: 3, packages: { '': {}, 'node_modules/a': { version: '1.0.0', resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz' } } };
      const r1 = assessLockfileIntegrity(mk({ dependencies: { a: '^1.0.0' } }, noHash));
      assert.strictEqual(r1.status, 'FAIL');
      assert.ok(r1.findings.some(f => f.rule === 'MISSING_INTEGRITY_HASH'));

      const gitLock = { lockfileVersion: 3, packages: { '': {}, 'node_modules/g': { version: '1.0.0', resolved: 'git+ssh://git@github.com/o/g.git#main' } } };
      assert.ok(assessLockfileIntegrity(mk({ dependencies: { g: 'github:o/g#main' } }, gitLock)).findings.some(f => f.rule === 'UNPINNED_GIT_DEPENDENCY'));

      assert.ok(assessLockfileIntegrity(mk({ dependencies: { a: 'next' }, optionalDependencies: { b: '*' } }, good)).findings.length >= 2);
      assert.strictEqual(assessLockfileIntegrity(mk({ dependencies: { a: '^1.0.0' } }, null, { 'yarn.lock': '# yarn\n' })).status, 'UNEXECUTED');
      assert.strictEqual(assessLockfileIntegrity(tmp('nopkg-')).status, 'N/A');
    });
  });
});
