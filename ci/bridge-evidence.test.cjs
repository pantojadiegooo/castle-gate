'use strict';
// Central bridge evidence wiring: observation intake, operator files, engine arguments and
// environment, secrets history depth, pending re-evaluation and workflow secret scoping.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const bridge = require('./release-bridge.cjs');
const observe = require('./observe.cjs');
const { current, PENDING_SUMMARY } = require('./authorization.cjs');
const { parseYaml } = require('../castle-gate/analyzers/yaml-lite');

const SHA = 'a'.repeat(40), OTHER = 'b'.repeat(40);
const URL_OK = 'https://servicios-castillo-abc123.vercel.app';
function tmp(t) { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'bridge-ev-')); t.after(() => fs.rmSync(d, { recursive: true, force: true })); return d; }
const h = s => crypto.createHash('sha256').update(s).digest('hex');
function write(dir, rel, data) { const f = path.join(dir, rel); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, data); return h(data); }
function observed(dir, { sha = SHA, url = URL_OK, extra } = {}) {
  write(dir, 'deployment.json', JSON.stringify({ schema: observe.SCHEMA, sha, status: 'READY', url, id: 'dpl_abc', target: 'production' }));
  const reports = [1, 2, 3].map(i => ({ file: `lighthouse/run-${i}.json`, sha256: write(dir, `lighthouse/run-${i}.json`, `{"run":${i}}`) }));
  write(dir, 'lighthouse.json', JSON.stringify({ schema: observe.SCHEMA, sha, status: 'OK', version: observe.LIGHTHOUSE_VERSION, url, reports, ...extra }));
  const cs = write(dir, 'crux/record.json', '{"error":{"code":404,"status":"NOT_FOUND"}}');
  write(dir, 'crux.json', JSON.stringify({ schema: observe.SCHEMA, sha, status: 'OK', origin: observe.PRODUCTION_ORIGIN, outcome: 'NOT_FOUND', file: 'crux/record.json', sha256: cs }));
  return dir;
}

test('secrets history: the bridge fetches at least 101 commits (engine requires >= 100 first-parent commits)', () => {
  assert.ok(bridge.FETCH_DEPTH >= 101);
  const depth = bridge.fetchArgs(SHA).find(a => a.startsWith('--depth='));
  assert.ok(Number(depth.split('=')[1]) >= 101, depth);
  const src = fs.readFileSync(path.join(__dirname, 'release-bridge.cjs'), 'utf8');
  assert.match(src, /run\('git',\['-C',target,\.\.\.fetchArgs\(sha\)\]\)/);
  assert.equal((src.match(/'fetch'/g) || []).length, 1, 'only fetchArgs may fetch the target');
});

test('observation intake keeps only commit-bound, hash-consistent evidence', t => {
  const ok = bridge.loadObservation(observed(tmp(t)), SHA);
  assert.equal(ok.siteUrl, URL_OK);
  assert.ok(ok.lighthouseDir.endsWith('lighthouse'));
  assert.ok(ok.cruxFile.endsWith(path.join('crux', 'record.json')));
  assert.equal(ok.summary.lighthouse.runs, 3);
  assert.equal(ok.summary.crux.outcome, 'NOT_FOUND');

  assert.equal(bridge.loadObservation(observed(tmp(t), { sha: OTHER }), SHA).siteUrl, null);
  assert.equal(bridge.loadObservation(observed(tmp(t), { url: 'https://evil.example' }), SHA).siteUrl, null);
  assert.equal(bridge.loadObservation(observed(tmp(t), { url: URL_OK + '/path' }), SHA).siteUrl, null);
  assert.equal(bridge.loadObservation(path.join(os.tmpdir(), 'no-such-observe-dir'), SHA).summary.deployment.status, 'MISSING');

  const extraFile = observed(tmp(t));
  write(extraFile, 'lighthouse/planted.json', '{}');
  assert.equal(bridge.loadObservation(extraFile, SHA).lighthouseDir, null);
  const tampered = observed(tmp(t));
  fs.writeFileSync(path.join(tampered, 'lighthouse', 'run-2.json'), '{"run":"changed"}');
  assert.equal(bridge.loadObservation(tampered, SHA).lighthouseDir, null);
  const traversal = observed(tmp(t), { extra: { reports: [{ file: '../outside.json', sha256: 'a'.repeat(64) }] } });
  assert.equal(bridge.loadObservation(traversal, SHA).lighthouseDir, null);
  const wrongOrigin = observed(tmp(t));
  const cx = JSON.parse(fs.readFileSync(path.join(wrongOrigin, 'crux.json')));
  fs.writeFileSync(path.join(wrongOrigin, 'crux.json'), JSON.stringify({ ...cx, origin: 'https://evil.example' }));
  assert.equal(bridge.loadObservation(wrongOrigin, SHA).cruxFile, null);
  const symlinked = observed(tmp(t));
  fs.rmSync(path.join(symlinked, 'crux', 'record.json'));
  fs.symlinkSync('/etc/hostname', path.join(symlinked, 'crux', 'record.json'));
  assert.equal(bridge.loadObservation(symlinked, SHA).cruxFile, null);
});

test('operator trust ring and attestations: only regular files inside ci/operator, never inside the target', t => {
  const root = tmp(t);
  const op = path.join(root, 'operator'); fs.mkdirSync(op);
  const target = path.join(root, 'target'); fs.mkdirSync(target);
  assert.deepEqual([bridge.operatorFiles(target, op).trustRing, bridge.operatorFiles(target, op).attestations], [null, null]);
  fs.mkdirSync(path.join(op, 'attestations'));
  fs.writeFileSync(path.join(op, 'attestations', 'servicios-castillo.json'), '[]');
  const noRing = bridge.operatorFiles(target, op);
  assert.equal(noRing.attestations, null);
  assert.match(noRing.summary.notes[0], /trust-ring\.json is missing/);
  fs.writeFileSync(path.join(op, 'trust-ring.json'), '{}');
  const both = bridge.operatorFiles(target, op);
  assert.equal(both.trustRing, path.join(op, 'trust-ring.json'));
  assert.equal(both.attestations, path.join(op, 'attestations', 'servicios-castillo.json'));
  assert.match(both.summary.trust_ring, /^[a-f0-9]{64}$/);
  // Symlinks out of ci/operator are refused.
  fs.writeFileSync(path.join(target, 'ring.json'), '{}');
  fs.rmSync(path.join(op, 'trust-ring.json'));
  fs.symlinkSync(path.join(target, 'ring.json'), path.join(op, 'trust-ring.json'));
  assert.throws(() => bridge.operatorFiles(target, op), /regular file inside ci\/operator/);
  // An operator directory that lies inside the scanned target is refused.
  const inner = path.join(target, 'ci', 'operator'); fs.mkdirSync(inner, { recursive: true });
  fs.writeFileSync(path.join(inner, 'trust-ring.json'), '{}');
  assert.throws(() => bridge.operatorFiles(target, inner), /inside the scanned target/);
  // The repository's real operator files, if committed, must pass the same checks.
  assert.doesNotThrow(() => bridge.operatorFiles(target));
});

test('engine arguments: every evidence source when observed, nothing site-bound otherwise, never a secret', () => {
  const base = { target: '/t', sha: SHA, config: '/c.json', priv: '/k.pem', artifacts: '/a' };
  const none = bridge.engineArguments({ ...base, observation: { siteUrl: null }, operator: {}, bypass: true });
  for (const flag of ['--site-url', '--live', '--live-bypass-header', '--lighthouse', '--crux', '--crux-origin', '--trust-ring', '--attestations']) assert.ok(!none.includes(flag), flag);
  assert.ok(none.includes('--commit') && none.includes('C4'));
  const all = bridge.engineArguments({ ...base, observation: { siteUrl: URL_OK, lighthouseDir: '/o/lighthouse', cruxFile: '/o/crux/record.json' },
    operator: { trustRing: '/r.json', attestations: '/att.json' }, bypass: true });
  const after = f => all[all.indexOf(f) + 1];
  assert.equal(after('--site-url'), URL_OK);
  assert.ok(all.includes('--live'));
  assert.equal(after('--live-bypass-header'), 'x-vercel-protection-bypass');
  assert.equal(after('--lighthouse'), '/o/lighthouse');
  assert.equal(after('--crux'), '/o/crux/record.json');
  assert.equal(after('--crux-origin'), 'https://grupocastillo.lat');
  assert.equal(after('--trust-ring'), '/r.json');
  assert.equal(after('--attestations'), '/att.json');
  assert.ok(!bridge.engineArguments({ ...base, observation: { siteUrl: URL_OK }, operator: {}, bypass: false }).includes('--live-bypass-header'));
  assert.ok(!bridge.engineArguments({ ...base, observation: { siteUrl: URL_OK }, operator: { attestations: '/att.json' } }).includes('--attestations'));
  assert.throws(() => bridge.engineArguments({ ...base, observation: { siteUrl: 'https://evil.example' }, operator: {} }), /non-deployment/);
});

test('engine environment carries no GitHub, Vercel or CrUX credential; only the live bypass value', () => {
  const env = bridge.engineEnv({ PATH: '/bin', HOME: '/h', VERCEL_TOKEN: 'v', CRUX_API_KEY: 'c', CASTLE_GATE_APP_PRIVATE_KEY: 'k', GITHUB_TOKEN: 'g',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'o', APPROVAL_PROOF: 'p', NODE_OPTIONS: '--require /evil.js', CASTLE_LIVE_BYPASS_HEADER_VALUE: 'secret-0123456789abcdef', GITHUB_ACTIONS: 'true' }, '/dist');
  assert.deepEqual(Object.keys(env).sort(), ['CASTLE_LIVE_BYPASS_HEADER_VALUE', 'CASTLE_RENDERED_DIR', 'GITHUB_ACTIONS', 'HOME', 'PATH']);
});

test('a secret that reaches any evidence file fails closed', t => {
  const dir = tmp(t);
  write(dir, 'castle/evidence.json', '{"ok":true}');
  assert.doesNotThrow(() => bridge.assertNoSecret(dir, 'secret-0123456789abcdef'));
  write(dir, 'castle/live.json', '{"v":"secret-0123456789abcdef"}');
  assert.throws(() => bridge.assertNoSecret(dir, 'secret-0123456789abcdef'), /Secret material/);
});

test('a pending failure is re-evaluated after 20 minutes; other failures keep the 24 h window', () => {
  const core = 'c'.repeat(40), app = '42', now = Date.UTC(2026, 11, 29, 12);
  const check = (minutes, summary) => ({ head_sha: SHA, name: 'Castle Gate Central / C4', app: { id: 42 }, external_id: core + ':' + SHA,
    status: 'completed', conclusion: 'failure', completed_at: new Date(now - minutes * 60000).toISOString(), output: { summary } });
  assert.equal(current(check(10, 'x ' + PENDING_SUMMARY), SHA, core, app, now), true);
  assert.equal(current(check(25, 'x ' + PENDING_SUMMARY), SHA, core, app, now), false);
  assert.equal(current(check(120, 'Central C4 requires valid evidence'), SHA, core, app, now), true);
});

test('step summary shows the applicable coverage percentage and the observed deployment', () => {
  const text = bridge.stepSummary(SHA, { conclusion: 'failure', dependencyAudit: { critical: 0, high: 0 },
    gate: { state: 'EVIDENCE_PENDING', applicable_coverage_ratio: 0.778, minimum_applicable_coverage_ratio: 0.9, security_data_missing: ['SEC-01.1'] },
    observation: { deployment: { status: 'READY', url: URL_OK }, lighthouse: { status: 'OK' }, crux: { outcome: 'NOT_FOUND' } } });
  assert.match(text, /Cobertura aplicable: \*\*77\.8%\*\* \(mínimo 90\.0%\)/);
  assert.match(text, /seguridad\/datos sin ejecutar: SEC-01\.1/);
  assert.match(text, new RegExp(URL_OK.replace(/[.]/g, '\\.')));
});

// ------------------------------------------------------------------------------------------------
// Workflow: secrets reach only the steps that need them; the untrusted build sees none.
// ------------------------------------------------------------------------------------------------
const WF_TEXT = fs.readFileSync(path.join(__dirname, '..', '.github', 'workflows', 'central-release-gate.yml'), 'utf8');
const WF = JSON.parse(JSON.stringify(parseYaml(WF_TEXT)));
const secretsOf = obj => [...JSON.stringify(obj || {}).matchAll(/secrets\.([A-Z0-9_]+)/g)].map(m => m[1]);

test('workflow: each secret is scoped to the exact steps that need it', () => {
  const where = {};
  for (const [jobName, job] of Object.entries(WF.jobs)) {
    assert.deepEqual(secretsOf(job.env), [], jobName + ' must not expose secrets job-wide');
    (job.steps || []).forEach((step, i) => {
      assert.deepEqual(secretsOf(step.run), [], `${jobName}#${i}: secrets only through step env, never inline in run`);
      assert.deepEqual(secretsOf(step.with), [], `${jobName}#${i}: no secrets in action inputs`);
      for (const s of secretsOf(step.env)) (where[s] = where[s] || []).push(jobName + ':' + String(step.run || '').trim().split('\n').pop());
    });
  }
  assert.deepEqual(where.VERCEL_TOKEN, ['observe:node ci/observe.cjs deployment "$TARGET_SHA"']);
  assert.deepEqual(where.CRUX_API_KEY, ['observe:node ci/observe.cjs crux "$TARGET_SHA"']);
  assert.deepEqual(where.VERCEL_AUTOMATION_BYPASS_SECRET, ['observe:node ci/observe.cjs bypass-cookie "$TARGET_SHA"', 'validate:node ci/release-bridge.cjs validate "$TARGET_SHA"']);
  assert.deepEqual(where.CASTLE_GATE_APP_PRIVATE_KEY, ['discover:node ci/release-bridge.cjs discover', 'publish:node ci/release-bridge.cjs publish "$TARGET_SHA"']);
});

test('workflow: the untrusted build (render container) and Lighthouse steps receive no secret', () => {
  const validate = WF.jobs.validate.steps;
  const prep = validate.find(s => /release-bridge\.cjs prepare/.test(s.run || ''));
  assert.ok(prep, 'prepare step present');
  assert.deepEqual(secretsOf(prep), []);
  assert.deepEqual(Object.keys(prep.env), ['TARGET_SHA']);
  const v = validate.indexOf(validate.find(s => /release-bridge\.cjs validate/.test(s.run || '')));
  assert.ok(validate.indexOf(prep) < v, 'the build runs before the bypass secret is exposed');
  assert.ok(validate.slice(0, validate.indexOf(prep) + 1).every(s => secretsOf(s).length === 0));
  // The render container is only started from release-bridge prepare -> render(); it gets no env.
  const renderSrc = fs.readFileSync(path.join(__dirname, 'render.cjs'), 'utf8');
  assert.ok(!/process\.env\.(CASTLE_LIVE|VERCEL|CRUX)/.test(renderSrc));
  const steps = WF.jobs.observe.steps;
  const lh = steps.findIndex(s => /observe\.cjs lighthouse/.test(s.run || ''));
  assert.ok(lh > 0);
  for (const s of steps.slice(lh)) assert.deepEqual(secretsOf(s), [], 'no secret at or after the step that runs the candidate in Chrome');
  for (const job of ['observe', 'validate']) assert.ok(!/actions\/checkout/.test(JSON.stringify(WF.jobs[job].steps)) ||
    WF.jobs[job].steps.filter(s => /actions\/checkout/.test(s.uses || '')).every(s => s.with['persist-credentials'] === 'false'));
});

test('workflow: actions pinned by full SHA, minimal permissions, observe precedes validate', () => {
  for (const [, job] of Object.entries(WF.jobs)) for (const s of job.steps || []) if (s.uses) assert.match(s.uses, /^[\w.-]+\/[\w.-]+@[a-f0-9]{40}$/, s.uses);
  assert.deepEqual(WF.permissions, { contents: 'read' });
  assert.deepEqual(WF.jobs.observe.permissions, { contents: 'read' });
  assert.deepEqual(WF.jobs.validate.permissions, { contents: 'read' });
  assert.deepEqual(WF.jobs.publish.permissions, { contents: 'read', 'id-token': 'write' });
  assert.equal(WF.jobs.discover.permissions, undefined);
  assert.deepEqual(WF.jobs.validate.needs, ['discover', 'observe']);
  assert.match(WF.jobs.validate.if, /always\(\)/);
  assert.ok(WF.jobs.validate.steps.some(s => s.id === 'observed' && s['continue-on-error'] === 'true'));
  assert.match(WF_TEXT, /name: observe-\$\{\{ matrix\.sha \}\}-\$\{\{ github\.run_attempt \}\}/);
});
