/**
 * Castle Gate — extra native sensors
 *
 *   1. yaml-lite: safe YAML subset parser used for workflow analysis
 *   2. CastleWorkflowSecurityProbe: GitHub Actions workflow security (pwn requests, script
 *      injection, unpinned uses, permissions, secrets: inherit, self-hosted runners, artipacked,
 *      curl|sh, insecure commands, artifact poisoning) + CQS mapping (GB-03, MNT-02.1, SEC-05.1)
 *   3. CastleLicenseComplianceProbe: SPDX expressions vs operator allow/deny policy
 *   4. CycloneDX 1.5 SBOM from the lockfile (purls, hex hashes, licenses, dependency graph)
 *   5. `castle-gate self-check` (offline Scorecard-style repository hygiene)
 *
 * Every fixture is written to a fresh temporary directory; nothing from it is executed.
 */

'use strict';

const { describe, it, after } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { parseYaml, lineOf, YamlLiteError } = require('../castle-gate/analyzers/yaml-lite');
const { WorkflowSecurityProbe, analyzeWorkflowText, parseUses, classifyImage } = require('../castle-gate/analyzers/workflow-security-probe');
const lic = require('../castle-gate/analyzers/license-compliance-probe');
const { generateCycloneDxSbom, generateSpdxSbom, npmPurl, sriToHashes } = require('../castle-gate/reports/sbom-generator');
const { runSelfCheck } = require('../castle-gate/governance/repo-hygiene');
const { AnalyzerOrchestrator } = require('../castle-gate/analyzers/analyzer-orchestrator');
const { runCli } = require('../castle-gate/cli/bin');

const SHA = 'b4ffde65f46336ab88eb53be808477a3936bae11';
const SHA2 = '11d5960a326750d5838078e36cf38b85af677262';
const tmpRoots = [];

function tmpRepo(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-extra-'));
  tmpRoots.push(root);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return root;
}
after(() => { for (const r of tmpRoots) fs.rmSync(r, { recursive: true, force: true }); });

const rules = (findings, minSeverity = 'LOW') => {
  const order = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
  return findings.filter(f => order[f.severity] >= order[minSeverity]).map(f => `${f.severity}:${f.rule}`);
};
const wf = (text) => analyzeWorkflowText(text, '.github/workflows/t.yml', 'workflow');

const SAFE_WORKFLOW = `name: ci
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@${SHA} # v4
        with:
          persist-credentials: false
      - uses: actions/setup-node@${SHA2} # v4
        with:
          node-version: 22
      - name: Greet safely
        env:
          TITLE: \${{ github.event.pull_request.title }}
        run: |
          echo "PR: $TITLE"
          npm ci --ignore-scripts
          npm test
      - if: \${{ contains(github.event.pull_request.body, 'skip') }}
        run: echo \${{ contains(github.event.pull_request.body, 'x') }}
`;

// ---------------------------------------------------------------------------------------------
describe('1. yaml-lite safe parser', () => {
  it('parses mappings, sequences, flow collections, block scalars, anchors and merge keys', () => {
    const doc = parseYaml([
      'base: &b',
      '  a: 1',
      '  b: "x # not a comment"',
      'derived:',
      '  <<: *b',
      '  c: [1, \'two\', {k: v}]',
      'on: [push, pull_request]   # trailing comment',
      'lit: |',
      '  line1',
      '    indented',
      'fold: >-',
      '  a',
      '  b',
      '',
      '  c',
      'list:',
      '- one',
      '- k: v',
      '  k2: v2'
    ].join('\n'));
    assert.deepStrictEqual(JSON.parse(JSON.stringify(doc.derived)), { a: '1', b: 'x # not a comment', c: ['1', 'two', { k: 'v' }] });
    assert.deepStrictEqual(JSON.parse(JSON.stringify(doc.on)), ['push', 'pull_request'], '`on` is never coerced to a boolean');
    assert.strictEqual(doc.lit, 'line1\n  indented\n');
    assert.strictEqual(doc.fold, 'a b\nc');
    assert.strictEqual(doc.list[1].k2, 'v2');
    assert.strictEqual(lineOf(doc, 'list'), 16);
  });

  it('cannot pollute Object.prototype and rejects tabs / runaway input', () => {
    const doc = parseYaml('__proto__:\n  polluted: yes\nconstructor: x\n');
    assert.strictEqual(({}).polluted, undefined);
    assert.strictEqual(doc.__proto__.polluted, 'yes');
    assert.throws(() => parseYaml('a:\n\tb: 1\n'), YamlLiteError);
    assert.throws(() => parseYaml('a: [1, 2\n'), YamlLiteError);
    assert.throws(() => parseYaml('x'.repeat(1024 * 1024 + 1)), YamlLiteError);
  });
});

// ---------------------------------------------------------------------------------------------
describe('2. CI workflow security probe', () => {
  it('a safe, SHA-pinned, least-privilege workflow produces no MEDIUM+ finding and no CQS effect', () => {
    const res = wf(SAFE_WORKFLOW);
    assert.strictEqual(res.parse_error, null);
    assert.deepStrictEqual(rules(res.findings, 'MEDIUM'), []);
    const root = tmpRepo({ '.github/workflows/ci.yml': SAFE_WORKFLOW });
    const out = new WorkflowSecurityProbe().run(root);
    assert.deepStrictEqual(out.controls, {});
    assert.strictEqual(out.gate_evidence['GB-03'], undefined);
    assert.strictEqual(out.gate_evidence.ci_workflow_security.files_scanned, 1);
    assert.strictEqual(out.complete, true);
  });

  it('pull_request_target + checkout of the PR head + run => CRITICAL pwn request and GB-03', () => {
    const text = `on: pull_request_target
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@${SHA}
        with:
          ref: \${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - run: npm ci && npm test
`;
    const res = wf(text);
    const f = res.findings.find(x => x.rule === 'untrusted-checkout');
    assert.ok(f, 'untrusted checkout detected');
    assert.strictEqual(f.severity, 'CRITICAL');
    assert.strictEqual(f.gate_breaker, 'GB-03');
    const root = tmpRepo({ '.github/workflows/pwn.yml': text });
    const out = new WorkflowSecurityProbe().run(root);
    assert.strictEqual(out.gate_evidence['GB-03'], true);
    assert.match(out.gate_evidence['GB-03_details'], /untrusted-checkout/);
  });

  it('workflow_run checking out head_sha and gh pr checkout under issue_comment are flagged', () => {
    const a = wf(`on:
  workflow_run:
    workflows: [ci]
    types: [completed]
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@${SHA}
        with:
          ref: \${{ github.event.workflow_run.head_sha }}
          persist-credentials: false
      - run: make
`);
    assert.ok(rules(a.findings).includes('CRITICAL:untrusted-checkout'));
    const b = wf(`on: issue_comment
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: |
          gh pr checkout \${{ github.event.issue.number }}
          npm install && npm test
`);
    assert.ok(rules(b.findings).includes('CRITICAL:untrusted-checkout'));
  });

  it('checkout of the PR head without any later execution is HIGH, not a gate breaker', () => {
    const res = wf(`on: pull_request_target
permissions: {}
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@${SHA}
        with:
          ref: \${{ github.event.pull_request.head.sha }}
          persist-credentials: false
`);
    const f = res.findings.find(x => x.rule === 'untrusted-checkout');
    assert.strictEqual(f.severity, 'HIGH');
    assert.strictEqual(f.gate_breaker, null);
  });

  it('script injection: attacker-controlled contexts in run/github-script are CRITICAL; env indirection and booleans are not', () => {
    const res = wf(`on: [issues, issue_comment]
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "\${{ github.event.issue.title }}"
      - run: echo "\${{ github.head_ref }}"
      - uses: actions/github-script@${SHA}
        with:
          script: console.log("\${{ github.event.comment.body }}")
      - run: echo "\${{ github.event['pull_request']['body'] }}"
      - env:
          BODY: \${{ github.event.issue.body }}
        run: echo "$BODY"
      - run: echo \${{ startsWith(github.event.comment.body, '/deploy') }}
`);
    const inj = res.findings.filter(f => f.rule === 'template-injection');
    assert.deepStrictEqual(inj.map(f => `${f.severity}:${f.context}`).sort(), [
      'CRITICAL:github.event.comment.body',
      'CRITICAL:github.event.issue.title',
      'CRITICAL:github.event.pull_request.body',
      'CRITICAL:github.head_ref'
    ]);
  });

  it('inputs.* in a run script is MEDIUM; a composite action expanding github.event.* is CRITICAL', () => {
    const res = wf(`on:
  workflow_dispatch:
    inputs:
      name:
        type: string
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "\${{ inputs.name }}"
`);
    assert.deepStrictEqual(rules(res.findings, 'MEDIUM'), ['MEDIUM:template-injection']);
    const act = analyzeWorkflowText(`name: a
runs:
  using: composite
  steps:
    - run: echo "\${{ github.event.pull_request.title }}"
      shell: bash
`, 'action.yml', 'action');
    assert.ok(rules(act.findings).includes('CRITICAL:template-injection'));
  });

  it('unpinned uses: third-party tag => HIGH + MNT-02.1 FAIL; first-party tag => LOW only; SHA => nothing', () => {
    const text = `on: push
permissions:
  contents: read
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: tj-actions/changed-files@v45
      - uses: some/action@abc1234
      - uses: some/action@${SHA}
      - uses: docker://alpine:3.20
`;
    const res = wf(text);
    assert.deepStrictEqual(res.findings.filter(f => f.rule === 'unpinned-uses').map(f => f.severity), ['LOW', 'HIGH', 'HIGH']);
    assert.ok(rules(res.findings).includes('LOW:unpinned-image'));
    const out = new WorkflowSecurityProbe().run(tmpRepo({ '.github/workflows/a.yml': text }));
    assert.strictEqual(out.controls['MNT-02.1'].status, 'FAIL');
    assert.strictEqual(out.controls['MNT-02.1'].findings.length, 2);
    assert.strictEqual(out.controls['SEC-05.1'], undefined);
    assert.deepStrictEqual(parseUses('./.github/actions/x'), { kind: 'local' });
    assert.strictEqual(classifyImage(`node@sha256:${'a'.repeat(64)}`), 'digest');
    assert.strictEqual(classifyImage('node'), 'latest');
  });

  it('permissions: missing top-level / write-all / top-level write scopes are flagged; read-only is not', () => {
    const missing = wf(`on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
`);
    assert.deepStrictEqual(rules(missing.findings, 'MEDIUM'), ['MEDIUM:excessive-permissions']);
    const writeAll = wf(`on: push
permissions: write-all
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
`);
    assert.deepStrictEqual(rules(writeAll.findings, 'MEDIUM'), ['HIGH:excessive-permissions']);
    const topWrite = wf(`on: pull_request_target
permissions:
  contents: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
`);
    assert.ok(rules(topWrite.findings, 'MEDIUM').includes('HIGH:excessive-permissions'));
    const jobScoped = wf(`on: push
permissions: {}
jobs:
  release:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - run: echo hi
`);
    assert.deepStrictEqual(rules(jobScoped.findings, 'MEDIUM'), []);
  });

  it('secrets: inherit to an external reusable workflow => HIGH + SEC-05.1 FAIL; local => LOW', () => {
    const text = `on: push
permissions: {}
jobs:
  ext:
    uses: other-org/shared/.github/workflows/deploy.yml@${SHA}
    secrets: inherit
  local:
    uses: ./.github/workflows/build.yml
    secrets: inherit
`;
    const res = wf(text);
    assert.deepStrictEqual(res.findings.filter(f => f.rule === 'secrets-inherit').map(f => f.severity), ['HIGH', 'LOW']);
    const out = new WorkflowSecurityProbe().run(tmpRepo({ '.github/workflows/r.yml': text }));
    assert.strictEqual(out.controls['SEC-05.1'].status, 'FAIL');
  });

  it('self-hosted runners: HIGH on pull_request triggers, LOW on push only', () => {
    const pr = wf(`on: pull_request
permissions: {}
jobs:
  j:
    runs-on: [self-hosted, linux]
    steps:
      - run: echo hi
`);
    assert.ok(rules(pr.findings).includes('HIGH:self-hosted-runner'));
    const push = wf(`on: push
permissions: {}
jobs:
  j:
    runs-on: self-hosted
    steps:
      - run: echo hi
`);
    assert.ok(rules(push.findings).includes('LOW:self-hosted-runner'));
  });

  it('artipacked: persisted credentials + upload of the workspace => HIGH + SEC-05.1; persist-credentials: false => none', () => {
    const bad = `on: push
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm ci
      - uses: actions/upload-artifact@v4
        with:
          path: .
          include-hidden-files: true
`;
    const res = wf(bad);
    assert.ok(rules(res.findings).includes('HIGH:artipacked'));
    const out = new WorkflowSecurityProbe().run(tmpRepo({ '.github/workflows/u.yml': bad }));
    assert.strictEqual(out.controls['SEC-05.1'].status, 'FAIL');
    const good = wf(bad.replace('      - uses: actions/checkout@v4\n', '      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n'));
    assert.strictEqual(good.findings.filter(f => f.rule === 'artipacked').length, 0);
  });

  it('curl|bash, ACTIONS_ALLOW_UNSECURE_COMMANDS, ::set-env, GITHUB_ENV in privileged triggers, toJSON(secrets)', () => {
    const res = wf(`on: pull_request_target
permissions: {}
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: true
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: curl -fsSL https://example.invalid/install.sh | sudo bash
      - run: echo "::set-env name=A::b"
      - run: echo "X=1" >> "$GITHUB_ENV"
      - run: echo '\${{ toJSON(secrets) }}' > s.json
`);
    const r = rules(res.findings, 'HIGH');
    for (const expected of ['HIGH:curl-pipe-shell', 'HIGH:insecure-commands', 'HIGH:github-env-injection', 'HIGH:overprovisioned-secrets']) {
      assert.ok(r.includes(expected), `${expected} in ${r.join(', ')}`);
    }
    assert.strictEqual(res.findings.filter(f => f.rule === 'insecure-commands').length, 2);
  });

  it('workflow_run artifact poisoning, hardcoded container credentials and spoofable bot conditions', () => {
    const res = wf(`on:
  workflow_run:
    workflows: [build]
    types: [completed]
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    if: github.actor == 'dependabot[bot]'
    container:
      image: node:22
      credentials:
        username: me
        password: plain-text-password
    steps:
      - uses: actions/download-artifact@${SHA}
        with:
          run-id: \${{ github.event.workflow_run.id }}
          github-token: \${{ secrets.GITHUB_TOKEN }}
      - run: bash ./artifact/run.sh
`);
    const r = rules(res.findings);
    for (const expected of ['HIGH:artifact-poisoning', 'HIGH:hardcoded-container-credentials', 'MEDIUM:spoofable-bot-condition', 'LOW:unpinned-image', 'LOW:dangerous-trigger']) {
      assert.ok(r.includes(expected), `${expected} in ${r.join(', ')}`);
    }
  });

  it('gate-bypass: a neutralised security gate is flagged (castle-gate HIGH, other scanners MEDIUM); a blocking gate is not', () => {
    const res = wf(`on: push
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: npx castle-gate@1.4.1 scan --level C4 || true
      - uses: aquasecurity/trivy-action@${SHA}
        continue-on-error: true
      - if: false
        run: gitleaks detect
      - run: npm audit --audit-level=high
`);
    assert.deepStrictEqual(res.findings.filter(f => f.rule === 'gate-bypass').map(f => `${f.severity}:${f.line}`), ['HIGH:7', 'MEDIUM:9', 'MEDIUM:11']);
  });

  it('an unparseable workflow fails closed (integrity issue) but critical injection is still reported', () => {
    const root = tmpRepo({ '.github/workflows/broken.yml': 'on: issues\njobs:\n  j:\n\trun: echo "${{ github.event.issue.title }}"\n' });
    const out = new WorkflowSecurityProbe().run(root);
    assert.strictEqual(out.complete, false);
    assert.ok(out.integrity_issues.some(i => i.type === 'UNPARSEABLE_CONFIG'));
    assert.ok(out.findings.some(f => f.rule === 'template-injection' && f.severity === 'HIGH'));
    assert.ok(out.findings.some(f => f.rule === 'unparseable-workflow'));
  });

  it('a repository without workflows yields no controls and no evidence', () => {
    const out = new WorkflowSecurityProbe().run(tmpRepo({ 'index.js': 'module.exports = 1;\n' }));
    assert.deepStrictEqual(out.controls, {});
    assert.deepStrictEqual(out.gate_evidence, {});
    assert.strictEqual(out.complete, true);
  });

  it('both new probes are registered in the default orchestrator', () => {
    const names = new AnalyzerOrchestrator().probes.map(p => p.name);
    assert.ok(names.includes('CastleWorkflowSecurityProbe'));
    assert.ok(names.includes('CastleLicenseComplianceProbe'));
  });
});

// ---------------------------------------------------------------------------------------------
function lockfile(packages, rootDeps = {}, devDeps = {}) {
  return JSON.stringify({
    name: 'fixture', version: '1.0.0', lockfileVersion: 3, requires: true,
    packages: { '': { name: 'fixture', version: '1.0.0', license: 'MIT', dependencies: rootDeps, devDependencies: devDeps }, ...packages }
  }, null, 2);
}
const pkgJson = (deps = {}, dev = {}) => JSON.stringify({ name: 'fixture', version: '1.0.0', license: 'MIT', dependencies: deps, devDependencies: dev });
const INTEGRITY = 'sha512-' + Buffer.alloc(64, 7).toString('base64');

describe('3. License compliance probe', () => {
  it('SPDX expressions: OR picks the best branch, AND the worst; WITH and + are understood', () => {
    const policy = lic.validatePolicy({});
    assert.strictEqual(lic.evaluateLicense('(MIT OR AGPL-3.0-only)', policy).decision, 'allow');
    assert.strictEqual(lic.evaluateLicense('MIT AND AGPL-3.0-only', policy).decision, 'deny');
    assert.strictEqual(lic.evaluateLicense('Apache-2.0 WITH LLVM-exception', policy).decision, 'allow');
    assert.strictEqual(lic.evaluateLicense('GPL-2.0+', policy).decision, 'unlisted');
    assert.strictEqual(lic.evaluateLicense('SSPL-1.0', policy).decision, 'deny');
    assert.strictEqual(lic.evaluateLicense('BUSL-1.1', policy).decision, 'deny');
    assert.strictEqual(lic.evaluateLicense(null, policy).decision, 'unknown');
    assert.strictEqual(lic.evaluateLicense('MIT OR', policy).decision, 'invalid');
    assert.strictEqual(lic.normalizeLicenseField(undefined, [{ type: 'MIT' }, { type: 'Apache-2.0' }]), '(MIT OR Apache-2.0)');
    assert.strictEqual(lic.normalizeLicenseField({ type: 'Apache License 2.0' }), 'Apache-2.0');
    assert.strictEqual(lic.normalizeLicenseField('SEE LICENSE IN LICENSE.txt'), null);
  });

  it('a production dependency under AGPL-3.0 => MNT-02.1 FAIL; the same as a dev dependency only warns', () => {
    const root = tmpRepo({
      'package.json': pkgJson({ evil: '^1.0.0', good: '^2.0.0' }, { devtool: '^1.0.0' }),
      'package-lock.json': lockfile({
        'node_modules/evil': { version: '1.0.0', license: 'AGPL-3.0-only', integrity: INTEGRITY },
        'node_modules/good': { version: '2.0.0', license: 'MIT', integrity: INTEGRITY },
        'node_modules/devtool': { version: '1.0.0', license: 'AGPL-3.0-or-later', dev: true, integrity: INTEGRITY }
      }, { evil: '^1.0.0', good: '^2.0.0' }, { devtool: '^1.0.0' })
    });
    const out = new lic.LicenseComplianceProbe().run(root);
    assert.strictEqual(out.controls['MNT-02.1'].status, 'FAIL');
    const denied = out.findings.filter(f => f.decision === 'deny').map(f => f.package);
    assert.deepStrictEqual(denied, ['evil']);
    assert.ok(out.findings.some(f => f.package === 'devtool' && f.decision === 'warn'));
    const ev = out.gate_evidence.license_compliance;
    assert.strictEqual(ev.packages_evaluated, 3);
    assert.match(ev.policy_sha256, /^[0-9a-f]{64}$/);
    // Enforcing dev dependencies turns the dev finding into a deny as well.
    const strict = new lic.LicenseComplianceProbe().run(root, { licensePolicy: { dev_dependencies: 'enforce' } });
    assert.deepStrictEqual(strict.findings.filter(f => f.decision === 'deny').map(f => f.package).sort(), ['devtool', 'evil']);
  });

  it('unknown license is denied for production unless the installed package.json in the tree declares one', () => {
    const files = {
      'package.json': pkgJson({ mystery: '1.0.0' }),
      'package-lock.json': lockfile({ 'node_modules/mystery': { version: '1.0.0', integrity: INTEGRITY } }, { mystery: '1.0.0' })
    };
    const denied = new lic.LicenseComplianceProbe().run(tmpRepo(files));
    assert.strictEqual(denied.controls['MNT-02.1'].status, 'FAIL');
    assert.match(denied.findings[0].description, /no license metadata/);
    const resolved = new lic.LicenseComplianceProbe().run(tmpRepo({ ...files, 'node_modules/mystery/package.json': JSON.stringify({ name: 'mystery', version: '1.0.0', license: 'ISC' }) }));
    assert.deepStrictEqual(resolved.controls, {});
    assert.strictEqual(resolved.gate_evidence.license_compliance.decisions.allow, 1);
  });

  it('time-boxed exceptions: active => allowed, expired => denied again', () => {
    const root = tmpRepo({
      'package.json': pkgJson({ evil: '1.0.0' }),
      'package-lock.json': lockfile({ 'node_modules/evil': { version: '1.0.0', license: 'SSPL-1.0' } }, { evil: '1.0.0' })
    });
    const exception = (expires) => ({ exceptions: [{ package: 'evil', version: '1.0.0', reason: 'legal approved internal use', expires }] });
    const now = Date.parse('2026-12-29T00:00:00Z');
    assert.deepStrictEqual(new lic.LicenseComplianceProbe().run(root, { licensePolicy: exception('2027-06-30'), now }).controls, {});
    const expired = new lic.LicenseComplianceProbe().run(root, { licensePolicy: exception('2026-01-01'), now });
    assert.strictEqual(expired.controls['MNT-02.1'].status, 'FAIL');
    assert.match(expired.findings[0].description, /exception expired/);
  });

  it('operator policy: validated strictly and refused when it lives inside the scanned repository', async () => {
    assert.throws(() => lic.validatePolicy({ allow: ['MIT'], loosen: true }), lic.LicensePolicyError);
    assert.throws(() => lic.validatePolicy({ allow: ['AGPL-3.0-only'] }), /both allowed and denied/);
    assert.throws(() => lic.validatePolicy({ exceptions: [{ package: 'x', reason: 'because', expires: 'never' }] }), /expires/);
    const repo = tmpRepo({ 'package.json': pkgJson(), 'policy.json': JSON.stringify({ unknown: 'allow' }) });
    assert.throws(() => lic.loadLicensePolicy(path.join(repo, 'policy.json'), repo), /outside the scanned repository/);
    const opDir = tmpRepo({ 'license-policy.json': JSON.stringify({ unknown: 'warn', deny: ['AGPL-*'] }) });
    const loaded = lic.loadLicensePolicy(path.join(opDir, 'license-policy.json'), repo);
    assert.strictEqual(loaded.unknown, 'warn');
    const origErr = console.error;
    const origWrite = process.stderr.write;
    let err = '';
    console.error = (...a) => { err += a.join(' ') + '\n'; };
    process.stderr.write = (c) => { err += c; return true; };
    let code;
    try { code = await runCli(['scan', '--dir', repo, '--level', 'C1', '--license-policy', path.join(repo, 'policy.json')]); }
    finally { console.error = origErr; process.stderr.write = origWrite; }
    assert.strictEqual(code, 3);
    assert.match(err, /outside the scanned repository/);
  });
});

// ---------------------------------------------------------------------------------------------
describe('4. CycloneDX 1.5 SBOM from the lockfile', () => {
  const root = tmpRepo({
    'package.json': pkgJson({ '@scope/lib': '^1.0.0', plain: '2.0.0' }, { 'dev-only': '^3.0.0' }),
    'package-lock.json': lockfile({
      'node_modules/@scope/lib': { version: '1.2.3', license: 'MIT', integrity: INTEGRITY, resolved: 'https://registry.npmjs.org/@scope/lib/-/lib-1.2.3.tgz', dependencies: { plain: '^1.0.0' } },
      'node_modules/@scope/lib/node_modules/plain': { version: '1.0.0', license: '(MIT OR Apache-2.0)', integrity: 'sha1-' + Buffer.alloc(20, 1).toString('base64') },
      'node_modules/plain': { version: '2.0.0', license: 'ISC', integrity: INTEGRITY },
      'node_modules/dev-only': { version: '3.0.0', license: 'MIT', dev: true, hasInstallScript: true, dependencies: { plain: '*' } }
    }, { '@scope/lib': '^1.0.0', plain: '2.0.0' }, { 'dev-only': '^3.0.0' })
  });

  it('has the required CycloneDX fields, encoded purls, hex hashes, licenses and scopes', () => {
    const sbom = generateCycloneDxSbom(root, { projectName: 'fixture' });
    assert.strictEqual(sbom.bomFormat, 'CycloneDX');
    assert.strictEqual(sbom.specVersion, '1.5');
    assert.match(sbom.serialNumber, /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    assert.strictEqual(sbom.version, 1);
    assert.ok(sbom.metadata.timestamp && sbom.metadata.component && sbom.metadata.component['bom-ref']);
    assert.ok(Array.isArray(sbom.metadata.tools.components));
    assert.strictEqual(sbom.components.length, 4);
    const refs = new Set();
    for (const c of sbom.components) {
      assert.ok(['library', 'application', 'framework'].includes(c.type));
      assert.ok(c.name && c.version && c['bom-ref']);
      assert.match(c.purl, /^pkg:npm\/(%40[^/]+\/)?[^@/]+@[^@]+$/);
      assert.ok(!refs.has(c['bom-ref']), 'bom-refs are unique');
      refs.add(c['bom-ref']);
      for (const h of c.hashes || []) assert.match(h.content, /^[0-9a-f]+$/, 'CycloneDX hashes are hex, not SRI base64');
    }
    const scoped = sbom.components.find(c => c.group === '@scope');
    assert.strictEqual(scoped.purl, 'pkg:npm/%40scope/lib@1.2.3');
    assert.strictEqual(scoped.name, 'lib');
    assert.deepStrictEqual(scoped.hashes, [{ alg: 'SHA-512', content: '07'.repeat(64) }]);
    assert.deepStrictEqual(scoped.licenses, [{ license: { id: 'MIT' } }]);
    assert.deepStrictEqual(scoped.externalReferences, [{ type: 'distribution', url: 'https://registry.npmjs.org/@scope/lib/-/lib-1.2.3.tgz' }]);
    const nested = sbom.components.find(c => c.purl === 'pkg:npm/plain@1.0.0');
    assert.deepStrictEqual(nested.licenses, [{ expression: '(MIT OR Apache-2.0)' }]);
    assert.strictEqual(nested.hashes[0].alg, 'SHA-1');
    const dev = sbom.components.find(c => c.name === 'dev-only');
    assert.strictEqual(dev.scope, 'excluded');
    assert.ok(dev.properties.some(p => p.name === 'cdx:npm:package:development' && p.value === 'true'));
    assert.ok(dev.properties.some(p => p.name === 'castle:npm:hasInstallScript'));
  });

  it('builds the dependency graph with npm nested resolution, and every ref exists', () => {
    const sbom = generateCycloneDxSbom(root, { projectName: 'fixture' });
    const allRefs = new Set([sbom.metadata.component['bom-ref'], ...sbom.components.map(c => c['bom-ref'])]);
    for (const d of sbom.dependencies) {
      assert.ok(allRefs.has(d.ref), `dependency ref ${d.ref} exists`);
      for (const t of d.dependsOn) assert.ok(allRefs.has(t), `dependsOn ${t} exists`);
    }
    const lib = sbom.dependencies.find(d => d.ref === 'pkg:npm/%40scope/lib@1.2.3');
    assert.deepStrictEqual(lib.dependsOn, ['pkg:npm/plain@1.0.0'], 'nested node_modules wins over the hoisted copy');
    const devDep = sbom.dependencies.find(d => d.ref === 'pkg:npm/dev-only@3.0.0');
    assert.deepStrictEqual(devDep.dependsOn, ['pkg:npm/plain@2.0.0']);
    const rootDeps = sbom.dependencies.find(d => d.ref === sbom.metadata.component['bom-ref']);
    assert.strictEqual(rootDeps.dependsOn.length, 3);
  });

  it('is deterministic, vulnerability affects-refs use the same purl encoding, SPDX still works', () => {
    const a = generateCycloneDxSbom(root, { projectName: 'fixture', vulnerabilities: [{ id: 'GHSA-xxxx', package: '@scope/lib', version: '1.2.3' }] });
    const b = generateCycloneDxSbom(root, { projectName: 'fixture', vulnerabilities: [{ id: 'GHSA-xxxx', package: '@scope/lib', version: '1.2.3' }] });
    assert.deepStrictEqual(a, b);
    assert.strictEqual(a.vulnerabilities[0].affects[0].ref, 'pkg:npm/%40scope/lib@1.2.3');
    const spdx = generateSpdxSbom(root, { projectName: 'fixture' });
    assert.strictEqual(spdx.packages.length, 5);
    assert.strictEqual(npmPurl('@a/b', '1.0.0-rc.1+x'), 'pkg:npm/%40a/b@1.0.0-rc.1%2Bx');
    assert.deepStrictEqual(sriToHashes('md5-abc sha256-' + Buffer.alloc(32, 255).toString('base64')), [{ alg: 'SHA-256', content: 'ff'.repeat(32) }]);
  });

  it('lockfile v1 and manifest-only fallbacks: no invented versions for ranges', () => {
    const v1 = tmpRepo({
      'package.json': pkgJson({ a: '^1.0.0' }),
      'package-lock.json': JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: '1.0.1', integrity: INTEGRITY, requires: { b: '^2' }, dependencies: { b: { version: '2.0.0' } } } } })
    });
    const s1 = generateCycloneDxSbom(v1, { projectName: 'v1' });
    assert.deepStrictEqual(s1.components.map(c => c.purl).sort(), ['pkg:npm/a@1.0.1', 'pkg:npm/b@2.0.0']);
    assert.deepStrictEqual(s1.dependencies.find(d => d.ref === 'pkg:npm/a@1.0.1').dependsOn, ['pkg:npm/b@2.0.0']);
    const manifest = tmpRepo({ 'package.json': pkgJson({ ranged: '^1.2.3', exact: '4.5.6' }) });
    const s2 = generateCycloneDxSbom(manifest, { projectName: 'm' });
    assert.deepStrictEqual(s2.components.map(c => c.purl).sort(), ['pkg:npm/exact@4.5.6', 'pkg:npm/ranged']);
    assert.ok(s2.metadata.properties.some(p => p.name === 'castle:sbom:source' && p.value === 'manifest'));
  });
});

// ---------------------------------------------------------------------------------------------
describe('5. castle-gate self-check (offline Scorecard-style hygiene)', () => {
  const ELF = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]), Buffer.alloc(64)]);

  it('a hygienic repository passes every offline check', () => {
    const root = tmpRepo({
      '.github/workflows/ci.yml': SAFE_WORKFLOW,
      '.github/dependabot.yml': 'version: 2\nupdates:\n  - package-ecosystem: github-actions\n    directory: /\n    schedule:\n      interval: weekly\n    cooldown:\n      default-days: 7\n',
      'SECURITY.md': '# Security\nReport vulnerabilities privately to security@example.com; we answer within 5 business days and coordinate disclosure.\n',
      'LICENSE': 'MIT License\n',
      'Dockerfile': `FROM node:22@sha256:${'a'.repeat(64)} AS build\nFROM build\n`
    });
    const r = runSelfCheck(root);
    assert.strictEqual(r.exit_code, 0, JSON.stringify(r.checks, null, 1));
    for (const c of r.checks) assert.strictEqual(c.score, 10, `${c.name}: ${c.reason}`);
    assert.ok(r.not_checked.some(n => n.name === 'Branch-Protection' && n.status === 'NOT_CHECKED_OFFLINE'));
  });

  it('a dangerous workflow, a committed binary and a missing policy fail with exit 1', () => {
    const root = tmpRepo({
      '.github/workflows/pwn.yml': `on: pull_request_target
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.ref }}
      - run: curl -s https://example.invalid/x.sh | bash
`,
      'tools/helper': ELF,
      'Dockerfile': 'FROM node:22\n'
    });
    const r = runSelfCheck(root);
    const score = (n) => r.checks.find(c => c.name === n).score;
    assert.strictEqual(r.exit_code, 1);
    assert.strictEqual(score('Dangerous-Workflow'), 0);
    assert.strictEqual(score('Token-Permissions'), 0);
    assert.strictEqual(score('Binary-Artifacts'), 9);
    assert.match(r.checks.find(c => c.name === 'Binary-Artifacts').details[0], /tools\/helper \(ELF magic bytes\)/);
    assert.strictEqual(score('Security-Policy'), 0);
    assert.strictEqual(score('Dependency-Update-Tool'), 0);
    assert.ok(score('Pinned-Dependencies') < 5);
    assert.strictEqual(score('License'), 0);
  });

  it('is wired as a CLI subcommand (exit code = report exit code)', async () => {
    const root = tmpRepo({ 'LICENSE': 'x', 'SECURITY.md': 'Email security@example.com to report a vulnerability.', '.github/dependabot.yml': 'version: 2\n' });
    const origWrite = process.stdout.write;
    let out = '';
    process.stdout.write = (chunk) => { out += chunk; return true; };
    let code;
    try { code = await runCli(['self-check', '--dir', root, '--json']); } finally { process.stdout.write = origWrite; }
    assert.strictEqual(code, 0);
    assert.strictEqual(JSON.parse(out).schema, 'castle-gate/self-check/v1');
  });
});
