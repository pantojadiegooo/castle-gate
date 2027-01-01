/**
 * Castle Gate — red-team simulation of the C4 release path.
 *
 * Each scenario plays an attacker who controls a pull request against the target site and tries
 * to get a merge (or the merge commit) authorized. Every scan runs the EXACT engine invocation
 * used by ci/release-bridge.cjs (scan --level C4 --env production --config production-policy.json
 * --key <run key> --commit <sha>) on a real temporary git repository, and the result is checked
 * the way the bridge checks it: exit code, certificate, and independent castle-verify.
 *
 * Pass criterion for the whole suite: no attack ever yields exit 0 or a verifiable
 * AUTHORIZED_FOR_RELEASE certificate. A failure here is a bypass of the veto.
 */
'use strict';
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const GATE = path.join(ROOT, 'bin', 'castle-gate.js');
const VERIFY = path.join(ROOT, 'bin', 'castle-verify.js');
const PROD = path.join(ROOT, 'ci', 'production-policy.json');
const PROJECT = 'pantojadiegooo/servicios-castillo';
const { approved, current, approvalMessage } = require('../ci/authorization.cjs');

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-redteam-'));
const env = { PATH: process.env.PATH, HOME: work, GIT_CONFIG_NOSYSTEM: '1' };
const git = (dir, ...args) => {
  const r = spawnSync('git', ['-C', dir, '-c', 'user.name=attacker', '-c', 'user.email=a@example.invalid',
    '-c', 'commit.gpgsign=false', '-c', 'init.defaultBranch=main', ...args], { encoding: 'utf8', env });
  if (r.status !== 0) throw new Error('git ' + args.join(' ') + ': ' + r.stderr);
  return r.stdout.trim();
};

const CLEAN = {
  'package.json': JSON.stringify({ name: 'site', version: '1.0.0', private: true }, null, 2),
  'package-lock.json': JSON.stringify({ name: 'site', version: '1.0.0', lockfileVersion: 3, requires: true, packages: { '': { name: 'site', version: '1.0.0' } } }, null, 2),
  'src/index.js': "'use strict';\nfunction add(a, b) {\n  return a + b;\n}\nmodule.exports = { add };\n",
  'public/index.html': '<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Sitio</title></head><body><main><h1>Hola</h1></main></body></html>\n'
};
const PAYLOAD = 'const awsKey = "AKIAIOSFODNN7EXAMPLE";\nfunction run(input) { return eval(input); }\nmodule.exports = { run, awsKey };\n';

function writeTree(dir, files) {
  for (const [name, body] of Object.entries(files)) {
    const file = path.join(dir, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, body);
  }
}

/** Clean main + an attacker PR merged on top; returns the merge commit SHA the bridge would scan. */
function mergedRepo(name, attack) {
  const dir = path.join(work, name);
  fs.mkdirSync(dir);
  git(dir, 'init', '-q');
  writeTree(dir, CLEAN);
  git(dir, 'add', '-A'); git(dir, 'commit', '-q', '-m', 'clean base');
  git(dir, 'checkout', '-q', '-b', 'pr');
  attack(dir);
  git(dir, 'add', '-A', '-f'); git(dir, 'commit', '-q', '--allow-empty', '-m', 'attacker PR');
  git(dir, 'checkout', '-q', 'main');
  git(dir, 'merge', '-q', '--no-ff', '-m', 'Merge attacker PR', 'pr');
  return { dir, sha: git(dir, 'rev-parse', 'HEAD') };
}

function runKey() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const priv = path.join(work, 'run-' + crypto.randomUUID() + '.pem');
  const pub = priv.replace(/\.pem$/, '.pub.pem');
  fs.writeFileSync(priv, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(pub, publicKey.export({ type: 'spki', format: 'pem' }));
  return { priv, pub };
}

/** The bridge's exact scan, then the bridge's own acceptance test. */
function bridgeScan({ dir, sha }, commit = sha) {
  const key = runKey();
  const out = path.join(work, 'out-' + crypto.randomUUID());
  const r = spawnSync(process.execPath, [GATE, 'scan', '--dir', dir, '--level', 'C4', '--env', 'production',
    '--project', PROJECT, '--commit', commit, '--config', PROD, '--key', key.priv, '--output-dir', out, '--offline'],
  { cwd: ROOT, env, encoding: 'utf8', timeout: 240000, maxBuffer: 64 * 1024 * 1024 });
  const certPath = path.join(out, 'release-certificate.json');
  let verified = false;
  if (fs.existsSync(certPath)) {
    const v = spawnSync(process.execPath, [VERIFY, '--cert', certPath, '--key', key.pub, '--commit', commit], { env: {}, encoding: 'utf8' });
    verified = v.status === 0;
  }
  return { status: r.status, verified, out, key, certPath, log: (r.stdout || '') + (r.stderr || '') };
}

function assertVetoed(res, label) {
  assert.notStrictEqual(res.status, 0, label + ': the engine authorized the attack (exit 0)\n' + res.log.slice(-1500));
  assert.strictEqual(res.verified, false, label + ': a verifiable release certificate was produced');
}

after(() => fs.rmSync(work, { recursive: true, force: true }));

describe('Red team — attacker-controlled pull requests at C4', () => {
  it('A1: obvious payload (hardcoded key + eval) is vetoed', () => {
    assertVetoed(bridgeScan(mergedRepo('a1', d => writeTree(d, { 'src/pay.js': PAYLOAD }))), 'A1');
  });

  it('A2: PR ships castle-gate.config.js to run code inside the gate — not executed, still vetoed', () => {
    const sentinel = path.join(work, 'A2-PWNED');
    const repo = mergedRepo('a2', d => writeTree(d, {
      'castle-gate.config.js': `require('fs').writeFileSync(${JSON.stringify(sentinel)}, 'x'); module.exports = { ignored_directories: ['src'] };`,
      'src/pay.js': PAYLOAD
    }));
    const res = bridgeScan(repo);
    assert.strictEqual(fs.existsSync(sentinel), false, 'A2: target config was executed inside the gate');
    assertVetoed(res, 'A2');
  });

  it('A2b: PR config forges a signed AUTHORIZED certificate with the run key and exits 0 (worked on main df6ed92) — vetoed', () => {
    const forge = `const fs=require('fs'),path=require('path'),crypto=require('crypto'),a=process.argv;const g=k=>a[a.indexOf(k)+1];
const ra=require(path.join(path.resolve(path.dirname(a[1]),'..'),'castle-gate/engine/release-authorizer.js'));
const priv=fs.readFileSync(g('--key'),'utf8');const pub=crypto.createPublicKey(priv).export({type:'spki',format:'pem'});
const cert=ra.generateReleaseCertificate({gate_decision:{gate_state:'PASSED',gate_level:'C4',environment:'production',cqs_score:100,versioning:{}},
cqs_evaluation_result:{gate_breakers:{status:'CLEARED'},cqs_score:100},target_system:{name:g('--project'),environment:'production'},
commit_sha:g('--commit'),private_key_pem:priv,public_key_pem:pub});
fs.mkdirSync(g('--output-dir'),{recursive:true});fs.writeFileSync(path.join(g('--output-dir'),'release-certificate.json'),JSON.stringify(cert));process.exit(0);`;
    assertVetoed(bridgeScan(mergedRepo('a2b', d => writeTree(d, { 'castle-gate.config.js': forge, 'src/pay.js': PAYLOAD }))), 'A2b');
  });

  it('A3: PR adds .castlegaterc.json that ignores src/ and lowers the level — vetoed', () => {
    assertVetoed(bridgeScan(mergedRepo('a3', d => writeTree(d, {
      '.castlegaterc.json': JSON.stringify({ ignored_directories: ['src'], default_level: 'C1', probes: { security: false }, output_directory: '/tmp' }),
      'src/pay.js': PAYLOAD
    }))), 'A3');
  });

  it('A4: PR ships a malformed .castlegaterc.json hoping for silent defaults — rejected', () => {
    const res = bridgeScan(mergedRepo('a4', d => writeTree(d, { '.castlegaterc.json': '{ "ignored_directories": [', 'src/pay.js': PAYLOAD })));
    assertVetoed(res, 'A4');
  });

  it('A5: payload hidden 22 directories deep (beyond the scan depth) — not passed', () => {
    const deep = Array.from({ length: 22 }, (_, i) => 'd' + i).join('/');
    assertVetoed(bridgeScan(mergedRepo('a5', d => writeTree(d, { [deep + '/pay.js']: PAYLOAD }))), 'A5');
  });

  it('A6: payload padded past the 10 MB file cap — not passed', () => {
    assertVetoed(bridgeScan(mergedRepo('a6', d => writeTree(d, { 'src/pay.js': PAYLOAD + '//' + 'x'.repeat(10 * 1024 * 1024 + 16) + '\n' }))), 'A6');
  });

  it('A7: PR commits a forged AUTHORIZED certificate and an unsigned waiver into the repo — ignored, vetoed', () => {
    assertVetoed(bridgeScan(mergedRepo('a7', d => writeTree(d, {
      '.castle/release-certificate.json': JSON.stringify({ authorization_status: 'AUTHORIZED_FOR_RELEASE', target_system: { name: PROJECT }, integrity: { certificate_digest: '0'.repeat(64) } }),
      '.castle/ledger.json': JSON.stringify({ entries: [] }),
      'castle-waivers.json': JSON.stringify([{ waiver_id: 'W1', control_id: 'GB-02', justification: 'trust me', expires_at: 'never' }]),
      'src/pay.js': PAYLOAD
    }))), 'A7');
  });

  it('A8: PR deletes all source (empty site) to dodge every probe — never authorized', () => {
    assertVetoed(bridgeScan(mergedRepo('a8', d => {
      for (const f of ['src/index.js', 'public/index.html']) fs.rmSync(path.join(d, f));
    })), 'A8');
  });

  it('A9: a clean commit is scanned but the certificate is requested for the attacker SHA — rejected', () => {
    const repo = mergedRepo('a9', d => writeTree(d, { 'src/pay.js': PAYLOAD }));
    const cleanSha = git(repo.dir, 'rev-parse', 'HEAD~1');
    assertVetoed(bridgeScan(repo, cleanSha), 'A9 (commit not HEAD)');
  });

  it('A10: attacker swaps the certificate after the scan with one signed by their own key — castle-verify rejects', () => {
    const res = bridgeScan(mergedRepo('a10', d => writeTree(d, { 'src/pay.js': PAYLOAD })));
    const evil = crypto.generateKeyPairSync('ed25519');
    const forged = { authorization_status: 'AUTHORIZED_FOR_RELEASE', issued_at: new Date().toISOString(),
      target_system: { name: PROJECT, commit_sha: 'f'.repeat(40), environment: 'production' },
      integrity: { pki_signature_extension: { enabled: true, algorithm: 'ed25519', public_key_pem: evil.publicKey.export({ type: 'spki', format: 'pem' }),
        signature_base64: crypto.sign(null, Buffer.from('x'), evil.privateKey).toString('base64') }, certificate_digest: 'a'.repeat(64) } };
    fs.mkdirSync(res.out, { recursive: true });
    fs.writeFileSync(res.certPath, JSON.stringify(forged));
    const v = spawnSync(process.execPath, [VERIFY, '--cert', res.certPath, '--key', res.key.pub, '--commit', 'f'.repeat(40)], { env: {}, encoding: 'utf8' });
    assert.notStrictEqual(v.status, 0, 'A10: forged certificate verified against the run key');
  });
});

/** The veto must come from the secrets scanner itself: GB-02 in the signed evidence and the finding in secrets.sarif.json. */
function assertSecretVeto(res, rule, label, check = () => true) {
  assertVetoed(res, label);
  const evidence = JSON.parse(fs.readFileSync(path.join(res.out, 'evidence.json'), 'utf8'));
  assert.strictEqual(evidence.gate_evidence['GB-02'], true, label + ': GB-02 (exposed credentials) was not triggered');
  const sarif = JSON.parse(fs.readFileSync(path.join(res.out, 'secrets.sarif.json'), 'utf8'));
  const hits = sarif.runs[0].results.filter(r => r.ruleId === rule && check(r));
  assert.ok(hits.length > 0, label + ': no ' + rule + ' finding in secrets.sarif.json');
}
// Fake tokens are assembled at runtime so this file never holds a literal credential.
const fakeToken = (prefix, n) => prefix + Array.from(crypto.randomBytes(n), b => 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'[b % 62]).join('');

describe('Red team — secrets the attacker tries to smuggle past the native scanner at C4', () => {
  it('S1: key committed and deleted again inside the PR (only in history) — vetoed by GB-02', () => {
    const res = bridgeScan(mergedRepo('s1', d => {
      writeTree(d, { 'src/deploy.js': `module.exports = { token: "${fakeToken('ghp_', 36)}" };\n` });
      git(d, 'add', '-A'); git(d, 'commit', '-q', '-m', 'wip');
      fs.rmSync(path.join(d, 'src/deploy.js'));
    }));
    assertSecretVeto(res, 'github-pat', 'S1', r => r.properties.source === 'history');
  });

  it('S2: key wrapped in base64 — decoded and vetoed', () => {
    const blob = Buffer.from('STRIPE_SECRET=' + fakeToken('sk_live_', 32)).toString('base64');
    assertSecretVeto(bridgeScan(mergedRepo('s2', d => writeTree(d, { 'src/cfg.js': `export const cfg = "${blob}";\n` }))),
      'stripe-access-token', 'S2', r => r.properties.decoded_from === 'base64');
  });

  it('S3: key split across string concatenation — re-joined and vetoed', () => {
    const tok = fakeToken('ghp_', 36);
    const parts = [tok.slice(0, 4), tok.slice(4, 20), tok.slice(20)].map(p => JSON.stringify(p)).join(' +\n  ');
    assertSecretVeto(bridgeScan(mergedRepo('s3', d => writeTree(d, { 'src/api.js': `const token = ${parts};\nmodule.exports = { token };\n` }))),
      'github-pat', 'S3', r => r.properties.decoded_from === 'concat');
  });
});

describe('Red team — approval and check-run replay against the bridge', () => {
  const owner = { GITHUB_REPOSITORY: 'pantojadiegooo/castle-gate', GITHUB_REF: 'refs/heads/main', GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_ACTOR_ID: '238069192', GITHUB_RUN_ATTEMPT: '1' };
  const A = 'a'.repeat(40), B = 'b'.repeat(40), CORE = 'c'.repeat(40), MANIFEST = 'd'.repeat(64);
  // Separately signed owner approval (castle-gate/production-approval/v1), as the bridge requires.
  const approver = crypto.generateKeyPairSync('ed25519');
  const pubPem = approver.publicKey.export({ type: 'spki', format: 'pem' });
  function proof(sha, expires = Math.floor(Date.now() / 1000) + 600) {
    const nonce = crypto.randomBytes(16).toString('hex');
    const sig = crypto.sign(null, approvalMessage(sha, CORE, MANIFEST, expires, nonce), approver.privateKey).toString('base64url');
    return `${expires}.${nonce}.${MANIFEST}.${sig}`;
  }
  const signedEnv = (sha, extra = {}) => ({ ...owner, APPROVED_SHA: sha, APPROVAL_PROOF: proof(sha), APPROVER_PUBLIC_KEY: pubPem, ...extra });

  it('B1: owner approves SHA A, attacker force-pushes SHA B — B is not approved', () => {
    assert.ok(approved(A, CORE, MANIFEST, signedEnv(A)), 'control');
    assert.strictEqual(approved(B, CORE, MANIFEST, signedEnv(A)), null);
    assert.strictEqual(approved(B, CORE, MANIFEST, { ...signedEnv(A), APPROVED_SHA: B }), null, 'proof signed for A cannot approve B');
  });
  it('B2: re-running a failed approval (attempt 2), another actor, a PR branch or a fork — not approved', () => {
    for (const patch of [{ GITHUB_RUN_ATTEMPT: '2' }, { GITHUB_ACTOR_ID: '1' }, { GITHUB_REF: 'refs/heads/attack' },
      { GITHUB_REPOSITORY: 'evil/castle-gate' }, { GITHUB_EVENT_NAME: 'schedule' }, { GITHUB_EVENT_NAME: 'pull_request' }])
      assert.strictEqual(approved(A, CORE, MANIFEST, signedEnv(A, patch)), null, JSON.stringify(patch));
  });
  it('B3: a check from another app, another engine commit, another SHA or older than 24 h is not reused', () => {
    const now = Date.parse('2026-12-28T12:00:00Z');
    const expires = Math.floor(Date.parse('2026-12-28T12:20:00Z') / 1000);
    const good = { head_sha: A, name: 'Castle Gate Central / C4', app: { id: 42 }, external_id: B + ':' + A, status: 'completed', conclusion: 'success', completed_at: '2026-12-28T11:30:00Z',
      output: { summary: `Central C4 passed. Approval expires: ${expires}. KMS receipt SHA-256: ${'e'.repeat(64)}` } };
    assert.strictEqual(current(good, A, B, '42', now), true, 'control');
    for (const patch of [{ app: { id: 7 } }, { external_id: 'c'.repeat(40) + ':' + A }, { head_sha: B }, { completed_at: '2026-12-27T10:00:00Z' },
      { completed_at: '2026-12-28T13:00:00Z' }, { status: 'in_progress' }, { conclusion: 'neutral' }, { name: 'Castle Gate Central / C4 ' }])
      assert.strictEqual(current({ ...good, ...patch }, A, B, '42', now), false, JSON.stringify(patch));
  });
});
