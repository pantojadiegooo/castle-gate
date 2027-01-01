/**
 * Castle Gate — native secrets scanner tests (castle-gate/secrets + SecretsProbe).
 *
 * Every token below is FAKE and assembled at runtime from a seeded generator, so this file never
 * contains a literal credential (push protection / self-scan safe).
 */
'use strict';

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const { scanSecrets, loadOperatorAllowlist, buildSecretsSarif } = require('../castle-gate/secrets');
const { SecretsProbe } = require('../castle-gate/analyzers/secrets-probe');
const { translate } = require('../castle-gate/secrets/tools/re2-to-js');
const catalog = require('../castle-gate/secrets/rules/gitleaks-rules.json');

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-secrets-'));
after(() => fs.rmSync(work, { recursive: true, force: true }));
const env = { PATH: process.env.PATH, HOME: work, GIT_CONFIG_NOSYSTEM: '1' };

// ------------------------------------------------------------------ fake token generator
let seed = 0x5eed1234;
function rnd() { seed |= 0; seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }
const AN = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const HEX = '0123456789abcdef';
const B64 = AN + '+/';
const UPPER27 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const DIG = '0123456789';
function r(n, cs = AN) { let s = ''; for (let i = 0; i < n; i++) s += cs[Math.floor(rnd() * cs.length)]; return s; }
function b64url(obj) { return Buffer.from(JSON.stringify(obj)).toString('base64url'); }
function jwt(payload) { return b64url({ alg: 'HS256', typ: 'JWT' }) + '.' + b64url(payload) + '.' + r(43, AN + '-_'); }
function pemKey() {
  const kind = 'RSA ' + 'PRIVATE' + ' KEY';
  const body = Array.from({ length: 12 }, () => r(64, B64)).join('\n');
  return `-----BEGIN ${kind}-----\n${body}\n-----END ${kind}-----\n`;
}

// ------------------------------------------------------------------ helpers
let n = 0;
function makeDir(files, { git = false } = {}) {
  const dir = path.join(work, 'r' + (++n));
  fs.mkdirSync(dir, { recursive: true });
  write(dir, files);
  if (git) { gitc(dir, 'init', '-q'); commitAll(dir, 'initial'); }
  return dir;
}
function write(dir, files) {
  for (const [name, body] of Object.entries(files)) {
    const f = path.join(dir, name);
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(f, body);
  }
}
function gitc(dir, ...args) {
  const res = spawnSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false',
    '-c', 'init.defaultBranch=main', '-c', 'protocol.file.allow=always', ...args], { encoding: 'utf8', env });
  if (res.status !== 0) throw new Error(`git ${args.join(' ')}: ${res.stderr}`);
  return res.stdout.trim();
}
function commitAll(dir, msg) { gitc(dir, 'add', '-A', '-f'); gitc(dir, 'commit', '-q', '--allow-empty', '-m', msg); return gitc(dir, 'rev-parse', 'HEAD'); }
const rulesOf = (res) => new Set(res.findings.map(f => f.rule));
function probe(dir, options = {}) { return new SecretsProbe().run(dir, { gateLevel: 'C4', ...options }); }

// ------------------------------------------------------------------ families
const FAMILIES = {
  'github-pat': () => ['src/a.js', `const t = "ghp_${r(36)}";\n`],
  'github-fine-grained-pat': () => ['src/b.js', `const t = "github_pat_${r(82, AN + '_')}";\n`],
  'gitlab-pat': () => ['src/c.js', `token: "glpat-${r(20)}"\n`],
  'aws-access-token': () => ['src/d.js', `const id = "AKIA${r(16, UPPER27)}";\n`],
  'castle-aws-secret-access-key': () => ['src/e.py', `AWS_SECRET_ACCESS_KEY = "${r(40, B64)}"\n`],
  'stripe-access-token': () => ['src/f.js', `stripe(\"sk_live_${r(32)}\");\n`],
  'slack-bot-token': () => ['src/g.js', `const s = "xoxb-${r(12, DIG)}-${r(12, DIG)}-${r(24)}";\n`],
  'openai-api-key': () => ['src/h.js', `const k = "sk-proj-${r(74, AN + '_-')}T3BlbkFJ${r(74, AN + '_-')}";\n`],
  'anthropic-api-key': () => ['src/i.js', `const k = "sk-ant-api03-${r(93, AN + '_-')}AA";\n`],
  'gcp-api-key': () => ['src/j.js', `const k = "AIza${r(35, AN + '_-')}";\n`],
  'sendgrid-api-token': () => ['src/k.js', `const k = "SG.${r(22, AN + '_-')}.${r(43, AN + '_-')}";\n`],
  'twilio-api-key': () => ['src/l.js', `const k = "SK${r(32, HEX)}";\n`],
  'private-key': () => ['keys/server.txt', pemKey()],
  'npm-access-token': () => ['src/m.js', `const k = "npm_${r(36, 'abcdefghijklmnopqrstuvwxyz0123456789')}";\n`],
  'shopify-access-token': () => ['src/n.js', `const k = "shpat_${r(32, HEX)}";\n`],
  'age-secret-key': () => ['src/o.txt', `AGE-SECRET-KEY-1${r(58, 'QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L')}\n`],
  'digitalocean-pat': () => ['src/p.js', `const k = "dop_v1_${r(64, HEX)}";\n`],
  'postman-api-token': () => ['src/q.js', `const k = "PMAK-${r(24, HEX)}-${r(34, HEX)}";\n`],
  'heroku-api-key': () => ['src/r.js', `const herokuKey = "${crypto.randomUUID()}";\n`],
  'castle-mercadopago-access-token': () => ['src/mp.js', `const mp = "APP_USR-${r(16, DIG)}-${r(6, DIG)}-${r(32, HEX)}-${r(9, DIG)}";\n`],
  'castle-conekta-private-key': () => ['src/ck.js', `const conektaPrivateKey = "key_${r(24)}";\n`],
  'castle-vercel-token': () => ['ci/deploy.sh', `VERCEL_TOKEN=${r(24)} vercel deploy\n`],
  'castle-supabase-secret-key': () => ['src/sb.js', `const sb = "sb_secret_${r(32, AN + '_-')}";\n`],
  'castle-supabase-service-role-jwt': () => ['src/sr.js', `const serviceRole = "${jwt({ iss: 'supabase', role: 'service_role', iat: 1700000000 })}";\n`],
  'castle-jwt-signed': () => ['src/jw.js', `const session = "${jwt({ sub: '42', name: 'demo', iat: 1700000000 })}";\n`],
  'castle-npmrc-auth': () => ['.npmrc', `//registry.npmjs.org/:_authToken=${r(40, AN + '-_')}\n`],
  'castle-docker-config-auth': () => ['deploy/registry.json', JSON.stringify({ auths: { 'registry.example.io': { auth: Buffer.from('ci-bot:' + r(24)).toString('base64') } } })],
  'castle-basic-auth-url': () => ['src/db.js', `const url = "postgres://app:${r(20)}@db.internal.lan:5432/app";\n`],
  'castle-google-oauth-client-secret': () => ['src/go.js', `const s = "GOCSPX-${r(28, AN + '_-')}";\n`],
  'castle-groq-api-key': () => ['src/gq.js', `const k = "gsk_${r(52)}";\n`],
  'castle-stripe-webhook-secret': () => ['src/wh.js', `const w = "whsec_${r(32)}";\n`],
  'castle-gcp-service-account-key': () => ['firebase/admin.json', JSON.stringify({ type: 'service_account', project_id: 'demo', private_key_id: r(40, HEX) }, null, 2)],
  'castle-azure-storage-account-key': () => ['src/az.cs', `var cs = "DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=${r(86, B64)}==;EndpointSuffix=core.windows.net";\n`],
  'castle-entropy-assignment': () => ['src/salt.js', `const signingSalt = "${r(14)}${r(4, DIG)}${r(14)}";\n`],
  'castle-openrouter-api-key': () => ['src/or.js', `const k = "sk-or-v1-${r(64, HEX)}";\n`],
  'castle-credential-file-ssh-key': () => ['ops/id_ed25519', 'opaque content that matches no pattern\n'],
  'castle-credential-file-keystore': () => ['certs/client.p12', Buffer.from([0x30, 0x82, 0x0a, 0x00, 0x02, 0x01, 0x03])],
  'castle-credential-file-git-credentials': () => ['.git-credentials', 'not-recognisable\n']
};

describe('Castle native secrets scanner', () => {
  it('detects >= 30 representative rule families and never stores the secret', async () => {
    const files = {};
    for (const [rule, make] of Object.entries(FAMILIES)) { const [f, body] = make(); files[f] = body; }
    const dir = makeDir(files);
    const res = await scanSecrets(dir, { skipHistory: true });
    const found = rulesOf(res);
    const missing = Object.keys(FAMILIES).filter(rule => !found.has(rule));
    assert.deepEqual(missing, [], 'families not detected: ' + missing.join(', '));
    assert.ok(Object.keys(FAMILIES).length >= 30);
    // redaction: no finding (or anything in the result) contains a full secret value
    const serialized = JSON.stringify(res);
    for (const body of Object.values(files)) {
      const text = Buffer.isBuffer(body) ? '' : body;
      for (const tok of text.match(/[A-Za-z0-9_\-+/.=]{24,}/g) || []) {
        assert.ok(!serialized.includes(tok), 'secret material leaked into the result');
      }
    }
    for (const f of res.findings) {
      assert.match(f.fingerprint, /^[0-9a-f]{64}$/);
      assert.ok(f.preview.length < 40);
    }
  });

  it('secret committed then deleted in a later commit is found in history => BLOCKED (GB-02)', () => {
    const tok = 'ghp_' + r(36);
    const dir = makeDir({ 'README.md': '# app\n', 'src/config.js': `module.exports = { token: "${tok}" };\n` }, { git: true });
    const leakCommit = gitc(dir, 'rev-parse', 'HEAD');
    fs.writeFileSync(path.join(dir, 'src/config.js'), 'module.exports = { token: process.env.GH_TOKEN };\n');
    commitAll(dir, 'remove token');
    const res = probe(dir);
    assert.equal(res.controls['SEC-05.1'].status, 'FAIL');
    assert.equal(res.gate_evidence['GB-02'], true);
    const hist = res.findings.secrets.filter(f => f.source === 'history');
    assert.equal(hist.length, 1);
    assert.equal(hist[0].rule, 'github-pat');
    assert.equal(hist[0].commit, leakCommit);
    assert.equal(hist[0].file, 'src/config.js');
    assert.ok(!JSON.stringify(res).includes(tok));
  });

  it('history: .gitattributes "-diff" and an amended-away commit (reflog) cannot hide a key', () => {
    const dir = makeDir({ '.gitattributes': '* -diff binary\n', 'a.txt': 'x\n' }, { git: true });
    write(dir, { 'src/k.js': `const k = "sk_live_${r(32)}";\n` });
    commitAll(dir, 'leak');
    fs.rmSync(path.join(dir, 'src/k.js'));
    gitc(dir, 'add', '-A');
    gitc(dir, 'commit', '-q', '--amend', '--allow-empty', '-m', 'leak (amended away)');
    const res = probe(dir);
    assert.equal(res.controls['SEC-05.1'].status, 'FAIL');
    assert.ok(res.findings.secrets.some(f => f.source === 'history' && f.rule === 'stripe-access-token'));
  });

  it('base64-encoded secret is decoded and detected', async () => {
    const inner = `STRIPE_KEY=sk_live_${r(32)}`;
    const dir = makeDir({ 'src/blob.js': `export const cfg = "${Buffer.from(inner).toString('base64')}";\n` });
    const res = await scanSecrets(dir, { skipHistory: true });
    const f = res.findings.find(x => x.rule === 'stripe-access-token');
    assert.ok(f, 'base64 secret not found');
    assert.equal(f.decoded_from, 'base64');
    assert.equal(f.line, 1);
  });

  it('hex, URL-encoded and JSON-escaped secrets are decoded and detected', async () => {
    const gh = 'ghp_' + r(36);
    const dir = makeDir({
      'a.txt': `payload=${Buffer.from('token=' + gh).toString('hex')}\n`,
      'b.txt': `next=${Array.from('token="ghp_' + r(36) + '"', c => '%' + c.charCodeAt(0).toString(16).padStart(2, '0')).join('')}&x=1\n`,
      'c.json': `{"cfg": "${('sk_live_' + r(32)).split('').map(c => '\\u00' + c.charCodeAt(0).toString(16)).join('')}"}\n`
    });
    const res = await scanSecrets(dir, { skipHistory: true });
    const layers = new Set(res.findings.map(f => `${f.file}:${f.decoded_from}`));
    assert.ok(layers.has('a.txt:hex'), JSON.stringify([...layers]));
    assert.ok(layers.has('b.txt:url'), JSON.stringify([...layers]));
    assert.ok(layers.has('c.json:escape'), JSON.stringify([...layers]));
  });

  it('split string concatenation ("AKIA" + "...", template literals, [..].join) is re-joined and detected', async () => {
    const id = 'AKIA' + r(16, UPPER27);
    const gh = 'ghp_' + r(36);
    const sk = 'sk_live_' + r(32);
    const dir = makeDir({
      'src/split.js': `const awsId = "${id.slice(0, 4)}" + "${id.slice(4, 12)}" +\n  "${id.slice(12)}";\n`,
      'src/tpl.ts': `const t: string = \`${gh.slice(0, 10)}\${"${gh.slice(10, 25)}"}${gh.slice(25)}\`;\n`,
      'src/arr.mjs': `const k = ["${sk.slice(0, 9)}", "${sk.slice(9, 20)}", "${sk.slice(20)}"].join("");\n`,
      'app/split.py': `KEY = "${gh.slice(0, 12)}" + "${gh.slice(12)}"\n`
    });
    const res = await scanSecrets(dir, { skipHistory: true });
    const got = res.findings.filter(f => f.decoded_from === 'concat').map(f => `${f.file}:${f.rule}`);
    for (const want of ['src/split.js:aws-access-token', 'src/tpl.ts:github-pat', 'src/arr.mjs:stripe-access-token', 'app/split.py:github-pat']) {
      assert.ok(got.includes(want), `${want} not found in ${JSON.stringify(got)}`);
    }
  });

  it('secret in .env.production: committed dotenv file and the assignment are both findings', async () => {
    const dir = makeDir({ '.env.production': `NODE_ENV=production\nJWT_SECRET=${r(40)}\nNEXT_PUBLIC_SITE_URL=https://example.com\n`, '.env.example': 'JWT_SECRET=your_secret_here\nAPI_KEY=changeme\n' });
    const res = await scanSecrets(dir, { skipHistory: true });
    const rules = res.findings.filter(f => f.file === '.env.production').map(f => f.rule);
    assert.ok(rules.includes('castle-credential-file-dotenv'));
    assert.ok(rules.includes('castle-env-secret-assignment'));
    assert.equal(res.findings.filter(f => f.file === '.env.example').length, 0, 'placeholder .env.example must stay clean');
  });

  it('secret inside a 3 MB minified file is found within the time budget', async () => {
    const chunk = 'var a0=function(b){return b*2+1},c0={x:1,y:[1,2,3],z:"abc"};';
    let body = chunk.repeat(Math.ceil(1.5 * 1024 * 1024 / chunk.length));
    body += `var cfg={stripe:"sk_live_${r(32)}"};` + body;
    assert.ok(body.length > 3 * 1024 * 1024);
    const dir = makeDir({ 'dist/app.min.js': body });
    const t0 = Date.now();
    const res = await scanSecrets(dir, { skipHistory: true });
    const ms = Date.now() - t0;
    assert.ok(res.findings.some(f => f.rule === 'stripe-access-token' && f.file === 'dist/app.min.js'));
    assert.equal(res.regex_budget_events.length, 0);
    assert.ok(ms < 15000, `3 MB minified scan took ${ms} ms`);
  });

  it('binary-ish file: printable run inside binary data is scanned (strings mode)', async () => {
    const bin = Buffer.concat([crypto.randomBytes(2048), Buffer.alloc(16), Buffer.from(` token=ghp_${r(36)} `), Buffer.alloc(8), crypto.randomBytes(1024)]);
    const dir = makeDir({ 'assets/firmware.bin': bin });
    const res = await scanSecrets(dir, { skipHistory: true });
    const f = res.findings.find(x => x.rule === 'github-pat');
    assert.ok(f, 'secret in binary not found');
    assert.equal(f.encoding, 'binary-strings');
    assert.equal(f.line, null);
  });

  it('secret hidden in a deep directory (15 levels) is found', async () => {
    const deep = Array.from({ length: 15 }, (_, i) => 'lvl' + i).join('/');
    const dir = makeDir({ [deep + '/config.yml']: `api:\n  stripe: sk_live_${r(32)}\n` });
    const res = await scanSecrets(dir, { skipHistory: true });
    assert.ok(res.findings.some(f => f.rule === 'stripe-access-token' && f.file.startsWith('lvl0/')));
  });

  it('a repository file cannot allowlist its own secret (.gitleaksignore, .castlegaterc.json, .secretsignore) => still FAIL', async () => {
    const tok = 'ghp_' + r(36);
    const fp = crypto.createHash('sha256').update(tok).digest('hex');
    const dir = makeDir({
      'src/a.js': `const t = "${tok}";\n`,
      '.gitleaksignore': `${fp}\nsrc/a.js:github-pat:1\n`,
      '.secretsignore': 'src/a.js\n',
      '.castlegaterc.json': JSON.stringify({ secrets_allowlist: [fp], secretsAllowlist: { entries: [{ fingerprint: fp }] } }),
      'castle-secrets-allowlist.json': JSON.stringify({ entries: [{ fingerprint: fp, reason: 'trust me' }] })
    }, { git: true });
    const res = probe(dir);
    assert.equal(res.controls['SEC-05.1'].status, 'FAIL');
    assert.equal(res.gate_evidence['GB-02'], true);
    // the operator loader refuses an allowlist that lives inside the scanned target
    assert.throws(() => loadOperatorAllowlist(path.join(dir, 'castle-secrets-allowlist.json'), { targetDir: dir }), /inside the scanned target/);
    // an operator allowlist OUTSIDE the target is honoured (rotated key), and the gate can pass
    const opFile = path.join(work, 'operator-allowlist-' + n + '.json');
    fs.writeFileSync(opFile, JSON.stringify({ entries: [{ fingerprint: fp, reason: 'rotated' }] }));
    const allow = loadOperatorAllowlist(opFile, { targetDir: dir });
    const res2 = probe(dir, { secretsAllowlist: allow });
    assert.equal(res2.controls['SEC-05.1'].status, 'PASS', res2.controls['SEC-05.1'].details);
    assert.equal(res2.gate_evidence.secrets_scan.allowlisted >= 1, true);
  });

  it('clean repository with full history => PASS', () => {
    const dir = makeDir({ 'src/index.js': "'use strict';\nmodule.exports = (a, b) => a + b;\n", 'README.md': '# demo\n' }, { git: true });
    write(dir, { 'src/more.js': 'module.exports = 1;\n' });
    commitAll(dir, 'more');
    const res = probe(dir);
    assert.equal(res.controls['SEC-05.1'].status, 'PASS', res.controls['SEC-05.1'].details);
    assert.equal(res.complete, true);
    assert.equal(res.gate_evidence.secrets_scan.history.coverage, 'full');
    assert.equal(res.gate_evidence['GB-02'], undefined);
  });

  it('shallow clone with depth 1 at C4 => not PASS; same clone at C2 => PASS; operator depth met => PASS', () => {
    const src = makeDir({ 'a.js': 'module.exports = 0;\n' }, { git: true });
    for (let i = 1; i <= 4; i++) { write(src, { 'a.js': `module.exports = ${i};\n` }); commitAll(src, 'c' + i); }
    const shallow = path.join(work, 'shallow-' + (++n));
    spawnSync('git', ['-c', 'protocol.file.allow=always', 'clone', '-q', '--depth', '1', 'file://' + src, shallow], { env, encoding: 'utf8' });
    assert.equal(gitc(shallow, 'rev-parse', '--is-shallow-repository'), 'true');
    const c4 = probe(shallow);
    assert.notEqual(c4.controls['SEC-05.1'].status, 'PASS');
    assert.equal(c4.controls['SEC-05.1'].status, 'UNEXECUTED');
    assert.equal(c4.gate_evidence.secrets_scan.history.coverage, 'partial');
    assert.equal(c4.gate_evidence.secrets_scan.history.depth_requirement_met, false);
    assert.equal(probe(shallow, { gateLevel: 'C2' }).controls['SEC-05.1'].status, 'PASS');
    assert.equal(probe(shallow, { gateLevel: undefined }).controls['SEC-05.1'].status, 'UNEXECUTED', 'unknown level is treated as C4+');
    // the central bridge fetches --depth=101 and the probe requires 100: same rule with a depth-2 clone and depth 2
    const shallow2 = path.join(work, 'shallow-' + (++n));
    spawnSync('git', ['-c', 'protocol.file.allow=always', 'clone', '-q', '--depth', '2', 'file://' + src, shallow2], { env, encoding: 'utf8' });
    const ok = probe(shallow2, { secretsMinHistoryDepth: 2 });
    assert.equal(ok.controls['SEC-05.1'].status, 'PASS', ok.controls['SEC-05.1'].details);
    assert.equal(ok.gate_evidence.secrets_scan.history.depth_requirement_met, true);
  });

  it('no .git => history unaudited => UNEXECUTED (never PASS)', () => {
    const res = probe(makeDir({ 'a.js': 'module.exports = 1;\n' }));
    assert.equal(res.controls['SEC-05.1'].status, 'UNEXECUTED');
  });

  it('scanner timeout => UNEXECUTED and the scan is marked incomplete (soft deadline and hard kill)', () => {
    const dir = makeDir({ 'a.js': 'module.exports = 1;\n' }, { git: true });
    const soft = probe(dir, { secretsTimeoutMs: 1 });
    assert.equal(soft.controls['SEC-05.1'].status, 'UNEXECUTED');
    assert.equal(soft.complete, false);
    assert.ok(soft.integrity_issues.some(i => i.type === 'SECRETS_SCAN_TIMEOUT'));
    const hard = probe(dir, { secretsTimeoutMs: 1, secretsHardKillGraceMs: 0 });
    assert.equal(hard.controls['SEC-05.1'].status, 'UNEXECUTED');
    assert.equal(hard.complete, false);
  });

  it('a regex exceeding its time budget disables the rule and fails closed (UNEXECUTED)', () => {
    const dir = makeDir({ 'a.js': `const apiKey = "${r(30)}1";\n`.repeat(50) }, { git: true });
    const res = probe(dir, { secretsRegexBudgetMs: 1e-6 });
    assert.notEqual(res.controls['SEC-05.1'].status, 'PASS');
    assert.ok(res.integrity_issues.some(i => i.type === 'SECRETS_REGEX_BUDGET'));
  });

  it('file over the size cap: truncation flag (EVIDENCE_PENDING), and a secret in the scanned head still FAILs', () => {
    const clean = makeDir({ 'big.txt': 'a'.repeat(5000) }, { git: true });
    const r1 = probe(clean, { maxFileSizeBytes: 1000 });
    assert.equal(r1.controls['SEC-05.1'].status, 'UNEXECUTED');
    assert.ok(r1.integrity_issues.some(i => i.type === 'MAX_FILE_SIZE'));
    const dirty = makeDir({ 'big.txt': `k=ghp_${r(36)}\n` + 'a'.repeat(5000) }, { git: true });
    assert.equal(probe(dirty, { maxFileSizeBytes: 1000 }).controls['SEC-05.1'].status, 'FAIL');
  });

  it('false-positive guards: lockfile integrity, SRI, UUIDs, git SHAs and placeholders produce no finding', async () => {
    const sha = r(40, HEX);
    const lock = {
      name: 'site', lockfileVersion: 3, packages: {
        'node_modules/left-pad': { version: '1.3.0', resolved: 'https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz', integrity: 'sha512-' + r(86, B64) + '==' },
        'node_modules/js-tokens': { version: '4.0.0', resolved: `git+ssh://git@github.com/lydell/js-tokens.git#${r(40, HEX)}`, integrity: 'sha1-' + r(27, B64) + '=' }
      }
    };
    const dir = makeDir({
      'package-lock.json': JSON.stringify(lock, null, 2),
      'yarn.lock': `left-pad@^1.3.0:\n  version "1.3.0"\n  integrity sha512-${r(86, B64)}==\n`,
      'public/index.html': `<script src="https://cdn.example.com/x.js" integrity="sha384-${r(64, B64)}" crossorigin="anonymous"></script>\n`,
      'src/ids.js': `const requestTokenId = "${crypto.randomUUID()}";\nconst apiKeyId = "${crypto.randomUUID()}";\nconst commit = "${sha}";\nconst buildInfo = { sha: "${r(40, HEX)}", tokenCommitSha: "${r(40, HEX)}" };\n`,
      'deploy/version.json': JSON.stringify({ commit: r(40, HEX), revision: r(40, HEX), digest: 'sha256:' + r(64, HEX) }),
      'docs/setup.md': 'Set `API_KEY=your_api_key_here` and `password: "<your-password>"`; DB url postgres://user:password@localhost/db\n'
    });
    const res = await scanSecrets(dir, { skipHistory: true });
    assert.deepEqual(res.findings.map(f => `${f.file}:${f.rule}`), []);
  });

  it('SARIF 2.1.0 output carries the findings without the secret', async () => {
    const tok = 'ghp_' + r(36);
    const res = await scanSecrets(makeDir({ 'a.js': `x = "${tok}"\n` }), { skipHistory: true });
    const sarif = buildSecretsSarif(res);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].results.length, 1);
    assert.equal(sarif.runs[0].results[0].ruleId, 'github-pat');
    assert.ok(sarif.runs[0].results[0].partialFingerprints['castleSecretSha256/v1']);
    assert.ok(!JSON.stringify(sarif).includes(tok));
  });

  it('catalog: every Gitleaks rule is converted or listed with a reason; RE2 constructs translate', () => {
    assert.equal(catalog.counts.converted + catalog.counts.unconverted, catalog.counts.upstream_rules);
    assert.ok(catalog.counts.converted >= 200);
    for (const u of catalog.unconverted) assert.ok(u.reason.length > 10);
    assert.deepEqual(catalog.unconverted.map(u => u.id).sort(), ['curl-auth-header', 'curl-auth-user']);
    const t = translate('\\b(p8e-(?i)[a-z0-9]{4})\\z');
    assert.ok(new RegExp(t.source, t.flags).test('p8e-AbC1'));
    assert.ok(!new RegExp(t.source, t.flags).test('P8E-abc1'));
    assert.ok(new RegExp(translate('[[:alnum:]]{3}').source).test('a1Z'));
    assert.ok(translate('(?:x.*?){1,5}').redos_risk);
    for (const rule of catalog.rules) if (rule.regex) assert.doesNotThrow(() => new RegExp(rule.regex, rule.flags));
  });
});
