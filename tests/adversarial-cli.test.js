/**
 * Castle Security & Quality Gate — Adversarial CLI & GitHub Action Suite
 *
 * Every scenario here used to end in exit 0 (or a silent default) without a PASSED decision:
 * the Action never read its inputs, no-args printed help and exited 0, unknown flags were
 * ignored, crashes exited 1 and non-numeric results 0, --sign used a throwaway key, --commit was
 * never compared with HEAD, reevaluate trusted forged packages and supply-chain errors were
 * swallowed. The CLI must now fail closed (exit 1/2) or reject the invocation (exit 3).
 */

import { describe, it } from 'node:test';
import assert from 'node:assert';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const gate = require('../castle-gate/index');
const cli = require('../castle-gate/cli/bin');
const helpers = require('./helpers/complete-evidence.cjs');
const { writeSignedPackage, buildPackagePayload, signPackage } = require('./helpers/reevaluation-package.cjs');

const ROOT = path.resolve(path.dirname(require.resolve('../castle-gate/index')), '..');
const GATE_BIN = path.join(ROOT, 'bin', 'castle-gate.js');
const ACTION_ENTRY = path.join(ROOT, 'castle-gate', 'cli', 'action.js');
const PROD_CONFIG = path.join(ROOT, 'ci', 'production-policy.json');
const VULN_SOURCE = 'const awsKey = "AKIAIOSFODNN7EXAMPLE";\nfunction run(input) { return eval(input); }\nmodule.exports = { run, awsKey };\n';
const LEVELS = ['C1', 'C2', 'C3', 'C4', 'C5', 'C6'];

function tmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function rm(dir) {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* ignore */ }
}

/** Minimal, hermetic environment (no GITHUB_* leakage from the host). */
function baseEnv(extra = {}) {
  return { PATH: process.env.PATH, HOME: os.tmpdir(), ...extra };
}

function runGate(args, { cwd, env, input } = {}) {
  return spawnSync(process.execPath, [GATE_BIN, ...args], {
    cwd: cwd || os.tmpdir(),
    env: baseEnv(env),
    encoding: 'utf8',
    input,
    timeout: 120000,
    maxBuffer: 64 * 1024 * 1024
  });
}

function runAction(env, { cwd } = {}) {
  return spawnSync(process.execPath, [ACTION_ENTRY], {
    cwd: cwd || os.tmpdir(),
    env: baseEnv(env),
    encoding: 'utf8',
    timeout: 120000,
    maxBuffer: 64 * 1024 * 1024
  });
}

function makeVulnDir() {
  const dir = tmp('castle-cli-vuln-');
  fs.writeFileSync(path.join(dir, 'index.js'), VULN_SOURCE);
  return dir;
}

function writeKeys(dir) {
  const keys = gate.generateKeyPair();
  const priv = path.join(dir, 'operator-private.pem');
  const pub = path.join(dir, 'operator-public.pem');
  fs.writeFileSync(priv, keys.privateKeyPem, { mode: 0o600 });
  fs.writeFileSync(pub, keys.publicKeyPem);
  return { ...keys, priv, pub };
}

/** Parses a GITHUB_OUTPUT file written in heredoc (name<<DELIM\nvalue\nDELIM) or name=value form. */
function parseGithubOutput(file) {
  const out = {};
  const lines = fs.readFileSync(file, 'utf8').split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const heredoc = /^([A-Za-z0-9_-]+)<<(.+)$/.exec(line);
    if (heredoc) {
      const [, name, delim] = heredoc;
      const value = [];
      i++;
      while (i < lines.length && lines[i] !== delim) value.push(lines[i++]);
      assert.ok(i < lines.length, `unterminated heredoc for ${name}`);
      out[name] = value.join('\n');
    } else if (line.includes('=')) {
      out[line.slice(0, line.indexOf('='))] = line.slice(line.indexOf('=') + 1);
    }
  }
  return out;
}

function git(cwd, args) {
  return spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args], {
    cwd, encoding: 'utf8', env: baseEnv({ GIT_CONFIG_NOSYSTEM: '1' })
  });
}

function makeGitRepo() {
  const dir = makeVulnDir();
  assert.strictEqual(git(dir, ['init', '-q']).status, 0);
  assert.strictEqual(git(dir, ['add', '.']).status, 0);
  assert.strictEqual(git(dir, ['commit', '-q', '-m', 'init']).status, 0);
  const head = git(dir, ['rev-parse', 'HEAD']).stdout.trim();
  assert.match(head, /^[0-9a-f]{40}$/);
  return { dir, head };
}

describe('Castle Gate — Adversarial CLI & Action (fail-closed)', () => {

  describe('1. Invocation errors exit 3 (never 0)', () => {
    it('no command prints usage on stderr and exits 3', () => {
      const r = runGate([]);
      assert.strictEqual(r.status, 3);
      assert.match(r.stderr, /Usage: castle-gate/);
      assert.strictEqual(r.stdout, '');
    });

    it('explicit help still exits 0 (it is a request, not an error)', () => {
      const r = runGate(['help']);
      assert.strictEqual(r.status, 0);
      assert.match(r.stdout, /Usage: castle-gate/);
    });

    it('unknown command exits 3', () => {
      assert.strictEqual(runGate(['scna', '--level', 'C4']).status, 3);
    });

    it('unknown flag (--levle C6) exits 3 instead of silently scanning at a weaker level', () => {
      const dir = makeVulnDir();
      try {
        const r = runGate(['scan', '--dir', dir, '--levle', 'C6', '--offline']);
        assert.strictEqual(r.status, 3);
        assert.match(r.stderr, /Unknown option: "--levle"/);
      } finally { rm(dir); }
    });

    it('missing flag value, bad number, duplicate flag and stray argument exit 3', () => {
      assert.strictEqual(runGate(['scan', '--level']).status, 3);
      assert.strictEqual(runGate(['scan', '--level', 'C6', '--level', 'C1']).status, 3);
      const rejected = [
        ['scan', '--level', '--offline'],
        ['scan', '--level', 'C4', '--max-epss', 'abc'],
        ['scan', '--level', 'C4', '--max-epss', '7'],
        ['scan', '--level', 'C4', '--max-p1', '1.5'],
        ['scan', '--level', 'C4', 'extra'],
        ['scan', '--offline=yes', '--level', 'C4'],
        ['scan', '--dir=', '--level', 'C4'],
        ['--dir', '.', 'scan']
      ];
      for (const argv of rejected) {
        assert.ok(cli.parseArgs(argv).errors.length > 0, `parseArgs(${JSON.stringify(argv)}) must report an error`);
      }
      const ok = cli.parseArgs(['scan', '--level=c4', '--dir', '.', '--env', 'production', '--offline']);
      assert.deepStrictEqual(ok.errors, []);
      assert.strictEqual(ok.level, 'C4');
    });

    it('invalid level exits 3 for scan, evaluate and reevaluate', () => {
      for (const cmd of ['scan', 'evaluate', 'reevaluate']) {
        const r = runGate([cmd, '--level', 'C7']);
        assert.strictEqual(r.status, 3, `${cmd} --level C7 must exit 3`);
        assert.match(r.stderr, /Invalid gate level/);
        for (const lvl of ['C0', 'c9', 'high', 'C4 ', '']) {
          const parsed = cli.parseArgs([cmd, '--level', lvl]);
          assert.ok(parsed.errors.length > 0 || parsed.level === 'C4', `${cmd} --level ${JSON.stringify(lvl)}`);
        }
      }
    });

    it('scan without --level (and no operator config default) exits 3; no implicit C1', () => {
      const dir = makeVulnDir();
      try {
        const r = runGate(['scan', '--dir', dir, '--offline']);
        assert.strictEqual(r.status, 3);
        assert.match(r.stderr, /explicit gate level/);
      } finally { rm(dir); }
    });

    it('a target-repository default_level cannot stand in for the operator level', () => {
      const dir = makeVulnDir();
      try {
        fs.writeFileSync(path.join(dir, '.castlegaterc.json'), JSON.stringify({ default_level: 'C1' }));
        assert.strictEqual(runGate(['scan', '--dir', dir, '--offline']).status, 3);
      } finally { rm(dir); }
    });

    it('an operator --config default_level is honoured and printed', () => {
      const dir = makeVulnDir();
      const out = tmp('castle-cli-out-');
      try {
        const r = runGate(['scan', '--dir', dir, '--config', PROD_CONFIG, '--offline', '--output-dir', out]);
        assert.strictEqual(r.status, 1, r.stderr);
        assert.match(r.stderr, /Gate level C4 \(source: --config default_level/);
      } finally { rm(dir); rm(out); }
    });
  });

  describe('2. Crashes and non-numeric results map to exit 3', () => {
    it('--dir pointing to a file exits 3', () => {
      const dir = tmp('castle-cli-file-');
      try {
        const file = path.join(dir, 'not-a-dir.js');
        fs.writeFileSync(file, 'module.exports = 1;\n');
        assert.strictEqual(runGate(['scan', '--dir', file, '--level', 'C1', '--offline']).status, 3);
        assert.strictEqual(runGate(['scan', '--dir', path.join(dir, 'missing'), '--level', 'C1', '--offline']).status, 3);
      } finally { rm(dir); }
    });

    it('an exception thrown inside the engine exits 3 (was 1)', () => {
      const dir = makeVulnDir();
      try {
        const preload = path.join(dir, 'crash-preload.cjs');
        fs.writeFileSync(preload, `require(${JSON.stringify(path.join(ROOT, 'castle-gate', 'index.js'))}).runNativeScan = () => { throw new Error('simulated engine crash'); };\n`);
        const r = spawnSync(process.execPath, ['-r', preload, GATE_BIN, 'scan', '--dir', dir, '--level', 'C1', '--offline'], {
          cwd: dir, env: baseEnv(), encoding: 'utf8', timeout: 60000
        });
        assert.strictEqual(r.status, 3, r.stderr);
        assert.match(r.stderr, /simulated engine crash/);
      } finally { rm(dir); }
    });

    it('uncaught exceptions and unhandled rejections exit 3 once the handlers are installed', () => {
      const binPath = JSON.stringify(path.join(ROOT, 'castle-gate', 'cli', 'bin.js'));
      const rejection = spawnSync(process.execPath, ['-e', `require(${binPath}).installFatalHandlers('T'); Promise.reject(new Error('floating'));`], { encoding: 'utf8', env: baseEnv() });
      assert.strictEqual(rejection.status, 3);
      assert.match(rejection.stderr, /unhandled rejection/);
      const thrown = spawnSync(process.execPath, ['-e', `require(${binPath}).installFatalHandlers('T'); setTimeout(() => { throw new Error('late'); }, 1);`], { encoding: 'utf8', env: baseEnv() });
      assert.strictEqual(thrown.status, 3);
      assert.match(thrown.stderr, /uncaught exception/);
    });

    it('normalizeExitCode never turns a non-numeric or unknown result into 0', () => {
      assert.strictEqual(cli.normalizeExitCode(0), 0);
      assert.strictEqual(cli.normalizeExitCode(1), 1);
      assert.strictEqual(cli.normalizeExitCode(2), 2);
      for (const bad of [undefined, null, '0', 'PASSED', NaN, 0.5, -1, 4, 7, {}, true]) {
        assert.strictEqual(cli.normalizeExitCode(bad), 3, `normalizeExitCode(${String(bad)})`);
      }
      assert.strictEqual(cli.exitCodeForState('PASSED'), 0);
      assert.strictEqual(cli.exitCodeForState('BLOCKED'), 1);
      for (const s of ['REQUIRES_REMEDIATION', 'EVIDENCE_PENDING', 'CONDITIONAL', 'UNKNOWN', undefined]) {
        assert.strictEqual(cli.exitCodeForState(s), 2);
      }
    });
  });

  describe('3. GitHub Action entry', () => {
    it('INPUT_LEVEL=C4 on a vulnerable fixture fails the step and writes the outputs', () => {
      const dir = makeVulnDir();
      const work = tmp('castle-action-');
      try {
        const outFile = path.join(work, 'github_output');
        fs.writeFileSync(outFile, '');
        const r = runAction({
          INPUT_LEVEL: 'C4',
          INPUT_DIRECTORY: dir,
          'INPUT_OUTPUT-DIR': path.join(work, 'castle'),
          INPUT_ENVIRONMENT: 'production',
          'INPUT_PROJECT-NAME': 'action-fixture',
          INPUT_OFFLINE: 'true',
          GITHUB_OUTPUT: outFile
        }, { cwd: work });
        assert.notStrictEqual(r.status, 0, r.stderr);
        assert.strictEqual(r.status, 1, r.stderr);
        const outputs = parseGithubOutput(outFile);
        assert.strictEqual(outputs['gate-decision'], 'BLOCKED');
        assert.strictEqual(outputs['exit-code'], '1');
        assert.match(outputs['cqs-score'], /^\d+\.\d{2}$/);
        assert.strictEqual(outputs['certificate-path'], '');
        assert.match(r.stdout, /::error title=Castle Gate::/);
        assert.ok(!fs.existsSync(path.join(work, 'castle', 'release-certificate.json')));
      } finally { rm(dir); rm(work); }
    });

    it('never exits 0 on an empty directory, at any level', () => {
      const dir = tmp('castle-action-empty-');
      const work = tmp('castle-action-work-');
      try {
        for (const level of LEVELS) {
          const outFile = path.join(work, `out-${level}`);
          fs.writeFileSync(outFile, '');
          const r = runAction({ INPUT_LEVEL: level, INPUT_DIRECTORY: dir, 'INPUT_OUTPUT-DIR': path.join(work, `c-${level}`), INPUT_OFFLINE: 'true', GITHUB_OUTPUT: outFile }, { cwd: work });
          assert.notStrictEqual(r.status, 0, `level ${level}: ${r.stderr}`);
          const outputs = parseGithubOutput(outFile);
          assert.notStrictEqual(outputs['gate-decision'], 'PASSED');
          assert.strictEqual(outputs['exit-code'], String(r.status));
        }
      } finally { rm(dir); rm(work); }
    });

    it('missing or invalid level input exits 3 and reports ERROR', () => {
      const dir = makeVulnDir();
      const work = tmp('castle-action-lvl-');
      try {
        for (const bad of [undefined, '', 'C0', 'C7', 'high', 'C4 --sign']) {
          const outFile = path.join(work, 'out');
          fs.writeFileSync(outFile, '');
          const env = { INPUT_DIRECTORY: dir, INPUT_OFFLINE: 'true', GITHUB_OUTPUT: outFile };
          if (bad !== undefined) env.INPUT_LEVEL = bad;
          const r = runAction(env, { cwd: work });
          assert.strictEqual(r.status, 3, `level ${JSON.stringify(bad)}`);
          const outputs = parseGithubOutput(outFile);
          assert.strictEqual(outputs['gate-decision'], 'ERROR');
          assert.strictEqual(outputs['exit-code'], '3');
        }
      } finally { rm(dir); rm(work); }
    });

    it('a commit input that is not HEAD of the checkout fails the step', () => {
      const { dir, head } = makeGitRepo();
      const work = tmp('castle-action-commit-');
      try {
        const outFile = path.join(work, 'out');
        fs.writeFileSync(outFile, '');
        const forged = head.replace(/^./, head[0] === 'a' ? 'b' : 'a');
        const r = runAction({ INPUT_LEVEL: 'C1', INPUT_DIRECTORY: dir, INPUT_OFFLINE: 'true', GITHUB_SHA: forged, GITHUB_OUTPUT: outFile, 'INPUT_OUTPUT-DIR': path.join(work, 'c') }, { cwd: work });
        assert.strictEqual(r.status, 3, r.stderr);
        assert.match(r.stderr, /does not match HEAD/);
      } finally { rm(dir); rm(work); }
    });

    it('a non-boolean offline input is rejected (exit 3)', () => {
      const dir = makeVulnDir();
      const work = tmp('castle-action-bool-');
      try {
        const outFile = path.join(work, 'out');
        fs.writeFileSync(outFile, '');
        const r = runAction({ INPUT_LEVEL: 'C4', INPUT_DIRECTORY: dir, INPUT_OFFLINE: 'yes', GITHUB_OUTPUT: outFile }, { cwd: work });
        assert.strictEqual(r.status, 3);
      } finally { rm(dir); rm(work); }
    });

    it('action.yml runs the dedicated entry and declares the commit and signing-key inputs', () => {
      const yml = fs.readFileSync(path.join(ROOT, 'action.yml'), 'utf8');
      assert.match(yml, /main: 'castle-gate\/cli\/action\.js'/);
      assert.match(yml, /\n  commit:\n/);
      assert.match(yml, /\n  signing-key:\n/);
      assert.doesNotMatch(yml, /level:\n(?:    .*\n)*?    default:/, 'level must not have an implicit default');
    });
  });

  describe('4. reevaluate trusts only operator-verified packages', () => {
    it('a correctly signed, complete package is reevaluated (positive control)', () => {
      const dir = tmp('castle-reeval-ok-');
      try {
        const keys = writeKeys(dir);
        const pkg = path.join(dir, 'pkg.json');
        writeSignedPackage(pkg, keys.privateKeyPem);
        const r = runGate(['reevaluate', '--package', pkg, '--level', 'C1', '--key', keys.pub, '--offline'], { cwd: dir });
        assert.strictEqual(r.status, 0, r.stdout + r.stderr);
      } finally { rm(dir); }
    });

    it('forged packages never exit 0: unsigned, wrong key, tampered, no key', () => {
      const dir = tmp('castle-reeval-forged-');
      try {
        const keys = writeKeys(dir);
        const attacker = gate.generateKeyPair();

        const unsigned = path.join(dir, 'unsigned.json');
        fs.writeFileSync(unsigned, JSON.stringify(signPackage(buildPackagePayload(), null)));
        assert.strictEqual(runGate(['reevaluate', '--package', unsigned, '--level', 'C1', '--key', keys.pub, '--offline'], { cwd: dir }).status, 1);

        const wrongKey = path.join(dir, 'wrong-key.json');
        writeSignedPackage(wrongKey, attacker.privateKeyPem);
        const r2 = runGate(['reevaluate', '--package', wrongKey, '--level', 'C1', '--key', keys.pub, '--offline'], { cwd: dir });
        assert.strictEqual(r2.status, 1);
        assert.match(r2.stderr, /REEVALUATION REJECTED/);

        const tampered = path.join(dir, 'tampered.json');
        const pkg = writeSignedPackage(tampered, keys.privateKeyPem, {
          supply_chain_evidence: helpers.completeSupplyChainEvidence({ vulnerabilities: [{ id: 'CVE-2026-0001', package: 'x', severity: 'CRITICAL', cisa_kev: { in_kev: true } }] })
        });
        pkg.supply_chain_evidence.vulnerabilities = [];
        fs.writeFileSync(tampered, JSON.stringify(pkg));
        assert.strictEqual(runGate(['reevaluate', '--package', tampered, '--level', 'C1', '--key', keys.pub, '--offline'], { cwd: dir }).status, 1);

        // No operator key at all: refused before anything is trusted.
        const ok = path.join(dir, 'ok.json');
        writeSignedPackage(ok, keys.privateKeyPem);
        assert.strictEqual(runGate(['reevaluate', '--package', ok, '--level', 'C1', '--offline'], { cwd: dir }).status, 3);
        // No level: policy never comes from the package.
        assert.strictEqual(runGate(['reevaluate', '--package', ok, '--key', keys.pub, '--offline'], { cwd: dir }).status, 3);
      } finally { rm(dir); }
    });

    it('a signed package without a CQS result is rejected (no fabricated PASS_RELEASE/95)', () => {
      const dir = tmp('castle-reeval-nocqs-');
      try {
        const keys = writeKeys(dir);
        const pkg = path.join(dir, 'pkg.json');
        writeSignedPackage(pkg, keys.privateKeyPem, { cqs_result: null });
        const r = runGate(['reevaluate', '--package', pkg, '--level', 'C1', '--key', keys.pub, '--offline'], { cwd: dir });
        assert.strictEqual(r.status, 3);
        assert.match(r.stderr, /no complete CQS result/);
      } finally { rm(dir); }
    });

    it('a policy embedded in the package is ignored; scan integrity from the package is enforced', () => {
      const dir = tmp('castle-reeval-policy-');
      try {
        const keys = writeKeys(dir);
        const pkg = path.join(dir, 'pkg.json');
        writeSignedPackage(pkg, keys.privateKeyPem, {
          gate_evidence: { scan_integrity: { ...helpers.completeScanIntegrity(), complete: false, incomplete_reasons: ['SCAN_TRUNCATED'] } },
          policy_override: { minimum_cqs_score: 0, require_scan_integrity: false, allow_unexecuted_controls: true },
          policy_applied: { rules: { require_scan_integrity: false } }
        });
        const r = runGate(['reevaluate', '--package', pkg, '--level', 'C1', '--key', keys.pub, '--offline', '--json'], { cwd: dir });
        assert.strictEqual(r.status, 2, r.stderr);
        const out = JSON.parse(r.stdout);
        assert.strictEqual(out.new_state, 'EVIDENCE_PENDING');
        assert.ok(out.blockers.some(b => b.type === 'SCAN_INCOMPLETE'));
      } finally { rm(dir); }
    });

    it('scan --key writes a signed reevaluation package that reevaluate verifies', () => {
      const dir = makeVulnDir();
      const work = tmp('castle-reeval-roundtrip-');
      try {
        const keys = writeKeys(work);
        const out = path.join(work, 'castle');
        const scan = runGate(['scan', '--dir', dir, '--level', 'C2', '--offline', '--key', keys.priv, '--output-dir', out], { cwd: work });
        assert.strictEqual(scan.status, 1, scan.stderr);
        const pkgPath = path.join(out, cli.REEVALUATION_PACKAGE_FILE);
        assert.ok(fs.existsSync(pkgPath));
        const r = runGate(['reevaluate', '--package', pkgPath, '--level', 'C2', '--key', keys.pub, '--offline'], { cwd: work });
        assert.strictEqual(r.status, 1, r.stderr);
        // Same package checked against another key: rejected.
        const other = writeKeys(fs.mkdtempSync(path.join(work, 'other-')));
        assert.strictEqual(runGate(['reevaluate', '--package', pkgPath, '--level', 'C2', '--key', other.pub, '--offline'], { cwd: work }).status, 1);
      } finally { rm(dir); rm(work); }
    });
  });

  describe('5. Signing and commit binding', () => {
    it('--sign or --attest without --key exits 3 (never a throwaway key)', () => {
      const dir = makeVulnDir();
      try {
        const r = runGate(['scan', '--dir', dir, '--level', 'C1', '--offline', '--sign'], { cwd: dir });
        assert.strictEqual(r.status, 3);
        assert.match(r.stderr, /never signs with a throwaway key/);
        assert.strictEqual(runGate(['scan', '--dir', dir, '--level', 'C1', '--offline', '--attest'], { cwd: dir }).status, 3);
      } finally { rm(dir); }
    });

    it('--key that is missing, public or mismatched with --pubkey exits 3', () => {
      const dir = makeVulnDir();
      const work = tmp('castle-cli-keys-');
      try {
        const keys = writeKeys(work);
        const other = gate.generateKeyPair();
        const otherPub = path.join(work, 'other.pub.pem');
        fs.writeFileSync(otherPub, other.publicKeyPem);
        assert.strictEqual(runGate(['scan', '--dir', dir, '--level', 'C1', '--offline', '--key', path.join(work, 'nope.pem')], { cwd: work }).status, 3);
        assert.strictEqual(runGate(['scan', '--dir', dir, '--level', 'C1', '--offline', '--key', keys.pub], { cwd: work }).status, 3);
        assert.strictEqual(runGate(['scan', '--dir', dir, '--level', 'C1', '--offline', '--key', keys.priv, '--pubkey', otherPub], { cwd: work }).status, 3);
      } finally { rm(dir); rm(work); }
    });

    it('--commit that is not HEAD of the scanned repository exits 3', () => {
      const { dir, head } = makeGitRepo();
      const work = tmp('castle-cli-commit-');
      try {
        const forged = 'f'.repeat(40) === head ? 'e'.repeat(40) : 'f'.repeat(40);
        const r = runGate(['scan', '--dir', dir, '--level', 'C1', '--offline', '--commit', forged, '--output-dir', path.join(work, 'o1')], { cwd: work });
        assert.strictEqual(r.status, 3);
        assert.match(r.stderr, /does not match HEAD/);
        // Abbreviated SHA is refused too (must be exact).
        assert.strictEqual(runGate(['scan', '--dir', dir, '--level', 'C1', '--offline', '--commit', head.slice(0, 12), '--output-dir', path.join(work, 'o2')], { cwd: work }).status, 3);
        // The real HEAD is accepted (decision is then up to the gate: BLOCKED here).
        const ok = runGate(['scan', '--dir', dir, '--level', 'C1', '--offline', '--commit', head, '--output-dir', path.join(work, 'o3')], { cwd: work });
        assert.strictEqual(ok.status, 1, ok.stderr);
        const evidence = JSON.parse(fs.readFileSync(path.join(work, 'o3', 'evidence.json'), 'utf8'));
        assert.strictEqual(evidence.gate_evidence.scan_integrity.commit_verification.status, 'MATCH');
      } finally { rm(dir); rm(work); }
    });

    it('outside git, --commit is recorded as unverified and cannot pass at C4+', () => {
      const dir = tmp('castle-cli-nogit-');
      const work = tmp('castle-cli-nogit-out-');
      try {
        fs.writeFileSync(path.join(dir, 'index.js'), "'use strict';\nmodule.exports = { add: (a, b) => a + b };\n");
        const r = runGate(['scan', '--dir', dir, '--level', 'C4', '--offline', '--commit', 'a'.repeat(40), '--output-dir', path.join(work, 'o')], { cwd: work });
        assert.notStrictEqual(r.status, 0);
        assert.notStrictEqual(r.status, 3);
        const evidence = JSON.parse(fs.readFileSync(path.join(work, 'o', 'evidence.json'), 'utf8'));
        const si = evidence.gate_evidence.scan_integrity;
        assert.strictEqual(si.commit_verification.status, 'NOT_A_GIT_REPOSITORY');
        assert.strictEqual(si.commit_verification.verified, false);
        assert.ok(si.incomplete_reasons.includes('COMMIT_UNVERIFIED'));
      } finally { rm(dir); rm(work); }
    });

    it('the release-bridge invocation (--env, --config, --key, --commit HEAD) is still accepted', () => {
      const { dir, head } = makeGitRepo();
      const work = tmp('castle-cli-bridge-');
      try {
        const keys = writeKeys(work);
        const out = path.join(work, 'artifacts');
        const r = runGate(['scan', '--dir', dir, '--level', 'C4', '--env', 'production', '--project', 'owner/repo', '--commit', head,
          '--config', PROD_CONFIG, '--key', keys.priv, '--output-dir', out, '--offline'], { cwd: work });
        assert.ok(r.status === 1 || r.status === 2, `expected a gate decision, got ${r.status}: ${r.stderr}`);
        assert.ok(fs.existsSync(path.join(out, 'evidence.json')));
        // castle-verify / verify --type evidence accepts the signed evidence with the operator key.
        assert.strictEqual(runGate(['verify', '--type', 'evidence', '--artifact', path.join(out, 'evidence.json'), '--key', keys.pub], { cwd: work }).status, 0);
        // verify-cert keeps meaning "release authorization": evidence is not a certificate.
        assert.strictEqual(runGate(['verify-cert', '--type', 'evidence', '--artifact', path.join(out, 'evidence.json'), '--key', keys.pub], { cwd: work }).status, 3);
        assert.strictEqual(runGate(['verify-cert', '--cert', path.join(out, 'evidence.json'), '--key', keys.pub], { cwd: work }).status, 1);
      } finally { rm(dir); rm(work); }
    });
  });

  describe('6. Supply-chain errors are recorded, never swallowed', () => {
    const kev = { lookup: () => ({ in_kev: false }) };
    const epss = { lookupBatch: async () => new Map() };

    it('no manifest => N/A; package.json without lockfile => INCONCLUSIVE', async () => {
      const dir = tmp('castle-dep-');
      try {
        assert.strictEqual((await cli.runDependencyAudit(dir, { offline: true, kevAdapter: kev, epssAdapter: epss })).audit.status, 'N/A');
        fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'x', dependencies: { lodash: '^4.0.0' } }));
        const res = await cli.runDependencyAudit(dir, { offline: true, kevAdapter: kev, epssAdapter: epss });
        assert.strictEqual(res.audit.status, 'INCONCLUSIVE');
        assert.match(res.audit.reason, /without a lockfile/);
      } finally { rm(dir); }
    });

    it('malformed lockfile, offline with dependencies, adapter INCONCLUSIVE and adapter throw => INCONCLUSIVE', async () => {
      const dir = tmp('castle-dep-lock-');
      const origScan = gate.OsvAdapter.prototype.scanLockfile;
      try {
        fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"x"}');
        fs.writeFileSync(path.join(dir, 'package-lock.json'), '{ "packages": ');
        assert.strictEqual((await cli.runDependencyAudit(dir, { offline: false, kevAdapter: kev, epssAdapter: epss })).audit.status, 'INCONCLUSIVE');

        fs.writeFileSync(path.join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/lodash': { version: '4.17.20' } } }));
        assert.strictEqual((await cli.runDependencyAudit(dir, { offline: true, kevAdapter: kev, epssAdapter: epss })).audit.status, 'INCONCLUSIVE');

        gate.OsvAdapter.prototype.scanLockfile = async () => ({ adapter_status: 'INCONCLUSIVE', error: 'network down', findings: [] });
        const inconclusive = await cli.runDependencyAudit(dir, { offline: false, kevAdapter: kev, epssAdapter: epss });
        assert.strictEqual(inconclusive.audit.status, 'INCONCLUSIVE');
        assert.match(inconclusive.audit.reason, /network down/);

        gate.OsvAdapter.prototype.scanLockfile = async () => { throw new Error('adapter exploded'); };
        const thrown = await cli.runDependencyAudit(dir, { offline: false, kevAdapter: kev, epssAdapter: epss });
        assert.strictEqual(thrown.audit.status, 'INCONCLUSIVE');
        assert.match(thrown.audit.reason, /adapter exploded/);

        gate.OsvAdapter.prototype.scanLockfile = async () => ({
          adapter_status: 'FAIL',
          findings: [{ rule_id: 'GHSA-xxxx', severity: 'CRITICAL', details: { package: 'lodash', aliases: ['CVE-2021-23337'] } }]
        });
        const failing = await cli.runDependencyAudit(dir, { offline: false, kevAdapter: kev, epssAdapter: epss });
        assert.strictEqual(failing.audit.status, 'FAIL');
        assert.strictEqual(failing.vulnerabilities.length, 1);
        const v = failing.vulnerabilities[0];
        assert.strictEqual(v.id, 'CVE-2021-23337');
        assert.strictEqual(v.package, 'lodash');
        assert.strictEqual(v.severity, 'CRITICAL');
        assert.strictEqual(v.cisa_kev.in_kev, false);
        assert.ok(v.risk_priority && typeof v.risk_priority.score === 'number');
      } finally {
        gate.OsvAdapter.prototype.scanLockfile = origScan;
        rm(dir);
      }
    });

    it('at C4 an inconclusive dependency audit and an unavailable KEV catalog block the release', () => {
      const dir = makeVulnDir();
      const work = tmp('castle-dep-c4-');
      try {
        fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'x', dependencies: { lodash: '^4.0.0' } }));
        const r = runGate(['scan', '--dir', dir, '--level', 'C4', '--offline', '--json', '--output-dir', path.join(work, 'o')], { cwd: work });
        assert.notStrictEqual(r.status, 0);
        const execution = JSON.parse(r.stdout);
        assert.strictEqual(execution.gate_decision.dependency_summary.audit_status, 'INCONCLUSIVE');
        assert.ok(execution.gate_decision.blockers.some(b => b.type === 'DEPENDENCY_AUDIT_INCONCLUSIVE'));
        assert.strictEqual(execution.evidence_package.supply_chain_evidence.dependency_audit.status, 'INCONCLUSIVE');
        assert.strictEqual(execution.evidence_package.supply_chain_evidence.cisa_kev.catalog_available, false);
        assert.match(r.stderr, /Dependency audit INCONCLUSIVE/);
        assert.match(r.stderr, /\[EVIDENCE\]/);
      } finally { rm(dir); rm(work); }
    });

    it('a provenance failure is recorded and forces a non-pass', async () => {
      const dir = makeVulnDir();
      const work = tmp('castle-prov-');
      const orig = gate.buildProvenance;
      const origLog = console.log;
      const origErr = console.error;
      try {
        gate.buildProvenance = () => { throw new Error('provenance builder failed'); };
        console.log = () => {};
        console.error = () => {};
        const code = await cli.runCli(['scan', '--dir', dir, '--level', 'C1', '--offline', '--output-dir', path.join(work, 'o')]);
        console.log = origLog;
        console.error = origErr;
        assert.notStrictEqual(code, 0);
        const evidence = JSON.parse(fs.readFileSync(path.join(work, 'o', 'evidence.json'), 'utf8'));
        assert.ok(evidence.gate_evidence.scan_integrity.incomplete_reasons.includes('PROVENANCE_ERROR'));
        assert.match(evidence.gate_evidence.scan_integrity.provenance_error, /provenance builder failed/);
      } finally {
        gate.buildProvenance = orig;
        console.log = origLog;
        console.error = origErr;
        rm(dir); rm(work);
      }
    });
  });

  describe('7. evaluate, waivers and configuration', () => {
    it('evaluate binds the --commit string (not boolean true) and requires --level', () => {
      const dir = tmp('castle-eval-');
      try {
        const evidence = path.join(dir, 'evidence.json');
        fs.writeFileSync(evidence, JSON.stringify({
          target_system: { name: 'eval-target', environment: 'production', source_dir: dir },
          raw_evidence: helpers.completeRawEvidence(),
          gate_evidence: { scan_integrity: helpers.completeScanIntegrity() },
          supply_chain_evidence: helpers.completeSupplyChainEvidence()
        }));
        assert.strictEqual(runGate(['evaluate', '--evidence', evidence], { cwd: dir }).status, 3);
        const sha = '0123456789abcdef0123456789abcdef01234567';
        const r = runGate(['evaluate', '--evidence', evidence, '--level', 'C1', '--commit', sha, '--json'], { cwd: dir });
        assert.ok([0, 1, 2].includes(r.status), r.stderr);
        const execution = JSON.parse(r.stdout);
        assert.strictEqual(execution.bound_evidence.target_system.commit_sha, sha);
        assert.strictEqual(execution.evidence_package.provenance.commit_sha, sha);
      } finally { rm(dir); }
    });

    it('evaluate --policy is JSON-only and tighten-only', () => {
      const dir = tmp('castle-eval-policy-');
      try {
        const evidence = path.join(dir, 'evidence.json');
        fs.writeFileSync(evidence, JSON.stringify({ raw_evidence: {}, gate_evidence: {} }));
        assert.strictEqual(runGate(['evaluate', '--evidence', evidence, '--level', 'C1', '--policy', path.join(dir, 'missing.json')], { cwd: dir }).status, 3);
        const jsPolicy = path.join(dir, 'policy.js');
        fs.writeFileSync(jsPolicy, 'module.exports = {};');
        assert.strictEqual(runGate(['evaluate', '--evidence', evidence, '--level', 'C1', '--policy', jsPolicy], { cwd: dir }).status, 3);
        const loosen = path.join(dir, 'loosen.json');
        fs.writeFileSync(loosen, JSON.stringify({ minimum_cqs_score: 0, allow_unexecuted_controls: true, require_scan_integrity: false, minimum_executed_weight_ratio: 0, required_controls: [] }));
        const r = runGate(['evaluate', '--evidence', evidence, '--level', 'C1', '--policy', loosen], { cwd: dir });
        assert.notStrictEqual(r.status, 0, 'a loosening policy must not turn empty evidence into PASSED');
        assert.notStrictEqual(r.status, 3);
      } finally { rm(dir); }
    });

    it('--trust-ring must be an operator file; a target repository cannot supply one', () => {
      const dir = makeVulnDir();
      const work = tmp('castle-ring-');
      try {
        assert.strictEqual(runGate(['scan', '--dir', dir, '--level', 'C1', '--offline', '--trust-ring', path.join(work, 'missing.json')], { cwd: work }).status, 3);
        const badRing = path.join(work, 'bad-ring.json');
        fs.writeFileSync(badRing, '{ not json');
        assert.strictEqual(runGate(['scan', '--dir', dir, '--level', 'C1', '--offline', '--trust-ring', badRing], { cwd: work }).status, 3);
        assert.strictEqual(runGate(['scan', '--dir', dir, '--level', 'C1', '--offline', '--waivers', path.join(work, 'nope.json')], { cwd: work }).status, 3);

        fs.writeFileSync(path.join(dir, '.castlegaterc.json'), JSON.stringify({ trust_ring: './ring.json', waivers: './w.json' }));
        const r = runGate(['scan', '--dir', dir, '--level', 'C1', '--offline', '--output-dir', path.join(work, 'o')], { cwd: work });
        assert.strictEqual(r.status, 1, r.stderr);
        assert.match(r.stderr, /\[CONFIG WARNING\] Ignored "trust_ring"/);
      } finally { rm(dir); rm(work); }
    });
  });
});
