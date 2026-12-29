/**
 * Castle Security & Quality Gate — Adversarial Engine Suite (fail-closed hardening)
 *
 * Every scenario here used to be a way to obtain PASSED (or a silent default) without real
 * evidence. The engine must now refuse: BLOCKED (exit 1) or EVIDENCE_PENDING /
 * REQUIRES_REMEDIATION (exit 2), and configuration abuse must be a hard error.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const gate = require('../castle-gate/index');
const { loadCastleGateConfig } = require('../castle-gate/config/config-loader');
const { resolveGatePolicy, buildEffectivePolicy } = require('../castle-gate/policy/policy-resolver');
const { BaseAnalyzer } = require('../castle-gate/analyzers/base-analyzer');
const { runCli } = require('../castle-gate/cli/bin');
const helpers = require('./helpers/complete-evidence.cjs');

const LEVELS = ['C1', 'C2', 'C3', 'C4', 'C5', 'C6'];
const RATIFIED = JSON.parse(fs.readFileSync(path.join(path.dirname(require.resolve('../castle-gate/index')), 'policy', 'CASTLE-GATE-POLICY-MATRIX-RATIFIED.json'), 'utf8'));
const VULN_SOURCE = 'const awsKey = "AKIAIOSFODNN7EXAMPLE";\nfunction run(input) { return eval(input); }\nmodule.exports = { run, awsKey };\n';

function tmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function rm(dir) {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* ignore */ }
}

/** Mirrors the CLI scan pipeline (config -> native scan -> gate) through the programmatic API. */
function pipeline(targetDir, level, { supplement = true, supplyChain = helpers.completeSupplyChainEvidence(), policyOverride = null, outputDir } = {}) {
  const config = loadCastleGateConfig(targetDir);
  const scan = gate.runNativeScan(targetDir, { ignoredDirs: config.ignored_directories, maxFileSizeBytes: config.max_file_size_bytes });
  const execution = gate.executeCastleGate({
    target_system: { name: 'adversarial', environment: 'production', source_dir: targetDir },
    gate_level: level,
    raw_evidence: supplement ? helpers.supplementEvidence(scan.raw_evidence) : scan.raw_evidence,
    gate_evidence: scan.gate_evidence,
    detailed_findings: scan.detailed_findings,
    supply_chain_evidence: supplyChain,
    policy_override: policyOverride,
    output_dir: outputDir
  });
  return { config, scan, execution };
}

describe('Castle Gate — Adversarial Engine (fail closed)', () => {

  describe('1. Empty / evidence-free targets', () => {
    for (const level of LEVELS) {
      it(`empty directory is never PASSED at ${level}`, () => {
        const dir = tmp(`castle-empty-${level}-`);
        try {
          const { execution } = pipeline(dir, level, { supplement: false });
          assert.notStrictEqual(execution.gate_decision.gate_state, 'PASSED');
          assert.strictEqual(execution.release_certificate, null);
          assert.notStrictEqual(execution.exit_code, 0);
          assert.strictEqual(execution.gate_decision.gate_state, 'EVIDENCE_PENDING');
          assert.ok(execution.gate_decision.blockers.some(b => b.type === 'SCAN_INCOMPLETE' && b.reasons.includes('NO_SOURCE_FILES_SCANNED')));
        } finally { rm(dir); }
      });
    }

    it('even fully synthesized control evidence cannot certify an empty directory', () => {
      const dir = tmp('castle-empty-synth-');
      try {
        const { execution } = pipeline(dir, 'C1', { supplement: true });
        assert.strictEqual(execution.gate_decision.gate_state, 'EVIDENCE_PENDING');
        assert.strictEqual(execution.exit_code, 2);
      } finally { rm(dir); }
    });

    it('missing scan-integrity evidence is EVIDENCE_PENDING, never PASSED', () => {
      const decision = gate.evaluateGateDecision({ cqs_evaluation_result: helpers.completeCqsResult(), gate_level: 'C1' });
      assert.strictEqual(decision.gate_state, 'EVIDENCE_PENDING');
      assert.ok(decision.blockers.some(b => b.type === 'SCAN_INCOMPLETE'));
    });

    it('an empty CQS result (no domains) is never PASSED', () => {
      const emptyCqs = {
        specification_version: '1.1.0', evaluation_id: 'EVAL-EMPTY',
        summary: { cqs_raw_score: 100, cqs_display_score: 100, final_verdict: 'PASS_RELEASE', has_unexecuted_components: false },
        gate_breakers: { status: 'CLEARED', evaluated_gates: [] }, domains: []
      };
      for (const level of LEVELS) {
        const decision = gate.evaluateGateDecision({ cqs_evaluation_result: emptyCqs, gate_level: level, scan_integrity: helpers.completeScanIntegrity() });
        assert.notStrictEqual(decision.gate_state, 'PASSED', level);
      }
    });

    it('clean source with complete evidence is the only path to PASSED (control case)', () => {
      const dir = helpers.makeCleanSourceDir('castle-clean-control-');
      try {
        const { execution } = pipeline(dir, 'C4');
        assert.strictEqual(execution.gate_decision.gate_state, 'PASSED', JSON.stringify(execution.gate_decision.blockers));
        assert.strictEqual(execution.exit_code, 0);
      } finally { rm(dir); }
    });
  });

  describe('2. Control-level completeness and CQS verdict', () => {
    it('a single UNEXECUTED required control blocks PASSED even where policy allows unexecuted controls (C1)', () => {
      const raw = helpers.completeRawEvidence();
      delete raw['SEC-01.1']; // required at C1
      const cqsResult = gate.cqs.evaluateCqs({ evidence: { controls: raw }, gate_evidence: {} });
      assert.strictEqual(cqsResult.summary.has_unexecuted_components, true, 'unexecuted tracking must be control-level');
      const decision = gate.evaluateGateDecision({ cqs_evaluation_result: cqsResult, gate_level: 'C1', scan_integrity: helpers.completeScanIntegrity() });
      assert.strictEqual(decision.gate_state, 'EVIDENCE_PENDING');
      const blocker = decision.blockers.find(b => b.type === 'REQUIRED_CONTROL_UNEXECUTED');
      assert.ok(blocker && blocker.controls.includes('SEC-01.1'));
    });

    it('an UNEXECUTED non-required control blocks PASSED at C4 (allow_unexecuted_controls=false)', () => {
      const raw = helpers.completeRawEvidence();
      delete raw['PER-04.3']; // not in the ratified C4 required list
      const cqsResult = gate.cqs.evaluateCqs({ evidence: { controls: raw }, gate_evidence: {} });
      const decision = gate.evaluateGateDecision({
        cqs_evaluation_result: cqsResult, gate_level: 'C4', scan_integrity: helpers.completeScanIntegrity(),
        supply_chain_evidence: helpers.completeSupplyChainEvidence()
      });
      assert.strictEqual(decision.gate_state, 'EVIDENCE_PENDING');
    });

    it('the CQS verdict is honoured even when the numeric minimum is met', () => {
      const base = helpers.completeCqsResult();
      const conditional = { ...base, summary: { ...base.summary, cqs_raw_score: 80, final_verdict: 'CONDITIONAL_APPROVAL' } };
      const c1 = gate.evaluateGateDecision({ cqs_evaluation_result: conditional, gate_level: 'C1', scan_integrity: helpers.completeScanIntegrity() });
      assert.strictEqual(c1.gate_state, 'CONDITIONAL'); // min 70 met, but CQS says conditional

      const failing = { ...base, summary: { ...base.summary, cqs_raw_score: 99, final_verdict: 'FAIL_BLOCKED' } };
      const c4 = gate.evaluateGateDecision({ cqs_evaluation_result: failing, gate_level: 'C4', scan_integrity: helpers.completeScanIntegrity(), supply_chain_evidence: helpers.completeSupplyChainEvidence() });
      assert.notStrictEqual(c4.gate_state, 'PASSED');
    });

    it('minimum measured weight: mostly N/A evidence cannot be certified', () => {
      const raw = {};
      // N/A without provenance (no reason, no registered sensor) is not excluded: it counts as
      // unmeasured, so the applicable-weight coverage floor is missed.
      for (const id of helpers.allControlIds()) raw[id] = { status: 'N/A', not_applicable: true };
      for (const id of RATIFIED.policies.C1.required_controls.slice(0, 3)) raw[id] = { status: 'PASS' };
      const cqsResult = gate.cqs.evaluateCqs({ evidence: { controls: raw }, gate_evidence: {} });
      const decision = gate.evaluateGateDecision({ cqs_evaluation_result: cqsResult, gate_level: 'C1', scan_integrity: helpers.completeScanIntegrity() });
      assert.strictEqual(decision.gate_state, 'EVIDENCE_PENDING');
      assert.ok(decision.blockers.some(b => b.type === 'INSUFFICIENT_EVIDENCE_COVERAGE'));
    });
  });

  describe('3. Target-repository configuration abuse', () => {
    it('ignored_directories in target .castlegaterc.json cannot hide a vulnerable file', () => {
      const dir = tmp('castle-hide-');
      try {
        fs.mkdirSync(path.join(dir, 'src'));
        fs.writeFileSync(path.join(dir, 'src', 'app.js'), VULN_SOURCE);
        fs.writeFileSync(path.join(dir, '.castlegaterc.json'), JSON.stringify({ ignored_directories: ['src'], output_directory: './pwned', probes: { security: { enabled: false } } }));
        const { config, scan, execution } = pipeline(dir, 'C1');
        assert.ok(!config.ignored_directories.includes('src'));
        assert.ok(config._config_source.dropped_keys.includes('ignored_directories'));
        assert.ok(config._config_source.dropped_keys.includes('output_directory'));
        assert.strictEqual(config.output_directory, './.castle');
        assert.ok(scan.gate_evidence['GB-01'] === true || scan.gate_evidence['GB-02'] === true, 'hardcoded secret must still be detected');
        assert.ok(scan.detailed_findings.CastleSecurityProbe.secrets.length > 0);
        assert.strictEqual(execution.gate_decision.gate_state, 'BLOCKED');
        assert.strictEqual(execution.exit_code, 1);
      } finally { rm(dir); }
    });

    it('castle-gate.config.js in the target is never executed (no sentinel file)', () => {
      const dir = tmp('castle-rce-');
      const sentinel = path.join(os.tmpdir(), `castle-rce-sentinel-${process.pid}-${Date.now()}`);
      try {
        fs.writeFileSync(path.join(dir, 'castle-gate.config.js'),
          `require('fs').writeFileSync(${JSON.stringify(sentinel)}, 'pwned'); module.exports = { ignored_directories: ['src'] };`);
        fs.writeFileSync(path.join(dir, 'index.js'), 'module.exports = 1;\n');
        const config = loadCastleGateConfig(dir);
        assert.strictEqual(fs.existsSync(sentinel), false, 'target JS config must not run');
        assert.ok(!config.ignored_directories.includes('src'));
        assert.ok(config._config_source.warnings.some(w => w.includes('castle-gate.config.js')));

        // Also not executed when the operator happens to run from inside the target.
        const cwd = process.cwd();
        try { process.chdir(dir); loadCastleGateConfig('.'); } finally { process.chdir(cwd); }
        assert.strictEqual(fs.existsSync(sentinel), false);
      } finally { rm(dir); rm(sentinel); }
    });

    it('explicit --config must be JSON (JS rejected); the CI production policy keeps working', () => {
      const dir = tmp('castle-explicit-');
      const sentinel = path.join(dir, 'sentinel');
      try {
        const jsCfg = path.join(dir, 'policy.config.js');
        fs.writeFileSync(jsCfg, `require('fs').writeFileSync(${JSON.stringify(sentinel)}, 'x'); module.exports = {};`);
        assert.throws(() => loadCastleGateConfig(dir, jsCfg), /only accepts JSON/);
        assert.strictEqual(fs.existsSync(sentinel), false);

        const prod = loadCastleGateConfig(dir, path.join(path.dirname(require.resolve('../castle-gate/index')), '..', 'ci', 'production-policy.json'));
        assert.strictEqual(prod.default_level, 'C4');
        assert.strictEqual(prod._config_source.type, 'explicit');
      } finally { rm(dir); }
    });

    it('malformed auto-discovered .castlegaterc.json is a hard error (CLI exit 3)', async () => {
      const dir = tmp('castle-malformed-');
      const out = tmp('castle-malformed-out-');
      try {
        fs.writeFileSync(path.join(dir, 'index.js'), 'module.exports = 1;\n');
        fs.writeFileSync(path.join(dir, '.castlegaterc.json'), '{ "ignored_directories": [ "src" ');
        assert.throws(() => loadCastleGateConfig(dir), /Failed to parse configuration/);
        fs.writeFileSync(path.join(dir, '.castlegaterc.json'), '["not", "an", "object"]');
        assert.throws(() => loadCastleGateConfig(dir), /must contain a JSON object/);
        const origError = console.error;
        console.error = () => {};
        let code;
        try { code = await runCli(['scan', '--dir', dir, '--level', 'C1', '--offline', '--output-dir', out]); }
        finally { console.error = origError; }
        assert.strictEqual(code, 3);
      } finally { rm(dir); rm(out); }
    });

    it('target config may tighten but never loosen', () => {
      const dir = tmp('castle-tighten-');
      try {
        fs.writeFileSync(path.join(dir, '.castlegaterc.json'), JSON.stringify({ default_level: 'C5', require_coverage: false, max_file_size_bytes: 999999999, generate_html_report: false }));
        const config = loadCastleGateConfig(dir);
        assert.strictEqual(config.default_level, 'C5');
        assert.notStrictEqual(config.require_coverage, false);
        assert.strictEqual(config.max_file_size_bytes, 5 * 1024 * 1024);
        assert.strictEqual(config.generate_html_report, true);
        fs.writeFileSync(path.join(dir, '.castlegaterc.json'), JSON.stringify({ default_level: 'C9' }));
        assert.throws(() => loadCastleGateConfig(dir), /Invalid default_level/);
      } finally { rm(dir); }
    });

    it('a ledger inside the scanned target is never trusted', () => {
      const dir = helpers.makeCleanSourceDir('castle-ledger-');
      try {
        const out = path.join(dir, '.castle');
        fs.mkdirSync(out);
        fs.writeFileSync(path.join(out, 'ledger.json'), JSON.stringify({ entries: [{ evaluation_id: 'FORGED', entry_hash: 'f'.repeat(64), commit_sha: 'deadbeef' }] }));
        const { execution } = pipeline(dir, 'C1', { outputDir: out });
        assert.strictEqual(execution.ledger_trust, 'IGNORED_INSIDE_SCANNED_TARGET');
        if (execution.release_certificate) {
          assert.ok(!JSON.stringify(execution.release_certificate).includes('FORGED'));
        }
      } finally { rm(dir); }
    });
  });

  describe('4. Scan limits, probe errors and timeouts', () => {
    it('vulnerable file nested 22 levels deep is never PASSED', () => {
      const dir = helpers.makeCleanSourceDir('castle-deep-');
      try {
        let deep = dir;
        for (let i = 0; i < 22; i++) deep = path.join(deep, `d${i}`);
        fs.mkdirSync(deep, { recursive: true });
        fs.writeFileSync(path.join(deep, 'hidden.js'), VULN_SOURCE);
        const { scan, execution } = pipeline(dir, 'C1');
        assert.strictEqual(scan.scan_integrity.complete, false);
        assert.ok(scan.scan_integrity.limits_hit.some(l => l.type === 'MAX_DIRECTORY_DEPTH'));
        assert.notStrictEqual(execution.gate_decision.gate_state, 'PASSED');
        assert.strictEqual(execution.exit_code, 2);
      } finally { rm(dir); }
    });

    it('vulnerable file larger than 10 MB is never PASSED', () => {
      const dir = helpers.makeCleanSourceDir('castle-big-');
      try {
        const big = path.join(dir, 'bundle.js');
        const fd = fs.openSync(big, 'w');
        fs.writeSync(fd, VULN_SOURCE);
        fs.writeSync(fd, Buffer.alloc(10 * 1024 * 1024 + 1024, 0x20));
        fs.closeSync(fd);
        const { scan, execution } = pipeline(dir, 'C1');
        assert.ok(scan.scan_integrity.limits_hit.some(l => l.type === 'MAX_FILE_SIZE'));
        assert.notStrictEqual(execution.gate_decision.gate_state, 'PASSED');
        assert.strictEqual(execution.exit_code, 2);
      } finally { rm(dir); }
    });

    it('more than 5000 files truncates the scan and forces EVIDENCE_PENDING', () => {
      const dir = helpers.makeCleanSourceDir('castle-many-');
      try {
        const sub = path.join(dir, 'gen');
        fs.mkdirSync(sub);
        for (let i = 0; i < 5005; i++) fs.writeFileSync(path.join(sub, `f${String(i).padStart(5, '0')}.js`), `module.exports = ${i};\n`);
        const { scan, execution } = pipeline(dir, 'C1');
        assert.ok(scan.scan_integrity.limits_hit.some(l => l.type === 'MAX_TOTAL_FILES'));
        assert.strictEqual(execution.gate_decision.gate_state, 'EVIDENCE_PENDING');
      } finally { rm(dir); }
    });

    it('a probe exception or orchestrator timeout marks the scan incomplete', () => {
      class ExplodingProbe extends BaseAnalyzer {
        constructor() { super('ExplodingProbe', '1.0.0'); }
        analyze() { throw new Error('boom'); }
      }
      class SlowProbe extends BaseAnalyzer {
        constructor() { super('SlowProbe', '1.0.0'); }
        analyze() { const end = Date.now() + 25; while (Date.now() < end) { /* spin */ } return { scanned_files_count: 1, controls: {} }; }
      }
      const dir = helpers.makeCleanSourceDir('castle-probe-');
      try {
        const crashed = new gate.AnalyzerOrchestrator([new gate.SecurityProbe(), new ExplodingProbe()]).runAllProbes(dir);
        assert.strictEqual(crashed.scan_integrity.complete, false);
        assert.ok(crashed.scan_integrity.incomplete_reasons.includes('PROBE_ERRORS'));

        const slow = new gate.AnalyzerOrchestrator([new SlowProbe(), new gate.SecurityProbe()]).runAllProbes(dir, { globalTimeoutMs: 1 });
        assert.strictEqual(slow.scan_integrity.timed_out, true);
        assert.deepStrictEqual(slow.scan_integrity.probes_not_executed, ['CastleSecurityProbe']);

        for (const res of [crashed, slow]) {
          const execution = gate.executeCastleGate({
            target_system: { name: 'x', environment: 'production', source_dir: dir }, gate_level: 'C1',
            raw_evidence: helpers.supplementEvidence(res.raw_evidence), gate_evidence: res.gate_evidence
          });
          assert.strictEqual(execution.gate_decision.gate_state, 'EVIDENCE_PENDING');
          assert.strictEqual(execution.exit_code, 2);
        }
      } finally { rm(dir); }
    });

    it('no .git directory => SEC-05.1 is UNEXECUTED, never PASS', () => {
      const dir = helpers.makeCleanSourceDir('castle-nogit-');
      try {
        const res = new gate.GitHistoryProbe().run(dir);
        assert.strictEqual(res.controls['SEC-05.1'].status, 'UNEXECUTED');
        const scan = gate.runNativeScan(dir);
        assert.strictEqual(scan.raw_evidence['SEC-05.1'].status, 'UNEXECUTED', 'another probe PASS must not mask it');
      } finally { rm(dir); }
    });
  });

  describe('5. Policy overrides are tighten-only', () => {
    const ratifiedC4 = RATIFIED.policies.C4;

    it('a stricter flag override never yields fewer required controls than ratified C4', () => {
      const flagOverride = { quality_rules: { min_line_coverage: 80, require_coverage: true }, supply_chain_rules: { block_cisa_kev_active: true, max_p1_cves: 0 } };
      const policy = resolveGatePolicy('C4', flagOverride);
      assert.ok(Array.isArray(policy.rules.required_controls));
      assert.ok(policy.rules.required_controls.length >= ratifiedC4.required_controls.length);
      for (const id of ratifiedC4.required_controls) assert.ok(policy.rules.required_controls.includes(id), id);
      assert.strictEqual(policy.rules.minimum_cqs_score, ratifiedC4.minimum_cqs_score);
      assert.strictEqual(policy.rules.allow_unexecuted_controls, false);
      assert.strictEqual(policy.rules.quality_rules.min_line_coverage, 80);
      assert.strictEqual(policy.rules.supply_chain_rules.block_cisa_kev_active, true);
      assert.strictEqual(policy.governance_status, 'RATIFIED_POLICY');

      const effective = buildEffectivePolicy('C4', flagOverride);
      assert.ok(effective.required_controls.length >= 60);
    });

    it('a looser override cannot weaken the ratified matrix', () => {
      const loose = {
        minimum_cqs_score: 10, required_controls: [], allow_unexecuted_controls: true, allow_conditional_approval: true,
        minimum_executed_weight_ratio: 0, require_scan_integrity: false, governance_status: 'RATIFIED_POLICY',
        minimum_applicable_coverage_ratio: 0, max_na_exclusion_ratio: 1, require_security_data_execution: false,
        supply_chain_rules: { block_cisa_kev_active: false, block_critical_vulnerabilities: false, require_conclusive_dependency_audit: false }
      };
      for (const level of ['C4', 'C5', 'C6']) {
        const policy = resolveGatePolicy(level, loose);
        assert.strictEqual(policy.rules.minimum_cqs_score, RATIFIED.policies[level].minimum_cqs_score);
        assert.strictEqual(policy.rules.required_controls.length, RATIFIED.policies[level].required_controls.length);
        assert.strictEqual(policy.rules.allow_unexecuted_controls, false);
        assert.strictEqual(policy.rules.allow_conditional_approval, false);
        assert.strictEqual(policy.rules.require_scan_integrity, true);
        // The nominal-weight floor (60% at C4) was replaced by the applicable-weight floor
        // (90% / 95% / 100% at C4 / C5 / C6), the N/A cap and the security/data 100% rule.
        assert.ok(policy.rules.minimum_applicable_coverage_ratio >= 0.9);
        assert.ok(policy.rules.max_na_exclusion_ratio <= 0.25);
        assert.strictEqual(policy.rules.require_security_data_execution, true);
        assert.strictEqual(policy.rules.supply_chain_rules.block_cisa_kev_active, true);
        assert.strictEqual(policy.rules.supply_chain_rules.block_critical_vulnerabilities, true);
        assert.strictEqual(policy.rules.supply_chain_rules.require_conclusive_dependency_audit, true);
      }
    });

    it('executeCastleGate applies the flag override on top of the ratified matrix (not default templates)', () => {
      const dir = helpers.makeCleanSourceDir('castle-override-');
      try {
        const raw = helpers.supplementEvidence(gate.runNativeScan(dir).raw_evidence);
        delete raw['SEC-01.1'];
        const scan = gate.runNativeScan(dir);
        const execution = gate.executeCastleGate({
          target_system: { name: 'x', environment: 'production', source_dir: dir }, gate_level: 'C4',
          raw_evidence: raw, gate_evidence: scan.gate_evidence, supply_chain_evidence: helpers.completeSupplyChainEvidence(),
          policy_override: { supply_chain_rules: { block_cisa_kev_active: true } }
        });
        assert.strictEqual(execution.effective_policy.required_controls.length, ratifiedC4.required_controls.length);
        assert.strictEqual(execution.gate_decision.policy_applied.rules.minimum_cqs_score, 90);
        assert.notStrictEqual(execution.gate_decision.gate_state, 'PASSED');
      } finally { rm(dir); }
    });
  });

  describe('6. Dependency floor at C4+', () => {
    const decide = (level, supplyChain) => gate.evaluateGateDecision({
      cqs_evaluation_result: helpers.completeCqsResult(), gate_level: level,
      scan_integrity: helpers.completeScanIntegrity(), supply_chain_evidence: supplyChain
    });

    it('critical dependency vulnerability blocks at C4', () => {
      const d = decide('C4', helpers.completeSupplyChainEvidence({
        dependency_audit: { status: 'FAIL' },
        vulnerabilities: [{ id: 'CVE-2026-0001', package: 'left-pad', severity: 'CRITICAL', cisa_kev: { in_kev: false } }]
      }));
      assert.strictEqual(d.gate_state, 'BLOCKED');
      assert.ok(d.blockers.some(b => b.code === 'SP-CVE-CRITICAL'));
    });

    it('CISA KEV listed dependency vulnerability blocks at C4 without any flag', () => {
      const d = decide('C4', helpers.completeSupplyChainEvidence({
        dependency_audit: { status: 'FAIL' },
        vulnerabilities: [{ id: 'CVE-2026-0002', package: 'x', severity: 'MEDIUM', cisa_kev: { in_kev: true } }],
        cisa_kev: { kev_active_count: 1, catalog_available: true }
      }));
      assert.strictEqual(d.gate_state, 'BLOCKED');
      assert.ok(d.blockers.some(b => b.code === 'SP-KEV-EXPLOITED'));
    });

    it('INCONCLUSIVE or missing dependency audit forces EVIDENCE_PENDING at C4..C6', () => {
      for (const level of ['C4', 'C5', 'C6']) {
        assert.strictEqual(decide(level, helpers.completeSupplyChainEvidence({ dependency_audit: { status: 'INCONCLUSIVE', reason: 'registry unreachable' } })).gate_state, 'EVIDENCE_PENDING');
        assert.strictEqual(decide(level, { vulnerabilities: [] }).gate_state, 'EVIDENCE_PENDING');
        assert.strictEqual(decide(level, null).gate_state, 'EVIDENCE_PENDING');
      }
    });

    it('KEV catalog unavailable while vulnerabilities exist forces EVIDENCE_PENDING', () => {
      const d = decide('C4', helpers.completeSupplyChainEvidence({
        dependency_audit: { status: 'FAIL' },
        vulnerabilities: [{ id: 'CVE-2026-0003', package: 'y', severity: 'LOW' }],
        cisa_kev: { kev_active_count: 0, catalog_available: false }
      }));
      assert.strictEqual(d.gate_state, 'EVIDENCE_PENDING');
    });

    it('conclusive clean audit passes at C4', () => {
      assert.strictEqual(decide('C4', helpers.completeSupplyChainEvidence()).gate_state, 'PASSED');
      assert.strictEqual(decide('C4', helpers.completeSupplyChainEvidence({ dependency_audit: { status: 'N/A', reason: 'no package manifest' } })).gate_state, 'PASSED');
    });
  });
});
