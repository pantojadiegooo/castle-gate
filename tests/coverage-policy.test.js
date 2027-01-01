/**
 * Castle Gate — Evidence coverage policy (applicable-weight floors, N/A provenance, N/A cap,
 * security & data at 100%, coverage plan).
 *
 * Rule: coverage = measured (PASS/FAIL) / (nominal − evidence-backed N/A within the level cap).
 * Floors: C1 30%, C2 50%, C3 70%, C4 90%, C5 95%, C6 100%. From C3 every SEC control plus
 * MNT-02.1 / MNT-02.2 must be executed (PASS/FAIL or evidence-backed N/A).
 * All fixtures are synthetic and written by the test (no network).
 */

'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const gate = require('../castle-gate');
const coverage = require('../castle-gate/policy/coverage-policy');
const { resolveGatePolicy, LEVEL_SAFETY_FLOORS } = require('../castle-gate/policy/policy-resolver');
const { AnalyzerOrchestrator } = require('../castle-gate/analyzers/analyzer-orchestrator');
const helpers = require('./helpers/complete-evidence.cjs');
const fixture = require('./helpers/static-astro-fixture.cjs');

const RATIFIED = require('../castle-gate/policy/CASTLE-GATE-POLICY-MATRIX-RATIFIED.json');
const ATTEST_POLICY = require('../castle-gate/policy/manual-attestation-policy.json');
const GATE_BIN = path.join(__dirname, '..', 'bin', 'castle-gate.js');
const LEVELS = ['C1', 'C2', 'C3', 'C4', 'C5', 'C6'];

function rm(dir) { try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* ignore */ } }
const clone = (o) => JSON.parse(JSON.stringify(o));

function decide(raw, level = 'C4', extra = {}) {
  const cqsResult = gate.cqs.evaluateCqs({ evidence: { controls: raw }, gate_evidence: {} });
  return gate.evaluateGateDecision({
    cqs_evaluation_result: cqsResult,
    gate_level: level,
    scan_integrity: helpers.completeScanIntegrity(),
    supply_chain_evidence: helpers.completeSupplyChainEvidence(),
    ...extra
  });
}

describe('Evidence coverage policy', () => {
  let src;
  let dist;
  let nativeScan; // real native-only scan of the static Astro + Vercel fixture
  let fullRaw; // native evidence + synthetic PASS for every control the native scan did not decide

  before(() => {
    src = fixture.makeStaticAstroSource();
    dist = fixture.makeRenderedSite();
    nativeScan = fixture.withRenderedDir(dist, () => gate.runNativeScan(src));
    fullRaw = helpers.supplementEvidence(nativeScan.raw_evidence);
  });
  after(() => { rm(src); rm(dist); });

  describe('floors and tighten-only policy', () => {
    it('applicable-coverage floors, N/A caps and the security/data rule per level', () => {
      const expected = { C1: 0.30, C2: 0.50, C3: 0.70, C4: 0.90, C5: 0.95, C6: 1.00 };
      for (const level of LEVELS) {
        const rules = resolveGatePolicy(level).rules;
        assert.equal(rules.minimum_applicable_coverage_ratio, expected[level], level);
        assert.equal(typeof rules.max_na_exclusion_ratio, 'number', level);
        assert.equal(rules.require_security_data_execution === true, ['C3', 'C4', 'C5', 'C6'].includes(level), level);
        // The former nominal-weight floor is not a safety floor any more.
        assert.equal(LEVEL_SAFETY_FLOORS[level].minimum_executed_weight_ratio, undefined, level);
      }
      assert.equal(resolveGatePolicy('C4').rules.max_na_exclusion_ratio, 0.25);
    });

    it('an override can only tighten: no lower floor, no higher N/A cap, no disabling security/data', () => {
      const loose = { minimum_applicable_coverage_ratio: 0, max_na_exclusion_ratio: 1, require_security_data_execution: false };
      for (const level of LEVELS) {
        const base = resolveGatePolicy(level).rules;
        const r = resolveGatePolicy(level, loose).rules;
        assert.equal(r.minimum_applicable_coverage_ratio, base.minimum_applicable_coverage_ratio, level);
        assert.equal(r.max_na_exclusion_ratio, base.max_na_exclusion_ratio, level);
        assert.equal(r.require_security_data_execution, base.require_security_data_execution, level);
      }
      const strict = resolveGatePolicy('C2', { minimum_applicable_coverage_ratio: 0.99, max_na_exclusion_ratio: 0.05, require_security_data_execution: true }).rules;
      assert.equal(strict.minimum_applicable_coverage_ratio, 0.99);
      assert.equal(strict.max_na_exclusion_ratio, 0.05);
      assert.equal(strict.require_security_data_execution, true);
    });
  });

  describe('static fixture decisions', () => {
    it('full evidence for every non-N/A control => PASSED at C4 with applicable coverage >= 90%', () => {
      const decision = decide(fullRaw, 'C4');
      const ec = decision.evidence_completeness;
      assert.equal(decision.gate_state, 'PASSED', JSON.stringify(decision.blockers));
      assert.ok(ec.applicable_coverage_ratio >= 0.9, String(ec.applicable_coverage_ratio));
      assert.equal(ec.applicable_coverage_ratio, 1);
      // ~13.9 weight points are legitimately N/A on a static site and are excluded with provenance.
      assert.ok(Math.abs(ec.na_excluded_weight - 13.9) < 1e-6, String(ec.na_excluded_weight));
      assert.ok(Math.abs(ec.applicable_weight - 86.1) < 1e-6, String(ec.applicable_weight));
      assert.ok(Math.abs(ec.nominal_weight - 100) < 1e-6);
      assert.ok(Math.abs(ec.nominal_coverage_ratio - 0.861) < 1e-6, String(ec.nominal_coverage_ratio));
      const producers = new Set(ec.na_provenance.map(p => p.producer));
      assert.deepEqual([...producers].sort(), ['CastleDeployConfigProbe', 'CastleRenderedSiteProbe']);
      for (const p of ec.na_provenance) assert.ok(p.na_reason && p.na_reason.length > 0, p.control_id);
      assert.deepEqual(ec.security_data.missing, []);
      assert.deepEqual(ec.unmeasured_controls, []);
      // The same evidence also passes at C5 and C6 (13.9% N/A is under every cap).
      assert.equal(decide(fullRaw, 'C6').gate_state, 'PASSED');
    });

    it('one SEC control missing => EVIDENCE_PENDING naming exactly that control', () => {
      const raw = clone(fullRaw);
      delete raw['SEC-01.1'];
      const decision = decide(raw, 'C4');
      assert.equal(decision.gate_state, 'EVIDENCE_PENDING');
      const sec = decision.blockers.find(b => b.type === 'SECURITY_DATA_CONTROLS_UNEXECUTED');
      assert.ok(sec, JSON.stringify(decision.blockers));
      assert.deepEqual(sec.controls, ['SEC-01.1']);
      // Coverage alone would still be met (84.1 / 86.1): security/data is a separate, stricter rule.
      assert.ok(decision.evidence_completeness.applicable_coverage_ratio >= 0.9);
      const entry = decision.evidence_completeness.coverage_plan.entries.find(e => e.control_id === 'SEC-01.1');
      assert.deepEqual(entry.producers.map(p => p.producer), ['live']);
    });

    it('a non-required SEC control with an N/A lacking provenance still blocks at C3+ (security at 100%)', () => {
      const raw = clone(fullRaw);
      assert.ok(!RATIFIED.policies.C4.required_controls.includes('SEC-05.3'));
      raw['SEC-05.3'] = { status: 'N/A', not_applicable: true, na_reason: 'no headers to disclose' }; // no producer
      const decision = decide(raw, 'C4');
      assert.equal(decision.gate_state, 'EVIDENCE_PENDING');
      assert.deepEqual(decision.blockers.find(b => b.type === 'SECURITY_DATA_CONTROLS_UNEXECUTED').controls, ['SEC-05.3']);
      // C1/C2 do not apply the security/data rule; the coverage floor is still met there.
      assert.equal(decide(raw, 'C2').blockers.some(b => b.type === 'SECURITY_DATA_CONTROLS_UNEXECUTED'), false);
    });

    it('data controls (dependency hygiene / audit) are part of the 100% rule', () => {
      const raw = clone(fullRaw);
      raw['MNT-02.2'] = { status: 'UNEXECUTED', unexecuted: true, details: 'audit inconclusive' };
      const decision = decide(raw, 'C3');
      assert.equal(decision.gate_state, 'EVIDENCE_PENDING');
      assert.deepEqual(decision.blockers.find(b => b.type === 'SECURITY_DATA_CONTROLS_UNEXECUTED').controls, ['MNT-02.2']);
      const list = coverage.securityDataControls();
      for (const id of ['MNT-02.1', 'MNT-02.2', 'SEC-04.1', 'SEC-04.5', 'SEC-05.1', 'SEC-05.2', 'SEC-05.3']) assert.ok(list.includes(id), id);
      assert.equal(list.length, 20);
    });

    it('an N/A without provenance counts as UNMEASURED, not excluded', () => {
      const raw = clone(fullRaw);
      raw['REL-01.1'] = { status: 'N/A', not_applicable: true, na_reason: 'static site' }; // reason, but no registered producer
      const decision = decide(raw, 'C4');
      const ec = decision.evidence_completeness;
      assert.ok(Math.abs(ec.na_excluded_weight - 11.4) < 1e-6, String(ec.na_excluded_weight));
      assert.ok(Math.abs(ec.applicable_weight - 88.6) < 1e-6, String(ec.applicable_weight));
      assert.ok(ec.unmeasured_controls.includes('REL-01.1'));
      assert.deepEqual(ec.na_rejected.find(r => r.control_id === 'REL-01.1').reason, 'NA_UNKNOWN_PRODUCER');
      // REL-01.1 is required at C4: an unbacked N/A is no evidence for it.
      assert.equal(decision.gate_state, 'EVIDENCE_PENDING');
      assert.ok(decision.blockers.some(b => b.type === 'REQUIRED_CONTROL_UNEXECUTED' && b.controls.includes('REL-01.1')));

      // Bulk unbacked N/A (defaults, config, unknown source) drags coverage under the floor.
      const bulk = clone(fullRaw);
      for (const id of ['PER-04.3', 'PER-04.4', 'SEO-04.3', 'ACC-04.3', 'SEC-05.3', 'UX-01.2', 'UX-02.1', 'UX-02.2']) {
        bulk[id] = { status: 'N/A', not_applicable: true, na_reason: 'declared not applicable in config' };
      }
      const d2 = decide(bulk, 'C4');
      assert.equal(d2.gate_state, 'EVIDENCE_PENDING');
      assert.ok(d2.evidence_completeness.applicable_coverage_ratio < 0.9);
      assert.ok(d2.blockers.some(b => b.type === 'INSUFFICIENT_EVIDENCE_COVERAGE' && b.metric === 'applicable_coverage_ratio'));
    });

    it('provenance rules: reason + registered producer, or an honored signed attestation', () => {
      const p = coverage.naProvenance;
      assert.equal(p({ status: 'N/A', na_reason: 'x', evidence_producer: 'CastleDeployConfigProbe' }).backed, true);
      assert.equal(p({ status: 'N/A', details: 'x', ingested_from: '--crux' }).backed, true);
      assert.equal(p({ status: 'N/A', evidence_producer: 'CastleDeployConfigProbe' }).reason, 'NA_WITHOUT_REASON');
      assert.equal(p({ status: 'N/A', na_reason: '   ', ingested_from: '--live' }).reason, 'NA_WITHOUT_REASON');
      assert.equal(p({ status: 'N/A', na_reason: 'x', evidence_producer: 'MyOwnProbe' }).reason, 'NA_UNKNOWN_PRODUCER');
      assert.equal(p({ status: 'N/A', na_reason: 'x', ingested_from: '--config' }).reason, 'NA_UNKNOWN_PRODUCER');
      assert.equal(p(null).reason, 'NA_WITHOUT_EVIDENCE');
      const att = { status: 'N/A', na_reason: 'no rate limit surface', evidence_kind: 'signed_manual_attestation', attestation_id: 'att-1', reviewer_key_id: 'k1', attestation_sha256: 'a'.repeat(64) };
      assert.equal(p(att).backed, true);
      assert.equal(p(att).producer, 'manual-attestation:att-1');
      assert.equal(p({ ...att, attestation_sha256: undefined }).reason, 'NA_ATTESTATION_INCOMPLETE');
    });

    it('N/A above the level cap => EVIDENCE_PENDING, extra N/A counted as unmeasured', () => {
      const raw = clone(fullRaw);
      // Backed N/A on top of the legitimate 13.9: SEO domain (~13.2) => ~27% > 25% cap at C4.
      for (const id of ['SEO-01.1', 'SEO-01.2', 'SEO-02.1', 'SEO-02.2', 'SEO-02.3', 'SEO-03.1', 'SEO-03.2', 'SEO-04.1', 'SEO-04.2', 'SEO-04.3']) {
        raw[id] = { status: 'N/A', not_applicable: true, na_reason: 'not a public page', evidence_producer: 'CastleRenderedSiteProbe' };
      }
      const decision = decide(raw, 'C4');
      const ec = decision.evidence_completeness;
      assert.equal(decision.gate_state, 'EVIDENCE_PENDING');
      assert.equal(ec.na_cap_exceeded, true);
      assert.ok(ec.na_excluded_weight <= 0.25 * ec.nominal_weight + 1e-9, String(ec.na_excluded_weight));
      const cap = decision.blockers.find(b => b.type === 'NA_EXCLUSION_CAP_EXCEEDED');
      assert.ok(cap && cap.controls.length > 0, JSON.stringify(decision.blockers));
      for (const id of cap.controls) {
        assert.ok(ec.unmeasured_controls.includes(id), id);
        assert.equal(ec.na_rejected.find(r => r.control_id === id).reason, 'NA_OVER_CAP');
      }
      // The same N/A set is within the looser C1 cap (40%).
      assert.equal(decide(raw, 'C1').evidence_completeness.na_cap_exceeded, false);
    });
  });

  describe('empty or native-only evidence', () => {
    it('an empty directory never passes at any level', () => {
      const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-cov-empty-'));
      try {
        const scan = gate.runNativeScan(empty);
        for (const level of LEVELS) {
          const res = gate.executeCastleGate({
            target_system: { name: 'empty', environment: 'production', source_dir: empty },
            gate_level: level,
            raw_evidence: scan.raw_evidence,
            gate_evidence: scan.gate_evidence
          });
          assert.notEqual(res.gate_decision.gate_state, 'PASSED', level);
          assert.ok(res.gate_decision.evidence_completeness.applicable_coverage_ratio < 0.3, level);
        }
        // No evidence at all, even with a complete scan integrity record and all-unbacked N/A.
        const allNa = {};
        for (const id of helpers.allControlIds()) allNa[id] = { status: 'N/A', not_applicable: true };
        for (const level of LEVELS) {
          assert.notEqual(decide({}, level).gate_state, 'PASSED', level);
          assert.notEqual(decide(allNa, level).gate_state, 'PASSED', level);
        }
      } finally { rm(empty); }
    });

    it('real native-only scan of the fixture at C4 => EVIDENCE_PENDING with a coverage plan', () => {
      const res = gate.executeCastleGate({
        target_system: { name: 'astro-static', environment: 'production', source_dir: src },
        gate_level: 'C4',
        raw_evidence: nativeScan.raw_evidence,
        gate_evidence: nativeScan.gate_evidence
      });
      const d = res.gate_decision;
      const ec = d.evidence_completeness;
      assert.equal(d.gate_state, 'EVIDENCE_PENDING', JSON.stringify(d.blockers.map(b => b.type)));
      assert.ok(ec.applicable_coverage_ratio < 0.9);
      assert.ok(Math.abs(ec.applicable_weight - 86.1) < 1e-6, String(ec.applicable_weight));
      const plan = ec.coverage_plan;
      const groups = plan.by_producer.map(g => g.producer);
      for (const p of ['live', 'lighthouse', 'dependency_audit', 'attestation']) assert.ok(groups.includes(p), `${p} missing from ${groups}`);
      const by = (key) => plan.by_producer.find(g => g.producer === key).controls;
      assert.ok(by('live').includes('SEC-01.1'));
      assert.ok(by('lighthouse').includes('PER-01.1'));
      assert.ok(by('dependency_audit').includes('MNT-02.2'));
      assert.ok(by('attestation').includes('ACC-02.2'));
      assert.ok(plan.weight_needed_for_floor > 0);
      assert.deepEqual(plan.controls_without_producer, []);
      // Every unmeasured control has a plan entry, and the plan is stored in the signed evidence.
      assert.deepEqual(plan.entries.map(e => e.control_id), ec.unmeasured_controls);
      assert.ok(JSON.stringify(res.bound_evidence).includes('castle-gate/coverage-plan/v1'));
      assert.ok(!('_backedNa' in ec) && !('_unbackedNa' in ec));
    });

    it('CLI scan prints the coverage numbers and the plan on stderr', () => {
      const work = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-cov-cli-'));
      try {
        const r = spawnSync(process.execPath, [GATE_BIN, 'scan', '--dir', src, '--level', 'C4', '--offline', '--output-dir', path.join(work, 'out')], {
          cwd: work, encoding: 'utf8', timeout: 120000, maxBuffer: 64 * 1024 * 1024,
          env: { PATH: process.env.PATH, HOME: os.tmpdir(), CASTLE_RENDERED_DIR: dist }
        });
        assert.equal(r.status, 2, r.stderr);
        assert.match(r.stderr, /\[EVIDENCE\] applicable coverage \d+\.\d% \(level minimum 90%\): measured [\d.]+ \/ applicable 86\.10; nominal 100\.00/);
        assert.match(r.stderr, /\[EVIDENCE\] N\/A SEC-03\.1 excluded \(CastleDeployConfigProbe\)/);
        assert.match(r.stderr, /\[EVIDENCE\] security\/data controls executed: \d+\/20; missing: .*SEC-01\.1/);
        assert.match(r.stderr, /\[COVERAGE PLAN\] {3}--live --site-url <https url>: .*SEC-01\.1/);
        assert.match(r.stderr, /\[COVERAGE PLAN\] {3}--lighthouse .*PER-01\.1/);
        assert.match(r.stderr, /\[COVERAGE PLAN\] {3}castle-gate attest .*ACC-03\.2/);
      } finally { rm(work); }
    });
  });

  describe('control -> producer map (built from the code)', () => {
    const registryIds = gate.cqs.loadNormativeAssets().controls.map(c => c.control_id);

    it('every registry control is mapped, and every required or security/data control has a producer', () => {
      assert.deepEqual(Object.keys(coverage.CONTROL_PRODUCERS).sort(), [...registryIds].sort());
      const required = new Set(coverage.securityDataControls());
      for (const level of LEVELS) for (const id of resolveGatePolicy(level).rules.required_controls) required.add(id);
      const orphans = [...required].filter(id => coverage.producersFor(id).length === 0);
      assert.deepEqual(orphans, [], `required controls without a known producer: ${orphans.join(', ')}`);
    });

    it('each mapped producer module really emits the control id', () => {
      const root = path.join(__dirname, '..', 'castle-gate');
      const cache = new Map();
      const read = (rel) => { if (!cache.has(rel)) cache.set(rel, fs.readFileSync(path.join(root, rel), 'utf8')); return cache.get(rel); };
      for (const [id, list] of Object.entries(coverage.CONTROL_PRODUCERS)) {
        for (const p of coverage.producersFor(id)) {
          assert.ok(coverage.PRODUCERS[p.producer], `${id}: unknown producer ${p.producer}`);
          assert.ok(p.module, `${id}/${p.producer}: no module`);
          const source = read(p.module);
          assert.ok(source.includes(`'${id}'`) || source.includes(`"${id}"`), `${id} is not emitted by ${p.module}`);
        }
        assert.ok(list.length >= 0);
      }
    });

    it('attestation routes match the manual-attestation policy exactly', () => {
      const viaAttestation = Object.keys(coverage.CONTROL_PRODUCERS).filter(id => coverage.producersFor(id).some(p => p.producer === 'attestation'));
      assert.deepEqual(viaAttestation.sort(), [...ATTEST_POLICY.eligible_controls].sort());
    });

    it('registered native producers are exactly the orchestrator probes', () => {
      assert.deepEqual([...coverage.NATIVE_PROBE_PRODUCERS].sort(), new AnalyzerOrchestrator().probes.map(p => p.name).sort());
      for (const [id, c] of Object.entries(nativeScan.raw_evidence)) {
        assert.ok(coverage.NATIVE_PROBE_PRODUCERS.includes(c.evidence_producer), `${id}: ${c.evidence_producer}`);
      }
    });
  });
});
