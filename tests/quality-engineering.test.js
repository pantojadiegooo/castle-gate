import { describe, it } from 'node:test';
import assert from 'node:assert';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const require = createRequire(import.meta.url);
const gate = require('../castle-gate/index');
const evidenceHelpers = require('./helpers/complete-evidence.cjs');
const cqs = require('../cqs/index');
const { CoverageAdapter } = require('../castle-gate/evidence/adapters/coverage-adapter');
const { CastleDuplicationProbe } = require('../castle-gate/analyzers/duplication-probe');
const { AstProbe } = require('../castle-gate/analyzers/ast-probe');
const { evaluateQualityRules } = require('../castle-gate/policy/quality-evaluator');
const { evaluateGateDecision } = require('../castle-gate/engine/gate-decision-engine');
const { generateSarifReport } = require('../castle-gate/reports/sarif-generator');
const { verifyAssuranceArtifact } = require('../castle-gate/verifier/castle-verify');
const { canonicalize } = require('../castle-gate/crypto/canonicalizer');
const { generateKeyPair } = require('../castle-gate/crypto/signing-key');
const { validateGatePolicy, VALID_GATE_BREAKERS } = require('../castle-gate/policy/policy-validator');
const { resolveGatePolicy } = require('../castle-gate/policy/policy-resolver');

describe('Castle Gate — Quality Engineering Verification Suite', () => {

  // =========================================================================
  // GROUP 1: CODE COVERAGE (LCOV) — Scenarios 1 to 8
  // =========================================================================

  it('1. LCOV Válido Completo: Parseo correcto de líneas, ramas y funciones', () => {
    const adapter = new CoverageAdapter();
    const lcov = [
      'TN:',
      'SF:src/auth.js',
      'FN:1,login',
      'FNDA:5,login',
      'FNF:1',
      'FNH:1',
      'BRDA:2,0,0,3',
      'BRDA:2,0,1,2',
      'BRF:2',
      'BRH:2',
      'DA:1,5',
      'DA:2,5',
      'DA:3,3',
      'LF:3',
      'LH:3',
      'end_of_record'
    ].join('\n');

    const result = adapter.parseLcovContent(lcov);
    assert.strictEqual(result.adapter_status, 'PASS');
    assert.strictEqual(result.metrics.line_coverage.found, 3);
    assert.strictEqual(result.metrics.line_coverage.hit, 3);
    assert.strictEqual(result.metrics.line_coverage.pct, 100.0);
    assert.strictEqual(result.metrics.branch_coverage.found, 2);
    assert.strictEqual(result.metrics.branch_coverage.hit, 2);
    assert.strictEqual(result.metrics.branch_coverage.pct, 100.0);
    assert.strictEqual(result.metrics.function_coverage.found, 1);
    assert.strictEqual(result.metrics.function_coverage.hit, 1);
    assert.strictEqual(result.files_summary.length, 1);
    assert.strictEqual(result.files_summary[0].uncovered_lines.length, 0);
  });

  it('2. LCOV con Ramas no Cubiertas: Detección de branch coverage deficitario', () => {
    const adapter = new CoverageAdapter();
    const lcov = [
      'SF:src/router.js',
      'DA:1,10',
      'DA:2,10',
      'LF:2',
      'LH:2',
      'BRDA:2,0,0,10',
      'BRDA:2,0,1,0',
      'BRDA:2,0,2,-',
      'BRDA:2,0,3,10',
      'BRF:4',
      'BRH:2',
      'end_of_record'
    ].join('\n');

    const result = adapter.parseLcovContent(lcov, { minBranchCoverage: 80.0 });
    assert.strictEqual(result.adapter_status, 'FAIL');
    assert.strictEqual(result.metrics.branch_coverage.found, 4);
    assert.strictEqual(result.metrics.branch_coverage.hit, 2);
    assert.strictEqual(result.metrics.branch_coverage.pct, 50.0);
    assert.strictEqual(result.findings.length, 1);
    assert.strictEqual(result.findings[0].rule_id, 'QP-BRANCH-01');
    assert.strictEqual(result.findings[0].severity, 'HIGH');
    assert.strictEqual(result.findings[0].details.actual, 50.0);
  });

  it('3. LCOV Vacío (0 líneas): Estado NO_MEASURABLE_DATA, pct: null', () => {
    const adapter = new CoverageAdapter();
    const lcovEmpty = 'TN:\nend_of_record';
    const result = adapter.parseLcovContent(lcovEmpty);

    assert.strictEqual(result.adapter_status, 'PASS'); // Informative when not required
    assert.strictEqual(result.metrics.line_coverage.status, 'NO_MEASURABLE_DATA');
    assert.strictEqual(result.metrics.line_coverage.pct, null);
    assert.strictEqual(result.metrics.line_coverage.is_empty, true);
    assert.strictEqual(result.metrics.branch_coverage.status, 'NO_MEASURABLE_DATA');
    assert.strictEqual(result.metrics.branch_coverage.pct, null);
  });

  it('4. Coverage Obligatorio + Vacío: Veto QP-COV-EMPTY, fail-closed', () => {
    const adapter = new CoverageAdapter();
    const result = adapter.parseLcovContent('', { requireCoverage: true });

    assert.strictEqual(result.adapter_status, 'FAIL');
    assert.strictEqual(result.metrics.line_coverage.status, 'NO_MEASURABLE_DATA');
    assert.strictEqual(result.metrics.line_coverage.pct, null);
    assert.strictEqual(result.findings.length, 1);
    assert.strictEqual(result.findings[0].rule_id, 'QP-COV-EMPTY');
    assert.strictEqual(result.findings[0].severity, 'CRITICAL');

    // Also evaluate through Gate Decision Engine
    const evalRes = evaluateGateDecision({
      cqs_evaluation_result: {
        specification_version: '1.1.0',
        evaluation_id: 'EVAL-TEST-COV-EMPTY',
        summary: { cqs_display_score: 95.0, cqs_raw_score: 95.0, final_verdict: 'PASS_RELEASE', has_unexecuted_components: false, total_applicable_weight: 100, total_excluded_weight: 0 },
        gate_breakers: { status: 'CLEARED', evaluated_gates: [] },
        domains: []
      },
      gate_level: 'C1',
      policy_override: {
        level: 'C1',
        name: 'Test Policy',
        policy_version: '1.0.0',
        quality_rules: { require_coverage: true, min_line_coverage: 80.0 }
      },
      quality_evidence: { coverage: result }
    });

    assert.strictEqual(evalRes.gate_state, 'BLOCKED');
    assert.ok(evalRes.blockers.some(b => b.code === 'QP-COV-EMPTY'));
  });

  it('5. Coverage No Obligatorio + Vacío: Estado informativo NO_MEASURABLE_DATA, sin falso PASS', () => {
    const adapter = new CoverageAdapter();
    const result = adapter.parseLcovContent('', { requireCoverage: false });

    const qualityEval = evaluateQualityRules(
      { require_coverage: false, min_line_coverage: 'UNSPECIFIED' },
      { coverage: result }
    );

    assert.strictEqual(qualityEval.passed, true);
    assert.strictEqual(qualityEval.violations.length, 0);
    assert.strictEqual(qualityEval.summary.line_coverage_pct, null);
  });

  it('6. LCOV Malformado / Corrupto: Falla de parseo controlada, fail-closed', () => {
    const adapter = new CoverageAdapter();
    const corruptLcov = 'MALFORMED\x00\xFFCONTENT\nWITHOUT\nLCOV\nHEADERS';
    const result = adapter.parseLcovContent(corruptLcov, { requireCoverage: true });

    assert.strictEqual(result.adapter_status, 'FAIL');
    assert.strictEqual(result.metrics.line_coverage.is_empty, true);
    assert.strictEqual(result.findings[0].rule_id, 'QP-COV-PARSE_ERROR');
  });

  it('7. LCOV Inexistente cuando es Requerido: Veto inmediato, fail-closed', () => {
    const qualityEval = evaluateQualityRules(
      { require_coverage: true, min_line_coverage: 80.0 },
      { coverage: null }
    );

    assert.strictEqual(qualityEval.passed, false);
    assert.strictEqual(qualityEval.violations.length, 1);
    assert.strictEqual(qualityEval.violations[0].code, 'QP-COV-MISSING');
    assert.strictEqual(qualityEval.violations[0].severity, 'CRITICAL');
  });

  it('8. Mapeo SARIF de Cobertura: Líneas no cubiertas reflejadas con ubicación exacta', () => {
    const adapter = new CoverageAdapter();
    const lcov = [
      'SF:src/service.js',
      'DA:1,1',
      'DA:2,0',
      'DA:3,1',
      'LF:3',
      'LH:2',
      'end_of_record'
    ].join('\n');

    const covResult = adapter.parseLcovContent(lcov, { minLineCoverage: 90.0 });
    const sarif = generateSarifReport({
      detailed_findings: { CoverageAdapter: covResult.findings },
      gate_decision: { versioning: { gate_version: '1.0.0' } }
    });

    assert.strictEqual(sarif.version, '2.1.0');
    assert.ok(sarif.runs[0].results.length > 0);
    const covRule = sarif.runs[0].results.find(r => r.ruleId === 'QP-COV-01');
    assert.ok(covRule, 'SARIF must contain QP-COV-01 finding');
    assert.strictEqual(covRule.level, 'error');
  });

  // =========================================================================
  // GROUP 2: CODE DUPLICATION (CPD) — Scenarios 9 to 16
  // =========================================================================

  it('9. CPD Clones Intra-archivo: Detección de duplicación dentro de un mismo archivo', () => {
    const probe = new CastleDuplicationProbe();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-cpd-intra-'));
    try {
      const code = [
        'function computeFirstReport(data) {',
        '  const a = data.total * 1.15;',
        '  const b = data.discount * 0.90;',
        '  const c = Math.max(a, b);',
        '  const d = Math.min(a, b);',
        '  return { final: c - d, status: "calculated" };',
        '}',
        '',
        'function computeSecondReport(data) {',
        '  const a = data.total * 1.15;',
        '  const b = data.discount * 0.90;',
        '  const c = Math.max(a, b);',
        '  const d = Math.min(a, b);',
        '  return { final: c - d, status: "calculated" };',
        '}'
      ].join('\n');
      fs.writeFileSync(path.join(tempDir, 'reports.js'), code, 'utf8');

      const result = probe.analyze(tempDir, { windowSize: 15 });
      assert.strictEqual(result.analysis_complete, true);
      assert.ok(result.gate_evidence.clones.length >= 1, 'Must detect at least 1 clone pair');
      assert.strictEqual(result.gate_evidence.clones[0].source_a.file, result.gate_evidence.clones[0].source_b.file);
      assert.ok(result.gate_evidence.duplication_metrics.duplicated_lines > 0);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('10. CPD Clones Cross-file: Detección de duplicación entre múltiples módulos', () => {
    const probe = new CastleDuplicationProbe();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-cpd-cross-'));
    try {
      const block = [
        'function validateSecurityHeaders(req, res) {',
        '  res.setHeader("X-Content-Type-Options", "nosniff");',
        '  res.setHeader("X-Frame-Options", "DENY");',
        '  res.setHeader("Content-Security-Policy", "default-src self");',
        '  res.setHeader("Strict-Transport-Security", "max-age=31536000");',
        '  return true;',
        '}'
      ].join('\n');

      fs.writeFileSync(path.join(tempDir, 'middlewareA.js'), block, 'utf8');
      fs.writeFileSync(path.join(tempDir, 'middlewareB.js'), block, 'utf8');

      const result = probe.analyze(tempDir, { windowSize: 15 });
      assert.strictEqual(result.analysis_complete, true);
      assert.ok(result.gate_evidence.clones.length >= 1, 'Must detect cross-file clone');
      const clone = result.gate_evidence.clones[0];
      assert.notStrictEqual(clone.source_a.file, clone.source_b.file);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('11. CPD Ventanas Solapadas: Verificación de unión de intervalos disjuntos', () => {
    const probe = new CastleDuplicationProbe();
    const intervals = [
      [1, 20],
      [5, 25],
      [10, 30],
      [50, 60]
    ];

    const merged = probe._mergeIntervals(intervals);
    assert.deepStrictEqual(merged, [[1, 30], [50, 60]]);

    const totalDupLines = merged.reduce((sum, [s, e]) => sum + (e - s + 1), 0);
    assert.strictEqual(totalDupLines, 41, '30 lines from 1-30 + 11 lines from 50-60 = exactly 41 lines');
  });

  it('12. CPD Anti-Colisión Hash: Ventanas con tokens distintos se descartan aun con colisión', () => {
    const probe = new CastleDuplicationProbe();
    const tokensA = [
      { type: 'IDENT', value: 'foo', line: 1 },
      { type: 'OP', value: '=', line: 1 },
      { type: 'NUM', value: '42', line: 1 }
    ];
    const tokensB = [
      { type: 'IDENT', value: 'bar', line: 1 },
      { type: 'OP', value: '=', line: 1 },
      { type: 'NUM', value: '99', line: 1 }
    ];

    const equal = probe._areTokenWindowsEqual(tokensA, 0, tokensB, 0, 3);
    assert.strictEqual(equal, false, 'Tokens with different values must not be marked equal');
  });

  it('13. CPD Límite de Archivos: analysis_complete: false + LIMIT_MAX_FILES + fail-closed si es obligatorio', () => {
    const probe = new CastleDuplicationProbe();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-cpd-limit-files-'));
    try {
      for (let i = 0; i < 5; i++) {
        fs.writeFileSync(path.join(tempDir, `file_${i}.js`), `const x_${i} = ${i};`, 'utf8');
      }

      const result = probe.analyze(tempDir, { maxFiles: 2, requireDuplication: true });
      assert.strictEqual(result.analysis_complete, false);
      assert.strictEqual(result.limit_reached, 'LIMIT_MAX_FILES');
      assert.strictEqual(result.probe_status, 'FAIL');
      assert.strictEqual(result.findings[0].rule_id, 'QP-DUP-INCOMPLETE');
      assert.strictEqual(result.findings[0].severity, 'CRITICAL');
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('14. CPD Límite de Líneas: analysis_complete: false + LIMIT_MAX_LINES + fail-closed si es obligatorio', () => {
    const probe = new CastleDuplicationProbe();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-cpd-limit-lines-'));
    try {
      const longContent = Array.from({ length: 50 }, (_, i) => `const line_${i} = ${i};`).join('\n');
      fs.writeFileSync(path.join(tempDir, 'long_file.js'), longContent, 'utf8');

      const result = probe.analyze(tempDir, { maxLinesPerFile: 20, requireDuplication: true });
      assert.strictEqual(result.analysis_complete, false);
      assert.strictEqual(result.limit_reached, 'LIMIT_MAX_LINES');
      assert.strictEqual(result.probe_status, 'FAIL');
      assert.strictEqual(result.findings[0].rule_id, 'QP-DUP-INCOMPLETE');
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('15. CPD Filtrado de Boilerplate: Bloques de imports triviales no generan falsos positivos', () => {
    const probe = new CastleDuplicationProbe();
    const codeWithImports = [
      'import React from "react";',
      'import { useState } from "react";',
      'import path from "path";',
      'import fs from "fs";',
      'const x = 1;'
    ].join('\n');

    const tokens = probe.tokenize(codeWithImports);
    const tokenValues = tokens.map(t => t.value);
    assert.ok(!tokenValues.includes('React'), 'Should strip React import');
    assert.ok(!tokenValues.includes('useState'), 'Should strip useState import');
    assert.ok(!tokenValues.includes('path'), 'Should strip path import');
    assert.ok(!tokenValues.includes('fs'), 'Should strip fs import');
    assert.ok(tokenValues.includes('x'), 'Should preserve actual code identifiers');
  });

  it('16. CPD Cálculo de Porcentaje: Cálculo matemático exacto sobre LOC total', () => {
    const probe = new CastleDuplicationProbe();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-cpd-pct-'));
    try {
      const block = [
        'function computeScoreA(x) {',
        '  const r1 = x * 2;',
        '  const r2 = x * 3;',
        '  const r3 = x * 4;',
        '  return r1 + r2 + r3;',
        '}'
      ].join('\n');
      const other = Array.from({ length: 20 }, (_, i) => `const extra_${i} = ${i};`).join('\n');

      fs.writeFileSync(path.join(tempDir, 'a.js'), `${block}\n${other}`, 'utf8');
      fs.writeFileSync(path.join(tempDir, 'b.js'), `${block}\n${other}`, 'utf8');

      const result = probe.analyze(tempDir, { windowSize: 10 });
      assert.ok(result.gate_evidence.duplication_metrics.total_loc > 0);
      assert.strictEqual(typeof result.gate_evidence.duplication_metrics.duplication_pct, 'number');
      assert.ok(result.gate_evidence.duplication_metrics.duplication_pct > 0);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  // =========================================================================
  // GROUP 3: CODE SMELLS & COMPLEXITY — Scenarios 17 to 24
  // =========================================================================

  it('17. Code Smell Función Larga: Detección de SMELL-FN-LENGTH-01', () => {
    const probe = new AstProbe();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-ast-fn-loc-'));
    try {
      const fnLines = Array.from({ length: 40 }, (_, i) => `  const step_${i} = ${i};`).join('\n');
      const code = `function longFunction() {\n${fnLines}\n  return true;\n}`;
      fs.writeFileSync(path.join(tempDir, 'long_fn.js'), code, 'utf8');

      const result = probe.analyze(tempDir, { maxFnLoc: 20 });
      assert.ok(result.findings.oversized_functions.length > 0);
      const smell = result.findings.oversized_functions.find(f => f.rule_id === 'SMELL-FN-LENGTH-01');
      assert.ok(smell, 'Must detect SMELL-FN-LENGTH-01');
      assert.strictEqual(smell.enforcement_owner, 'QUALITY_POLICY');
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('18. Code Smell Exceso de Parámetros: Detección de SMELL-FN-PARAMS-01', () => {
    const probe = new AstProbe();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-ast-params-'));
    try {
      const code = 'function handleTransaction(a, b, c, d, e, f, g) { return a + b; }';
      fs.writeFileSync(path.join(tempDir, 'params.js'), code, 'utf8');

      const result = probe.analyze(tempDir, { maxFnParams: 4 });
      assert.ok(result.findings.excessive_params.length > 0);
      const smell = result.findings.excessive_params.find(f => f.rule_id === 'SMELL-FN-PARAMS-01');
      assert.ok(smell, 'Must detect SMELL-FN-PARAMS-01');
      assert.strictEqual(smell.params_count, 7);
      assert.strictEqual(smell.threshold, 4);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('19. Code Smell Anidamiento Profundo: Detección de SMELL-NESTING-01', () => {
    const probe = new AstProbe();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-ast-nesting-'));
    try {
      const code = [
        'function deepLogic(a, b, c, d, e) {',
        '  if (a) {',
        '    if (b) {',
        '      if (c) {',
        '        if (d) {',
        '          if (e) {',
        '            return true;',
        '          }',
        '        }',
        '      }',
        '    }',
        '  }',
        '  return false;',
        '}'
      ].join('\n');
      fs.writeFileSync(path.join(tempDir, 'nesting.js'), code, 'utf8');

      const result = probe.analyze(tempDir, { maxNestingDepth: 3 });
      assert.ok(result.findings.deep_nesting.length > 0);
      const smell = result.findings.deep_nesting.find(f => f.rule_id === 'SMELL-NESTING-01');
      assert.ok(smell, 'Must detect SMELL-NESTING-01');
      assert.ok(smell.depth > 3, 'Reported depth must exceed max allowed (3)');
      assert.strictEqual(smell.depth, 4);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('20. Code Smell Catch Vacío: Detección de SMELL-EMPTY-CATCH-01', () => {
    const probe = new AstProbe();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-ast-catch-'));
    try {
      const code = 'function safeRun() { try { doWork(); } catch (err) {} }';
      fs.writeFileSync(path.join(tempDir, 'empty_catch.js'), code, 'utf8');

      const result = probe.analyze(tempDir);
      assert.ok(result.findings.empty_catch_blocks.length > 0);
      const smell = result.findings.empty_catch_blocks.find(f => f.rule_id === 'SMELL-EMPTY-CATCH-01');
      assert.ok(smell, 'Must detect SMELL-EMPTY-CATCH-01');
      assert.strictEqual(smell.enforcement_owner, 'QUALITY_POLICY');
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('21. Code Smell Código Inalcanzable: Detección de SMELL-DEAD-CODE-01', () => {
    const probe = new AstProbe();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-ast-dead-'));
    try {
      const code = 'function calculate() { return 42; const unreachable = 100; console.log(unreachable); }';
      fs.writeFileSync(path.join(tempDir, 'dead_code.js'), code, 'utf8');

      const result = probe.analyze(tempDir);
      assert.ok(result.findings.dead_code.length > 0);
      const smell = result.findings.dead_code.find(f => f.rule_id === 'SMELL-DEAD-CODE-01');
      assert.ok(smell, 'Must detect SMELL-DEAD-CODE-01');
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('22. Code Smell Condición Compleja: Detección de SMELL-COMPLEX-COND-01', () => {
    const probe = new AstProbe();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-ast-cond-'));
    try {
      const code = 'function check(a, b, c, d, e) { if (a && b || c && d || e) return true; return false; }';
      fs.writeFileSync(path.join(tempDir, 'cond.js'), code, 'utf8');

      const result = probe.analyze(tempDir, { maxConditionOperators: 2 });
      assert.ok(result.findings.complex_conditions.length > 0);
      const smell = result.findings.complex_conditions.find(f => f.rule_id === 'SMELL-COMPLEX-COND-01');
      assert.ok(smell, 'Must detect SMELL-COMPLEX-COND-01');
      assert.ok(smell.details.operators_count >= 4);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('23. Complejidad Ciclomática Excesiva: Violación de umbral QP-COMPLEXITY-01', () => {
    const probe = new AstProbe();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-ast-cc-'));
    try {
      const branches = Array.from({ length: 15 }, (_, i) => `  if (x === ${i}) return ${i};`).join('\n');
      const code = `function complexRouter(x) {\n${branches}\n  return -1;\n}`;
      fs.writeFileSync(path.join(tempDir, 'cc.js'), code, 'utf8');

      const result = probe.analyze(tempDir, { maxCyclomaticComplexity: 10 });
      assert.ok(result.gate_evidence.complexity_metrics.max_complexity > 10);

      const qualityEval = evaluateQualityRules(
        { max_complexity: 10 },
        { ast: result }
      );
      assert.strictEqual(qualityEval.passed, false);
      assert.strictEqual(qualityEval.violations[0].code, 'QP-COMPLEXITY-01');
      assert.ok(qualityEval.violations[0].actual > 10);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('24. Deduplicación de Seguridad: eval() y debugger son gobernados por controles CQS y no emiten veto duplicado en calidad', () => {
    const probe = new AstProbe();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-ast-sec-dedup-'));
    try {
      const code = 'function runDynamic(src) { debugger; eval(src); }';
      fs.writeFileSync(path.join(tempDir, 'dynamic.js'), code, 'utf8');

      const result = probe.analyze(tempDir);
      assert.ok(result.findings.eval_invocations.length > 0);
      assert.ok(result.findings.debugger_statements.length > 0);

      // Verify canonical rules and ownership by CQS Control (NOT artificial Gate Breakers)
      assert.strictEqual(result.findings.eval_invocations[0].canonical_rule_id, 'CQS-SEC-04.1');
      assert.strictEqual(result.findings.eval_invocations[0].enforcement_owner, 'CQS_CONTROL');
      assert.strictEqual(result.findings.debugger_statements[0].canonical_rule_id, 'CQS-MNT-01.1');
      assert.strictEqual(result.findings.debugger_statements[0].enforcement_owner, 'CQS_CONTROL');

      // Verify CQS controls are failed properly without triggering artificial Gate Breakers
      assert.strictEqual(result.controls['SEC-04.1'].status, 'FAIL');
      assert.strictEqual(result.controls['MNT-01.1'].status, 'FAIL');
      assert.strictEqual(result.gate_evidence['GB-01'] || false, false);
      assert.strictEqual(result.gate_evidence['GB-02'] || false, false);
      assert.strictEqual(result.gate_evidence['GB-03'] || false, false);
      assert.strictEqual(result.gate_evidence['GB-04'] || false, false);
      assert.strictEqual(result.gate_evidence['GB-05'] || false, false);

      // Quality Evaluator ignores them to prevent double veto
      const qualityEval = evaluateQualityRules(
        { max_smells: 0 },
        { ast: result }
      );
      assert.strictEqual(qualityEval.passed, true, 'Security/CQS control findings must not trigger quality smell vetoes');
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  // =========================================================================
  // GROUP 4: CRYPTOGRAPHY & CQS IMMUTABILITY — Scenarios 25 to 28
  // =========================================================================

  it('25. Criptografía Firma Válida: castle-verify confirma exit code 0 y status VALID', () => {
    // Clean source + complete evidence (a non-existent/empty directory can no longer PASS).
    const scanResult = evidenceHelpers.cleanCompleteScan();
    const passDir = scanResult.dir;
    const keyPair = generateKeyPair();

    const execution = gate.executeCastleGate({
      target_system: { name: 'PassProject', environment: 'production', source_dir: passDir },
      gate_level: 'C1',
      raw_evidence: scanResult.raw_evidence,
      gate_evidence: scanResult.gate_evidence,
      detailed_findings: scanResult.detailed_findings,
      scanner_metadata: { probes_executed: scanResult.probes_executed },
      private_key_pem: keyPair.privateKeyPem,
      public_key_pem: keyPair.publicKeyPem,
      output_dir: path.join(os.tmpdir(), `castle-valid-cert-${Date.now()}`)
    });

    assert.strictEqual(execution.gate_decision.gate_state, 'PASSED');
    assert.ok(execution.release_certificate);

    const tempCertPath = path.join(os.tmpdir(), `cert-${Date.now()}.json`);
    try {
      fs.writeFileSync(tempCertPath, JSON.stringify(execution.release_certificate), 'utf8');
      const verification = verifyAssuranceArtifact({
        artifactPath: tempCertPath,
        publicKeyPem: keyPair.publicKeyPem
      });
      assert.strictEqual(verification.status, 'VALID');
    } finally {
      if (fs.existsSync(tempCertPath)) fs.unlinkSync(tempCertPath);
    }
  });

  it('26. Criptografía Firma Inválida / Alterada: Rechazo con status INVALID ante tampering', () => {
    // Clean source + complete evidence (a non-existent/empty directory can no longer PASS).
    const scanResult = evidenceHelpers.cleanCompleteScan();
    const passDir = scanResult.dir;
    const keyPair = generateKeyPair();

    const execution = gate.executeCastleGate({
      target_system: { name: 'PassProject', environment: 'production', source_dir: passDir },
      gate_level: 'C1',
      raw_evidence: scanResult.raw_evidence,
      gate_evidence: scanResult.gate_evidence,
      detailed_findings: scanResult.detailed_findings,
      scanner_metadata: { probes_executed: scanResult.probes_executed },
      private_key_pem: keyPair.privateKeyPem,
      public_key_pem: keyPair.publicKeyPem
    });

    assert.ok(execution.release_certificate, 'Pass project must generate release certificate');
    const certData = JSON.parse(JSON.stringify(execution.release_certificate));
    certData.cqs_display_score = 99.99; // Tampering

    const tempCertPath = path.join(os.tmpdir(), `tampered-cert-${Date.now()}.json`);
    try {
      fs.writeFileSync(tempCertPath, JSON.stringify(certData), 'utf8');
      const verification = verifyAssuranceArtifact({
        artifactPath: tempCertPath,
        publicKeyPem: keyPair.publicKeyPem
      });
      assert.strictEqual(verification.status, 'INVALID');
      assert.ok(verification.details.some(d => d.includes('Digest mismatch') || d.includes('Signature verification failed')));
    } finally {
      if (fs.existsSync(tempCertPath)) fs.unlinkSync(tempCertPath);
    }
  });

  it('27. Criptografía Clave Revocada: Rechazo inmediato por revocation manifest', () => {
    // Clean source + complete evidence (a non-existent/empty directory can no longer PASS).
    const scanResult = evidenceHelpers.cleanCompleteScan();
    const passDir = scanResult.dir;
    const keyPair = generateKeyPair();

    const execution = gate.executeCastleGate({
      target_system: { name: 'PassProject', environment: 'production', source_dir: passDir },
      gate_level: 'C1',
      raw_evidence: scanResult.raw_evidence,
      gate_evidence: scanResult.gate_evidence,
      detailed_findings: scanResult.detailed_findings,
      scanner_metadata: { probes_executed: scanResult.probes_executed },
      private_key_pem: keyPair.privateKeyPem,
      public_key_pem: keyPair.publicKeyPem
    });

    assert.ok(execution.release_certificate, 'Pass project must generate release certificate');

    const revAuthority = generateKeyPair();
    const revocationManifest = gate.createRevocationManifest(
      [{
        key_id: keyPair.keyId,
        revocation_reason: 'KEY_COMPROMISE',
        scope: { invalidates_prior_certificates: true }
      }],
      revAuthority.privateKeyPem
    );

    const tempRevPath = path.join(os.tmpdir(), `rev-${Date.now()}.json`);
    const tempCertPath = path.join(os.tmpdir(), `cert-rev-${Date.now()}.json`);

    try {
      fs.writeFileSync(tempRevPath, JSON.stringify(revocationManifest), 'utf8');
      fs.writeFileSync(tempCertPath, JSON.stringify(execution.release_certificate), 'utf8');

      const verification = verifyAssuranceArtifact({
        artifactPath: tempCertPath,
        publicKeyPem: keyPair.publicKeyPem,
        revocationManifestPath: tempRevPath,
        revocationAuthorityPublicKeyPem: revAuthority.publicKeyPem,
        requireRevocationCheck: true
      });

      assert.strictEqual(verification.status, 'INVALID');
      assert.ok(verification.details.some(d => /revok/i.test(d)), 'Diagnostics must indicate key revocation');
      assert.strictEqual(verification.metadata.trust_chain.key_revocation.status, 'REVOKED');
    } finally {
      if (fs.existsSync(tempRevPath)) fs.unlinkSync(tempRevPath);
      if (fs.existsSync(tempCertPath)) fs.unlinkSync(tempCertPath);
    }
  });

  it('28. Inmutabilidad CQS v1.1: Hashes canónicos de 65 controles, especificación y niveles idénticos al baseline', () => {
    const EXPECTED_SPEC_SHA256 = 'eb1ca3ef45682d48e1e70567e54aff5e25e296486d4bebc5743d965a171deaa6';
    const EXPECTED_CONTROLS_CANONICAL_SHA256 = '1a4543dd9b0d465c0c9bea442489c17f943b5d9b03bcc9f3fd6021c3e98be4bc';
    const EXPECTED_LEVELS_CANONICAL_SHA256 = 'b64f9b08f4ee81edaab9daa2e6228194712ae9691893ea5e564ad2cfcc93016e';

    // Specification hash
    const specPath = path.join(__dirname, '../cqs/specification/specification.json');
    const specHash = crypto.createHash('sha256').update(fs.readFileSync(specPath)).digest('hex');
    assert.strictEqual(specHash, EXPECTED_SPEC_SHA256, 'specification.json mutated!');

    // 65 Controls Canonical Digest
    const assets = cqs.loadNormativeAssets();
    assert.strictEqual(assets.controls.length, 65);
    const controlsHash = crypto.createHash('sha256').update(canonicalize(assets.controls), 'utf8').digest('hex');
    assert.strictEqual(controlsHash, EXPECTED_CONTROLS_CANONICAL_SHA256, 'CQS 65 controls mutated!');

    // Levels Matrix Canonical Digest
    const levelsPath = path.join(__dirname, '../castle-gate/policy/gate-levels.json');
    const levelsObj = JSON.parse(fs.readFileSync(levelsPath, 'utf8'));
    const levelsHash = crypto.createHash('sha256').update(canonicalize(levelsObj), 'utf8').digest('hex');
    assert.strictEqual(levelsHash, EXPECTED_LEVELS_CANONICAL_SHA256, 'gate-levels.json mutated!');
  });

  // =========================================================================
  // GROUP 5: GOVERNANCE INVARIANTS & GATE BREAKER INTEGRITY — Scenarios 29 to 33
  // =========================================================================

  it('29. Catálogo Estricto de Gate Breakers: Solo existen GB-01 a GB-05, rechazo de GB-06/GB-07', () => {
    // 1. VALID_GATE_BREAKERS contains exactly the 5 canonical codes
    assert.strictEqual(VALID_GATE_BREAKERS.length, 5);
    assert.deepStrictEqual([...VALID_GATE_BREAKERS], ['GB-01', 'GB-02', 'GB-03', 'GB-04', 'GB-05']);

    // 2. Reject policy with invented Gate Breakers (e.g. GB-06 or GB-07)
    const invalidPolicy = {
      level: 'C1',
      name: 'INVALID_GB',
      intended_scope: 'Test',
      risk_profile: 'LOW',
      policy_version: '1.0.0',
      required_controls: 'UNSPECIFIED',
      required_domains: 'UNSPECIFIED',
      required_evidence_types: 'UNSPECIFIED',
      minimum_cqs_score: 70,
      mandatory_gate_breakers: ['GB-01', 'GB-02', 'GB-06', 'GB-07'],
      allow_unexecuted_controls: true,
      allow_conditional_approval: false,
      approval_roles_required: 'UNSPECIFIED',
      remediation_window_hours: 24,
      post_verification_required: false,
      governance_status: 'DRAFT',
      decision_reference: 'TEST'
    };
    const valResult = validateGatePolicy(invalidPolicy);
    assert.strictEqual(valResult.valid, false);
    assert.ok(valResult.errors.some(e => e.includes('Unknown Gate Breaker code "GB-06"')));
    assert.ok(valResult.errors.some(e => e.includes('Unknown Gate Breaker code "GB-07"')));
  });

  it('30. Coincidencia Taxonómica con CQS v1.1: Especificación y motor comparten los 5 GBs canónicos', () => {
    const specPath = path.join(__dirname, '../cqs/specification/specification.json');
    const spec = JSON.parse(fs.readFileSync(specPath, 'utf8'));
    assert.deepStrictEqual(spec.gate_breakers, ['GB-01', 'GB-02', 'GB-03', 'GB-04', 'GB-05']);

    // Verify Evaluator GB list
    const cqsEval = cqs.evaluateCqs({ controls: {}, gate_evidence: {} });
    assert.ok(cqsEval.gate_breakers);
    const codes = cqsEval.gate_breakers.evaluated_gates.map(g => g.code);
    assert.deepStrictEqual(codes, ['GB-01', 'GB-02', 'GB-03', 'GB-04', 'GB-05']);
  });

  it('31. Quality Rules en UNSPECIFIED por Defecto: C1 a C6 oficiales no tienen thresholds obligatorios globales', () => {
    const levels = ['C1', 'C2', 'C3', 'C4', 'C5', 'C6'];
    for (const lvl of levels) {
      const policy = resolveGatePolicy(lvl);
      const qr = policy.rules.quality_rules;
      if (qr) {
        assert.strictEqual(qr.min_line_coverage, 'UNSPECIFIED');
        assert.strictEqual(qr.min_branch_coverage, 'UNSPECIFIED');
        assert.strictEqual(qr.max_duplication_pct, 'UNSPECIFIED');
        assert.strictEqual(qr.max_complexity, 'UNSPECIFIED');
        assert.strictEqual(qr.max_fn_loc, 'UNSPECIFIED');
        assert.strictEqual(qr.max_fn_params, 'UNSPECIFIED');
        assert.strictEqual(qr.max_nesting_depth, 'UNSPECIFIED');
        assert.strictEqual(qr.require_coverage, false);
        assert.strictEqual(qr.require_duplication, false);
      } else {
        assert.strictEqual(qr, null);
      }
    }
  });

  it('32. Comportamiento Idéntico sin Quality Policy: Proyecto limpio pasa Gate C1 sin vetos de calidad', () => {
    // Clean source + complete evidence (a non-existent/empty directory can no longer PASS).
    const scanResult = evidenceHelpers.cleanCompleteScan();
    const passDir = scanResult.dir;
    const keyPair = generateKeyPair();

    // Evaluation with default ratified C1 policy (no quality_rules overrides)
    const execution = gate.executeCastleGate({
      target_system: { name: 'PassProject', environment: 'production', source_dir: passDir },
      gate_level: 'C1',
      raw_evidence: scanResult.raw_evidence,
      gate_evidence: scanResult.gate_evidence,
      detailed_findings: scanResult.detailed_findings,
      scanner_metadata: { probes_executed: scanResult.probes_executed },
      private_key_pem: keyPair.privateKeyPem,
      public_key_pem: keyPair.publicKeyPem
    });

    assert.strictEqual(execution.gate_decision.gate_state, 'PASSED');
    assert.strictEqual(execution.gate_decision.blockers.length, 0);
    assert.ok(execution.release_certificate, 'Clean project must pass Gate without quality vetoes');
  });

  it('33. Activación de Veto por Override Explícito: Policy override activa veto de calidad QP-COV-01', () => {
    const passDir = path.resolve('test/fixtures/pass-project');
    const keyPair = generateKeyPair();
    const scanResult = gate.runNativeScan(passDir);

    // Explicit quality policy override requiring 95% line coverage
    const execution = gate.executeCastleGate({
      target_system: { name: 'PassProject', environment: 'production', source_dir: passDir },
      gate_level: 'C1',
      policy_override: {
        quality_rules: {
          require_coverage: true,
          min_line_coverage: 95.0
        }
      },
      raw_evidence: scanResult.raw_evidence,
      gate_evidence: scanResult.gate_evidence,
      detailed_findings: scanResult.detailed_findings,
      scanner_metadata: { probes_executed: scanResult.probes_executed },
      private_key_pem: keyPair.privateKeyPem,
      public_key_pem: keyPair.publicKeyPem
    });

    // Must be blocked specifically by QUALITY_POLICY_VIOLATION
    assert.strictEqual(execution.gate_decision.gate_state, 'BLOCKED');
    const qpVeto = execution.gate_decision.blockers.find(b => b.type === 'QUALITY_POLICY_VIOLATION');
    assert.ok(qpVeto, 'Must contain a QUALITY_POLICY_VIOLATION blocker');
    assert.strictEqual(execution.release_certificate, null, 'Blocked gate must not emit release certificate');
  });

});
