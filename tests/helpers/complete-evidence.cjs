'use strict';
/**
 * Test helpers: COMPLETE evidence for scenarios that must legitimately reach PASSED.
 *
 * Since the fail-closed hardening, PASSED requires every required control to be executed,
 * a minimum measured CQS weight, a complete scan (>= 1 source file, no truncation) and, at
 * C4+, a conclusive dependency audit. The native probes only cover part of the CQS registry,
 * so tests that need a certificate supply the remaining controls explicitly here instead of
 * relying on an empty/non-existent directory (which used to PASS — the bug being fixed).
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const gate = require('../../castle-gate');

function allControlIds() {
  return gate.cqs.loadNormativeAssets().controls.map(c => c.control_id);
}

function completeRawEvidence() {
  const out = {};
  for (const id of allControlIds()) {
    out[id] = { status: 'PASS', type: 'automatic', details: 'Synthetic complete evidence (test helper).' };
  }
  return out;
}

/** Scanner evidence wins when it is conclusive; only unexecuted/missing controls are supplemented. */
function supplementEvidence(scanRaw) {
  const out = completeRawEvidence();
  for (const [id, ctrl] of Object.entries(scanRaw || {})) {
    if (ctrl && (ctrl.status === 'PASS' || ctrl.status === 'FAIL' || ctrl.status === 'N/A') && ctrl.unexecuted !== true) out[id] = ctrl;
  }
  return out;
}

function completeScanIntegrity(files = 1) {
  return {
    schema: 'castle-gate/scan-integrity/v1',
    complete: true,
    truncated: false,
    timed_out: false,
    source_files_scanned: files,
    limits_hit: [],
    limits_hit_count: 0,
    probe_errors: [],
    probes_not_executed: [],
    incomplete_reasons: []
  };
}

function completeCqsResult(evaluationId = 'EVAL-TEST-COMPLETE') {
  return gate.cqs.evaluateCqs({
    evaluation_id: evaluationId,
    target_system: { name: 'Test', environment: 'production' },
    evidence: { controls: completeRawEvidence() },
    gate_evidence: {}
  });
}

function completeSupplyChainEvidence(extra = {}) {
  return {
    vulnerabilities: [],
    dependency_audit: { status: 'PASS', tool: 'test-helper' },
    cisa_kev: { kev_active_count: 0, catalog_available: true },
    ...extra
  };
}

/** Deploy config with valid security headers for every route (see deploy-config-probe). */
const CLEAN_VERCEL_JSON = {
  headers: [{
    source: '/(.*)',
    headers: [
      { key: 'Content-Security-Policy', value: "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" },
      { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },
      { key: 'X-Frame-Options', value: 'DENY' },
      { key: 'X-Content-Type-Options', value: 'nosniff' },
      { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
      { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' }
    ]
  }]
};

/** A small clean source tree that the native probes can scan (>= 1 source file). */
function makeCleanSourceDir(prefix = 'castle-clean-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  fs.writeFileSync(path.join(dir, 'index.js'), "'use strict';\n\nfunction add(a, b) {\n  return a + b;\n}\n\nmodule.exports = { add };\n");
  fs.writeFileSync(path.join(dir, 'vercel.json'), JSON.stringify(CLEAN_VERCEL_JSON, null, 2)); // a clean site ships its security headers
  return dir;
}

/** Native scan of a clean tree, supplemented to complete evidence. */
function cleanCompleteScan(dir = makeCleanSourceDir()) {
  const scan = gate.runNativeScan(dir);
  return {
    dir,
    scan,
    raw_evidence: supplementEvidence(scan.raw_evidence),
    gate_evidence: scan.gate_evidence,
    detailed_findings: scan.detailed_findings,
    scanner_metadata: scan.scanner_metadata,
    probes_executed: scan.probes_executed
  };
}

module.exports = {
  allControlIds,
  completeRawEvidence,
  supplementEvidence,
  completeScanIntegrity,
  completeCqsResult,
  completeSupplyChainEvidence,
  makeCleanSourceDir,
  cleanCompleteScan
};
