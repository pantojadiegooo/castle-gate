/**
 * Castle Security & Quality Gate — Analyzer Orchestrator
 * 
 * Aggregates and executes all Castle Native Probes across a target codebase,
 * consolidating findings into a unified, cryptographically hashed Evidence Package.
 */

'use strict';

const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { canonicalize } = require('../crypto/canonicalizer');
const { DEFAULT_RESOURCE_LIMITS } = require('./security-guard');
const { SecurityProbe } = require('./security-probe');
const { DomSemanticsProbe } = require('./dom-semantics-probe');
const { MaintainabilityProbe } = require('./maintainability-probe');
const { AstProbe } = require('./ast-probe');
const { GitHistoryProbe } = require('./git-history-probe');
const { SecretsProbe } = require('./secrets-probe');
const { CastleDuplicationProbe } = require('./duplication-probe');
const { DeployConfigProbe } = require('./deploy-config-probe');
const { RenderedSiteProbe } = require('./rendered-site-probe');
const { WorkflowSecurityProbe } = require('./workflow-security-probe');
const { LicenseComplianceProbe } = require('./license-compliance-probe');

class AnalyzerOrchestrator {
  constructor(customProbes = null) {
    this.probes = customProbes || [
      new SecurityProbe(),
      new DomSemanticsProbe(),
      new MaintainabilityProbe(),
      new AstProbe(),
      new GitHistoryProbe(),
      new SecretsProbe(),
      new RenderedSiteProbe(),
      new CastleDuplicationProbe(),
      new DeployConfigProbe(),
      new WorkflowSecurityProbe(),
      new LicenseComplianceProbe()
    ];
  }

  /**
   * Runs all native probes on the target directory and aggregates the evidence.
   * 
   * @param {string} targetDir Target repository directory path
   * @param {Object} [options] Execution options
   * @returns {Object} Consolidated raw evidence and provenance metadata
   */
  runAllProbes(targetDir, options = {}) {
    const startTime = Date.now();
    const probeResults = [];
    const aggregatedControls = {};
    const aggregatedGateEvidence = {};
    const allFindings = {};
    let totalFilesScanned = 0;
    let maxSourceFilesScanned = 0;
    const maxGlobalTimeoutMs = options.globalTimeoutMs || DEFAULT_RESOURCE_LIMITS.GLOBAL_EVALUATION_TIMEOUT_MS;

    // Scan integrity is fail-closed: anything that prevents a complete view of the target
    // is recorded here and later forces EVIDENCE_PENDING in the gate decision.
    const limitsHit = [];
    const probeErrors = [];
    const probesNotExecuted = [];
    let timedOut = false;

    for (let i = 0; i < this.probes.length; i++) {
      const probe = this.probes[i];
      if (Date.now() - startTime > maxGlobalTimeoutMs) {
        timedOut = true;
        const message = `Evaluation timed out after ${Date.now() - startTime}ms (limit: ${maxGlobalTimeoutMs}ms). Probe execution aborted for DoS protection.`;
        for (const skipped of this.probes.slice(i)) {
          probesNotExecuted.push(skipped.name);
          probeResults.push({
            probe_name: skipped.name,
            probe_version: skipped.version,
            files_scanned: 0,
            duration_ms: 0,
            payload_sha256: null,
            complete: false,
            errors: [message]
          });
        }
        break;
      }

      let res;
      try {
        res = probe.run(targetDir, options);
      } catch (err) {
        res = { probe_name: probe.name, probe_version: probe.version, scanned_files_count: 0, controls: {}, gate_evidence: {}, errors: [`Probe crashed: ${err.message}`], integrity_issues: [], complete: false };
      }
      const errors = Array.isArray(res.errors) ? res.errors : [];
      const issues = Array.isArray(res.integrity_issues) ? res.integrity_issues : [];
      probeResults.push({
        probe_name: res.probe_name,
        probe_version: res.probe_version,
        files_scanned: res.scanned_files_count,
        duration_ms: res.execution_duration_ms,
        payload_sha256: res.payload_sha256,
        complete: errors.length === 0 && issues.length === 0,
        errors: errors
      });

      for (const e of errors) probeErrors.push({ probe: res.probe_name || probe.name, error: String(e) });
      for (const issue of issues) limitsHit.push(issue);

      totalFilesScanned += (res.scanned_files_count || 0);
      maxSourceFilesScanned = Math.max(maxSourceFilesScanned, res.scanned_files_count || 0);

      // Merge controls. Precedence: FAIL > UNEXECUTED > PASS > N/A.
      // A control that one probe could not execute is not proven by another probe's PASS.
      if (res.controls) {
        for (const [ctrlId, ctrlData] of Object.entries(res.controls)) {
          const current = aggregatedControls[ctrlId];
          if (!current || controlRank(ctrlData) > controlRank(current)) {
            // Provenance stamp: the coverage policy only excludes an N/A from a registered producer.
            aggregatedControls[ctrlId] = (ctrlData && typeof ctrlData === 'object' && !Array.isArray(ctrlData))
              ? { ...ctrlData, evidence_producer: res.probe_name || probe.name }
              : ctrlData;
          }
        }
      }

      // Merge gate evidence (e.g. GB-01, GB-02, GB-03)
      if (res.gate_evidence) {
        for (const [gbId, gbVal] of Object.entries(res.gate_evidence)) {
          if (gbId === 'scan_integrity') continue; // reserved for the orchestrator
          if (gbVal === true) {
            aggregatedGateEvidence[gbId] = true;
          } else if (aggregatedGateEvidence[gbId] === undefined) {
            aggregatedGateEvidence[gbId] = gbVal;
          }
        }
      }

      // Merge findings
      if (res.findings) {
        allFindings[res.probe_name] = res.findings;
      }
    }

    const totalDurationMs = Date.now() - startTime;

    const incompleteReasons = [];
    if (timedOut) incompleteReasons.push('ORCHESTRATOR_TIMEOUT');
    if (probeErrors.length > 0) incompleteReasons.push('PROBE_ERRORS');
    if (limitsHit.length > 0) incompleteReasons.push(...Array.from(new Set(limitsHit.map(l => l.type))));
    if (maxSourceFilesScanned < 1) incompleteReasons.push('NO_SOURCE_FILES_SCANNED');

    const scanIntegrity = {
      schema: 'castle-gate/scan-integrity/v1',
      complete: incompleteReasons.length === 0,
      truncated: limitsHit.length > 0 || timedOut,
      timed_out: timedOut,
      source_files_scanned: maxSourceFilesScanned,
      limits_hit: limitsHit.slice(0, 200).map(l => ({
        type: l.type,
        limit: l.limit === undefined ? null : l.limit,
        probe: l.probe || null,
        path: l.path ? relativeOrSelf(targetDir, l.path) : null
      })),
      limits_hit_count: limitsHit.length,
      probe_errors: probeErrors.slice(0, 50),
      probes_not_executed: probesNotExecuted,
      incomplete_reasons: incompleteReasons
    };
    aggregatedGateEvidence.scan_integrity = scanIntegrity;

    // Canonical RFC 8785 SHA-256 over aggregated controls & gate evidence
    const canonicalPayloadString = canonicalize({ controls: aggregatedControls, gate_evidence: aggregatedGateEvidence });
    const aggregatedSha256 = crypto
      .createHash('sha256')
      .update(canonicalPayloadString, 'utf8')
      .digest('hex');

    return {
      orchestrator_version: '2.1.0',
      target_directory: targetDir,
      total_files_scanned: totalFilesScanned,
      total_duration_ms: totalDurationMs,
      aggregated_sha256: aggregatedSha256,
      probes_executed: probeResults,
      raw_evidence: aggregatedControls,
      gate_evidence: aggregatedGateEvidence,
      scan_integrity: scanIntegrity,
      scanner_metadata: { orchestrator_version: '2.1.0', probes_executed: probeResults, scan_integrity: scanIntegrity },
      detailed_findings: allFindings
    };
  }
}

const CONTROL_RANK = { 'N/A': 1, PASS: 2, UNEXECUTED: 3, FAIL: 4 };
function controlRank(ctrl) {
  if (!ctrl || typeof ctrl !== 'object') return 0;
  if (ctrl.unexecuted === true) return CONTROL_RANK.UNEXECUTED;
  return CONTROL_RANK[ctrl.status] || CONTROL_RANK.UNEXECUTED;
}

function relativeOrSelf(root, p) {
  try {
    let base = path.resolve(root);
    try { base = fs.realpathSync(base); } catch (e) { /* keep resolved path */ }
    const rel = path.relative(base, path.resolve(p));
    return rel && !rel.startsWith('..') ? rel.split(path.sep).join('/') : String(p);
  } catch (e) {
    return String(p);
  }
}

function runNativeScan(targetDir, options = {}) {
  const orchestrator = new AnalyzerOrchestrator();
  return orchestrator.runAllProbes(targetDir, options);
}

module.exports = {
  AnalyzerOrchestrator,
  runNativeScan
};
