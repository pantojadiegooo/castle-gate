/**
 * Castle Security & Quality Gate — Operator report ingestion pipeline.
 *
 * Two phases, so that every input error is detected BEFORE the scan runs:
 *   1. loadOperatorReports(): reads each operator-supplied report once, validates it strictly
 *      and records its SHA-256. Any malformed / mismatched / duplicate report throws an
 *      IngestionError (CLI exit 3).
 *   2. applyIngestedEvidence(): maps the validated reports and the dependency audit to CQS
 *      controls and merges them into the scan evidence:
 *        - PASS / FAIL / N/A merge with the engine precedence FAIL > UNEXECUTED > PASS > N/A
 *          (an external PASS never overrides a native UNEXECUTED or FAIL);
 *        - an UNEXECUTED coming from ingestion (report not supplied, stale, tool failed) only
 *          fills a control no other source has evaluated: absence of a report is not evidence
 *          against a native measurement;
 *        - gate breakers are OR-ed in (never cleared);
 *        - gate_evidence.ingested_reports binds flag + path + SHA-256 of every report, so the
 *          signed evidence package, certificate and reevaluation package bind the exact bytes.
 */

'use strict';

const {
  IngestionError, readOperatorFile, expandFileOrDir, resolveSiteHost, resolveOrigin, isInside, worstOf, unexecuted
} = require('./common');
const { LIGHTHOUSE_CONTROLS, parseLighthouseRun, evaluateLighthouseRuns } = require('./lighthouse-ingest');
const { CRUX_CONTROLS, ingestCrux } = require('./crux-ingest');
const { ingestSarif } = require('./sarif-ingest');
const { mapDependencyAuditToControl, assessLockfileIntegrity } = require('./dependency-controls');

const DEFAULT_REPORT_MAX_AGE_HOURS = 24;
const SARIF_CONTROLS = Object.freeze(['SEC-04.1', 'SEC-04.2', 'SEC-05.1']);
const INGESTION_SCHEMA = 'castle-gate/report-ingestion/v1';

function asList(v) {
  if (v === null || v === undefined) return [];
  return Array.isArray(v) ? v : [v];
}

/**
 * Phase 1: read + validate. Throws IngestionError on any invalid input.
 * @param {{lighthouse?: string[]|string, crux?: string, cruxOrigin?: string, sarif?: string[]|string, siteUrl?: string,
 *          maxAgeHours?: number, commit?: string, targetDir?: string, nowMs?: number}} opts
 */
function loadOperatorReports(opts = {}) {
  const nowMs = typeof opts.nowMs === 'number' ? opts.nowMs : Date.now();
  const maxAgeHours = opts.maxAgeHours === null || opts.maxAgeHours === undefined ? DEFAULT_REPORT_MAX_AGE_HOURS : opts.maxAgeHours;
  if (typeof maxAgeHours !== 'number' || !Number.isFinite(maxAgeHours) || maxAgeHours <= 0) {
    throw new IngestionError(`must be a positive number of hours (got "${maxAgeHours}").`, '--report-max-age-hours');
  }
  const maxAgeMs = maxAgeHours * 36e5;
  const lighthouseArgs = asList(opts.lighthouse);
  const sarifArgs = asList(opts.sarif);
  const cruxArg = opts.crux || null;

  let siteHost = null;
  if (opts.siteUrl) siteHost = resolveSiteHost(opts.siteUrl);
  if ((lighthouseArgs.length > 0 || cruxArg) && !siteHost) {
    throw new IngestionError('--site-url <https url> is required with --lighthouse / --crux so every report can be bound to the audited site.', '--site-url');
  }
  // Operator-only: field data describes the production ORIGIN, not the commit's preview URL.
  let cruxOrigin = null;
  if (opts.cruxOrigin !== undefined && opts.cruxOrigin !== null) {
    if (!cruxArg) throw new IngestionError('requires --crux <queryRecord-response.json>.', '--crux-origin');
    cruxOrigin = resolveOrigin(opts.cruxOrigin, '--crux-origin');
  }

  const bindings = [];
  const seen = new Map();
  const bind = (flag, file, extra) => {
    const prior = seen.get(file.sha256);
    if (prior) throw new IngestionError(`${file.path} is byte-identical to ${prior} (SHA-256 ${file.sha256}); the same report may not be counted twice.`, flag);
    seen.set(file.sha256, file.path);
    const entry = {
      flag,
      path: file.path,
      sha256: file.sha256,
      size_bytes: file.size_bytes,
      inside_scanned_target: isInside(opts.targetDir, file.path),
      ...extra
    };
    bindings.push(entry);
    return entry;
  };

  const lighthouseRuns = [];
  for (const arg of lighthouseArgs) {
    for (const p of expandFileOrDir(arg, '--lighthouse')) {
      const file = readOperatorFile(p, '--lighthouse');
      const run = parseLighthouseRun(file, { siteHost, nowMs, maxAgeMs });
      run.binding = bind('--lighthouse', file, { kind: 'lighthouse-lhr', tool: 'Google Lighthouse', tool_version: run.meta.lighthouse_version, ...run.meta });
      lighthouseRuns.push(run);
    }
  }
  if (lighthouseRuns.length > 1) {
    const ff = new Set(lighthouseRuns.map(r => r.meta.form_factor));
    if (ff.size > 1) throw new IngestionError('runs mix mobile and desktop form factors; supply one form factor per scan.', '--lighthouse');
  }

  let crux = null;
  if (cruxArg) {
    const file = readOperatorFile(cruxArg, '--crux');
    crux = ingestCrux(file, { siteHost, cruxOrigin, nowMs, maxAgeMs, maxAgeHours });
    crux.binding = bind('--crux', file, { kind: 'crux-query-record', tool: 'Chrome UX Report', ...(cruxOrigin ? { crux_origin: cruxOrigin } : {}), ...crux.meta });
  }

  const sarif = [];
  for (const p of sarifArgs) {
    const file = readOperatorFile(p, '--sarif');
    const res = ingestSarif(file, { commit: opts.commit || null });
    res.binding = bind('--sarif', file, { kind: 'sarif-2.1.0', tool: res.meta.tools.map(t => t.name).join(', '), tools: res.meta.tools });
    sarif.push(res);
  }

  return { nowMs, maxAgeHours, siteHost, lighthouseRuns, crux, sarif, bindings };
}

function mergeControl(raw, id, ctrl, origin) {
  if (!ctrl) return;
  const tagged = { ...ctrl, ingested_from: origin };
  const isUnexecuted = tagged.unexecuted === true || tagged.status === 'UNEXECUTED';
  if (isUnexecuted && raw[id]) return; // fill-only
  raw[id] = worstOf(raw[id], tagged);
}

/**
 * Phase 2: map + merge into the native scan result (mutates scanResult).
 * @param {Object} scanResult runNativeScan() output (raw_evidence, gate_evidence, detailed_findings)
 * @param {Object} loaded loadOperatorReports() output
 * @param {{gateLevel: string, dependencyAudit?: Object, targetDir?: string}} opts
 * @returns {Object} the ingestion summary written to gate_evidence.report_ingestion
 */
function applyIngestedEvidence(scanResult, loaded, opts = {}) {
  if (!scanResult.raw_evidence || typeof scanResult.raw_evidence !== 'object') scanResult.raw_evidence = {};
  if (!scanResult.gate_evidence || typeof scanResult.gate_evidence !== 'object') scanResult.gate_evidence = {};
  if (!scanResult.detailed_findings || typeof scanResult.detailed_findings !== 'object') scanResult.detailed_findings = {};
  const raw = scanResult.raw_evidence;
  const ge = scanResult.gate_evidence;
  const addFindings = (key, list) => { if (list && list.length) scanResult.detailed_findings[key] = (scanResult.detailed_findings[key] || []).concat(list); };

  // Lighthouse (lab)
  if (loaded.lighthouseRuns.length > 0) {
    const { controls, findings } = evaluateLighthouseRuns(loaded.lighthouseRuns, { gateLevel: opts.gateLevel, maxAgeHours: loaded.maxAgeHours });
    for (const [id, c] of Object.entries(controls)) mergeControl(raw, id, c, '--lighthouse');
    addFindings('LighthouseIngestion', findings);
  }
  const lhMissing = loaded.lighthouseRuns.length > 0
    ? 'The supplied Lighthouse report(s) contain no audit that can decide this control.'
    : 'No Lighthouse report supplied: pass --lighthouse <lhr.json|dir> and --site-url.';
  for (const id of LIGHTHOUSE_CONTROLS) {
    mergeControl(raw, id, unexecuted(lhMissing, { source_tool: 'Google Lighthouse' }), '--lighthouse');
  }

  // CrUX (field)
  if (loaded.crux) {
    for (const [id, c] of Object.entries(loaded.crux.controls)) mergeControl(raw, id, c, '--crux');
    addFindings('CruxIngestion', loaded.crux.findings);
  }
  for (const id of CRUX_CONTROLS) {
    mergeControl(raw, id, unexecuted('No CrUX field data supplied: pass --crux <queryRecord-response.json> and --site-url.', { source_tool: 'Chrome UX Report' }), '--crux');
  }

  // SARIF (SAST / secrets)
  for (const s of loaded.sarif) {
    for (const [id, c] of Object.entries(s.controls)) mergeControl(raw, id, c, '--sarif');
    for (const [k, v] of Object.entries(s.gate_evidence)) {
      if (k === 'scan_integrity') continue;
      if (v === true) ge[k] = true;
      else if (ge[k] === undefined || ge[k] === 'Normal') ge[k] = v;
      else if (typeof v === 'string' && typeof ge[k] === 'string' && !ge[k].includes(v)) ge[k] = `${ge[k]} | ${v}`;
    }
    addFindings('SarifIngestion', s.findings);
  }
  for (const id of SARIF_CONTROLS) {
    mergeControl(raw, id, unexecuted(loaded.sarif.length > 0
      ? 'No supplied SARIF report comes from a tool that covers this control.'
      : 'No SARIF report supplied: pass --sarif <semgrep|gitleaks|trufflehog.sarif>.', { source_tool: 'SARIF ingestion' }), '--sarif');
  }

  // Dependency audit -> MNT-02.2 ; lockfile integrity supplement -> MNT-02.1
  if (opts.dependencyAudit) {
    const c = mapDependencyAuditToControl(opts.dependencyAudit);
    const tagged = { ...c, ingested_from: 'supply_chain_evidence.dependency_audit' };
    raw['MNT-02.2'] = raw['MNT-02.2'] ? worstOf(raw['MNT-02.2'], tagged) : tagged;
  }
  if (opts.targetDir) {
    const c = assessLockfileIntegrity(opts.targetDir);
    if (c) {
      const tagged = { ...c, ingested_from: 'lockfile-integrity' };
      raw['MNT-02.1'] = raw['MNT-02.1'] ? worstOf(raw['MNT-02.1'], tagged) : tagged;
      if (Array.isArray(c.findings) && c.findings.length) addFindings('LockfileIntegrity', c.findings.map(f => ({
        rule_id: f.rule, source_tool: 'CastleLockfileIntegrity', severity: f.severity || 'HIGH', cqs_control_id: 'MNT-02.1',
        file: f.file, line: 1, column: 1, message: f.description, details: { dependency: f.dependency }
      })));
    }
  }

  const summary = {
    schema: INGESTION_SCHEMA,
    site_host: loaded.siteHost,
    report_max_age_hours: loaded.maxAgeHours,
    evaluated_at: new Date(loaded.nowMs).toISOString(),
    reports: loaded.bindings.map(b => ({ ...b }))
  };
  ge.ingested_reports = summary.reports;
  ge.report_ingestion = { schema: summary.schema, site_host: summary.site_host, report_max_age_hours: summary.report_max_age_hours, evaluated_at: summary.evaluated_at, report_count: summary.reports.length };
  return summary;
}

module.exports = {
  IngestionError,
  DEFAULT_REPORT_MAX_AGE_HOURS,
  LIGHTHOUSE_CONTROLS,
  CRUX_CONTROLS,
  SARIF_CONTROLS,
  loadOperatorReports,
  applyIngestedEvidence,
  mapDependencyAuditToControl,
  assessLockfileIntegrity
};
