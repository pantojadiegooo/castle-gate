/**
 * Castle Security & Quality Gate — Strict SARIF 2.1.0 ingestion (Semgrep, Gitleaks, TruffleHog).
 *
 * Input: SARIF logs supplied by the operator with --sarif <file> (repeatable).
 *
 * Validation (IngestionError => CLI exit 3): version "2.1.0"; runs is a non-empty array; every
 * run has tool.driver.name (a supported tool); results, when present, is an array of objects;
 * run.versionControlProvenance[].revisionId, when present, must equal --commit.
 *
 * Mapping:
 *   Semgrep    error/warning-level results tagged XSS (CWE-79)      => FAIL SEC-04.2
 *              error/warning-level results tagged injection (CWE-89/78/94, OWASP Injection)
 *                                                                    => FAIL SEC-04.1
 *              error-level results in either category also trigger gate breaker GB-03.
 *              A category is PASS only when the run declares rules for it (driver.rules) and
 *              produced no failing result: an empty ruleset proves nothing.
 *   Gitleaks / TruffleHog  any result => FAIL SEC-05.1 + gate breaker GB-02; zero results with
 *              a declared ruleset => PASS SEC-05.1.
 *   results absent, or invocations[].executionSuccessful === false => UNEXECUTED (tool did not
 *   complete). SARIF suppressions are ignored: exceptions go through governed waivers only.
 */

'use strict';

const { IngestionError, parseJsonObject, unexecuted, worstOf } = require('./common');

const FLAG = '--sarif';
const MAX_RESULTS = 200000;

const XSS_RE = /\bxss\b|cross[- ]site[- ]scripting|\bcwe-79\b/i;
const INJECTION_RE = /injection|\bsqli\b|\bcwe-(89|78|77|94|943|917|90|643)\b|\ba0?3:20(17|21)\b/i;

function toolKind(name) {
  const n = String(name).toLowerCase();
  if (n.includes('semgrep')) return 'semgrep';
  if (n.includes('gitleaks')) return 'gitleaks';
  if (n.includes('trufflehog')) return 'trufflehog';
  return null;
}

function textOf(obj) {
  if (!obj || typeof obj !== 'object') return '';
  const parts = [];
  if (typeof obj.id === 'string') parts.push(obj.id);
  if (typeof obj.name === 'string') parts.push(obj.name);
  if (typeof obj.ruleId === 'string') parts.push(obj.ruleId);
  for (const k of ['shortDescription', 'fullDescription', 'message']) {
    if (obj[k] && typeof obj[k].text === 'string') parts.push(obj[k].text);
  }
  const props = obj.properties;
  if (props && typeof props === 'object') {
    if (Array.isArray(props.tags)) for (const t of props.tags) if (typeof t === 'string') parts.push(t);
    for (const k of ['category', 'cwe', 'owasp']) {
      const v = props[k];
      if (typeof v === 'string') parts.push(v);
      else if (Array.isArray(v)) for (const t of v) if (typeof t === 'string') parts.push(t);
    }
  }
  return parts.join(' ').slice(0, 20000);
}

function categoryOf(text) {
  if (XSS_RE.test(text)) return 'xss';
  if (INJECTION_RE.test(text)) return 'injection';
  return null;
}

function validateRun(run, i, where) {
  if (!run || typeof run !== 'object' || Array.isArray(run)) throw new IngestionError(`${where}: runs[${i}] is not an object.`, FLAG);
  const driver = run.tool && run.tool.driver;
  if (!driver || typeof driver !== 'object' || typeof driver.name !== 'string' || driver.name.trim() === '') {
    throw new IngestionError(`${where}: runs[${i}].tool.driver.name is missing.`, FLAG);
  }
  const kind = toolKind(driver.name);
  if (!kind) throw new IngestionError(`${where}: runs[${i}] tool "${driver.name}" is not supported (Semgrep, Gitleaks, TruffleHog).`, FLAG);
  if (driver.rules !== undefined && !Array.isArray(driver.rules)) throw new IngestionError(`${where}: runs[${i}].tool.driver.rules must be an array.`, FLAG);
  if (run.results !== undefined) {
    if (!Array.isArray(run.results)) throw new IngestionError(`${where}: runs[${i}].results must be an array.`, FLAG);
    if (run.results.length > MAX_RESULTS) throw new IngestionError(`${where}: runs[${i}] has more than ${MAX_RESULTS} results.`, FLAG);
    run.results.forEach((r, j) => {
      if (!r || typeof r !== 'object' || Array.isArray(r)) throw new IngestionError(`${where}: runs[${i}].results[${j}] is not an object.`, FLAG);
      if (r.level !== undefined && !['none', 'note', 'warning', 'error'].includes(r.level)) {
        throw new IngestionError(`${where}: runs[${i}].results[${j}].level "${r.level}" is not a SARIF level.`, FLAG);
      }
    });
  }
  return { kind, driver };
}

function location(r) {
  const loc = Array.isArray(r.locations) && r.locations[0] && r.locations[0].physicalLocation;
  return {
    file: (loc && loc.artifactLocation && typeof loc.artifactLocation.uri === 'string') ? loc.artifactLocation.uri : 'unknown',
    line: (loc && loc.region && Number.isInteger(loc.region.startLine)) ? loc.region.startLine : 1,
    column: (loc && loc.region && Number.isInteger(loc.region.startColumn)) ? loc.region.startColumn : 1
  };
}

/**
 * Validates and maps one SARIF file.
 * @param {{path, bytes, sha256}} file
 * @param {{commit?: string|null}} opts
 * @returns {{controls, gate_evidence, findings, meta}}
 */
function ingestSarif(file, opts = {}) {
  const log = parseJsonObject(file, FLAG);
  const where = file.path;
  if (log.version !== '2.1.0') throw new IngestionError(`${where}: SARIF version must be "2.1.0" (got "${log.version}").`, FLAG);
  if (!Array.isArray(log.runs) || log.runs.length === 0) throw new IngestionError(`${where}: "runs" must be a non-empty array.`, FLAG);

  const controls = {};
  const gate_evidence = {};
  const findings = [];
  const tools = [];
  const merge = (id, ctrl) => { controls[id] = worstOf(controls[id], ctrl); };

  log.runs.forEach((run, i) => {
    const { kind, driver } = validateRun(run, i, where);
    const vcp = Array.isArray(run.versionControlProvenance) ? run.versionControlProvenance : [];
    for (const v of vcp) {
      const rev = v && typeof v.revisionId === 'string' ? v.revisionId.trim().toLowerCase() : null;
      if (rev && opts.commit && rev !== String(opts.commit).trim().toLowerCase()) {
        throw new IngestionError(`${where}: runs[${i}] was produced for revision ${rev}, not --commit ${opts.commit}.`, FLAG);
      }
    }
    const rules = Array.isArray(driver.rules) ? driver.rules : [];
    const ruleIndex = new Map();
    rules.forEach((r, idx) => { if (r && typeof r.id === 'string') ruleIndex.set(r.id, idx); });
    const ruleFor = (res) => {
      if (Number.isInteger(res.ruleIndex) && rules[res.ruleIndex]) return rules[res.ruleIndex];
      if (typeof res.ruleId === 'string' && ruleIndex.has(res.ruleId)) return rules[ruleIndex.get(res.ruleId)];
      return null;
    };
    const failedInvocation = Array.isArray(run.invocations) && run.invocations.some(inv => inv && inv.executionSuccessful === false);
    const tool = { name: driver.name, version: typeof driver.version === 'string' ? driver.version : (typeof driver.semanticVersion === 'string' ? driver.semanticVersion : null), kind, results: Array.isArray(run.results) ? run.results.length : null, rules: rules.length };
    tools.push(tool);
    const covered = kind === 'semgrep' ? ['SEC-04.1', 'SEC-04.2'] : ['SEC-05.1'];

    if (run.results === undefined || failedInvocation) {
      const why = failedInvocation ? 'invocation reported executionSuccessful=false' : 'run has no "results" (tool did not produce results)';
      for (const id of covered) merge(id, unexecuted(`${driver.name} SARIF: ${why}.`, { source_tool: driver.name }));
      return;
    }

    if (kind === 'semgrep') {
      const ruleCats = new Set(rules.map(r => categoryOf(textOf(r))).filter(Boolean));
      const fails = { injection: [], xss: [] };
      let breakers = 0;
      for (const res of run.results) {
        const rule = ruleFor(res);
        const level = res.level || (rule && rule.defaultConfiguration && rule.defaultConfiguration.level) || 'warning';
        const cat = categoryOf(`${textOf(res)} ${textOf(rule)}`);
        if (!cat) continue;
        ruleCats.add(cat);
        const loc = location(res);
        findings.push({
          rule_id: res.ruleId || (rule && rule.id) || 'SEMGREP_RULE',
          source_tool: driver.name,
          severity: level === 'error' ? 'HIGH' : (level === 'warning' ? 'MEDIUM' : 'LOW'),
          cqs_control_id: cat === 'xss' ? 'SEC-04.2' : 'SEC-04.1',
          ...loc,
          message: (res.message && typeof res.message.text === 'string' ? res.message.text : 'Semgrep finding').slice(0, 500),
          details: { level, category: cat }
        });
        if (level === 'error' || level === 'warning') fails[cat].push(res);
        if (level === 'error') breakers++;
      }
      for (const [cat, id, label] of [['injection', 'SEC-04.1', 'injection'], ['xss', 'SEC-04.2', 'XSS']]) {
        if (fails[cat].length > 0) {
          merge(id, { status: 'FAIL', source_tool: driver.name, details: `${driver.name}: ${fails[cat].length} error/warning-level ${label} result(s).` });
        } else if (ruleCats.has(cat)) {
          merge(id, { status: 'PASS', source_tool: driver.name, details: `${driver.name}: ${label} rules ran with zero error/warning-level results.` });
        } else {
          merge(id, unexecuted(`${driver.name}: the SARIF declares no ${label} rules; coverage cannot be proven.`, { source_tool: driver.name }));
        }
      }
      if (breakers > 0) {
        gate_evidence['GB-03'] = true;
        gate_evidence['GB-03_details'] = `Gate Breaker Triggered: ${breakers} error-level injection/XSS result(s) reported by ${driver.name} (SARIF ${file.sha256.slice(0, 12)}).`;
      }
    } else {
      if (run.results.length > 0) {
        merge('SEC-05.1', { status: 'FAIL', source_tool: driver.name, details: `${driver.name}: ${run.results.length} secret(s) detected.` });
        gate_evidence['GB-02'] = true;
        gate_evidence['GB-02_details'] = `Gate Breaker Triggered: ${run.results.length} secret(s) reported by ${driver.name} (SARIF ${file.sha256.slice(0, 12)}).`;
        for (const res of run.results.slice(0, 500)) {
          findings.push({
            rule_id: res.ruleId || 'SECRET', source_tool: driver.name, severity: 'CRITICAL', cqs_control_id: 'SEC-05.1',
            ...location(res),
            // Never copy the secret: SARIF messages from secret scanners may embed the match.
            message: `Secret detected by ${driver.name} (rule ${res.ruleId || 'unknown'}).`,
            details: {}
          });
        }
      } else if (rules.length > 0) {
        merge('SEC-05.1', { status: 'PASS', source_tool: driver.name, details: `${driver.name}: ${rules.length} detection rule(s) ran with zero results.` });
      } else {
        merge('SEC-05.1', unexecuted(`${driver.name}: the SARIF declares no detection rules; zero results prove nothing.`, { source_tool: driver.name }));
      }
    }
  });

  return { controls, gate_evidence, findings, meta: { sarif_version: log.version, tools } };
}

module.exports = {
  ingestSarif,
  categoryOf
};
