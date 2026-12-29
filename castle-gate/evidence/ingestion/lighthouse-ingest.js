/**
 * Castle Security & Quality Gate — Strict Lighthouse (LHR JSON) ingestion.
 *
 * Input: one or more Lighthouse Result objects produced by `lighthouse --output=json` in
 * NAVIGATION mode, supplied by the operator with --lighthouse <file|dir> (repeatable).
 *
 * Validation (any failure is an IngestionError => CLI exit 3):
 *   - lighthouseVersion is a semver string with major >= 10;
 *   - gatherMode === 'navigation';
 *   - requestedUrl and every final URL field (finalUrl / mainDocumentUrl / finalDisplayedUrl)
 *     are https, and the final URL host equals the operator's --site-url host;
 *   - runtimeError is absent; fetchTime is a valid timestamp not in the future;
 *   - configSettings.formFactor is 'mobile' or 'desktop'; audits is an object.
 *
 * Evidence rules:
 *   - A report older than the configured max age (from fetchTime) is stale: it proves nothing
 *     and every mapped control is UNEXECUTED.
 *   - Lab metrics (LCP / CLS / TBT) are only accepted when the run was throttled at least as
 *     hard as Lighthouse's own desktop preset (throttlingMethod 'provided' = no throttling is
 *     rejected as lab evidence => UNEXECUTED).
 *   - Several runs of the same URL: the (upper) median of each metric is used. Several URLs:
 *     each URL is judged on its own median and the control takes the worst URL verdict.
 *   - Binary audits across runs: worst verdict (FAIL > UNEXECUTED > PASS > N/A).
 *   - INP cannot be measured by a navigation run. PER-02.1 uses Total Blocking Time as the
 *     documented lab proxy (TBT <= 200 ms, tightened per level) and says so in its details.
 */

'use strict';

const { CWV_POLICY_THRESHOLDS } = require('../adapters/lighthouse-adapter');
const {
  IngestionError, FUTURE_SKEW_MS, parseJsonObject, parseHttpsUrl, upperMedian, worstOf, unexecuted
} = require('./common');

const FLAG = '--lighthouse';
const MIN_LIGHTHOUSE_MAJOR = 10;

// Registry (CQS v1.1) "Good" thresholds. Level thresholds may only tighten them.
const REGISTRY_LAB_THRESHOLDS = Object.freeze({ lcp: 2500, cls: 0.1, tbt: 200 });
const LCP_POOR_MS = 4000;

// Weakest lab conditions accepted (Lighthouse desktop preset).
const MIN_LAB_RTT_MS = 40;
const MAX_LAB_THROUGHPUT_KBPS = 10240;
const MIN_CPU_SLOWDOWN = 1;

/** Every control this ingester may set; used to mark them UNEXECUTED when no usable report exists. */
const LIGHTHOUSE_CONTROLS = Object.freeze([
  'PER-01.1', 'PER-02.1', 'PER-03.1', 'PER-04.3', 'PER-04.4',
  'ACC-03.1', 'UX-01.2', 'UX-02.1', 'UX-02.2'
]);

// Server-side stack-trace signatures (Node, Python, Java, .NET, PHP, Ruby) seen in console output.
const SERVER_STACK_PATTERNS = [
  /Traceback \(most recent call last\)/,
  /\bat [\w$.<>]+ \((?:\/(?:app|srv|home|var|usr|opt|root)\/|[A-Za-z]:\\)[^)]*:\d+:\d+\)/,
  /\bat (?:java|javax|org|com|sun)\.[\w$.]+\([\w$]+\.java:\d+\)/,
  /\bat System\.[\w.]+\(.*\) in .*:line \d+/,
  /Stack trace:\s*#0 /,
  /\.rb:\d+:in `/,
  /node:internal\//
];

function levelThresholds(gateLevel) {
  const lvl = CWV_POLICY_THRESHOLDS[String(gateLevel || '').toUpperCase()] || REGISTRY_LAB_THRESHOLDS;
  return {
    lcp: Math.min(REGISTRY_LAB_THRESHOLDS.lcp, lvl.lcp),
    cls: Math.min(REGISTRY_LAB_THRESHOLDS.cls, lvl.cls),
    tbt: Math.min(REGISTRY_LAB_THRESHOLDS.tbt, lvl.tbt)
  };
}

function urlKey(u) {
  const c = new URL(u.href);
  c.hash = '';
  return c.href;
}

/** Checks the run's throttling; returns null when acceptable, else the reason. */
function labConditionsProblem(cs) {
  const method = cs.throttlingMethod;
  const t = (cs.throttling && typeof cs.throttling === 'object') ? cs.throttling : null;
  const num = (v) => typeof v === 'number' && Number.isFinite(v);
  if (method === 'provided') return 'throttlingMethod "provided" (no throttling applied by Lighthouse)';
  if (!t) return 'configSettings.throttling missing';
  if (method === 'simulate') {
    if (!num(t.rttMs) || t.rttMs < MIN_LAB_RTT_MS) return `simulated RTT ${t.rttMs}ms < ${MIN_LAB_RTT_MS}ms`;
    if (!num(t.throughputKbps) || t.throughputKbps <= 0 || t.throughputKbps > MAX_LAB_THROUGHPUT_KBPS) return `simulated throughput ${t.throughputKbps}Kbps outside (0, ${MAX_LAB_THROUGHPUT_KBPS}]`;
  } else if (method === 'devtools') {
    if (!num(t.requestLatencyMs) || t.requestLatencyMs < MIN_LAB_RTT_MS) return `devtools request latency ${t.requestLatencyMs}ms < ${MIN_LAB_RTT_MS}ms`;
    if (!num(t.downloadThroughputKbps) || t.downloadThroughputKbps <= 0 || t.downloadThroughputKbps > MAX_LAB_THROUGHPUT_KBPS) return `devtools download throughput ${t.downloadThroughputKbps}Kbps outside (0, ${MAX_LAB_THROUGHPUT_KBPS}]`;
  } else {
    return `unknown throttlingMethod "${method}"`;
  }
  if (!num(t.cpuSlowdownMultiplier) || t.cpuSlowdownMultiplier < MIN_CPU_SLOWDOWN) return `CPU slowdown ${t.cpuSlowdownMultiplier} < ${MIN_CPU_SLOWDOWN}`;
  return null;
}

/**
 * Validates one LHR file (already read) and returns its run descriptor.
 * @param {{path, bytes, sha256}} file
 * @param {{siteHost: string, nowMs: number, maxAgeMs: number}} opts
 */
function parseLighthouseRun(file, opts) {
  const lhr = parseJsonObject(file, FLAG);
  const where = file.path;

  const version = lhr.lighthouseVersion;
  const vm = typeof version === 'string' ? /^(\d+)\.(\d+)\.(\d+)/.exec(version) : null;
  if (!vm) throw new IngestionError(`${where}: missing or invalid lighthouseVersion (not a Lighthouse LHR JSON).`, FLAG);
  if (Number(vm[1]) < MIN_LIGHTHOUSE_MAJOR) throw new IngestionError(`${where}: Lighthouse ${version} is older than ${MIN_LIGHTHOUSE_MAJOR}.0.0.`, FLAG);

  if (lhr.runtimeError !== undefined && lhr.runtimeError !== null) {
    const code = lhr.runtimeError && lhr.runtimeError.code;
    if (code !== 'NO_ERROR') throw new IngestionError(`${where}: Lighthouse run failed (runtimeError ${code || 'present'}); a failed run is not evidence.`, FLAG);
  }
  if (lhr.gatherMode !== 'navigation') {
    throw new IngestionError(`${where}: gatherMode "${lhr.gatherMode}" is not supported; only navigation-mode reports are accepted.`, FLAG);
  }

  const requested = parseHttpsUrl(lhr.requestedUrl);
  if (!requested) throw new IngestionError(`${where}: requestedUrl must be an https URL (got "${lhr.requestedUrl}").`, FLAG);
  const finalFields = ['finalUrl', 'mainDocumentUrl', 'finalDisplayedUrl'].filter(k => lhr[k] !== undefined);
  if (finalFields.length === 0) throw new IngestionError(`${where}: no final URL (finalUrl / mainDocumentUrl / finalDisplayedUrl).`, FLAG);
  let finalUrl = null;
  for (const k of finalFields) {
    const u = parseHttpsUrl(lhr[k]);
    if (!u) throw new IngestionError(`${where}: ${k} must be an https URL (got "${lhr[k]}").`, FLAG);
    if (u.host.toLowerCase() !== opts.siteHost) {
      throw new IngestionError(`${where}: ${k} host "${u.host}" does not match --site-url host "${opts.siteHost}"; refusing a report for another site.`, FLAG);
    }
    if (!finalUrl) finalUrl = u;
  }

  const fetchMs = typeof lhr.fetchTime === 'string' ? Date.parse(lhr.fetchTime) : NaN;
  if (!Number.isFinite(fetchMs)) throw new IngestionError(`${where}: missing or invalid fetchTime.`, FLAG);
  if (fetchMs - opts.nowMs > FUTURE_SKEW_MS) throw new IngestionError(`${where}: fetchTime ${lhr.fetchTime} is in the future.`, FLAG);

  const cs = lhr.configSettings;
  if (!cs || typeof cs !== 'object' || Array.isArray(cs)) throw new IngestionError(`${where}: configSettings missing.`, FLAG);
  if (cs.formFactor !== 'mobile' && cs.formFactor !== 'desktop') throw new IngestionError(`${where}: configSettings.formFactor must be "mobile" or "desktop".`, FLAG);
  if (!lhr.audits || typeof lhr.audits !== 'object' || Array.isArray(lhr.audits)) throw new IngestionError(`${where}: "audits" object missing.`, FLAG);

  const ageMs = Math.max(0, opts.nowMs - fetchMs);
  const labProblem = labConditionsProblem(cs);
  return {
    file,
    audits: lhr.audits,
    url: urlKey(finalUrl),
    meta: {
      lighthouse_version: version,
      requested_url: requested.href,
      final_url: finalUrl.href,
      fetch_time: new Date(fetchMs).toISOString(),
      age_hours: Math.round(ageMs / 36e2) / 1000,
      stale: ageMs > opts.maxAgeMs,
      form_factor: cs.formFactor,
      throttling_method: cs.throttlingMethod || null,
      lab_conditions_accepted: labProblem === null,
      lab_conditions_problem: labProblem
    }
  };
}

/** One audit's verdict: {v: PASS|FAIL|NA|UNEXECUTED, why} or null when the audit is absent. */
function auditVerdict(audit) {
  if (audit === undefined) return null;
  if (!audit || typeof audit !== 'object') return { v: 'UNEXECUTED', why: 'malformed audit entry' };
  const mode = audit.scoreDisplayMode;
  if (mode === 'error') return { v: 'UNEXECUTED', why: `audit errored: ${String(audit.errorMessage || 'unknown').slice(0, 200)}` };
  if (mode === 'notApplicable') return { v: 'NA', why: 'audit not applicable to the page' };
  if (mode === 'manual' || mode === 'informative') return { v: 'UNEXECUTED', why: `audit is ${mode} (no automated verdict)` };
  if (mode !== 'binary' && mode !== 'numeric' && mode !== 'metricSavings') return { v: 'UNEXECUTED', why: `unknown scoreDisplayMode "${mode}"` };
  if (typeof audit.score !== 'number' || !Number.isFinite(audit.score) || audit.score < 0 || audit.score > 1) {
    return { v: 'UNEXECUTED', why: 'audit has no score' };
  }
  return audit.score === 1 ? { v: 'PASS', why: 'score 1' } : { v: 'FAIL', why: `score ${audit.score}` };
}

/** Combines one audit's verdicts over runs: any run missing it while others have it => UNEXECUTED. */
function combineAudit(runs, auditId) {
  const verdicts = runs.map(r => auditVerdict(r.audits[auditId]));
  if (verdicts.every(v => v === null)) return null;
  if (verdicts.some(v => v === null)) return { v: 'UNEXECUTED', why: `audit "${auditId}" missing from ${verdicts.filter(v => v === null).length} of ${runs.length} run(s)` };
  const order = { NA: 1, PASS: 2, UNEXECUTED: 3, FAIL: 4 };
  let worst = verdicts[0];
  for (const v of verdicts) if (order[v.v] > order[worst.v]) worst = v;
  return { ...worst, runs: runs.length };
}

function toControl(verdict, id, label, { naAllowed, naReason, evidence }) {
  if (!verdict) return null;
  const base = { source_tool: 'Google Lighthouse', evidence_type: 'lab_telemetry', is_simulated: true, ...evidence };
  if (verdict.v === 'PASS') return { ...base, status: 'PASS', details: `${label}: passed in all ${verdict.runs} Lighthouse run(s).` };
  if (verdict.v === 'FAIL') return { ...base, status: 'FAIL', details: `${label}: failed (${verdict.why}).` };
  if (verdict.v === 'NA') {
    return naAllowed
      ? { ...base, status: 'N/A', not_applicable: true, na_reason: naReason, details: `${label}: ${naReason}` }
      : unexecuted(`${label}: Lighthouse reported the audit as not applicable; that does not prove compliance.`, base);
  }
  return unexecuted(`${label}: ${verdict.why}.`, base);
}

/** Median-per-URL metric evaluation; control takes the worst URL. */
function evaluateMetric(groups, auditId, threshold, { id, label, unit, format, findings, extraDetails, extraEvidence, poorAbove }) {
  let control = null;
  const parts = [];
  for (const [url, runs] of groups) {
    const usable = runs.filter(r => r.meta.lab_conditions_accepted);
    let ctrl;
    if (usable.length === 0) {
      ctrl = unexecuted(`${label}: no run of ${url} used acceptable lab throttling (${runs[0].meta.lab_conditions_problem}).`);
    } else {
      const values = usable.map(r => r.audits[auditId] && r.audits[auditId].numericValue);
      if (values.some(v => typeof v !== 'number' || !Number.isFinite(v) || v < 0)) {
        ctrl = unexecuted(`${label}: audit "${auditId}" has no numericValue in every run of ${url}.`);
      } else {
        const median = upperMedian(values);
        const pass = median <= threshold;
        const band = poorAbove !== undefined ? (median <= REGISTRY_LAB_THRESHOLDS.lcp ? 'good' : (median <= poorAbove ? 'needs improvement (registry: non-compliant)' : 'poor')) : null;
        parts.push(`${url}: ${format(median)}${unit} median of ${values.length} run(s)${band ? ` [${band}]` : ''}`);
        ctrl = {
          status: pass ? 'PASS' : 'FAIL',
          numeric_value: median,
          threshold,
          runs: values.length,
          url
        };
        if (!pass) {
          findings.push({
            rule_id: `LIGHTHOUSE_${auditId.toUpperCase().replace(/-/g, '_')}`,
            source_tool: 'Google Lighthouse',
            severity: (poorAbove !== undefined && median > poorAbove) ? 'HIGH' : 'MEDIUM',
            cqs_control_id: id,
            file: url,
            line: 1,
            column: 1,
            message: `${label} ${format(median)}${unit} exceeds ${format(threshold)}${unit}`,
            details: { median, threshold, runs: values.length }
          });
        }
      }
    }
    control = worstOf(control, ctrl);
  }
  const base = { source_tool: 'Google Lighthouse', evidence_type: 'lab_telemetry', is_simulated: true, ...(extraEvidence || {}) };
  if (control.status === 'PASS' || control.status === 'FAIL') {
    return { ...base, ...control, details: `${label} (target <= ${format(threshold)}${unit}): ${parts.join('; ')}.${extraDetails ? ' ' + extraDetails : ''}` };
  }
  return { ...base, ...control, details: `${control.details}${extraDetails ? ' ' + extraDetails : ''}` };
}

/**
 * Maps validated runs to CQS controls.
 * @param {Array} runs output of parseLighthouseRun
 * @param {{gateLevel: string}} opts
 * @returns {{controls: Object, findings: Array}}
 */
function evaluateLighthouseRuns(runs, opts = {}) {
  const controls = {};
  const findings = [];
  const fresh = runs.filter(r => !r.meta.stale);
  if (fresh.length === 0) {
    const ages = runs.map(r => r.meta.age_hours).join(', ');
    for (const id of LIGHTHOUSE_CONTROLS) {
      controls[id] = unexecuted(`Lighthouse report(s) stale (age ${ages}h > max ${opts.maxAgeHours}h); stale lab evidence proves nothing.`, { source_tool: 'Google Lighthouse', stale: true });
    }
    return { controls, findings };
  }

  const groups = new Map();
  for (const r of fresh) {
    if (!groups.has(r.url)) groups.set(r.url, []);
    groups.get(r.url).push(r);
  }
  const th = levelThresholds(opts.gateLevel);
  const ms = (v) => (v / 1000).toFixed(2);

  controls['PER-01.1'] = evaluateMetric(groups, 'largest-contentful-paint', th.lcp, {
    id: 'PER-01.1', label: 'LCP (lab)', unit: 's', format: ms, findings, poorAbove: LCP_POOR_MS
  });
  controls['PER-03.1'] = evaluateMetric(groups, 'cumulative-layout-shift', th.cls, {
    id: 'PER-03.1', label: 'CLS (lab)', unit: '', format: (v) => v.toFixed(3), findings
  });
  controls['PER-02.1'] = evaluateMetric(groups, 'total-blocking-time', th.tbt, {
    id: 'PER-02.1', label: 'TBT (lab proxy for INP)', unit: 'ms', format: (v) => v.toFixed(0), findings,
    extraDetails: 'Documented proxy: a Lighthouse navigation run cannot measure Interaction to Next Paint; Total Blocking Time is used as the lab proxy for PER-02.1 (field INP is PER-02.2 via CrUX).',
    extraEvidence: { proxy_metric: 'total-blocking-time', proxy_for: 'interaction-to-next-paint' }
  });

  const set = (id, ctrl) => { if (ctrl) controls[id] = ctrl; };
  set('PER-04.3', toControl(combineAudit(fresh, 'uses-text-compression'), 'PER-04.3', 'Text compression (uses-text-compression)', {
    naAllowed: true, naReason: 'Lighthouse found no compressible text resources on the audited page(s).'
  }));
  set('PER-04.4', toControl(combineAudit(fresh, 'uses-http2'), 'PER-04.4', 'HTTP/2+ transport (uses-http2)', { naAllowed: false })
    || unexecuted('HTTP/2+ transport: this Lighthouse version has no "uses-http2" audit; transport protocol not measured.', { source_tool: 'Google Lighthouse' }));
  set('ACC-03.1', toControl(combineAudit(fresh, 'color-contrast'), 'ACC-03.1', 'Text color contrast (color-contrast)', {
    naAllowed: true, naReason: 'Lighthouse/axe found no text nodes to evaluate for contrast.'
  }));

  // UX-02.1 (48x48 Castle standard): tap-targets (48px) decides; target-size (24px, WCAG 2.5.8)
  // can only prove a FAIL, because passing 24px does not prove 48px.
  const tap = combineAudit(fresh, 'tap-targets');
  const size = combineAudit(fresh, 'target-size');
  if (tap) {
    set('UX-02.1', toControl(tap, 'UX-02.1', 'Tap targets 48x48 (tap-targets)', { naAllowed: true, naReason: 'No tap targets on the audited page(s).' }));
  } else if (size && size.v === 'FAIL') {
    set('UX-02.1', toControl(size, 'UX-02.1', 'Tap targets (target-size < 24px implies < 48px)', { naAllowed: false }));
  }
  // UX-02.2 (clearance): target-size implements WCAG 2.5.8 spacing; fallback tap-targets overlap.
  set('UX-02.2', toControl(size || tap, 'UX-02.2', `Target clearance (${size ? 'target-size' : 'tap-targets'})`, {
    naAllowed: true, naReason: 'No interactive targets on the audited page(s).'
  }));

  // UX-01.2 proxy: legible font sizes AND a responsive viewport are both required for PASS.
  const font = combineAudit(fresh, 'font-size');
  const vp = combineAudit(fresh, 'viewport');
  if ((font && font.v === 'FAIL') || (vp && vp.v === 'FAIL')) {
    const bad = (font && font.v === 'FAIL') ? font : vp;
    set('UX-01.2', toControl(bad, 'UX-01.2', `Typography scaling proxy (${bad === font ? 'font-size' : 'viewport'})`, { naAllowed: false }));
  } else if (font && vp) {
    const both = (font.v === 'PASS' && vp.v === 'PASS')
      ? { v: 'PASS', runs: fresh.length }
      : { v: 'UNEXECUTED', why: `font-size ${font.v} / viewport ${vp.v} is not a measured pass` };
    const c = toControl(both, 'UX-01.2', 'Typography scaling proxy (font-size + viewport)', { naAllowed: false });
    if (c.status === 'PASS') c.details += ' Proxy: legible font sizes at a responsive viewport (Lighthouse cannot inspect clamp() usage).';
    set('UX-01.2', c);
  }

  // SEC-05.2: FAIL-only. Console errors carrying server stack traces prove leakage; their absence
  // proves nothing about error responses, so Lighthouse never PASSes this control.
  const leaks = [];
  for (const r of fresh) {
    const items = r.audits['errors-in-console'] && r.audits['errors-in-console'].details && r.audits['errors-in-console'].details.items;
    if (!Array.isArray(items)) continue;
    for (const it of items.slice(0, 500)) {
      const text = [it && it.description, it && it.url, it && it.sourceLocation && it.sourceLocation.url].filter(x => typeof x === 'string').join(' ').slice(0, 20000);
      if (SERVER_STACK_PATTERNS.some(re => re.test(text))) leaks.push({ url: r.meta.final_url, excerpt: text.slice(0, 200) });
    }
  }
  if (leaks.length > 0) {
    controls['SEC-05.2'] = {
      status: 'FAIL', source_tool: 'Google Lighthouse', evidence_type: 'lab_telemetry',
      details: `${leaks.length} console error(s) contain server-side stack traces (errors-in-console).`,
      findings: leaks.slice(0, 20)
    };
    for (const l of leaks.slice(0, 20)) {
      findings.push({ rule_id: 'LIGHTHOUSE_STACK_TRACE_LEAK', source_tool: 'Google Lighthouse', severity: 'HIGH', cqs_control_id: 'SEC-05.2', file: l.url, line: 1, column: 1, message: `Server stack trace exposed to the client: ${l.excerpt}`, details: {} });
    }
  }
  return { controls, findings };
}

module.exports = {
  LIGHTHOUSE_CONTROLS,
  REGISTRY_LAB_THRESHOLDS,
  parseLighthouseRun,
  evaluateLighthouseRuns,
  auditVerdict,
  labConditionsProblem
};
