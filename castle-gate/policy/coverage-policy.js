/**
 * Castle Security & Quality Gate — Evidence Coverage Policy
 *
 * Coverage is measured over the APPLICABLE CQS weight:
 *
 *   applicable = nominal − weight of controls whose N/A is evidence-backed (within the level cap)
 *   coverage   = measured (PASS/FAIL) / applicable
 *
 * An N/A is "evidence-backed" only when its evidence carries a non-empty reason (na_reason /
 * details) AND comes from a registered producer: a native probe of the orchestrator (stamped
 * `evidence_producer`), an operator-flag sensor (`ingested_from`: --live, --lighthouse, --crux,
 * --sarif, dependency audit, lockfile integrity) or an honored signed manual attestation. Any
 * other N/A (default, config, unknown source, no reason) counts as UNMEASURED, never as excluded.
 * The total N/A exclusion is capped per level; above the cap the extra N/A counts as unmeasured
 * and the decision is EVIDENCE_PENDING.
 *
 * Security and data controls (domain SEC + MNT-02.1 / MNT-02.2) must ALL be executed (PASS/FAIL
 * or evidence-backed N/A) from C3 up: "seguridad y datos al 100%".
 *
 * For every unmeasured control the gate emits a coverage plan: which sensor / flag / attestation
 * produces it, so the operator knows exactly how to reach the floor.
 */

'use strict';

const path = require('path');

/** Native probe names of the default AnalyzerOrchestrator (a test keeps this list in sync). */
const NATIVE_PROBE_PRODUCERS = Object.freeze([
  'CastleSecurityProbe',
  'CastleDomSemanticsProbe',
  'CastleMaintainabilityProbe',
  'CastleAstProbe',
  'CastleGitHistoryProbe',
  'CastleSecretsProbe',
  'CastleRenderedSiteProbe',
  'CastleDuplicationProbe',
  'CastleDeployConfigProbe',
  'CastleWorkflowSecurityProbe',
  'CastleLicenseComplianceProbe'
]);

/** `ingested_from` tags written by the CLI merges (ingestion/index.js, live-site-probe.js). */
const INGESTED_PRODUCERS = Object.freeze({
  '--live': 'live-site-probe',
  '--lighthouse': 'lighthouse-ingest',
  '--crux': 'crux-ingest',
  '--sarif': 'sarif-ingest',
  'supply_chain_evidence.dependency_audit': 'dependency-audit',
  'lockfile-integrity': 'lockfile-integrity'
});

const ATTESTATION_EVIDENCE_KIND = 'signed_manual_attestation';

/**
 * Producer catalog: how an operator obtains evidence from each sensor. `module` is relative to
 * castle-gate/ and is checked by tests/coverage-policy.test.js (the control id must appear there).
 */
const PRODUCERS = Object.freeze({
  native: { label: 'native source probes', how: 'castle-gate scan --dir <repo> (always on)' },
  git_history: { label: 'native secrets / git history scan', how: 'scan a git checkout with its history (the native secrets probe audits every reachable commit)' },
  rendered: { label: 'rendered-site probe', how: 'build the site and set CASTLE_RENDERED_DIR=<absolute build dir> (or ship dist/ with an index.html)' },
  deploy_config: { label: 'deploy-config probe', how: 'commit the deploy config the probe reads (vercel.json / netlify.toml / _headers / astro.config.*)' },
  live: { label: 'live-site probe', how: '--live --site-url <https url>' },
  lighthouse: { label: 'Lighthouse lab report', how: '--lighthouse <lhr.json|dir> --site-url <https url>' },
  crux: { label: 'CrUX field data', how: '--crux <queryRecord.json> --site-url <https url> [--crux-origin <production https origin>] (no CrUX query, e.g. no API key => UNEXECUTED; NOT_FOUND => evidence-backed N/A)' },
  sarif: { label: 'SARIF (Semgrep / Gitleaks / TruffleHog)', how: '--sarif <report.sarif>' },
  dependency_audit: { label: 'dependency audit', how: 'dependency audit (runs in scan): commit package-lock.json and let it reach the advisory sources (or --offline --intel-dir <snapshots>)' },
  attestation: { label: 'signed manual attestation', how: 'castle-gate attest --control <id> --result PASS|FAIL|N/A ... then scan --attestations <file> --trust-ring <ring>' }
});

/** Source module of each producer, relative to castle-gate/ (native producers name their probe module). */
const PRODUCER_MODULES = Object.freeze({
  git_history: 'analyzers/secrets-probe.js',
  rendered: 'analyzers/rendered-site-probe.js',
  deploy_config: 'analyzers/deploy-config-probe.js',
  live: 'evidence/live/live-site-probe.js',
  lighthouse: 'evidence/ingestion/lighthouse-ingest.js',
  crux: 'evidence/ingestion/crux-ingest.js',
  sarif: 'evidence/ingestion/sarif-ingest.js',
  dependency_audit: 'evidence/ingestion/index.js',
  attestation: 'policy/manual-attestation-policy.json'
});

const n = (mod) => ['native', mod];
/**
 * Control -> producers, built from the code (grep of the modules that emit each control id and
 * are wired into `castle-gate scan`). Order = preferred route (automated first, attestation last).
 */
const CONTROL_PRODUCERS = Object.freeze({
  'PER-01.1': [['lighthouse']],
  'PER-01.2': [['crux']],
  'PER-02.1': [['lighthouse']],
  'PER-02.2': [['crux']],
  'PER-03.1': [['lighthouse']],
  'PER-03.2': [['crux']],
  'PER-04.1': [['rendered']],
  'PER-04.2': [n('analyzers/maintainability-probe.js')],
  'PER-04.3': [['live'], ['lighthouse']],
  'PER-04.4': [['live'], ['lighthouse']],
  'PER-05.1': [['deploy_config'], ['live']],
  'PER-05.2': [['rendered']],
  'SEC-01.1': [['live']],
  'SEC-01.2': [n('analyzers/security-probe.js'), ['deploy_config'], ['live']],
  'SEC-02.1': [['deploy_config'], ['live']],
  'SEC-02.2': [['deploy_config'], ['live']],
  'SEC-02.3': [['deploy_config'], ['live']],
  'SEC-02.4': [['deploy_config'], ['live']],
  'SEC-02.5': [['deploy_config'], ['live']],
  'SEC-02.6': [['deploy_config'], ['live']],
  'SEC-03.1': [['deploy_config'], ['attestation']],
  'SEC-03.2': [['deploy_config'], ['attestation']],
  'SEC-04.1': [n('analyzers/ast-probe.js'), ['sarif']],
  'SEC-04.2': [['rendered'], ['sarif']],
  'SEC-04.3': [['deploy_config']],
  'SEC-04.4': [['deploy_config']],
  'SEC-04.5': [['deploy_config']],
  'SEC-05.1': [['git_history'], ['sarif']],
  'SEC-05.2': [['live'], ['lighthouse']],
  'SEC-05.3': [['deploy_config'], ['live']],
  'ACC-01.1': [n('analyzers/dom-semantics-probe.js'), ['rendered']],
  'ACC-01.2': [n('analyzers/dom-semantics-probe.js')],
  'ACC-02.1': [n('analyzers/dom-semantics-probe.js')],
  'ACC-02.2': [['attestation']], // rendered-site probe is FAIL-only here (static CSS cannot prove visible focus)
  'ACC-03.1': [n('analyzers/dom-semantics-probe.js'), ['lighthouse']],
  'ACC-03.2': [['attestation']],
  'ACC-04.1': [['rendered']],
  'ACC-04.2': [['rendered']],
  'ACC-04.3': [n('analyzers/dom-semantics-probe.js'), ['rendered']],
  'SEO-01.1': [['rendered']],
  'SEO-01.2': [['rendered']],
  'SEO-02.1': [n('analyzers/dom-semantics-probe.js'), ['rendered']],
  'SEO-02.2': [['rendered']],
  'SEO-02.3': [['rendered']],
  'SEO-03.1': [['rendered']],
  'SEO-03.2': [['rendered']],
  'SEO-04.1': [['rendered']],
  'SEO-04.2': [['rendered']],
  'SEO-04.3': [['rendered']],
  'UX-01.1': [n('analyzers/dom-semantics-probe.js')],
  'UX-01.2': [['lighthouse'], ['attestation']],
  'UX-02.1': [['lighthouse'], ['attestation']],
  'UX-02.2': [['lighthouse'], ['attestation']],
  'UX-03.1': [['rendered']],
  'UX-03.2': [['rendered']],
  'UX-04.1': [['rendered']],
  'UX-04.2': [['rendered']],
  'REL-01.1': [['deploy_config'], ['attestation']],
  'REL-01.2': [['deploy_config'], ['attestation']],
  'REL-02.1': [n('analyzers/ast-probe.js')],
  'REL-02.2': [['rendered']],
  'MNT-01.1': [n('analyzers/maintainability-probe.js')],
  'MNT-01.2': [['rendered']],
  'MNT-02.1': [n('analyzers/maintainability-probe.js'), ['dependency_audit']],
  'MNT-02.2': [['dependency_audit']]
});

/** Data-handling controls outside the SEC domain that the "security and data at 100%" rule adds. */
const DATA_CONTROLS = Object.freeze(['MNT-02.1', 'MNT-02.2']);

let registryCache = null;
function registry() {
  if (!registryCache) {
    // Lazy: avoids a load-time cycle (castle-gate/index -> cqs -> ... -> engine -> here).
    const { loadNormativeAssets } = require(path.join(__dirname, '..', '..', 'cqs'));
    const controls = loadNormativeAssets().controls.map(c => ({
      control_id: c.control_id,
      domain: c.domain,
      weight: typeof c.inherited_weight === 'number' ? c.inherited_weight : 0
    }));
    registryCache = Object.freeze(controls);
  }
  return registryCache;
}

/** Every SEC-domain control plus the data controls, in CQS registry order. */
function securityDataControls() {
  return registry().filter(c => c.domain === 'SEC' || DATA_CONTROLS.includes(c.control_id)).map(c => c.control_id);
}

const text = (v) => (typeof v === 'string' && v.trim() ? v.trim() : null);
const round = (v) => Math.round(v * 1e6) / 1e6;

/**
 * Decides whether an N/A evidence object is backed by a registered producer.
 * @returns {{backed: boolean, producer?: string, kind?: string, reason: string, na_reason?: string}}
 */
function naProvenance(evidence) {
  if (!evidence || typeof evidence !== 'object' || Array.isArray(evidence)) return { backed: false, reason: 'NA_WITHOUT_EVIDENCE' };
  const why = text(evidence.na_reason) || text(evidence.details);
  if (!why) return { backed: false, reason: 'NA_WITHOUT_REASON' };
  const naReason = why.slice(0, 300);

  if (evidence.evidence_kind === ATTESTATION_EVIDENCE_KIND) {
    const ok = text(evidence.attestation_id) && text(evidence.reviewer_key_id) &&
      typeof evidence.attestation_sha256 === 'string' && /^[0-9a-f]{64}$/.test(evidence.attestation_sha256);
    if (!ok) return { backed: false, reason: 'NA_ATTESTATION_INCOMPLETE' };
    return { backed: true, producer: `manual-attestation:${evidence.attestation_id}`, kind: 'signed_manual_attestation', reason: 'SIGNED_ATTESTATION', na_reason: naReason };
  }
  if (typeof evidence.ingested_from === 'string' && Object.prototype.hasOwnProperty.call(INGESTED_PRODUCERS, evidence.ingested_from)) {
    return { backed: true, producer: INGESTED_PRODUCERS[evidence.ingested_from], kind: 'operator_sensor', reason: 'REGISTERED_SENSOR', na_reason: naReason };
  }
  if (typeof evidence.evidence_producer === 'string' && NATIVE_PROBE_PRODUCERS.includes(evidence.evidence_producer)) {
    return { backed: true, producer: evidence.evidence_producer, kind: 'native_probe', reason: 'REGISTERED_SENSOR', na_reason: naReason };
  }
  return { backed: false, reason: 'NA_UNKNOWN_PRODUCER' };
}

function producersFor(controlId) {
  return (CONTROL_PRODUCERS[controlId] || []).map(([key, mod]) => ({
    producer: key,
    label: PRODUCERS[key] ? PRODUCERS[key].label : key,
    how: PRODUCERS[key] ? PRODUCERS[key].how : null,
    module: mod || PRODUCER_MODULES[key] || null
  }));
}

/**
 * Builds the coverage plan for the unmeasured controls.
 * @param {Array<{control_id, domain, weight, status, reason, required, security_data}>} unmeasured
 */
function buildCoveragePlan(unmeasured, ctx = {}) {
  const entries = unmeasured.map(u => ({
    control_id: u.control_id,
    domain: u.domain,
    weight: round(u.weight),
    status: u.status,
    reason: u.reason,
    required: !!u.required,
    security_data: !!u.security_data,
    producers: producersFor(u.control_id).map(p => ({ producer: p.producer, how: p.how }))
  }));
  const groups = [];
  for (const key of Object.keys(PRODUCERS)) {
    const hits = entries.filter(e => e.producers.some(p => p.producer === key));
    if (!hits.length) continue;
    groups.push({
      producer: key,
      label: PRODUCERS[key].label,
      how: PRODUCERS[key].how,
      controls: hits.map(e => e.control_id),
      weight: round(hits.reduce((s, e) => s + e.weight, 0))
    });
  }
  return {
    schema: 'castle-gate/coverage-plan/v1',
    weight_needed_for_floor: round(Math.max(0, ctx.weightNeeded || 0)),
    controls_without_producer: entries.filter(e => e.producers.length === 0).map(e => e.control_id),
    entries,
    by_producer: groups
  };
}

/**
 * Measures evidence coverage of a CQS evaluation result against the policy rules.
 * Weights come from the frozen CQS registry (a result that omits a control cannot shrink the
 * nominal weight: the missing control counts as unmeasured).
 *
 * @param {Object} cqsResult CQS evaluation result (domains[].subcriteria[].controls[])
 * @param {Object} rules resolved policy rules
 * @returns {Object} completeness record (see gate_decision.evidence_completeness)
 */
function assessEvidenceCoverage(cqsResult, rules = {}) {
  const evaluated = {};
  for (const d of (cqsResult && Array.isArray(cqsResult.domains) ? cqsResult.domains : [])) {
    for (const sub of (Array.isArray(d.subcriteria) ? d.subcriteria : [])) {
      for (const c of (Array.isArray(sub.controls) ? sub.controls : [])) {
        if (c && typeof c.control_id === 'string') evaluated[c.control_id] = c;
      }
    }
  }

  const minCoverage = typeof rules.minimum_applicable_coverage_ratio === 'number' ? rules.minimum_applicable_coverage_ratio : null;
  const naCap = typeof rules.max_na_exclusion_ratio === 'number' ? rules.max_na_exclusion_ratio : null;
  const required = new Set(Array.isArray(rules.required_controls) ? rules.required_controls : []);
  const secData = securityDataControls();
  const secDataSet = new Set(secData);

  const controls = registry();
  const nominal = controls.reduce((s, c) => s + c.weight, 0);
  const capWeight = naCap === null ? Infinity : naCap * nominal;

  let measured = 0;
  let naExcluded = 0;
  let capReached = false;
  const naProvenanceList = [];
  const naRejected = [];
  const unmeasured = [];
  const backedNa = new Set();
  const unbackedNa = new Set();

  for (const c of controls) {
    const ev = evaluated[c.control_id];
    const status = ev && typeof ev.status === 'string' ? ev.status : 'MISSING';
    const base = { control_id: c.control_id, domain: c.domain, weight: c.weight, required: required.has(c.control_id), security_data: secDataSet.has(c.control_id) };
    if (status === 'PASS' || status === 'FAIL') {
      measured += c.weight;
    } else if (status === 'N/A') {
      const p = naProvenance(ev.evidence);
      if (!p.backed) {
        unbackedNa.add(c.control_id);
        naRejected.push({ control_id: c.control_id, weight: round(c.weight), reason: p.reason });
        unmeasured.push({ ...base, status, reason: p.reason });
        continue;
      }
      backedNa.add(c.control_id);
      if (capReached || naExcluded + c.weight > capWeight + 1e-9) {
        capReached = true;
        naRejected.push({ control_id: c.control_id, weight: round(c.weight), reason: 'NA_OVER_CAP', producer: p.producer });
        unmeasured.push({ ...base, status, reason: 'NA_OVER_CAP' });
        continue;
      }
      naExcluded += c.weight;
      naProvenanceList.push({ control_id: c.control_id, weight: round(c.weight), producer: p.producer, kind: p.kind, na_reason: p.na_reason });
    } else {
      unmeasured.push({ ...base, status, reason: status === 'MISSING' ? 'NO_CONTROL_RESULT' : 'UNEXECUTED' });
    }
  }

  const applicable = nominal - naExcluded;
  const applicableRatio = applicable > 1e-9 ? measured / applicable : 0;
  const nominalRatio = nominal > 0 ? measured / nominal : 0;
  const securityDataMissing = secData.filter(id => {
    const ev = evaluated[id];
    const st = ev && ev.status;
    return !(st === 'PASS' || st === 'FAIL' || (st === 'N/A' && backedNa.has(id)));
  });
  const weightNeeded = minCoverage === null ? 0 : minCoverage * applicable - measured;

  return {
    schema: 'castle-gate/evidence-coverage/v1',
    rule: 'measured / (nominal - evidence-backed N/A within cap)',
    nominal_weight: round(nominal),
    applicable_weight: round(applicable),
    measured_weight: round(measured),
    na_excluded_weight: round(naExcluded),
    unmeasured_weight: round(applicable - measured),
    applicable_coverage_ratio: round(applicableRatio),
    nominal_coverage_ratio: round(nominalRatio),
    minimum_applicable_coverage_ratio: minCoverage,
    max_na_exclusion_ratio: naCap,
    na_exclusion_ratio: round(nominal > 0 ? naExcluded / nominal : 0),
    na_cap_exceeded: capReached,
    na_provenance: naProvenanceList,
    na_rejected: naRejected,
    unmeasured_controls: unmeasured.map(u => u.control_id),
    security_data: {
      required: rules.require_security_data_execution === true,
      controls: secData,
      missing: securityDataMissing
    },
    coverage_plan: buildCoveragePlan(unmeasured, { weightNeeded }),
    // Engine-only helpers; stripped by publicCompleteness() before the record is serialized.
    _backedNa: backedNa,
    _unbackedNa: unbackedNa
  };
}

/** One line per producer group, for stderr. */
function formatCoveragePlan(completeness) {
  const plan = completeness && completeness.coverage_plan;
  if (!plan || !Array.isArray(plan.by_producer)) return [];
  const lines = plan.by_producer.map(g => `${g.how}: ${g.controls.join(', ')} (${g.weight.toFixed(2)} weight)`);
  if (plan.controls_without_producer.length) lines.push(`no known producer: ${plan.controls_without_producer.join(', ')}`);
  return lines;
}

/** Strips the engine-only helper fields so the record serializes cleanly. */
function publicCompleteness(c) {
  const { _backedNa, _unbackedNa, ...rest } = c; // eslint-disable-line no-unused-vars
  return rest;
}

module.exports = {
  NATIVE_PROBE_PRODUCERS,
  INGESTED_PRODUCERS,
  PRODUCERS,
  PRODUCER_MODULES,
  CONTROL_PRODUCERS,
  DATA_CONTROLS,
  securityDataControls,
  naProvenance,
  producersFor,
  buildCoveragePlan,
  assessEvidenceCoverage,
  formatCoveragePlan,
  publicCompleteness
};
