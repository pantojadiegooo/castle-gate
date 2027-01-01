/**
 * Castle Gate Monitor — vulnerability watch for packages a deployed site already ships.
 * Reports advisories that are NEW since the previous verified vuln-watch entry of the stream,
 * advisories whose exploitation status escalated (newly in CISA KEV), and resolved ones.
 */

'use strict';

const path = require('path');
const { loadSbom } = require('./sbom');
const intel = require('./intel');
const { makeAlert } = require('./alerts');

const VULN_SCHEMA = 'castle-gate/monitor-vulns/v1';

async function loadIntel(source, packages, opts = {}) {
  if (source === 'osv-api') return intel.loadOsvApi(packages, { apiUrl: opts.osvApiUrl || intel.DEFAULT_OSV_API });
  return intel.loadOsvDirectory(source);
}

/**
 * @param {{sbomPath, intelSource, kevPath?, epssPath?, previous?: Object|null, osvApiUrl?}} opts
 * @returns {Promise<{observation, alerts}>}
 */
async function runVulnWatch(opts) {
  const sbom = loadSbom(opts.sbomPath);
  const loaded = await loadIntel(opts.intelSource, sbom.packages, opts);
  const kev = intel.loadKev(opts.kevPath);
  const epss = intel.loadEpss(opts.epssPath);
  const { matches, unknown_ranges } = intel.matchPackages(sbom.packages, loaded.index, { kev, epss });
  const prev = opts.previous || null;
  const prevByKey = new Map(((prev && prev.matches) || []).map(m => [m.key, m]));
  const curKeys = new Set(matches.map(m => m.key));
  const newKeys = matches.filter(m => !prevByKey.has(m.key)).map(m => m.key);
  const resolved = Array.from(prevByKey.keys()).filter(k => !curKeys.has(k));
  const observation = {
    schema: VULN_SCHEMA,
    sbom: { format: sbom.format, file: path.basename(sbom.path), sha256: sbom.sha256, packages: sbom.packages.length },
    intel: { ...loaded.source, kev: kev ? kev.meta : null, epss: epss ? epss.meta : null },
    previous_entry_sha256: opts.previousEntrySha256 || null,
    matches,
    new_keys: newKeys,
    resolved_keys: resolved,
    unknown_ranges
  };
  const alerts = [];
  for (const m of matches) {
    const p = prevByKey.get(m.key);
    const base = {
      subject: m.kev ? `${m.key}#kev` : m.key,
      evidence: { package: m.package, version: m.version, advisory_ids: m.advisory_ids, cves: m.cves, summary: m.summary, cvss: m.cvss, kev: m.kev, epss: m.epss, fixed_versions: m.fixed_versions, priority_rank: m.priority_rank, priority_reason: m.priority_reason, direct: m.direct, dev_only: m.dev_only, paths: m.paths, references: m.references.slice(0, 4) },
      standards: ['OSV schema', m.kev ? 'CISA BOD 22-01 (KEV)' : null, 'CQS MNT-02.2'].filter(Boolean),
      action: m.fixed_versions.length ? `Prepare the update: castle-gate monitor remediate --repo <clone> --advisory ${m.group_id} --intel <same intel> --level <C1..C6> (creates a LOCAL branch for your review; never pushes or deploys).` : 'No fixed version published yet: evaluate mitigations/workarounds in the advisory.'
    };
    const sev = m.dev_only && m.severity !== 'CRITICAL' ? 'LOW' : m.severity;
    if (!p) alerts.push(makeAlert({ ...base, type: 'new-vulnerability', severity: sev, title: `[#${m.priority_rank}] ${m.group_id} in ${m.package}@${m.version}: ${m.summary.slice(0, 120)} (${m.priority_reason})` }));
    else if (m.kev && !p.kev) alerts.push(makeAlert({ ...base, type: 'new-vulnerability', severity: 'CRITICAL', title: `${m.group_id} in ${m.package}@${m.version} was added to CISA KEV (actively exploited)` }));
    else alerts.push(makeAlert({ ...base, type: 'new-vulnerability', severity: sev, title: `Still open: ${m.group_id} in ${m.package}@${m.version} (${m.priority_reason})` }));
  }
  return { observation, alerts };
}

module.exports = { runVulnWatch, VULN_SCHEMA };
