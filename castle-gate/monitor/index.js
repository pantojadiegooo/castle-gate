/**
 * Castle Gate Monitor — continuous production monitoring of an already-published site.
 * See docs/MONITOR.md. Entry points used by `castle-gate monitor <sub-command>`.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const history = require('./history');
const { observeSite, normalizeConfig } = require('./site-observer');
const { evaluate } = require('./evaluator');
const { buildBaseline, loadBaseline } = require('./baseline');
const { runVulnWatch } = require('./vuln-watch');
const { annotate, resolvedSince, sevRank } = require('./alerts');

const RUN_SCHEMA = 'castle-gate/monitor-run/v1';

async function createBaseline(opts) {
  const observation = await observeSite(opts);
  return { doc: buildBaseline(observation, opts.privateKeyPem, { now: opts.now }), observation };
}

function lastWhere(entries, pred) { for (let i = entries.length - 1; i >= 0; i--) if (pred(entries[i])) return entries[i]; return null; }

/**
 * One monitoring run: observe, compare with the signed baseline, (optionally) watch vulnerabilities,
 * annotate alerts from the verified history, sign + append, notify (opt-in). Never deploys anything.
 */
async function runSiteMonitor(opts) {
  const pub = history.publicPemOf(opts.privateKeyPem);
  const baseline = loadBaseline(opts.baselinePath, opts.baselinePublicKeyPem || pub, opts.siteUrl);
  const stream = history.streamFor(opts.siteUrl);
  const previous = history.loadVerifiedEntries(opts.stateDir, stream, pub); // throws if tampered: fail closed
  const config = normalizeConfig(baseline.config);
  const observation = await observeSite({ ...opts, config });
  const prevCtIds = previous.flatMap(e => (e.observation && e.observation.site && e.observation.site.ct && e.observation.site.ct.entries ? e.observation.site.ct.entries.map(x => x.id) : []));
  let raw = evaluate(baseline.observation, observation, { previousCtIds: prevCtIds });
  let vulns = null;
  if (opts.sbomPath) {
    const prevV = lastWhere(previous, e => e.observation && e.observation.vulns);
    const v = await runVulnWatch({ sbomPath: opts.sbomPath, intelSource: opts.intelSource, kevPath: opts.kevPath, epssPath: opts.epssPath, osvApiUrl: opts.osvApiUrl, previous: prevV ? prevV.observation.vulns : null, previousEntrySha256: prevV ? prevV.entry_sha256 : null });
    vulns = v.observation;
    raw = raw.concat(v.alerts);
  }
  let domain = null;
  if (opts.domainWatch) { // opt-in: monitor run --rdap | --rdap-fixture (castle-gate/monitor/domain-watch.js)
    const dw = await require('./domain-watch').runDomainWatch({ resolver: opts.resolver, dnsServers: opts.dnsServers, now: opts.now, ...opts.domainWatch, previousEntries: previous });
    domain = dw.observation;
    raw = raw.concat(dw.alerts);
  }
  const nowIso = observation.observed_at;
  const prevSameKind = previous.filter(e => e.kind === 'site-observation');
  const alerts = annotate(raw, prevSameKind, observation.site_host, nowIso);
  const resolved = resolvedSince(alerts, prevSameKind);
  const obs = { schema: RUN_SCHEMA, baseline: { created_at: baseline.created_at, observation_sha256: baseline.observation_sha256 }, site: observation, vulns, resolved_alerts: resolved };
  if (domain) obs.domain = domain;
  const entry = history.appendEntry(opts.stateDir, stream, { kind: 'site-observation', observation: obs, alerts }, opts.privateKeyPem, { now: opts.now, toolVersion: observation.tool_version });
  const notification = opts.notifier ? await opts.notifier.notify(observation.site_host, alerts) : { delivered: false, reason: 'no notifier configured (opt-in --notify-webhook)' };
  return { entry, alerts, resolved, observation: obs, notification, stream };
}

async function runVulnsOnly(opts) {
  const pub = history.publicPemOf(opts.privateKeyPem);
  const stream = opts.stream;
  const previous = history.loadVerifiedEntries(opts.stateDir, stream, pub);
  const prevV = lastWhere(previous, e => e.observation && e.observation.vulns);
  const v = await runVulnWatch({ ...opts, previous: prevV ? prevV.observation.vulns : null, previousEntrySha256: prevV ? prevV.entry_sha256 : null });
  const nowIso = new Date(opts.now ? opts.now() : Date.now()).toISOString();
  const prevVulnEntries = previous.filter(e => e.kind === 'vuln-watch');
  const alerts = annotate(v.alerts, prevVulnEntries, stream, nowIso);
  const resolved = resolvedSince(alerts, prevVulnEntries);
  const obs = { schema: RUN_SCHEMA, vulns: v.observation, resolved_alerts: resolved };
  const entry = history.appendEntry(opts.stateDir, stream, { kind: 'vuln-watch', observation: obs, alerts }, opts.privateKeyPem, { now: opts.now });
  const notification = opts.notifier ? await opts.notifier.notify(stream, alerts) : { delivered: false, reason: 'no notifier configured (opt-in --notify-webhook)' };
  return { entry, alerts, resolved, observation: obs, notification, stream };
}

/** Exit code: 1 when any HIGH/CRITICAL alert is open, 2 for MEDIUM/LOW, 0 otherwise (INFO only). */
function exitCodeFor(alerts) {
  const max = alerts.reduce((m, a) => Math.max(m, sevRank(a.severity)), 0);
  if (max >= sevRank('HIGH')) return 1;
  if (max >= sevRank('LOW')) return 2;
  return 0;
}

function writeAlertsFile(file, payload) {
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, file);
}

module.exports = {
  RUN_SCHEMA, createBaseline, runSiteMonitor, runVulnsOnly, exitCodeFor, writeAlertsFile,
  history, observeSite, evaluate, loadBaseline, buildBaseline, runVulnWatch,
  remediate: require('./remediate'), providers: require('./providers'), alerts: require('./alerts'), intel: require('./intel'),
  domainWatch: require('./domain-watch'), slo: require('./slo')
};
