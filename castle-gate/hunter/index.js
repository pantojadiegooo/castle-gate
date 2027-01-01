/**
 * Castle Hunter — authorized, non-destructive attack-surface agent for Castle Gate.
 *
 * runHunt() order of operations (every refusal happens BEFORE the first request):
 *   1. kill switch: <state-dir>/STOP present => refused;
 *   2. Scope of Engagement verifies (operator signature in the trust ring, role, not expired);
 *      optional re-check of the client authorization document hash;
 *   3. now is inside the scope's time window;
 *   4. every target is in the scope (exact host or explicit wildcard) and its families ⊆ scope;
 *   5. DNS is resolved ONCE per target and pinned; non-public addresses are refused;
 *   6. families run sequentially through the guarded client (client.js); every request and finding
 *      is appended to a signed hash-chained run log; a stop (429/503, 5xx streak, kill switch, window,
 *      caps) ends the run and is logged;
 *   7. optional fix preparation on LOCAL branches (fixes.js) and proposed lessons (lessons.js).
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const scopeLib = require('./scope');
const { FAMILY_IDS, FAMILIES } = require('./families');
const { createClient, resolveAndPin, HuntStop, TargetRefused, ALLOWED_METHODS } = require('./client');
const { Checker, worstSeverity, SEV_RANK } = require('./checks');
const { RunLog, indexStreamFor, newRunStream, verifyLogs } = require('./runlog');
const history = require('../monitor/history');
const lessons = require('./lessons');
const fixes = require('./fixes');

const REPORT_SCHEMA = 'castle-gate/hunter-report/v1';
const ORDER = ['sensitive-files', 'security-txt', 'directory-listing', 'admin-panels', 'open-redirect', 'reflected-input', 'cors', 'host-header', 'http-methods',
  'clickjacking', 'security-headers', 'mixed-content', 'outdated-libraries', 'verbose-errors', 'cookies', 'subdomain-takeover'];

function toolVersion() { try { return String(require('../../package.json').version); } catch (e) { return '0.0.0'; } }

class HuntRefused extends Error {
  constructor(message) { super(message); this.name = 'HuntRefused'; }
}

function stopFilePath(stateDir) { return path.join(stateDir, 'STOP'); }

/** Engages the kill switch (idempotent). Running hunts stop before their next request. */
function engageKillSwitch(stateDir, reason) {
  fs.mkdirSync(stateDir, { recursive: true });
  const p = stopFilePath(stateDir);
  const body = JSON.stringify({ stopped_at: new Date().toISOString(), reason: String(reason || 'operator stop').slice(0, 300), how_to_resume: `review, then delete ${p}` }, null, 2) + '\n';
  try { fs.writeFileSync(p, body, { flag: 'wx' }); return { path: p, created: true }; } catch (e) { if (e.code === 'EEXIST') return { path: p, created: false }; throw e; }
}

/**
 * Pre-flight: everything that can refuse a hunt, with no network access except DNS resolution.
 * @returns {{scope, operator, targets: Array<{hostname, port, pinned, family, key}>, families: string[], window}}
 */
async function preflight(o) {
  const nowMs = o.now ? o.now() : Date.now();
  if (fs.existsSync(stopFilePath(o.stateDir))) throw new HuntRefused(`kill switch engaged (${stopFilePath(o.stateDir)}); review and delete it to re-enable hunting`);
  const v = scopeLib.validateScope(o.scope, { trustRing: o.trustRing, nowMs });
  if (!v.valid) throw new HuntRefused(`scope rejected: ${v.reason}`);
  const scope = v.scope;
  if (o.clientAuthorizationBytes) {
    const h = crypto.createHash('sha256').update(o.clientAuthorizationBytes).digest('hex');
    if (h !== scope.client_authorization.sha256) throw new HuntRefused('the client authorization document does not match the SHA-256 recorded in the scope');
  }
  const w = scopeLib.windowStatus(scope.window, nowMs);
  if (!w.inside) throw new HuntRefused(`outside the authorized window ${scope.window.start}-${scope.window.end} ${scope.window.time_zone} (local time ${w.local})`);
  const families = o.families && o.families.length ? o.families : scope.families;
  const notAllowed = families.filter(f => !scope.families.includes(f));
  if (notAllowed.length) throw new HuntRefused(`families not authorized by the scope: ${notAllowed.join(', ')}`);
  const wanted = o.targets && o.targets.length ? o.targets : scope.hosts;
  const targets = [];
  for (const t of wanted) {
    const n = scopeLib.normalizeHostEntry(t);
    if (!n || !scopeLib.hostInScope(scope, t)) throw new HuntRefused(`host "${t}" is not authorized by scope ${scope.scope_id}`);
    let pin;
    try { pin = await resolveAndPin(n.hostname, { lookup: o.lookup, allowLoopbackForTests: !!o.allowLoopbackForTests }); } catch (e) {
      if (e instanceof TargetRefused) throw new HuntRefused(e.message);
      throw e;
    }
    targets.push({ ...n, pinned: pin.pinned, family: pin.family, resolved: pin.all.map(a => a.address) });
  }
  return { scope, operator: v.operator, targets, families: ORDER.filter(f => families.includes(f)), window: w, nowMs };
}

/**
 * Runs one hunt.
 * @param {{scope, trustRing, stateDir, privateKeyPem, targets?, families?, clientAuthorizationBytes?, lookup?, dnsResolver?, dnsServers?,
 *          allowLoopbackForTests?, ca?: string[], now?: () => number, fixRepos?: Object<string,string>, securityContact?, gateLevel?,
 *          skipGateScan?, expectations?, onRequest?: (entry) => void}} o
 */
async function runHunt(o) {
  let pre;
  try { pre = await preflight(o); } catch (e) {
    if (e instanceof HuntRefused && o.stateDir && o.privateKeyPem) {
      try {
        history.appendEntry(o.stateDir, 'hunter-refusals', { kind: 'hunt-refused', observation: { reason: e.message, requested_targets: o.targets || null, scope_id: o.scope && typeof o.scope.scope_id === 'string' ? o.scope.scope_id.slice(0, 100) : null, requests_sent: 0 }, alerts: [] }, o.privateKeyPem, { toolVersion: toolVersion(), now: o.now });
      } catch (e2) { /* the refusal itself stands even if it cannot be logged */ }
    }
    throw e;
  }
  const { scope } = pre;
  const now = o.now || Date.now;
  const stream = newRunStream(pre.nowMs);
  const log = new RunLog(o.stateDir, stream, o.privateKeyPem, { toolVersion: toolVersion(), now });
  const marker = crypto.randomBytes(5).toString('hex');
  const findings = [];
  const coverage = {};
  let stop = null; let sent = 0; const methods = {};
  const minInterval = Math.round(1000 / scope.limits.max_requests_per_second);
  const deadline = Math.min(pre.nowMs + scope.limits.max_run_seconds * 1000, pre.nowMs + pre.window.minutes_left * 60000);
  try {
    log.append('run-start', {
      scope_id: scope.scope_id, scope_sha256: require('../crypto/canonicalizer').canonicalHash(scope), client: scope.client.name, client_authorization_sha256: scope.client_authorization.sha256,
      operator: pre.operator, targets: pre.targets.map(t => ({ host: t.key, pinned_ip: t.pinned, resolved: t.resolved })), families: pre.families,
      limits: { ...scope.limits, min_interval_ms: Math.max(200, minInterval), concurrency: 1, methods: Array.from(ALLOWED_METHODS) },
      window: { ...scope.window, local_start: pre.window.local }, marker_note: 'inert markers are under .invalid (RFC 2606) and never contacted', loopback_test_mode: !!o.allowLoopbackForTests
    });
    for (const target of pre.targets) {
      if (stop) break;
      const client = createClient({
        target, stateDir: o.stateDir, maxRequests: scope.limits.max_requests_per_run - sent, deadlineMs: deadline, minIntervalMs: minInterval, ca: o.ca, now,
        userAgent: `Castle-Hunter/${toolVersion()} (+authorized scope ${scope.scope_id})`,
        scopeWindowCheck: () => scopeLib.windowStatus(scope.window, now()),
        log: (entry) => { log.append('request', { host: target.key, pinned_ip: target.pinned, ...entry }); if (o.onRequest) o.onRequest(entry); }
      });
      const before = findings.length;
      const ctx = { client, target, marker, findings, coverage: {}, responses: [], dnsResolver: o.dnsResolver, dnsServers: o.dnsServers, subdomains: scope.subdomains };
      const checker = new Checker(ctx);
      try {
        await checker.baseline();
        await checker.run(pre.families);
      } catch (e) {
        if (!(e instanceof HuntStop)) throw e;
        stop = e;
      }
      if (!stop && client.stoppedReason()) stop = client.stoppedReason();
      for (const f of pre.families) if (ctx.coverage[f] === 'RUNNING' || ctx.coverage[f] === undefined) ctx.coverage[f] = stop ? `STOPPED: ${stop.reason}` : (ctx.coverage[f] || 'NOT_RUN');
      coverage[target.key] = ctx.coverage;
      const st = client.stats(); sent += st.sent; for (const [m, n] of Object.entries(st.methods)) methods[m] = (methods[m] || 0) + n;
      for (const f of findings.slice(before)) log.append('finding', f);
    }
    if (stop) log.append('stop', { reason: stop.reason, detail: stop.detail, requests_sent: sent });

    const runDir = path.join(o.stateDir, 'runs', stream);
    fs.mkdirSync(runDir, { recursive: true });
    const fixResults = [];
    for (const [host, repo] of Object.entries(o.fixRepos || {})) {
      if (!pre.targets.some(t => t.key === host)) { fixResults.push({ host, status: 'skipped', reason: 'host was not part of this run' }); continue; }
      try {
        const r = fixes.prepareFixes({ repo, host, findings, outDir: path.join(runDir, 'fixes'), gateLevel: o.gateLevel, skipGateScan: o.skipGateScan, securityContact: o.securityContact, now, expectations: o.expectations });
        fixResults.push({ host, ...r });
        for (const b of r.branches) log.append('fix-prepared', { host, status: b.status, branch: b.branch, commit: b.commit || null, files_changed: b.files_changed || [], reason: b.reason || null, gate_state: b.gate_scan ? b.gate_scan.gate_state : null, pushed: false });
        if (r.remediation_plan) log.append('remediation-plan', { host, file: path.relative(o.stateDir, r.remediation_plan) });
      } catch (e) {
        fixResults.push({ host, status: 'failed', reason: e.message });
        log.append('fix-failed', { host, reason: String(e.message).slice(0, 300) });
      }
    }
    const proposed = lessons.proposeLessons(o.stateDir, findings, { privateKeyPem: o.privateKeyPem, runStream: stream, toolVersion: toolVersion(), now });
    for (const l of proposed) log.append('lesson-proposed', { lesson_id: l.lesson_id, expectation: l.expectation, status: 'proposed (needs operator approval: hunter lessons --approve)' });
    const summary = {
      requests_sent: sent, methods, stopped: stop ? stop.reason : null, findings: findings.length,
      by_severity: Object.fromEntries(Object.keys(SEV_RANK).map(s => [s, findings.filter(f => f.severity === s).length])), worst: findings.length ? worstSeverity(findings) : null,
      coverage, fixes: fixResults.map(r => ({ host: r.host, branches: (r.branches || []).map(b => ({ branch: b.branch, status: b.status })), plan_only: r.plan_only || [], status: r.status || null })), lessons_proposed: proposed.map(l => l.lesson_id)
    };
    const end = log.append('run-end', summary);
    log.close();
    const idx = history.appendEntry(o.stateDir, indexStreamFor(scope.client.name), { kind: 'hunt-run', observation: { run_stream: stream, scope_id: scope.scope_id, head_entry_sha256: end.entry_sha256, merkle_root: end.merkle_root, summary: { requests_sent: sent, findings: findings.length, worst: summary.worst, stopped: summary.stopped } }, alerts: [] }, o.privateKeyPem, { toolVersion: toolVersion(), now });
    const report = { schema: REPORT_SCHEMA, run_stream: stream, scope_id: scope.scope_id, client: scope.client.name, started_at: new Date(pre.nowMs).toISOString(), ended_at: new Date(now()).toISOString(), log_head: end, index_entry: { stream: indexStreamFor(scope.client.name), entry_sha256: idx.entry_sha256 }, summary, findings, fixes: fixResults, lessons_proposed: proposed };
    fs.writeFileSync(path.join(runDir, 'report.json'), JSON.stringify(report, null, 2) + '\n');
    return { ...report, report_path: path.join(runDir, 'report.json') };
  } finally {
    log.close();
  }
}

function exitCodeFor(report) {
  const w = report.summary.worst;
  if (w === 'HIGH' || w === 'CRITICAL') return 1;
  if (w === 'MEDIUM' || w === 'LOW' || report.summary.stopped) return 2;
  return 0;
}

module.exports = {
  REPORT_SCHEMA, ORDER, FAMILY_IDS, FAMILIES, HuntRefused, runHunt, preflight, engageKillSwitch, stopFilePath, exitCodeFor, verifyLogs,
  scope: scopeLib, lessons, fixes, client: require('./client'), checks: require('./checks'), signatures: require('./signatures'), runlog: require('./runlog')
};
