/**
 * Castle Shield — collector-side responder (`castle-gate shield ingest | unblock | status`).
 *
 * ingest: verify every event envelope (HMAC, schema, site, clock window, replay) -> run the engine
 * over the operator's SIGNED state -> write alerts (monitor alert format), the actions file and the
 * signed blocklist -> record "time to respond" -> append ONE signed, hash-chained incident entry to
 * the monitor history (castle-gate/monitor/history.js, stream "shield-<host>").
 *
 * Nothing here calls Vercel, Cloudflare or any other platform: actions are written to a JSON file
 * for the owner (or a job the owner approved) to apply. auto_action is always "none".
 *
 * Layout under --state-dir:
 *   shield/<host>/state.json          Ed25519-signed engine state (counters, blocks, pardons, seen ids)
 *   shield/<host>/actions-latest.json block / challenge / unblock actions of the last run
 *   shield/<host>/alerts-latest.json  alerts of the last run (castle-gate/monitor-alert/v1 items)
 *   shield/<host>/blocklist.json      HMAC-signed list read by the generated middleware
 *   streams/shield-<host>/...         signed hash-chained incident log (monitor history format)
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const history = require('../monitor/history');
const { makeAlert, annotate } = require('../monitor/alerts');
const { signPayload, verifySignature } = require('../crypto/signer');
const { deriveKeyId } = require('../crypto/signing-key');
const events = require('./events');
const engineMod = require('./engine');

const STATE_FILE_SCHEMA = 'castle-gate/shield-state-file/v1';
const ACTIONS_SCHEMA = 'castle-gate/shield-actions/v1';
const INGEST_SCHEMA = 'castle-gate/shield-ingest/v1';
const BLOCKLIST_SCHEMA = 'castle-gate/shield-blocklist/v1';
const BLOCKLIST_CONTEXT = 'castle-shield-blocklist/v1\n';
const RESPONSE_TARGET_MS = 5000;
const MAX_EVENT_BYTES_TOTAL = 64 * 1024 * 1024;

class ShieldStateError extends Error { constructor(m) { super(m); this.code = 'SHIELD_STATE_INVALID'; } }

const streamName = (site) => `shield-${site}`;
const siteDir = (stateDir, site) => {
  if (!events.HOST_RE.test(site)) throw new Error(`invalid site host "${site}"`);
  return path.join(stateDir, 'shield', site);
};

function atomicWrite(file, text) {
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, text, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, file);
}

function withLock(dir, fn) {
  fs.mkdirSync(dir, { recursive: true });
  const lock = path.join(dir, '.lock');
  let fd;
  try { fd = fs.openSync(lock, 'wx'); } catch (e) { throw new Error(`shield state ${dir} is locked by another run (${lock}); remove it only if no shield command is running`); }
  try { return fn(); } finally { fs.closeSync(fd); try { fs.unlinkSync(lock); } catch (e) { /* ignore */ } }
}

/** Loads and verifies the signed state. Missing => fresh state. Tampered => ShieldStateError (fail closed). */
function loadState(stateDir, site, publicKeyPem) {
  const file = path.join(siteDir(stateDir, site), 'state.json');
  let st;
  try { st = fs.lstatSync(file); } catch (e) { if (e.code === 'ENOENT') return { state: engineMod.freshState(site), fresh: true, file }; throw e; }
  if (!st.isFile()) throw new ShieldStateError(`${file} is not a regular file`);
  let doc;
  try { doc = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { throw new ShieldStateError(`${file} is not valid JSON`); }
  if (!doc || doc.schema !== STATE_FILE_SCHEMA || !doc.state) throw new ShieldStateError(`${file} is not a shield state file`);
  const v = verifySignature(doc.state, doc.signature_base64, publicKeyPem);
  if (!v.valid) throw new ShieldStateError(`${file} signature does not verify (${v.error}); refusing to reason over a tampered state`);
  if (doc.key_id !== deriveKeyId(publicKeyPem)) throw new ShieldStateError(`${file} was signed by another key (${doc.key_id})`);
  if (doc.state.site !== site) throw new ShieldStateError(`${file} belongs to site "${doc.state.site}"`);
  return { state: doc.state, fresh: false, file };
}

function saveState(stateDir, site, state, privateKeyPem) {
  const file = path.join(siteDir(stateDir, site), 'state.json');
  const sig = signPayload(state, privateKeyPem);
  atomicWrite(file, JSON.stringify({ schema: STATE_FILE_SCHEMA, key_id: sig.key_id, signature_base64: sig.signature_base64, state }) + '\n');
  return file;
}

/** HMAC-signed blocklist for the generated middleware (same secret as the events). */
function sealBlocklist(list, secret) {
  const payload = JSON.stringify(list);
  return { v: 1, kid: events.keyId(secret), payload, sig: crypto.createHmac('sha256', secret).update(BLOCKLIST_CONTEXT + payload).digest('hex') };
}
function openBlocklist(env, secret) {
  if (!env || typeof env.payload !== 'string' || typeof env.sig !== 'string' || !/^[0-9a-f]{64}$/.test(env.sig)) return null;
  const want = crypto.createHmac('sha256', secret).update(BLOCKLIST_CONTEXT + env.payload).digest();
  if (!crypto.timingSafeEqual(want, Buffer.from(env.sig, 'hex'))) return null;
  return JSON.parse(env.payload);
}

function buildBlocklist(site, active, mode, nowMs) {
  return {
    schema: BLOCKLIST_SCHEMA, site, mode, generated_at: new Date(nowMs).toISOString(),
    // Only blocks that are actually enforced; challenges are the firewall's job (the middleware cannot show one).
    entries: active.blocks.filter(b => b.enforced).map(b => ({ ip: b.ip, until: b.expires_at })).sort((a, b) => a.ip.localeCompare(b.ip))
  };
}

function listEventFiles(p) {
  let st;
  try { st = fs.lstatSync(p); } catch (e) { throw new Error(`--events ${p}: ${e.code === 'ENOENT' ? 'not found' : e.message}`); }
  if (st.isSymbolicLink()) throw new Error(`--events ${p} is a symlink (not followed)`);
  if (st.isFile()) return [p];
  if (!st.isDirectory()) throw new Error(`--events ${p} is neither a file nor a directory`);
  return fs.readdirSync(p, { withFileTypes: true })
    .filter(d => d.isFile() && /\.(jsonl|ndjson|log)$/i.test(d.name)) // a directory never yields config/*.json files
    .map(d => path.join(p, d.name)).sort();
}

const ALERT_SPEC = {
  honeypot_path: ['shield.honeypot', 'HIGH', 'Honeypot path requested (scanner reconnaissance)'],
  honeypot_trap_link: ['shield.honeypot', 'HIGH', 'Hidden trap link followed (crawler ignoring robots.txt/nofollow)'],
  honeypot_decoy_field: ['shield.honeypot', 'HIGH', 'Decoy form field filled (form bot)'],
  scanner_user_agent: ['shield.scanner', 'HIGH', 'Offensive scanner User-Agent'],
  path_scan_burst: ['shield.path_scan', 'HIGH', 'Path-scanning burst (many distinct not-found paths)'],
  path_scan_slow: ['shield.path_scan', 'HIGH', 'Slow path scan (many distinct not-found paths)'],
  vulnerability_probing: ['shield.probe', 'HIGH', 'Vulnerability probing (exploit paths)'],
  request_rate_spike: ['shield.rate', 'MEDIUM', 'Request-rate spike'],
  request_rate_elevated: ['shield.rate', 'LOW', 'Elevated request rate'],
  login_brute_force: ['shield.brute_force', 'HIGH', 'Login brute force'],
  login_failures_elevated: ['shield.brute_force', 'MEDIUM', 'Repeated failed logins'],
  credential_stuffing_many_accounts: ['shield.credential_stuffing', 'CRITICAL', 'Credential stuffing: many accounts from one IP'],
  credential_stuffing_one_account: ['shield.account_targeted', 'HIGH', 'One account attacked from many IPs'],
  automated_client_suspected: ['shield.bot', 'LOW', 'Automated client with forged browser headers'],
  blocklist_unavailable: ['shield.blocklist_unavailable', 'LOW', 'Middleware could not read the blocklist (visitors allowed: fail-open)'],
  subnet_cluster: ['shield.network_cluster', 'MEDIUM', 'Several blocked IPs in one /24 or /64'],
  asn_cluster: ['shield.network_cluster', 'MEDIUM', 'Several blocked IPs in one ASN']
};
const ACTION_TEXT = {
  BLOCK: 'Review; in enforce mode apply the block from actions-latest.json / firewall-rules (it expires on its own). Undo: castle-gate shield unblock --ip <ip>.',
  CHALLENGE: 'Review; the firewall challenge/rate-limit rule covers it in enforce mode. Undo: castle-gate shield unblock --ip <ip>.',
  ALLOW: 'Informational: no action taken.'
};

function alertsFor(incident) {
  const out = [];
  const codes = new Set(incident.reasons.map(r => r.code).concat(incident.clusters.map(c => c.code)));
  for (const code of codes) {
    const spec = ALERT_SPEC[code];
    if (!spec) continue;
    let [type, severity, title] = spec;
    if (incident.exemption && !code.endsWith('_cluster') && code !== 'blocklist_unavailable') { severity = 'INFO'; title = `${title} — exempt (${incident.exemption})`; }
    if (incident.held) { title = `${title} — held by circuit breaker`; }
    const detail = (incident.reasons.find(r => r.code === code) || incident.clusters.find(c => c.code === code) || {}).detail || null;
    out.push(makeAlert({
      type, severity, title, subject: code.endsWith('_cluster') ? (detail || incident.ip) : incident.ip,
      evidence: { ip: incident.ip, verdict: incident.verdict, signal: code, detail, event_id: incident.event_id, event_at: incident.event_at, expires_at: incident.expires_at, mode: incident.mode, enforced: incident.enforced },
      standards: ['OWASP ASVS V2.2 (anti-automation)', 'OWASP Automated Threats (OAT-008, OAT-014, OAT-018)', 'NIST SP 800-61r2'],
      action: ACTION_TEXT[incident.verdict]
    }));
  }
  if (/^non_public_ip/.test(incident.exemption || '') && incident.reasons.length) {
    out.push(makeAlert({ type: 'shield.non_public_ip', severity: 'MEDIUM', title: 'Suspicious traffic attributed to a private/loopback address: check that the adapter reads the real client IP (proxy misconfiguration would make blocks hit every visitor)', subject: incident.ip, evidence: { ip: incident.ip, reasons: incident.reasons.map(r => r.code) }, action: 'Fix the client-IP source of the adapter; nothing is blocked for non-public addresses.' }));
  }
  return out;
}

function percentile(sorted, p) { if (!sorted.length) return null; return sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))]; }

/**
 * Runs one ingest. opts: { site, eventsPath, stateDir, privateKeyPem, secrets: [current, previous?],
 *   config (raw operator config), mode?, now?: () => ms, actionsOut?, alertsOut?, blocklistOut?,
 *   maxEventAgeHours = 24, maxFutureSkewSec = 300, toolVersion? }
 */
function ingest(opts) {
  const now = opts.now || Date.now;
  const startedMs = now();
  const site = opts.site;
  const dir = siteDir(opts.stateDir, site);
  const cfgRaw = { ...(opts.config || {}), site };
  if (opts.mode) cfgRaw.mode = opts.mode;
  const maxNew = cfgRaw.maxNewBlocksPerRun === undefined ? 25 : cfgRaw.maxNewBlocksPerRun;
  if (!Number.isInteger(maxNew) || maxNew < 1 || maxNew > 10000) throw new engineMod.ShieldConfigError('maxNewBlocksPerRun must be 1..10000');
  delete cfgRaw.maxNewBlocksPerRun;
  const cfg = engineMod.normalizeConfig(cfgRaw);
  const secrets = (opts.secrets || []).filter(Boolean);
  if (!secrets.length) throw new Error('no shield secret available to verify events');
  secrets.forEach(events.checkSecret);
  const pub = history.publicPemOf(opts.privateKeyPem);
  const stream = streamName(site);

  return withLock(dir, () => {
    const previous = history.loadVerifiedEntries(opts.stateDir, stream, pub); // fail closed on a tampered log
    const loaded = loadState(opts.stateDir, site, pub); // fail closed on a tampered state

    // 1. Read + verify envelopes.
    const files = listEventFiles(opts.eventsPath);
    let total = 0; let bytes = 0;
    const accepted = []; const rejected = [];
    const maxAgeMs = (opts.maxEventAgeHours || 24) * 3600 * 1000;
    const skewMs = (opts.maxFutureSkewSec === undefined ? 300 : opts.maxFutureSkewSec) * 1000;
    for (const f of files) {
      const st = fs.lstatSync(f);
      bytes += st.size;
      if (bytes > MAX_EVENT_BYTES_TOTAL) throw new Error(`event input exceeds ${MAX_EVENT_BYTES_TOTAL} bytes; split it into smaller batches`);
      let items;
      try { items = events.parseEventText(fs.readFileSync(f, 'utf8')); } catch (e) { rejected.push({ file: path.basename(f), line: null, error: `unreadable: ${e.message}` }); continue; }
      for (const it of items) {
        total++;
        if (it.error) { rejected.push({ file: path.basename(f), line: it.line, error: it.error }); continue; }
        const o = events.openEnvelope(it.env, secrets, { site });
        if (!o.ok) { rejected.push({ file: path.basename(f), line: it.line, error: o.error }); continue; }
        const ts = Date.parse(o.event.ts);
        if (ts > startedMs + skewMs) { rejected.push({ file: path.basename(f), line: it.line, error: 'timestamp is in the future (clock skew or forgery)', event_id: o.event.id }); continue; }
        if (ts < startedMs - maxAgeMs) { rejected.push({ file: path.basename(f), line: it.line, error: 'event older than the accepted window (stale or replayed)', event_id: o.event.id }); continue; }
        accepted.push({ ev: o.event, ts, received_at: o.received_at });
      }
    }
    accepted.sort((a, b) => a.ts - b.ts || a.ev.id.localeCompare(b.ev.id));

    // 2. Engine.
    const eng = engineMod.createEngine({ ...cfg, __normalized: true }, loaded.state);
    const incidents = []; const expired = []; let duplicates = 0;
    for (const a of accepted) {
      const d = eng.process(a.ev);
      if (d.duplicate) { duplicates++; continue; }
      const decidedMs = now();
      expired.push(...d.expired);
      const notable = d.new_action || d.clusters.length || (d.exemption && d.reasons.some(r => ALERT_SPEC[r.code])) || a.ev.type === 'blocklist_unavailable';
      if (!notable) continue;
      incidents.push({
        id: crypto.createHash('sha256').update(`${site}|${d.event_id}|${d.verdict}`).digest('hex').slice(0, 16),
        event_id: d.event_id, event_type: d.type, event_at: a.ev.ts, received_at: a.received_at, ip: d.ip, network_class: d.network_class,
        source: a.ev.source, path: a.ev.path ? a.ev.path.slice(0, 256) : null,
        verdict: d.verdict, new_action: d.new_action, ttl_seconds: d.ttl_seconds, expires_at: d.expires_at, offense: d.offense,
        reasons: d.reasons, clusters: d.clusters, exemption: d.exemption, mode: d.mode, enforced: d.enforced, held: null,
        decided_at: new Date(decidedMs).toISOString(), decision_ms: decidedMs - a.ts
      });
    }
    expired.push(...eng.expire(startedMs > eng.state.clock_ms ? startedMs : eng.state.clock_ms));

    // 3. Circuit breaker: a mass of NEW blocks in one run is more likely a misconfiguration (all
    //    traffic attributed to one proxy, a broken threshold) or a distributed attack the owner must
    //    look at than something to apply blindly. Those blocks are kept but marked not enforced.
    const newBlocks = incidents.filter(i => i.verdict === 'BLOCK' && i.new_action);
    let breaker = null;
    if (newBlocks.length > maxNew) {
      breaker = { tripped: true, new_blocks: newBlocks.length, limit: maxNew };
      for (const i of newBlocks) {
        i.held = 'circuit_breaker'; i.enforced = false;
        if (eng.state.blocks[i.ip]) { eng.state.blocks[i.ip].enforced = false; eng.state.blocks[i.ip].held = 'circuit_breaker'; }
      }
    }

    // 4. Actions, alerts, blocklist.
    const generatedAt = new Date(now()).toISOString();
    const actions = [];
    for (const i of incidents) {
      if (!i.new_action || i.verdict === 'ALLOW') continue;
      actions.push({
        action: i.verdict === 'BLOCK' ? 'block' : 'challenge', ip: i.ip, expires_at: i.expires_at, ttl_seconds: i.ttl_seconds, offense: i.offense,
        reasons: i.reasons.map(r => r.code), incident_id: i.id, enforced: i.enforced,
        status: i.held ? 'held_by_circuit_breaker' : (i.enforced ? 'pending_operator_apply' : 'not_enforced_monitor_mode'),
        exemption: i.exemption
      });
    }
    for (const x of expired) actions.push({ action: x.kind === 'block' ? 'unblock' : 'end_challenge', ip: x.ip, reason: x.released ? `released: ${x.released}` : 'expired', expired_at: x.until, enforced: !!x.enforced, status: x.enforced ? 'pending_operator_apply' : 'not_enforced_monitor_mode' });

    let rawAlerts = incidents.flatMap(alertsFor);
    if (breaker) rawAlerts.push(makeAlert({ type: 'shield.circuit_breaker', severity: 'CRITICAL', title: `Circuit breaker: ${newBlocks.length} new blocks in one run (limit ${maxNew}); none will be enforced automatically`, subject: site, evidence: breaker, action: 'Check the client-IP source and thresholds, then apply selected blocks manually or raise maxNewBlocksPerRun.' }));
    if (rejected.length) {
      const forged = rejected.filter(r => /HMAC/.test(r.error)).length;
      rawAlerts.push(makeAlert({ type: 'shield.rejected_events', severity: forged ? 'MEDIUM' : 'LOW', title: `${rejected.length} event(s) rejected (${forged} with a bad HMAC)`, subject: site, evidence: { rejected: rejected.length, bad_hmac: forged, sample: rejected.slice(0, 5) }, action: 'Bad HMAC: someone is posting forged events or the site secret differs. Rotate the secret if it may have leaked.' }));
    }
    const prevIngest = previous.filter(e => e.kind === 'shield-ingest');
    const alerts = annotate(rawAlerts, prevIngest, site, generatedAt);
    const active = eng.active(startedMs);
    const blocklist = buildBlocklist(site, active, cfg.mode, now());
    const files_out = {
      actions: opts.actionsOut || path.join(dir, 'actions-latest.json'),
      alerts: opts.alertsOut || path.join(dir, 'alerts-latest.json'),
      blocklist: opts.blocklistOut || path.join(dir, 'blocklist.json')
    };
    atomicWrite(files_out.alerts, JSON.stringify({ schema: 'castle-gate/monitor-alerts/v1', stream, generated_at: generatedAt, alerts }, null, 2) + '\n');
    atomicWrite(files_out.actions, JSON.stringify({
      schema: ACTIONS_SCHEMA, site, generated_at: generatedAt, mode: cfg.mode,
      applied: false,
      note: 'Castle Shield never applies actions to a platform. The owner (or a job the owner approved) applies them; see docs/SHIELD.md. Every block expires on its own (expires_at).',
      circuit_breaker: breaker, actions, active_blocks: active.blocks, active_challenges: active.challenges
    }, null, 2) + '\n');
    atomicWrite(files_out.blocklist, JSON.stringify(sealBlocklist(blocklist, secrets[0]), null, 2) + '\n');
    const writtenMs = now();

    // 5. Time to respond: event timestamp -> decision and alert/actions written.
    for (const i of incidents) {
      i.alert_written_at = new Date(writtenMs).toISOString();
      i.time_to_respond_ms = writtenMs - Date.parse(i.event_at);
      i.pipeline_ms = writtenMs - (i.received_at ? Date.parse(i.received_at) : startedMs);
      i.within_target = i.time_to_respond_ms < RESPONSE_TARGET_MS;
    }
    const ttr = incidents.map(i => i.time_to_respond_ms).sort((a, b) => a - b);
    const response = { target_ms: RESPONSE_TARGET_MS, incidents: ttr.length, p50_ms: percentile(ttr, 0.5), p95_ms: percentile(ttr, 0.95), max_ms: ttr.length ? ttr[ttr.length - 1] : null, met: ttr.every(x => x < RESPONSE_TARGET_MS) };

    // 6. Persist: signed state, then the signed hash-chained incident entry.
    saveState(opts.stateDir, site, eng.state, opts.privateKeyPem);
    const observation = {
      schema: INGEST_SCHEMA, site, mode: cfg.mode,
      run: { started_at: new Date(startedMs).toISOString(), finished_at: new Date(writtenMs).toISOString(), files: files.map(f => path.basename(f)), events_total: total, accepted: accepted.length, rejected: rejected.length, duplicates },
      rejected: rejected.slice(0, 50), incidents, actions, expired, circuit_breaker: breaker, response_time: response,
      outputs: { actions_sha256: sha256File(files_out.actions), blocklist_sha256: sha256File(files_out.blocklist) }
    };
    const entry = history.appendEntry(opts.stateDir, stream, { kind: 'shield-ingest', observation, alerts }, opts.privateKeyPem, { now, toolVersion: opts.toolVersion || null });
    return { stream, entry, alerts, actions, incidents, rejected, response, files: files_out, accepted: accepted.length, total, duplicates, breaker, mode: cfg.mode };
  });
}

function sha256File(f) { return crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex'); }

/** Operator undo. Records who/why in the signed log and emits an unblock action. */
function unblock(opts) {
  const now = opts.now || Date.now;
  const site = opts.site;
  const dir = siteDir(opts.stateDir, site);
  const pub = history.publicPemOf(opts.privateKeyPem);
  const cfgRaw = { ...(opts.config || {}), site };
  delete cfgRaw.maxNewBlocksPerRun;
  const cfg = engineMod.normalizeConfig(cfgRaw);
  return withLock(dir, () => {
    history.loadVerifiedEntries(opts.stateDir, streamName(site), pub);
    const loaded = loadState(opts.stateDir, site, pub);
    const eng = engineMod.createEngine({ ...cfg, __normalized: true }, loaded.state);
    const nowMs = now();
    const res = eng.unblock(opts.ip, nowMs, { pardonHours: opts.pardonHours });
    const wasEnforced = !!((res.removed.block && res.removed.block.enforced) || (res.removed.challenge && res.removed.challenge.enforced));
    const action = { action: 'unblock', ip: res.ip, reason: 'operator', operator_reason: opts.reason || null, pardon_until: res.pardon_until, had_block: !!res.removed.block, had_challenge: !!res.removed.challenge, enforced: wasEnforced, status: wasEnforced ? 'pending_operator_apply' : 'not_enforced_monitor_mode' };
    const active = eng.active(nowMs);
    const out = opts.actionsOut || path.join(dir, 'actions-latest.json');
    const generatedAt = new Date(nowMs).toISOString();
    atomicWrite(out, JSON.stringify({ schema: ACTIONS_SCHEMA, site, generated_at: generatedAt, mode: cfg.mode, applied: false, note: 'Remove the IP from the Vercel firewall rule (regenerate firewall-rules) and redeploy nothing: the middleware blocklist is refreshed from blocklist.json.', actions: [action], active_blocks: active.blocks, active_challenges: active.challenges }, null, 2) + '\n');
    if (opts.secret) atomicWrite(opts.blocklistOut || path.join(dir, 'blocklist.json'), JSON.stringify(sealBlocklist(buildBlocklist(site, active, cfg.mode, nowMs), opts.secret), null, 2) + '\n');
    saveState(opts.stateDir, site, eng.state, opts.privateKeyPem);
    const entry = history.appendEntry(opts.stateDir, streamName(site), { kind: 'shield-unblock', observation: { schema: 'castle-gate/shield-unblock/v1', site, action }, alerts: [] }, opts.privateKeyPem, { now });
    return { action, entry, actionsFile: out };
  });
}

function status(opts) {
  const site = opts.site;
  const pub = opts.publicKeyPem;
  const hv = history.verifyHistory(opts.stateDir, pub, { stream: streamName(site) });
  let state = null; let stateError = null;
  try { state = loadState(opts.stateDir, site, pub); } catch (e) { stateError = e.message; }
  const nowMs = (opts.now || Date.now)();
  let active = { blocks: [], challenges: [], pardons: [] };
  let last = null;
  if (state) active = engineMod.createEngine({ ...(opts.config || {}), site, maxNewBlocksPerRun: undefined }, state.state).active(nowMs);
  if (hv.valid) {
    const entries = history.loadVerifiedEntries(opts.stateDir, streamName(site), pub);
    const li = [...entries].reverse().find(e => e.kind === 'shield-ingest');
    if (li) last = { seq: li.seq, recorded_at: li.recorded_at, mode: li.observation.mode, run: li.observation.run, response_time: li.observation.response_time, incidents: li.observation.incidents.length };
  }
  const historyOk = hv.valid || (hv.streams.length === 1 && hv.streams[0].missing && hv.streams[0].entries === 0);
  return { site, valid: historyOk && !stateError, history: { valid: hv.valid, errors: hv.errors, entries: hv.streams[0] ? hv.streams[0].entries : 0, head: hv.streams[0] ? hv.streams[0].head_entry_sha256 : null }, state: { valid: !stateError, error: stateError, fresh: state ? state.fresh : null }, active, last_ingest: last };
}

module.exports = {
  STATE_FILE_SCHEMA, ACTIONS_SCHEMA, INGEST_SCHEMA, BLOCKLIST_SCHEMA, BLOCKLIST_CONTEXT, RESPONSE_TARGET_MS, ShieldStateError,
  streamName, siteDir, loadState, saveState, sealBlocklist, openBlocklist, buildBlocklist, ingest, unblock, status
};
