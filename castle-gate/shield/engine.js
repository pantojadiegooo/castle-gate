/**
 * Castle Shield — decision engine (pure, deterministic, framework-agnostic).
 *
 *   const eng = createEngine(config, state?)      // state = JSON from a previous run (or fresh)
 *   const d = eng.process(event)                  // => decision (see below); mutates eng.state only
 *   eng.expire(nowMs) / eng.unblock(ip, nowMs)    // TTL expiry and the operator's undo path
 *   evaluate(state, event, config)                // fully pure wrapper: { state: newState, decision }
 *
 * "now" is ALWAYS the event's own timestamp (or the explicit nowMs argument): no clock, no I/O,
 * no randomness, so the same events in the same order always give the same decisions.
 *
 * Decision: { event_id, type, ip, at, verdict: ALLOW|CHALLENGE|BLOCK, new_action, ttl_seconds,
 *             expires_at, offense, reasons: [{code, detail}], exemption, mode, enforced }
 *
 * False-positive safeguards (all on by default, none can be switched off by an event):
 *   - mode "monitor" (dry run) is the default: decisions are computed and logged, enforced=false;
 *   - allowlisted IPs/CIDRs (operator list) are never challenged or blocked;
 *   - search-engine crawlers are exempt ONLY when the platform marked the request verified
 *     (event.verified_bot === true); a crawler User-Agent alone is never trusted;
 *   - loopback/private/link-local/unspecified addresses are never blocked (a proxy misconfiguration
 *     would otherwise block every visitor) and CGNAT (100.64/10, shared by many mobile users) is
 *     downgraded to CHALLENGE;
 *   - an operator unblock grants a pardon window during which automatic BLOCK is downgraded;
 *   - thresholds are conservative and have hard floors; static assets never count toward rate or
 *     404 scanning; header anomalies and generic-library UAs alone never block;
 *   - every block has a TTL (escalating per repeat offense, hard cap 7 days);
 *   - subnet/ASN clustering only raises alerts, it never blocks a whole network automatically.
 */

'use strict';

const ip = require('./ip');
const sig = require('./signals');

const STATE_SCHEMA = 'castle-gate/shield-state/v1';
const HARD_MAX_TTL = 7 * 24 * 3600; // seconds; not configurable upward
const VERDICT_RANK = { ALLOW: 0, CHALLENGE: 1, BLOCK: 2 };
const NEVER_BLOCK_CLASSES = new Set(['loopback', 'private', 'link-local', 'unspecified', 'multicast', 'reserved', 'invalid']);

const DEFAULTS = Object.freeze({
  mode: 'monitor',
  allowlist: [],
  honeypot: { extra: [], exclude: [], trapPaths: [] },
  trustVerifiedBots: true,
  ttl: { honeypot: 86400, scanner_ua: 3600, path_scan: 3600, probe: 21600, brute_force: 3600, credential_stuffing: 21600, rate_spike: 900, challenge: 900 },
  escalationFactor: 3,
  maxTtl: HARD_MAX_TTL,
  offenseMemoryDays: 30,
  pardonHours: 24,
  thresholds: {
    scan404: { distinct: 20, windowSec: 60 },
    scan404Slow: { distinct: 40, windowSec: 600 },
    probes: { distinct: 5, windowSec: 600 },
    rate: { challenge: 600, block: 1500, windowSec: 60 },
    loginIp: { challenge: 10, block: 20, windowSec: 300 },
    stuffingIp: { accounts: 5, windowSec: 600 },
    stuffingAccount: { ips: 8, windowSec: 900 },
    bot: { impossible: 3, windowSec: 600 },
    subnetCluster: { ips: 5, windowSec: 3600 }
  }
});
// Floors: an operator may make thresholds stricter for attackers (higher), never trigger-happy.
const FLOORS = {
  'scan404.distinct': 10, 'scan404Slow.distinct': 20, 'probes.distinct': 3, 'rate.challenge': 120, 'rate.block': 300,
  'loginIp.challenge': 5, 'loginIp.block': 10, 'stuffingIp.accounts': 3, 'stuffingAccount.ips': 4, 'bot.impossible': 2, 'subnetCluster.ips': 3
};

class ShieldConfigError extends Error {}

function normalizeConfig(input = {}) {
  const c = JSON.parse(JSON.stringify(DEFAULTS));
  const src = input || {};
  const known = new Set(['site', 'mode', 'allowlist', 'honeypot', 'trustVerifiedBots', 'ttl', 'escalationFactor', 'maxTtl', 'offenseMemoryDays', 'pardonHours', 'thresholds', 'maxNewBlocksPerRun', 'decoyField', 'schema', 'generated_at', 'notes', 'loginPaths', 'collector', 'blocklist', 'artifacts']);
  for (const k of Object.keys(src)) if (!known.has(k)) throw new ShieldConfigError(`unknown shield config key "${k}"`);
  if (src.mode !== undefined) {
    if (!['monitor', 'enforce'].includes(src.mode)) throw new ShieldConfigError('mode must be "monitor" (dry run, default) or "enforce"');
    c.mode = src.mode;
  }
  if (src.allowlist !== undefined) {
    if (!Array.isArray(src.allowlist)) throw new ShieldConfigError('allowlist must be an array of IPs/CIDRs');
    c.allowlist = src.allowlist;
  }
  ip.compileAllowlist(c.allowlist); // validates (throws on garbage / too-broad entries)
  if (src.honeypot !== undefined) {
    for (const k of Object.keys(src.honeypot)) if (!['extra', 'exclude', 'trapPaths'].includes(k)) throw new ShieldConfigError(`unknown honeypot key "${k}"`);
    for (const k of ['extra', 'exclude', 'trapPaths']) {
      const v = src.honeypot[k];
      if (v === undefined) continue;
      if (!Array.isArray(v) || !v.every(p => typeof p === 'string' && p.startsWith('/') && p.length <= 512)) throw new ShieldConfigError(`honeypot.${k} must be a list of paths starting with /`);
      c.honeypot[k] = v;
    }
  }
  if (src.trustVerifiedBots !== undefined) c.trustVerifiedBots = !!src.trustVerifiedBots;
  if (src.maxTtl !== undefined) {
    if (!Number.isInteger(src.maxTtl) || src.maxTtl < 60 || src.maxTtl > HARD_MAX_TTL) throw new ShieldConfigError(`maxTtl must be 60..${HARD_MAX_TTL} seconds (blocks never exceed 7 days)`);
    c.maxTtl = src.maxTtl;
  }
  if (src.ttl !== undefined) {
    for (const [k, v] of Object.entries(src.ttl)) {
      if (!(k in c.ttl)) throw new ShieldConfigError(`unknown ttl "${k}"`);
      if (!Number.isInteger(v) || v < 60 || v > c.maxTtl) throw new ShieldConfigError(`ttl.${k} must be 60..${c.maxTtl} seconds`);
      c.ttl[k] = v;
    }
  }
  for (const k of Object.keys(c.ttl)) c.ttl[k] = Math.min(c.ttl[k], c.maxTtl);
  if (src.escalationFactor !== undefined) {
    if (!Number.isInteger(src.escalationFactor) || src.escalationFactor < 1 || src.escalationFactor > 10) throw new ShieldConfigError('escalationFactor must be 1..10');
    c.escalationFactor = src.escalationFactor;
  }
  for (const [k, lo, hi] of [['offenseMemoryDays', 1, 365], ['pardonHours', 1, 720]]) {
    if (src[k] === undefined) continue;
    if (!Number.isInteger(src[k]) || src[k] < lo || src[k] > hi) throw new ShieldConfigError(`${k} must be ${lo}..${hi}`);
    c[k] = src[k];
  }
  if (src.thresholds !== undefined) {
    for (const [group, vals] of Object.entries(src.thresholds)) {
      if (!c.thresholds[group]) throw new ShieldConfigError(`unknown threshold group "${group}"`);
      for (const [k, v] of Object.entries(vals || {})) {
        if (!(k in c.thresholds[group])) throw new ShieldConfigError(`unknown threshold "${group}.${k}"`);
        if (!Number.isInteger(v) || v < 1 || v > 1e6) throw new ShieldConfigError(`threshold ${group}.${k} must be a positive integer`);
        const floor = FLOORS[`${group}.${k}`];
        if (floor && v < floor) throw new ShieldConfigError(`threshold ${group}.${k}=${v} is below the conservative floor ${floor} (would risk blocking real visitors)`);
        c.thresholds[group][k] = v;
      }
    }
    if (c.thresholds.rate.block <= c.thresholds.rate.challenge) throw new ShieldConfigError('rate.block must be greater than rate.challenge');
    if (c.thresholds.loginIp.block <= c.thresholds.loginIp.challenge) throw new ShieldConfigError('loginIp.block must be greater than loginIp.challenge');
  }
  c.site = src.site;
  return c;
}

function freshState(site) {
  return { schema: STATE_SCHEMA, site: site || null, clock_ms: 0, ips: {}, accounts: {}, subnets: {}, asns: {}, blocks: {}, challenges: {}, pardons: {}, offenses: {}, seen: {} };
}

const sec = (n) => n * 1000;
const iso = (ms) => new Date(ms).toISOString();
const within = (t, now, w) => t > now - sec(w);

function capMap(obj, max) {
  const keys = Object.keys(obj);
  if (keys.length <= max) return;
  keys.sort((a, b) => obj[a] - obj[b]).slice(0, keys.length - max).forEach(k => { delete obj[k]; });
}

function createEngine(config = {}, state = null) {
  const cfg = config && config.__normalized ? config : Object.assign(normalizeConfig(config), { __normalized: true });
  const st = state ? state : freshState(cfg.site);
  if (st.schema !== STATE_SCHEMA) throw new ShieldConfigError(`unsupported shield state schema ${st.schema}`);
  const allow = ip.compileAllowlist(cfg.allowlist);
  const honeypot = sig.compileHoneypots(cfg.honeypot);
  const T = cfg.thresholds;
  const maxTtlMs = sec(Math.min(cfg.maxTtl, HARD_MAX_TTL));

  function expire(now) {
    const out = [];
    // An IP added to the allowlist after it was blocked is released at once (allowlist always wins).
    for (const k of Object.keys(st.blocks)) if (allow(k)) { out.push({ ip: k, kind: 'block', until: iso(st.blocks[k].until_ms), reasons: st.blocks[k].reasons, enforced: st.blocks[k].enforced, released: 'allowlisted' }); delete st.blocks[k]; }
    for (const k of Object.keys(st.challenges)) if (allow(k)) { out.push({ ip: k, kind: 'challenge', until: iso(st.challenges[k].until_ms), reasons: st.challenges[k].reasons, enforced: st.challenges[k].enforced, released: 'allowlisted' }); delete st.challenges[k]; }
    for (const [k, b] of Object.entries(st.blocks)) if (b.until_ms <= now) { out.push({ ip: k, kind: 'block', until: iso(b.until_ms), reasons: b.reasons, enforced: b.enforced }); delete st.blocks[k]; }
    for (const [k, c] of Object.entries(st.challenges)) if (c.until_ms <= now) { out.push({ ip: k, kind: 'challenge', until: iso(c.until_ms), reasons: c.reasons, enforced: c.enforced }); delete st.challenges[k]; }
    for (const [k, until] of Object.entries(st.pardons)) if (until <= now) delete st.pardons[k];
    const memory = sec(cfg.offenseMemoryDays * 86400);
    for (const [k, o] of Object.entries(st.offenses)) if (o.last_ms <= now - memory) delete st.offenses[k];
    // Idle counters: forget IPs and accounts not seen for an hour (bounded memory, data minimisation).
    for (const [k, r] of Object.entries(st.ips)) if (r.last_ms <= now - sec(3600)) delete st.ips[k];
    for (const [k, a] of Object.entries(st.accounts)) if (a.last_ms <= now - sec(3600)) delete st.accounts[k];
    for (const [k, s] of Object.entries(st.subnets)) { for (const [i, t] of Object.entries(s)) if (t <= now - sec(T.subnetCluster.windowSec)) delete s[i]; if (!Object.keys(s).length) delete st.subnets[k]; }
    for (const [k, s] of Object.entries(st.asns)) { for (const [i, t] of Object.entries(s)) if (t <= now - sec(T.subnetCluster.windowSec)) delete s[i]; if (!Object.keys(s).length) delete st.asns[k]; }
    for (const [k, t] of Object.entries(st.seen)) if (t <= now - sec(86400)) delete st.seen[k];
    capMap(st.seen, 200000);
    if (now > st.clock_ms) st.clock_ms = now;
    return out;
  }

  function ipRec(addr, now) {
    let r = st.ips[addr];
    if (!r) r = st.ips[addr] = { last_ms: now, req: [], nf: {}, probes: {}, fails: [], bot: [], weak_ua: 0 };
    if (now > r.last_ms) r.last_ms = now;
    return r;
  }

  function ttlFor(addr, baseSec, now) {
    const prev = st.offenses[addr];
    const count = prev && prev.last_ms > now - sec(cfg.offenseMemoryDays * 86400) ? prev.count + 1 : 1;
    st.offenses[addr] = { count, last_ms: now };
    const ms = Math.min(sec(baseSec) * Math.pow(cfg.escalationFactor, count - 1), maxTtlMs);
    return { ms, count };
  }

  function process(ev) {
    const now = Date.parse(ev.ts);
    if (!Number.isFinite(now)) throw new Error('event without a valid ts');
    if (ev.id && st.seen[ev.id] !== undefined) return { duplicate: true, event_id: ev.id };
    const expired = expire(now);
    if (ev.id) st.seen[ev.id] = now;
    const parsed = ip.parseIp(ev.ip);
    const addr = parsed ? parsed.canonical : String(ev.ip);
    const netClass = ip.classify(parsed);
    const r = ipRec(addr, now);
    const signals = []; // { code, verdict, ttl_key?, detail }
    const push = (code, verdict, ttlKey, detail) => signals.push({ code, verdict, ttl_key: ttlKey || null, detail: detail || null });

    if (ev.type === 'request') {
      const path = ev.path || '/';
      const hp = honeypot(path);
      if (hp) push(hp.kind === 'trap_link' ? 'honeypot_trap_link' : 'honeypot_path', 'BLOCK', 'honeypot', hp.path);
      const scanner = sig.scannerUa(ev.ua);
      if (scanner) push('scanner_user_agent', 'BLOCK', 'scanner_ua', scanner);
      const weak = sig.weakUa(ev.ua);
      if (weak) { r.weak_ua += 1; signals.push({ code: 'generic_client_user_agent', verdict: 'ALLOW', detail: weak }); }
      const probe = sig.isProbe(path);
      const asset = !probe && sig.isStaticAsset(path);
      const n = sig.normalizePath(path);
      if (probe) { r.probes[n] = now; capMap(r.probes, 500); }
      if ((ev.status === 404 || ev.status === 410) && !asset) { r.nf[n] = now; capMap(r.nf, 500); }
      else if (probe && ev.status === undefined) { r.nf[n] = now; capMap(r.nf, 500); }
      if (!asset) { r.req.push(now); if (r.req.length > 3000) r.req.splice(0, r.req.length - 3000); }
      const anomalies = sig.headerAnomalies({ ua: ev.ua, ...(ev.h || {}) });
      for (const a of anomalies) if (a.weight >= 1) signals.push({ code: a.code, verdict: 'ALLOW', detail: `weight ${a.weight}` });
      if (anomalies.some(a => a.weight >= 2)) r.bot.push(now);
      if (anomalies.some(a => a.code === 'claims_search_bot') && ev.verified_bot !== true) signals.push({ code: 'unverified_search_bot_claim', verdict: 'ALLOW', detail: 'crawler User-Agent without platform verification (not trusted)' });
    } else if (ev.type === 'honeypot') {
      push(ev.hp_kind === 'trap_link' ? 'honeypot_trap_link' : ev.hp_kind === 'decoy_field' ? 'honeypot_decoy_field' : 'honeypot_path', 'BLOCK', 'honeypot', ev.path ? sig.normalizePath(ev.path) : ev.hp_kind);
      const scanner = sig.scannerUa(ev.ua);
      if (scanner) push('scanner_user_agent', 'BLOCK', 'scanner_ua', scanner);
    } else if (ev.type === 'decoy_field') {
      push('honeypot_decoy_field', 'BLOCK', 'honeypot', ev.path ? sig.normalizePath(ev.path) : 'form');
    } else if (ev.type === 'auth_failure') {
      r.fails.push([now, ev.account]);
      if (r.fails.length > 2000) r.fails.splice(0, r.fails.length - 2000);
      const a = st.accounts[ev.account] || (st.accounts[ev.account] = { last_ms: now, fails: [] });
      if (now > a.last_ms) a.last_ms = now;
      a.fails.push([now, addr]);
      if (a.fails.length > 2000) a.fails.splice(0, a.fails.length - 2000);
    } else if (ev.type === 'auth_success') {
      r.fails = r.fails.filter(([, acct]) => acct !== ev.account);
      const a = st.accounts[ev.account];
      if (a) a.fails = a.fails.filter(([, i]) => i !== addr);
    } else if (ev.type === 'blocklist_unavailable') {
      signals.push({ code: 'blocklist_unavailable', verdict: 'ALLOW', detail: ev.detail || 'adapter could not read the blocklist (failed open)' });
    }

    // Sliding windows.
    const nf60 = Object.values(r.nf).filter(t => within(t, now, T.scan404.windowSec)).length;
    const nf600 = Object.values(r.nf).filter(t => within(t, now, T.scan404Slow.windowSec)).length;
    if (nf60 >= T.scan404.distinct) push('path_scan_burst', 'BLOCK', 'path_scan', `${nf60} distinct not-found paths in ${T.scan404.windowSec}s`);
    else if (nf600 >= T.scan404Slow.distinct) push('path_scan_slow', 'BLOCK', 'path_scan', `${nf600} distinct not-found paths in ${T.scan404Slow.windowSec}s`);
    const probes = Object.values(r.probes).filter(t => within(t, now, T.probes.windowSec)).length;
    if (probes >= T.probes.distinct) push('vulnerability_probing', 'BLOCK', 'probe', `${probes} distinct exploit/probe paths in ${T.probes.windowSec}s`);
    r.req = r.req.filter(t => within(t, now, Math.max(T.rate.windowSec, 600)));
    const rate = r.req.filter(t => within(t, now, T.rate.windowSec)).length;
    if (rate >= T.rate.block) push('request_rate_spike', 'BLOCK', 'rate_spike', `${rate} requests in ${T.rate.windowSec}s`);
    else if (rate >= T.rate.challenge) push('request_rate_elevated', 'CHALLENGE', 'challenge', `${rate} requests in ${T.rate.windowSec}s`);
    r.fails = r.fails.filter(([t]) => within(t, now, Math.max(T.loginIp.windowSec, T.stuffingIp.windowSec)));
    const fails = r.fails.filter(([t]) => within(t, now, T.loginIp.windowSec)).length;
    if (fails >= T.loginIp.block) push('login_brute_force', 'BLOCK', 'brute_force', `${fails} failed logins in ${T.loginIp.windowSec}s`);
    else if (fails >= T.loginIp.challenge) push('login_failures_elevated', 'CHALLENGE', 'challenge', `${fails} failed logins in ${T.loginIp.windowSec}s`);
    const accts = new Set(r.fails.filter(([t]) => within(t, now, T.stuffingIp.windowSec)).map(([, a]) => a)).size;
    if (accts >= T.stuffingIp.accounts) push('credential_stuffing_many_accounts', 'BLOCK', 'credential_stuffing', `failed logins on ${accts} distinct accounts in ${T.stuffingIp.windowSec}s from one IP`);
    if (ev.type === 'auth_failure') {
      const a = st.accounts[ev.account];
      a.fails = a.fails.filter(([t]) => within(t, now, T.stuffingAccount.windowSec));
      const ips = new Set(a.fails.map(([, i]) => i)).size;
      if (ips >= T.stuffingAccount.ips) push('credential_stuffing_one_account', 'CHALLENGE', 'challenge', `account ${ev.account.slice(0, 8)}… failed from ${ips} distinct IPs in ${T.stuffingAccount.windowSec}s (distributed attack on one account)`);
    }
    r.bot = r.bot.filter(t => within(t, now, T.bot.windowSec));
    const corroborated = r.weak_ua > 0 || probes > 0 || fails > 0 || rate >= Math.ceil(T.rate.challenge / 2);
    if (r.bot.length >= T.bot.impossible && corroborated) push('automated_client_suspected', 'CHALLENGE', 'challenge', `${r.bot.length} requests with impossible browser headers in ${T.bot.windowSec}s plus a corroborating signal`);

    // Verdict before exemptions.
    let verdict = 'ALLOW';
    for (const s of signals) if (VERDICT_RANK[s.verdict] > VERDICT_RANK[verdict]) verdict = s.verdict;
    let exemption = null;
    const allowLabel = allow(addr);
    if (verdict !== 'ALLOW') {
      if (allowLabel) { exemption = `allowlist:${allowLabel}`; verdict = 'ALLOW'; }
      else if (cfg.trustVerifiedBots && ev.verified_bot === true) { exemption = 'verified_bot'; verdict = 'ALLOW'; }
      else if (NEVER_BLOCK_CLASSES.has(netClass)) { exemption = `non_public_ip:${netClass}`; verdict = 'ALLOW'; }
      else if (verdict === 'BLOCK' && st.pardons[addr] && st.pardons[addr] > now) { exemption = 'operator_pardon'; verdict = 'CHALLENGE'; }
      else if (verdict === 'BLOCK' && netClass === 'cgnat') { exemption = 'shared_address_space:cgnat'; verdict = 'CHALLENGE'; }
    }

    const enforce = cfg.mode === 'enforce';
    let newAction = false; let untilMs = null; let offense = null;
    const reasons = signals.map(s => ({ code: s.code, detail: s.detail })).sort((a, b) => a.code.localeCompare(b.code) || String(a.detail).localeCompare(String(b.detail)));
    const actionable = reasons.filter(x => signals.find(s => s.code === x.code && s.verdict !== 'ALLOW'));
    if (verdict === 'BLOCK') {
      const existing = st.blocks[addr];
      if (existing && existing.until_ms > now) { untilMs = existing.until_ms; offense = existing.offense; }
      else {
        const base = Math.max(...signals.filter(s => s.verdict === 'BLOCK').map(s => cfg.ttl[s.ttl_key]));
        const t = ttlFor(addr, base, now);
        untilMs = now + t.ms; offense = t.count; newAction = true;
        st.blocks[addr] = { since_ms: now, until_ms: untilMs, offense, reasons: actionable, mode: cfg.mode, enforced: enforce, event_id: ev.id || null };
        delete st.challenges[addr];
        const sn = ip.subnetKey(parsed);
        if (sn) (st.subnets[sn] = st.subnets[sn] || {})[addr] = now;
        if (Number.isInteger(ev.asn)) (st.asns[String(ev.asn)] = st.asns[String(ev.asn)] || {})[addr] = now;
      }
    } else if (verdict === 'CHALLENGE') {
      const blocked = st.blocks[addr];
      if (blocked && blocked.until_ms > now) { verdict = 'BLOCK'; untilMs = blocked.until_ms; offense = blocked.offense; }
      else {
        const existing = st.challenges[addr];
        if (existing && existing.until_ms > now) untilMs = existing.until_ms;
        else {
          untilMs = now + Math.min(sec(cfg.ttl.challenge), maxTtlMs); newAction = true;
          st.challenges[addr] = { since_ms: now, until_ms: untilMs, reasons: actionable, mode: cfg.mode, enforced: enforce, event_id: ev.id || null, exemption };
        }
      }
    } else if (st.blocks[addr] && st.blocks[addr].until_ms > now && !allowLabel) {
      // An existing block stays in force for later benign-looking requests from the same IP.
      verdict = 'BLOCK'; untilMs = st.blocks[addr].until_ms; offense = st.blocks[addr].offense;
    }

    // Network clusters: alert-only signals (never an automatic network block).
    const clusters = [];
    if (newAction && verdict === 'BLOCK') {
      const sn = ip.subnetKey(parsed);
      const n = sn && st.subnets[sn] ? Object.keys(st.subnets[sn]).length : 0;
      if (n >= T.subnetCluster.ips) clusters.push({ code: 'subnet_cluster', detail: `${n} IPs of ${sn} blocked within ${T.subnetCluster.windowSec}s (alert only; network-wide blocks are an operator decision)` });
      if (Number.isInteger(ev.asn)) {
        const m = Object.keys(st.asns[String(ev.asn)] || {}).length;
        if (m >= T.subnetCluster.ips) clusters.push({ code: 'asn_cluster', detail: `${m} IPs of AS${ev.asn} blocked within ${T.subnetCluster.windowSec}s (alert only)` });
      }
    }

    return {
      event_id: ev.id || null,
      type: ev.type,
      ip: addr,
      network_class: netClass,
      at: ev.ts,
      verdict,
      new_action: newAction,
      ttl_seconds: untilMs ? Math.round((untilMs - now) / 1000) : null,
      expires_at: untilMs ? iso(untilMs) : null,
      offense,
      reasons,
      clusters,
      exemption,
      mode: cfg.mode,
      enforced: enforce && verdict !== 'ALLOW',
      expired
    };
  }

  /** Operator undo: removes block/challenge, resets offenses and grants a pardon window. */
  function unblock(addrIn, now, { pardonHours } = {}) {
    const parsed = ip.parseIp(addrIn);
    if (!parsed) throw new ShieldConfigError(`"${addrIn}" is not an IP address`);
    const addr = parsed.canonical;
    const removed = { block: st.blocks[addr] || null, challenge: st.challenges[addr] || null };
    delete st.blocks[addr]; delete st.challenges[addr]; delete st.offenses[addr];
    const ph = pardonHours === undefined ? cfg.pardonHours : pardonHours;
    if (ph > 0) st.pardons[addr] = now + sec(ph * 3600);
    if (st.ips[addr]) st.ips[addr] = { last_ms: now, req: [], nf: {}, probes: {}, fails: [], bot: [], weak_ua: 0 };
    return { ip: addr, removed, pardon_until: ph > 0 ? iso(st.pardons[addr]) : null };
  }

  function active(now) {
    const list = (obj, kind) => Object.entries(obj).filter(([, v]) => v.until_ms > now).map(([k, v]) => ({ ip: k, kind, since: iso(v.since_ms), expires_at: iso(v.until_ms), offense: v.offense || null, reasons: v.reasons, mode: v.mode, enforced: v.enforced, held: v.held || null }));
    return { blocks: list(st.blocks, 'block'), challenges: list(st.challenges, 'challenge'), pardons: Object.entries(st.pardons).filter(([, t]) => t > now).map(([k, t]) => ({ ip: k, until: iso(t) })) };
  }

  return { config: cfg, state: st, process, expire, unblock, active };
}

/** Fully pure wrapper: never mutates the input state. */
function evaluate(state, event, config) {
  const copy = state ? structuredClone(state) : null;
  const eng = createEngine(config, copy);
  const decision = eng.process(event);
  return { state: eng.state, decision };
}

module.exports = { STATE_SCHEMA, HARD_MAX_TTL, DEFAULTS, FLOORS, ShieldConfigError, normalizeConfig, freshState, createEngine, evaluate };
