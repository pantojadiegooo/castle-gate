/**
 * Castle Gate CLI — `castle-gate shield <sub-command>` (Castle Shield runtime protection, docs/SHIELD.md).
 *
 *   shield middleware     --site <host> --out <dir> [--exclude-honeypot <path>]... [--extra-honeypot <path>]...
 *                         [--login-path <path>]...
 *   shield firewall-rules --site <host> --out <rules.json> [--config <castle-shield.json>]
 *                         [--state-dir <dir> --pubkey <operator-public.pem>] [--login-path <path>]...
 *   shield ingest         --site <host> --events <file|dir> --state-dir <dir> --key <operator-private.pem>
 *                         [--config <castle-shield.json>] [--mode monitor|enforce] [--secret-env <NAME>]
 *                         [--previous-secret-env <NAME>] [--actions-out <file>] [--alerts-out <file>]
 *                         [--blocklist-out <file>] [--max-event-age-hours <n>]
 *   shield unblock        --site <host> --ip <address> --state-dir <dir> --key <operator-private.pem>
 *                         [--config <file>] [--reason <text>] [--pardon-hours <n>] [--secret-env <NAME>]
 *                         [--actions-out <file>] [--blocklist-out <file>]
 *   shield status         --site <host> --state-dir <dir> --pubkey <operator-public.pem> [--config <file>]
 * Common: [--json]
 *
 * The per-site HMAC secret is read from the environment (default CASTLE_SHIELD_SECRET), never from
 * the command line. Mode "monitor" (dry run) is the default; "enforce" must be chosen explicitly.
 * Nothing here calls Vercel or any other platform: actions and firewall rules are files the owner
 * reviews and applies.
 * Exit codes: 0 clean / valid; 1 HIGH or CRITICAL alert, or state/history does not verify;
 * 2 MEDIUM/LOW alerts; 3 CLI/config error.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { loadKey } = require('../crypto/signing-key');
const shield = require('../shield');
const { exitCodeFor } = require('../monitor');

const SUBS = {
  middleware: ['site', 'out', 'excludeHoneypot', 'extraHoneypot', 'loginPath', 'json'],
  'firewall-rules': ['site', 'out', 'config', 'stateDir', 'pubkey', 'loginPath', 'json'],
  ingest: ['site', 'events', 'stateDir', 'key', 'config', 'mode', 'secretEnv', 'previousSecretEnv', 'actionsOut', 'alertsOut', 'blocklistOut', 'maxEventAgeHours', 'json'],
  unblock: ['site', 'ip', 'stateDir', 'key', 'config', 'reason', 'pardonHours', 'secretEnv', 'actionsOut', 'blocklistOut', 'json'],
  status: ['site', 'stateDir', 'pubkey', 'config', 'json'],
  help: []
};
const REQUIRED = {
  middleware: ['site', 'out'], 'firewall-rules': ['site', 'out'], ingest: ['site', 'events', 'stateDir', 'key'],
  unblock: ['site', 'ip', 'stateDir', 'key'], status: ['site', 'stateDir', 'pubkey'], help: []
};
const FLAGS = {
  '--site': ['site', 'string'], '--out': ['out', 'string'], '--exclude-honeypot': ['excludeHoneypot', 'list'], '--extra-honeypot': ['extraHoneypot', 'list'],
  '--login-path': ['loginPath', 'list'], '--config': ['config', 'string'], '--state-dir': ['stateDir', 'string'], '--pubkey': ['pubkey', 'string'],
  '--events': ['events', 'string'], '--key': ['key', 'string'], '--mode': ['mode', 'string'], '--secret-env': ['secretEnv', 'string'],
  '--previous-secret-env': ['previousSecretEnv', 'string'], '--actions-out': ['actionsOut', 'string'], '--alerts-out': ['alertsOut', 'string'],
  '--blocklist-out': ['blocklistOut', 'string'], '--max-event-age-hours': ['maxEventAgeHours', 'int', 1, 168], '--ip': ['ip', 'string'],
  '--reason': ['reason', 'string'], '--pardon-hours': ['pardonHours', 'int', 0, 720], '--json': ['json', 'bool']
};
const flagOf = (key) => Object.keys(FLAGS).find(f => FLAGS[f][0] === key);
const ENV_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;

function usage() {
  const text = fs.readFileSync(__filename, 'utf8');
  return text.slice(text.indexOf(' *   shield middleware'), text.indexOf(" */\n\n'use strict'")).replace(/^ \* ?/gm, '');
}

function parse(argv) {
  const out = { sub: null, errors: [], v: {} };
  if (!argv.length || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') { out.sub = 'help'; return out; }
  out.sub = argv[0];
  if (!SUBS[out.sub]) { out.errors.push(`Unknown shield sub-command "${argv[0]}" (expected ${Object.keys(SUBS).join(', ')}).`); return out; }
  for (let i = 1; i < argv.length; i++) {
    let a = String(argv[i]); let inline;
    if (a.startsWith('--') && a.includes('=')) { inline = a.slice(a.indexOf('=') + 1); a = a.slice(0, a.indexOf('=')); }
    const spec = FLAGS[a];
    if (!spec) { out.errors.push(/^--?[A-Za-z]/.test(a) ? `Unknown option: "${a}".` : `Unexpected argument: "${a}".`); continue; }
    const [key, kind, lo, hi] = spec;
    if (!SUBS[out.sub].includes(key)) { out.errors.push(`${a} is not valid for "shield ${out.sub}".`); if (kind !== 'bool' && inline === undefined) i++; continue; }
    if (kind === 'bool') { if (inline !== undefined) out.errors.push(`Option ${a} does not take a value.`); else if (out.v[key]) out.errors.push(`Option ${a} was given more than once.`); else out.v[key] = true; continue; }
    let val = inline;
    if (val === undefined) { val = argv[i + 1]; if (val === undefined || /^--?[A-Za-z]/.test(val)) { out.errors.push(`Option ${a} requires a value.`); continue; } i++; }
    if (val === '') { out.errors.push(`Option ${a} requires a non-empty value.`); continue; }
    if (kind === 'list') { out.v[key] = out.v[key] || []; if (out.v[key].includes(val)) out.errors.push(`Option ${a} was given the same value twice: "${val}".`); else out.v[key].push(val); continue; }
    if (out.v[key] !== undefined) { out.errors.push(`Option ${a} was given more than once.`); continue; }
    if (kind === 'int') { const n = /^\d+$/.test(val) ? Number(val) : NaN; if (!Number.isInteger(n) || n < lo || n > hi) { out.errors.push(`Option ${a} expects an integer between ${lo} and ${hi}, got "${val}".`); continue; } out.v[key] = n; continue; }
    out.v[key] = val;
  }
  for (const r of REQUIRED[out.sub]) if (out.v[r] === undefined) out.errors.push(`shield ${out.sub} requires ${flagOf(r)}.`);
  const v = out.v;
  if (v.site !== undefined) { v.site = String(v.site).toLowerCase(); if (!shield.events.HOST_RE.test(v.site)) out.errors.push(`--site must be a host name such as example.com (got "${v.site}").`); }
  if (v.mode !== undefined && !['monitor', 'enforce'].includes(v.mode)) out.errors.push('--mode must be "monitor" (dry run) or "enforce".');
  for (const k of ['secretEnv', 'previousSecretEnv']) if (v[k] !== undefined && !ENV_RE.test(v[k])) out.errors.push(`${flagOf(k)} must be an environment variable NAME (the secret itself never goes on the command line).`);
  for (const p of (v.excludeHoneypot || []).concat(v.extraHoneypot || [], v.loginPath || [])) if (!p.startsWith('/') || p.length > 256) out.errors.push(`path "${p}" must start with / (max 256 chars).`);
  if (v.ip !== undefined && !shield.ip.parseIp(v.ip)) out.errors.push(`--ip must be an IPv4/IPv6 address (got "${v.ip}").`);
  if (v.reason !== undefined && v.reason.length > 200) out.errors.push('--reason must be at most 200 characters.');
  if (out.sub === 'firewall-rules' && (v.stateDir === undefined) !== (v.pubkey === undefined)) out.errors.push('--state-dir and --pubkey go together (the state is verified before blocks are exported).');
  return out;
}

function err(msg) { console.error(`[CLI ERROR] ${msg}`); return 3; }

function privateKey(p) {
  const k = loadKey(p);
  if (k.type !== 'private') throw new Error(`${p} must be an Ed25519 PRIVATE key (operator signing key)`);
  if (require('crypto').createPrivateKey(k.privateKeyPem).asymmetricKeyType !== 'ed25519') throw new Error(`${p} is not an Ed25519 key`);
  return k;
}
function publicKey(p) {
  const k = loadKey(p);
  if (require('crypto').createPublicKey(k.publicKeyPem).asymmetricKeyType !== 'ed25519') throw new Error(`${p} is not an Ed25519 key`);
  return k.publicKeyPem;
}
function readConfig(file, site) {
  if (!file) return {};
  let c;
  try { c = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { throw new Error(`--config ${file}: ${e.message}`); }
  if (!c || typeof c !== 'object' || Array.isArray(c)) throw new Error(`--config ${file} must be a JSON object`);
  if (c.site !== undefined && String(c.site).toLowerCase() !== site) throw new Error(`--config ${file} is for site "${c.site}", not "${site}"`);
  return c;
}
function secretFrom(name) {
  const s = process.env[name];
  if (!s) throw new Error(`environment variable ${name} (per-site shield secret) is not set`);
  shield.events.checkSecret(s);
  return s;
}
function writeOut(file, text) {
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  fs.writeFileSync(file, text, { encoding: 'utf8' });
}
const toolVersion = () => { try { return require('../../package.json').version; } catch (e) { return null; } };

async function runShield(argv) {
  const p = parse(argv);
  if (p.errors.length) { for (const e of p.errors) console.error(`[CLI ERROR] ${e}`); console.error('Run "castle-gate shield help" for usage.'); return 3; }
  const v = p.v;
  try {
    if (p.sub === 'help') { process.stdout.write(usage()); return 0; }

    if (p.sub === 'middleware') {
      const prevFile = path.join(v.out, 'castle-shield.json');
      let prev = null;
      if (fs.existsSync(prevFile)) {
        prev = readConfig(prevFile, v.site);
        if (!prev.site) prev = null;
      }
      const prevHp = (prev && prev.honeypot) || {};
      const gen = shield.middleware.generateMiddleware({
        site: v.site,
        // Regenerating keeps the site's trap link and decoy field so the snippet already in the layout stays valid.
        trapPath: prevHp.trapPaths && prevHp.trapPaths[0] ? prevHp.trapPaths[0] : undefined,
        decoyField: prev && prev.decoyField ? prev.decoyField : undefined,
        honeypot: { extra: v.extraHoneypot || prevHp.extra || [], exclude: v.excludeHoneypot || prevHp.exclude || [] },
        loginPaths: v.loginPath || (prev && prev.loginPaths) || [],
        toolVersion: toolVersion()
      });
      if (prev) { for (const k of ['mode', 'allowlist', 'maxNewBlocksPerRun', 'ttl', 'thresholds', 'pardonHours', 'trustVerifiedBots']) if (prev[k] !== undefined) gen.config[k] = prev[k]; gen.files['castle-shield.json'] = JSON.stringify(gen.config, null, 2) + '\n'; }
      fs.mkdirSync(v.out, { recursive: true });
      for (const [name, text] of Object.entries(gen.files)) writeOut(path.join(v.out, name), text);
      if (v.json) process.stdout.write(JSON.stringify({ out: v.out, files: Object.keys(gen.files), trap_path: gen.config.honeypot.trapPaths[0], decoy_field: gen.config.decoyField, middleware_sha256: gen.config.artifacts.middleware_sha256, mode: gen.config.mode }, null, 2) + '\n');
      else {
        console.log(`[SHIELD] middleware for ${v.site} -> ${path.join(v.out, 'middleware.js')} (sha256 ${gen.config.artifacts.middleware_sha256})`);
        console.log(`[SHIELD] trap link ${gen.config.honeypot.trapPaths[0]}, decoy field ${gen.config.decoyField} (castle-shield-snippet.html, robots-castle-shield.txt)`);
        console.log(`[SHIELD] operator config ${prevFile} — mode "${gen.config.mode}". Nothing was deployed; set CASTLE_SHIELD_SECRET in the project and test on a preview deployment first.`);
      }
      return 0;
    }

    const config = readConfig(v.config, v.site);

    if (p.sub === 'firewall-rules') {
      let blocks = [];
      let mode = config.mode === 'enforce' ? 'enforce' : 'monitor';
      if (v.stateDir) {
        const st = shield.responder.loadState(v.stateDir, v.site, publicKey(v.pubkey));
        const cfg = { ...config, site: v.site }; delete cfg.maxNewBlocksPerRun;
        blocks = shield.engine.createEngine(cfg, st.state).active(Date.now()).blocks;
      }
      const cfgN = shield.engine.normalizeConfig({ ...config, site: v.site, maxNewBlocksPerRun: undefined });
      const rules = shield.firewall.generateFirewallRules({ site: v.site, mode, allowlist: cfgN.allowlist, blocks, loginPaths: v.loginPath || config.loginPaths || [], thresholds: cfgN.thresholds });
      writeOut(v.out, JSON.stringify(rules, null, 2) + '\n');
      if (v.json) process.stdout.write(JSON.stringify({ out: v.out, mode, rules: rules.requests.length, blocked_ips: rules.blocklist.length }, null, 2) + '\n');
      else {
        console.log(`[SHIELD] ${rules.requests.length} Vercel Firewall rule request(s) for ${v.site} (mode ${mode}, ${rules.blocklist.length} blocked IP(s)) -> ${v.out}`);
        console.log(`[SHIELD] NOT applied. To apply, the owner approves and sends each request: ${rules.apply.endpoint}`);
      }
      return 0;
    }

    if (p.sub === 'status') {
      const r = shield.responder.status({ site: v.site, stateDir: v.stateDir, publicKeyPem: publicKey(v.pubkey), config: { ...config, maxNewBlocksPerRun: undefined } });
      if (v.json) process.stdout.write(JSON.stringify(r, null, 2) + '\n');
      else {
        console.log(`[SHIELD STATUS] ${v.site}: ${r.valid ? 'VALID' : 'INVALID'} — history ${r.history.valid ? 'verifies' : 'DOES NOT verify'} (${r.history.entries} entries), state ${r.state.valid ? 'verifies' : `DOES NOT verify: ${r.state.error}`}`);
        for (const e of r.history.errors) console.log(`  - ${e}`);
        for (const b of r.active.blocks) console.log(`  BLOCK     ${b.ip} until ${b.expires_at} (offense ${b.offense}, ${b.enforced ? 'enforced' : 'not enforced'}; ${b.reasons.map(x => x.code).join(', ')})`);
        for (const c of r.active.challenges) console.log(`  CHALLENGE ${c.ip} until ${c.expires_at}`);
        for (const pd of r.active.pardons) console.log(`  PARDON    ${pd.ip} until ${pd.until}`);
        if (r.last_ingest) console.log(`  last ingest #${r.last_ingest.seq} at ${r.last_ingest.recorded_at}: ${r.last_ingest.run.accepted}/${r.last_ingest.run.events_total} events, ${r.last_ingest.incidents} incident(s), time to respond max ${r.last_ingest.response_time.max_ms} ms (target ${r.last_ingest.response_time.target_ms} ms)`);
      }
      return r.valid ? 0 : 1;
    }

    const key = privateKey(v.key);

    if (p.sub === 'ingest') {
      const secrets = [secretFrom(v.secretEnv || 'CASTLE_SHIELD_SECRET')];
      if (v.previousSecretEnv) secrets.push(secretFrom(v.previousSecretEnv));
      const res = shield.responder.ingest({ site: v.site, eventsPath: v.events, stateDir: v.stateDir, privateKeyPem: key.privateKeyPem, secrets, config, mode: v.mode, actionsOut: v.actionsOut, alertsOut: v.alertsOut, blocklistOut: v.blocklistOut, maxEventAgeHours: v.maxEventAgeHours, toolVersion: toolVersion() });
      if (v.json) process.stdout.write(JSON.stringify({ stream: res.stream, entry: { seq: res.entry.seq, entry_sha256: res.entry.entry_sha256 }, mode: res.mode, events: { total: res.total, accepted: res.accepted, rejected: res.rejected.length, duplicates: res.duplicates }, actions: res.actions, alerts: res.alerts, response_time: res.response, circuit_breaker: res.breaker, files: res.files }, null, 2) + '\n');
      else {
        console.log(`[SHIELD] ${v.site}: ${res.accepted}/${res.total} event(s) accepted, ${res.rejected.length} rejected, ${res.duplicates} duplicate(s); mode ${res.mode}${res.mode === 'monitor' ? ' (dry run: nothing enforced)' : ''}.`);
        for (const a of res.actions) console.log(`  ${a.action.toUpperCase()} ${a.ip}${a.expires_at ? ` until ${a.expires_at}` : ''} [${a.status}]${a.reasons ? ` ${a.reasons.join(', ')}` : ''}`);
        for (const a of res.alerts) console.log(JSON.stringify({ severity: a.severity, status: a.status, type: a.type, title: a.title, dedup_key: a.dedup_key }));
        console.log(`[SHIELD] time to respond: max ${res.response.max_ms} ms, p50 ${res.response.p50_ms} ms (target < ${res.response.target_ms} ms: ${res.response.met ? 'met' : 'NOT met'}).`);
        console.log(`[SHIELD] incident #${res.entry.seq} ${res.entry.entry_sha256} signed and appended; actions ${res.files.actions} (not applied to any platform).`);
      }
      return exitCodeFor(res.alerts);
    }

    if (p.sub === 'unblock') {
      const secret = (() => { try { return secretFrom(v.secretEnv || 'CASTLE_SHIELD_SECRET'); } catch (e) { if (v.secretEnv) throw e; return null; } })();
      const res = shield.responder.unblock({ site: v.site, ip: v.ip, stateDir: v.stateDir, privateKeyPem: key.privateKeyPem, config, reason: v.reason, pardonHours: v.pardonHours, secret, actionsOut: v.actionsOut, blocklistOut: v.blocklistOut });
      if (v.json) process.stdout.write(JSON.stringify({ action: res.action, entry: { seq: res.entry.seq, entry_sha256: res.entry.entry_sha256 }, actions_file: res.actionsFile }, null, 2) + '\n');
      else {
        console.log(`[SHIELD] ${res.action.ip} unblocked (${res.action.had_block ? 'block removed' : 'no active block'}${res.action.had_challenge ? ', challenge removed' : ''}); pardon until ${res.action.pardon_until || '-'}.`);
        console.log(`[SHIELD] recorded as incident #${res.entry.seq}; regenerate firewall-rules and re-apply to lift a platform block${secret ? '' : ' (blocklist.json not rewritten: no secret in the environment)'}.`);
      }
      return 0;
    }
    return err(`unhandled sub-command ${p.sub}`);
  } catch (e) {
    if (e && (e.code === 'HISTORY_INVALID' || e.code === 'SHIELD_STATE_INVALID')) { console.error(`[SHIELD SECURITY] ${e.message}. Nothing was written.`); return 1; }
    return err(e && e.message ? e.message : String(e));
  }
}

module.exports = { runShield, parseShieldArgs: parse };
