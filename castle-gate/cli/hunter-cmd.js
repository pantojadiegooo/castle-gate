/**
 * Castle Gate CLI — `castle-gate hunter <sub-command>` (Castle Hunter: authorized, non-destructive
 * attack-surface testing of client sites; see docs/HUNTER.md).
 *
 *   hunter authorize  --key <operator-private.pem> --trust-ring <ring.json> --client <name>
 *                     --host <hostname[:port]>... --families <all|f1,f2,...> --window <HH:MM-HH:MM>
 *                     --time-zone <IANA zone> --expires-days <1..365> --client-authorization <signed doc>
 *                     --out <scope.json> [--wildcard-host <*.domain>]... [--subdomain <name>]...
 *                     [--client-authorization-ref <text>] [--max-rps <0.05..5>] [--max-requests <10..1000>]
 *                     [--max-run-seconds <60..14400>]
 *   hunter run        --scope <scope.json> --trust-ring <ring.json> --state-dir <dir> --key <operator-private.pem>
 *                     [--target <hostname[:port]>]... [--family <id>]... [--client-authorization <doc>]
 *                     [--ca <pem>] [--fix-repo <hostname[:port]>=<abs path>]... [--security-contact <mailto:|https:>]
 *                     [--gate-level <C1..C6>] [--skip-gate-scan] [--expectations <signed expectations.json>]
 *                     [--dns-server <ip>]... [--allow-loopback-for-tests] [--json]
 *   hunter verify-log --state-dir <dir> --pubkey <operator-public.pem> [--stream <name>] [--expect-head <sha256>] [--json]
 *   hunter stop       --state-dir <dir> [--reason <text>]
 *   hunter lessons    --state-dir <dir> --pubkey <operator-public.pem>                (list proposed lessons)
 *   hunter lessons    --state-dir <dir> --key <operator-private.pem> --approve <lesson id>... --out <file>
 *                                                                                    (export approved, signed, tighten-only)
 *
 * Exit codes: 0 clean / valid; 1 HIGH or CRITICAL finding, or a log that does not verify;
 * 2 MEDIUM/LOW findings or a run that stopped early (429/503/5xx/kill switch/window/caps);
 * 3 CLI/config error or a REFUSED hunt (no valid scope, out of window, kill switch, host not in scope,
 * non-public address). Nothing here ever pushes, merges, deploys or sends a non-GET/HEAD/OPTIONS request.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { loadKey, deriveKeyId } = require('../crypto/signing-key');
const { resolveApproverTrustRing } = require('../policy/approver-trust-ring');
const hunter = require('../hunter');

const SUBS = {
  authorize: ['key', 'trustRing', 'client', 'host', 'wildcardHost', 'subdomain', 'families', 'window', 'timeZone', 'expiresDays', 'clientAuthorization', 'clientAuthorizationRef', 'maxRps', 'maxRequests', 'maxRunSeconds', 'out', 'json'],
  run: ['scope', 'trustRing', 'stateDir', 'key', 'target', 'family', 'clientAuthorization', 'ca', 'fixRepo', 'securityContact', 'gateLevel', 'skipGateScan', 'expectations', 'dnsServer', 'allowLoopbackForTests', 'json'],
  'verify-log': ['stateDir', 'pubkey', 'stream', 'expectHead', 'json'],
  stop: ['stateDir', 'reason'],
  lessons: ['stateDir', 'pubkey', 'key', 'approve', 'out', 'json'],
  help: []
};
const REQUIRED = {
  authorize: ['key', 'trustRing', 'client', 'host', 'families', 'window', 'timeZone', 'expiresDays', 'clientAuthorization', 'out'],
  run: ['scope', 'trustRing', 'stateDir', 'key'],
  'verify-log': ['stateDir', 'pubkey'],
  stop: ['stateDir'],
  lessons: ['stateDir'],
  help: []
};
const FLAGS = {
  '--key': ['key', 'string'], '--pubkey': ['pubkey', 'string'], '--trust-ring': ['trustRing', 'string'], '--client': ['client', 'string'],
  '--host': ['host', 'list'], '--wildcard-host': ['wildcardHost', 'list'], '--subdomain': ['subdomain', 'list'], '--families': ['families', 'string'],
  '--window': ['window', 'string'], '--time-zone': ['timeZone', 'string'], '--expires-days': ['expiresDays', 'int', 1, 365],
  '--client-authorization': ['clientAuthorization', 'string'], '--client-authorization-ref': ['clientAuthorizationRef', 'string'],
  '--max-rps': ['maxRps', 'number', 0.05, 5], '--max-requests': ['maxRequests', 'int', 10, 1000], '--max-run-seconds': ['maxRunSeconds', 'int', 60, 14400],
  '--out': ['out', 'string'], '--json': ['json', 'bool'], '--scope': ['scope', 'string'], '--state-dir': ['stateDir', 'string'],
  '--target': ['target', 'list'], '--family': ['family', 'list'], '--ca': ['ca', 'string'], '--fix-repo': ['fixRepo', 'list'],
  '--security-contact': ['securityContact', 'string'], '--gate-level': ['gateLevel', 'string'], '--skip-gate-scan': ['skipGateScan', 'bool'],
  '--expectations': ['expectations', 'string'], '--dns-server': ['dnsServer', 'list'], '--allow-loopback-for-tests': ['allowLoopbackForTests', 'bool'],
  '--stream': ['stream', 'string'], '--expect-head': ['expectHead', 'string'], '--reason': ['reason', 'string'], '--approve': ['approve', 'list']
};
const flagOf = (key) => Object.keys(FLAGS).find(f => FLAGS[f][0] === key);

function usage() {
  const text = fs.readFileSync(__filename, 'utf8');
  return text.slice(text.indexOf(' *   hunter authorize'), text.indexOf(" */\n\n'use strict'")).replace(/^ \* ?/gm, '');
}

function parse(argv) {
  const out = { sub: null, errors: [], v: {} };
  if (!argv.length || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') { out.sub = 'help'; return out; }
  out.sub = argv[0];
  if (!SUBS[out.sub]) { out.errors.push(`Unknown hunter sub-command "${argv[0]}" (expected ${Object.keys(SUBS).join(', ')}).`); return out; }
  for (let i = 1; i < argv.length; i++) {
    let a = String(argv[i]); let inline;
    if (a.startsWith('--') && a.includes('=')) { inline = a.slice(a.indexOf('=') + 1); a = a.slice(0, a.indexOf('=')); }
    const spec = FLAGS[a];
    if (!spec) { out.errors.push(/^--?[A-Za-z]/.test(a) ? `Unknown option: "${a}".` : `Unexpected argument: "${a}".`); continue; }
    const [key, kind, lo, hi] = spec;
    if (!SUBS[out.sub].includes(key)) { out.errors.push(`${a} is not valid for "hunter ${out.sub}".`); if (kind !== 'bool' && inline === undefined) i++; continue; }
    if (kind === 'bool') { if (inline !== undefined) out.errors.push(`Option ${a} does not take a value.`); else if (out.v[key]) out.errors.push(`Option ${a} was given more than once.`); else out.v[key] = true; continue; }
    let val = inline;
    if (val === undefined) { val = argv[i + 1]; if (val === undefined || /^--[A-Za-z]/.test(val)) { out.errors.push(`Option ${a} requires a value.`); continue; } i++; }
    if (val === '') { out.errors.push(`Option ${a} requires a non-empty value.`); continue; }
    if (kind === 'list') { out.v[key] = out.v[key] || []; if (out.v[key].includes(val)) out.errors.push(`Option ${a} was given the same value twice: "${val}".`); else out.v[key].push(val); continue; }
    if (out.v[key] !== undefined) { out.errors.push(`Option ${a} was given more than once.`); continue; }
    if (kind === 'int' || kind === 'number') {
      const n = kind === 'int' ? (/^\d+$/.test(val) ? Number(val) : NaN) : (/^\d+(\.\d+)?$/.test(val) ? Number(val) : NaN);
      if (!Number.isFinite(n) || n < lo || n > hi) { out.errors.push(`Option ${a} expects a ${kind === 'int' ? 'integer' : 'number'} between ${lo} and ${hi}, got "${val}".`); continue; }
      out.v[key] = n; continue;
    }
    out.v[key] = val;
  }
  for (const r of REQUIRED[out.sub]) if (out.v[r] === undefined) out.errors.push(`hunter ${out.sub} requires ${flagOf(r)}.`);
  if (out.v.window && !/^([01]\d|2[0-3]):[0-5]\d-(([01]\d|2[0-3]):[0-5]\d|24:00)$/.test(out.v.window)) out.errors.push('--window must be HH:MM-HH:MM (end may be 24:00).');
  if (out.v.gateLevel && !/^C[1-6]$/i.test(out.v.gateLevel)) out.errors.push(`--gate-level must be C1..C6 (got "${out.v.gateLevel}").`);
  if (out.v.expectHead && !/^[0-9a-f]{64}$/.test(out.v.expectHead)) out.errors.push('--expect-head must be a 64-hex entry_sha256.');
  if (out.v.securityContact && !/^(mailto:[^\s@]+@[^\s@]+|https:\/\/\S+)$/.test(out.v.securityContact)) out.errors.push('--security-contact must be mailto:<address> or https://<url>.');
  for (const fr of out.v.fixRepo || []) { const m = /^([^=]+)=(.+)$/.exec(fr); if (!m || !path.isAbsolute(m[2])) out.errors.push(`--fix-repo must be <hostname[:port]>=<absolute path> (got "${fr}").`); }
  if (out.sub === 'lessons') {
    if (out.v.approve || out.v.out || out.v.key) {
      if (!out.v.approve || !out.v.out || !out.v.key) out.errors.push('hunter lessons export needs --approve <id>... --key <operator key> --out <file> together.');
      if (out.v.pubkey) out.errors.push('--pubkey is for listing; exporting uses --key.');
    } else if (!out.v.pubkey) out.errors.push('hunter lessons requires --pubkey (list) or --approve/--key/--out (export).');
  }
  if (out.sub === 'run' && (out.v.securityContact || out.v.gateLevel || out.v.skipGateScan || out.v.expectations) && !out.v.fixRepo) out.errors.push('--security-contact/--gate-level/--skip-gate-scan/--expectations only apply with --fix-repo.');
  return out;
}

function err(msg) { console.error(`[CLI ERROR] ${msg}`); return 3; }

function privateKey(p) {
  const k = loadKey(p);
  if (k.type !== 'private' || crypto.createPrivateKey(k.privateKeyPem).asymmetricKeyType !== 'ed25519') throw new Error(`${p} must be an Ed25519 PRIVATE key`);
  return k;
}
function publicKey(p) {
  const k = loadKey(p);
  if (crypto.createPublicKey(k.publicKeyPem).asymmetricKeyType !== 'ed25519') throw new Error(`${p} is not an Ed25519 key`);
  return k.publicKeyPem;
}
function trustRing(p) {
  const r = resolveApproverTrustRing(p);
  if (!r || !r.approvers.length) throw new Error(`--trust-ring ${p} has no approvers (fail-closed)`);
  return r;
}
function readRegular(p, flag) {
  const st = fs.lstatSync(p);
  if (!st.isFile() || st.size > 64 * 1024 * 1024) throw new Error(`${flag} ${p} must be a regular file under 64 MiB`);
  return fs.readFileSync(p);
}

async function runHunterCli(argv) {
  const p = parse(argv);
  if (p.errors.length) { for (const e of p.errors) console.error(`[CLI ERROR] ${e}`); console.error('Run "castle-gate hunter help" for usage.'); return 3; }
  const v = p.v;
  try {
    if (p.sub === 'help') { process.stdout.write(usage()); return 0; }

    if (p.sub === 'stop') {
      const r = hunter.engageKillSwitch(v.stateDir, v.reason);
      console.log(`[HUNTER] kill switch ${r.created ? 'engaged' : 'already engaged'}: ${r.path}. Running hunts stop before their next request; new hunts are refused until it is deleted.`);
      return 0;
    }

    if (p.sub === 'verify-log') {
      const pub = publicKey(v.pubkey);
      const r = hunter.verifyLogs(v.stateDir, pub, { stream: v.stream, expectHead: v.expectHead });
      if (v.json) process.stdout.write(JSON.stringify(r, null, 2) + '\n');
      else {
        for (const s of r.streams) { console.log(`[HUNTER VERIFY] ${s.stream}: ${s.valid ? 'VALID' : 'INVALID'} — ${s.entries} entries, head ${s.head_entry_sha256 || '-'}, merkle ${s.merkle_root}`); for (const e of s.errors) console.log(`  - ${e}`); }
        if (!r.streams.length) console.log('[HUNTER VERIFY] INVALID — no log streams found.');
        console.log(`[HUNTER VERIFY] key ${deriveKeyId(pub)}`);
      }
      return r.valid ? 0 : 1;
    }

    if (p.sub === 'lessons') {
      if (v.pubkey) {
        const list = hunter.lessons.listLessons(v.stateDir, publicKey(v.pubkey));
        if (v.json) process.stdout.write(JSON.stringify(list, null, 2) + '\n');
        else { console.log(`[HUNTER LESSONS] ${list.length} proposed lesson(s) (signature chain verified). Approve with: hunter lessons --approve <id> --key <operator key> --out <file>`); for (const l of list) console.log(`  ${l.lesson_id}  ${JSON.stringify(l.expectation)}  from ${l.learned_from.finding_type}@${l.learned_from.host} (${l.learned_from.severity})`); }
        return 0;
      }
      const doc = hunter.lessons.exportExpectations({ stateDir: v.stateDir, privateKeyPem: privateKey(v.key).privateKeyPem, approve: v.approve });
      fs.writeFileSync(v.out, JSON.stringify(doc, null, 2) + '\n', { flag: 'wx' });
      console.log(`[HUNTER LESSONS] ${doc.expectations.length} approved expectation(s) signed (${doc.operator.key_id}) -> ${v.out}. Tighten-only: consumers reject any kind that relaxes policy.`);
      return 0;
    }

    if (p.sub === 'authorize') {
      const key = privateKey(v.key);
      const ring = trustRing(v.trustRing);
      const [start, end] = v.window.split('-');
      const doc = hunter.scope.createScope({
        client: v.client, hosts: v.host, wildcardHosts: v.wildcardHost, subdomains: v.subdomain,
        families: v.families === 'all' ? 'all' : v.families.split(',').map(s => s.trim()).filter(Boolean),
        window: { start, end, time_zone: v.timeZone }, expiresDays: v.expiresDays,
        limits: { ...hunter.scope.DEFAULT_LIMITS, ...(v.maxRps !== undefined ? { max_requests_per_second: v.maxRps } : {}), ...(v.maxRequests !== undefined ? { max_requests_per_run: v.maxRequests } : {}), ...(v.maxRunSeconds !== undefined ? { max_run_seconds: v.maxRunSeconds } : {}) },
        clientAuthorizationBytes: readRegular(v.clientAuthorization, '--client-authorization'), clientAuthorizationReference: v.clientAuthorizationRef, privateKeyPem: key.privateKeyPem
      });
      const check = hunter.scope.validateScope(doc, { trustRing: ring });
      if (!check.valid) return err(`the signed scope does not validate against --trust-ring: ${check.reason}`);
      fs.writeFileSync(v.out, JSON.stringify(doc, null, 2) + '\n', { flag: 'wx' });
      if (v.json) process.stdout.write(JSON.stringify({ scope: v.out, scope_id: doc.scope_id, operator: check.operator, expires_at: doc.expires_at }, null, 2) + '\n');
      else console.log(`[HUNTER] scope ${doc.scope_id} for "${doc.client.name}" signed by ${check.operator.name} (${check.operator.role}, ${doc.operator.key_id}) -> ${v.out}\n  hosts: ${doc.hosts.join(', ')}; families: ${doc.families.length}; window ${doc.window.start}-${doc.window.end} ${doc.window.time_zone}; expires ${doc.expires_at}`);
      return 0;
    }

    if (p.sub === 'run') {
      const key = privateKey(v.key);
      const ring = trustRing(v.trustRing);
      const scope = hunter.scope.loadScopeFile(v.scope);
      const fixRepos = {};
      for (const fr of v.fixRepo || []) { const i = fr.indexOf('='); fixRepos[fr.slice(0, i).toLowerCase()] = fr.slice(i + 1); }
      let expectations;
      if (v.expectations) expectations = hunter.lessons.loadExpectations(JSON.parse(readRegular(v.expectations, '--expectations').toString('utf8')), ring);
      let ca;
      if (v.ca) ca = require('../evidence/live/live-site-probe').internals.readLiveCa(v.ca).certs.map(c => c.pem);
      if (ca) { const tls = require('tls'); ca = (typeof tls.getCACertificates === 'function' ? tls.getCACertificates('default') : tls.rootCertificates).concat(ca); }
      if (v.allowLoopbackForTests) console.error('[HUNTER] TEST MODE: loopback targets allowed (--allow-loopback-for-tests); private and link-local ranges stay refused.');
      let report;
      try {
        report = await hunter.runHunt({
          scope, trustRing: ring, stateDir: v.stateDir, privateKeyPem: key.privateKeyPem, targets: v.target, families: v.family,
          clientAuthorizationBytes: v.clientAuthorization ? readRegular(v.clientAuthorization, '--client-authorization') : undefined,
          ca, fixRepos, securityContact: v.securityContact, gateLevel: (v.gateLevel || 'C2').toUpperCase(), skipGateScan: !!v.skipGateScan, expectations,
          dnsServers: v.dnsServer, allowLoopbackForTests: !!v.allowLoopbackForTests
        });
      } catch (e) {
        if (e instanceof hunter.HuntRefused) { console.error(`[HUNTER REFUSED] ${e.message}. No request was sent.`); return 3; }
        throw e;
      }
      const s = report.summary;
      if (v.json) process.stdout.write(JSON.stringify({ run_stream: report.run_stream, report: report.report_path, log_head: report.log_head, summary: s }, null, 2) + '\n');
      else {
        console.log(`[HUNTER] run ${report.run_stream}: ${s.requests_sent} request(s) (${Object.entries(s.methods).map(([m, n]) => `${m} ${n}`).join(', ') || 'none'}), ${s.findings} finding(s)${s.stopped ? `, STOPPED (${s.stopped})` : ''}.`);
        for (const f of report.findings) console.log(`  ${f.severity.padEnd(8)} ${f.type.padEnd(30)} ${f.host}${f.path ? ` ${f.path}` : ''}`);
        for (const fx of s.fixes) for (const b of fx.branches) console.log(`[HUNTER] fix ${b.status}: LOCAL branch ${b.branch} (${fx.host}) — not pushed.`);
        if (s.lessons_proposed.length) console.log(`[HUNTER] ${s.lessons_proposed.length} lesson(s) proposed; review with "hunter lessons".`);
        console.log(`[HUNTER] signed log head ${report.log_head.entry_sha256}; report ${report.report_path}`);
      }
      return hunter.exitCodeFor(report);
    }
    return err(`unhandled sub-command ${p.sub}`);
  } catch (e) {
    if (e && e.code === 'HISTORY_INVALID') { console.error(`[HUNTER SECURITY] ${e.message}. Nothing was appended.`); return 1; }
    return err(e && e.message ? e.message : String(e));
  }
}

module.exports = { runHunterCli, parseHunterArgs: parse };
