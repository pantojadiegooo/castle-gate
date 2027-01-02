/**
 * Castle Gate CLI — `castle-gate monitor <sub-command>` (continuous production monitoring).
 *
 *   monitor baseline  --site-url <https> --key <operator-private.pem> --out <baseline.json>
 *                     [--config <monitor-config.json>] [--subdomain <name>]... [--ca <pem>]
 *   monitor run       --site-url <https> --baseline <file> --state-dir <dir> --key <operator-private.pem>
 *                     [--sbom <lockfile|cyclonedx>] [--offline-intel <dir>] [--kev <file>] [--epss <file>]
 *                     [--ct crtsh | --ct-fixture <file>] [--blocklist-fixture <file>]
 *                     [--notify-webhook <https url>] [--notify-min-severity <sev>] [--alerts-out <file>]
 *                     [--rdap | --rdap-fixture <file>] [--rdap-domain <domain>] [--dkim-selector <s>]... [--rdap-accept]
 *                     (domain registration + e-mail security watch; see docs/MONITOR.md)
 *   monitor vulns     --sbom <file> --intel <osv-dir|osv-api> --state-dir <dir> --key <operator-private.pem>
 *                     [--site-url <https> | --stream <name>] [--kev <file>] [--epss <file>] [--notify-webhook <url>]
 *   monitor verify    --state-dir <dir> --pubkey <operator-public.pem> [--stream <name>] [--expect-head <sha256>]
 *   monitor remediate --repo <local clone> --advisory <id> --intel <osv-dir|osv-api> --level <C1..C6>
 *                     [--out <dir>] [--allow-npm] [--kev <file>] [--epss <file>]
 *   monitor backups   --manifest <backup-manifest.json> [--manifest-pubkey <operator-public.pem>]
 *                     [--state-dir <dir> --key <operator-private.pem> [--stream <name>]] [--alerts-out <file>]
 *                     (exists / fresh / sha256 / restore test in a temp dir; local files only)
 * Common: [--ca <pem>] [--http-port <n>] [--dns-server <ip>]... [--skip http|dns|ct|blocklist]...
 *         [--max-requests <n>] [--json]
 *
 * Exit codes: 0 clean / valid; 1 HIGH or CRITICAL alert open, history or baseline does not verify;
 * 2 MEDIUM/LOW alerts (or remediation prepared but not yet gate-PASSED); 3 CLI/config error.
 * Nothing here ever deploys, rolls back, pushes, merges or opens a PR.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { loadKey, deriveKeyId } = require('../crypto/signing-key');
const live = require('../evidence/live/live-site-probe');
const monitor = require('../monitor');
const { SEVERITIES } = require('../monitor/alerts');
const { BaselineError } = require('../monitor/baseline');

const SUBS = {
  baseline: ['siteUrl', 'key', 'out', 'config', 'subdomain', 'ca', 'httpPort', 'dnsServer', 'skip', 'maxRequests', 'json', 'ctFixture', 'ct'],
  run: ['siteUrl', 'baseline', 'baselinePubkey', 'stateDir', 'key', 'sbom', 'offlineIntel', 'kev', 'epss', 'ct', 'ctFixture', 'blocklistFixture', 'notifyWebhook', 'notifyMinSeverity', 'alertsOut', 'ca', 'httpPort', 'dnsServer', 'skip', 'maxRequests', 'json', 'osvApiUrl', 'rdap', 'rdapFixture', 'rdapDomain', 'dkimSelector', 'rdapAccept'],
  vulns: ['sbom', 'intel', 'kev', 'epss', 'stateDir', 'key', 'siteUrl', 'stream', 'notifyWebhook', 'notifyMinSeverity', 'alertsOut', 'json', 'osvApiUrl'],
  verify: ['stateDir', 'pubkey', 'stream', 'expectHead', 'json'],
  remediate: ['repo', 'advisory', 'intel', 'level', 'out', 'allowNpm', 'kev', 'epss', 'json', 'osvApiUrl'],
  backups: ['manifest', 'manifestPubkey', 'stateDir', 'key', 'stream', 'alertsOut', 'json', 'notifyWebhook', 'notifyMinSeverity'],
  help: []
};
const REQUIRED = {
  baseline: ['siteUrl', 'key', 'out'],
  run: ['siteUrl', 'baseline', 'stateDir', 'key'],
  vulns: ['sbom', 'intel', 'stateDir', 'key'],
  verify: ['stateDir', 'pubkey'],
  remediate: ['repo', 'advisory', 'intel', 'level'],
  backups: ['manifest'],
  help: []
};
const FLAGS = {
  '--site-url': ['siteUrl', 'string'], '--key': ['key', 'string'], '--pubkey': ['pubkey', 'string'], '--out': ['out', 'string'],
  '--config': ['config', 'string'], '--subdomain': ['subdomain', 'list'], '--ca': ['ca', 'string'], '--http-port': ['httpPort', 'int', 1, 65535],
  '--dns-server': ['dnsServer', 'list'], '--skip': ['skip', 'list'], '--max-requests': ['maxRequests', 'int', 5, 200], '--json': ['json', 'bool'],
  '--baseline': ['baseline', 'string'], '--baseline-pubkey': ['baselinePubkey', 'string'], '--state-dir': ['stateDir', 'string'], '--sbom': ['sbom', 'string'],
  '--offline-intel': ['offlineIntel', 'string'], '--intel': ['intel', 'string'], '--kev': ['kev', 'string'], '--epss': ['epss', 'string'],
  '--ct': ['ct', 'string'], '--ct-fixture': ['ctFixture', 'string'], '--blocklist-fixture': ['blocklistFixture', 'string'],
  '--notify-webhook': ['notifyWebhook', 'string'], '--notify-min-severity': ['notifyMinSeverity', 'string'], '--alerts-out': ['alertsOut', 'string'],
  '--stream': ['stream', 'string'], '--expect-head': ['expectHead', 'string'], '--repo': ['repo', 'string'], '--advisory': ['advisory', 'string'],
  '--level': ['level', 'string'], '--allow-npm': ['allowNpm', 'bool'], '--osv-api-url': ['osvApiUrl', 'string'],
  '--manifest': ['manifest', 'string'], '--manifest-pubkey': ['manifestPubkey', 'string'],
  '--rdap': ['rdap', 'bool'], '--rdap-fixture': ['rdapFixture', 'string'], '--rdap-domain': ['rdapDomain', 'string'], '--dkim-selector': ['dkimSelector', 'list'], '--rdap-accept': ['rdapAccept', 'bool']
};
const SKIPPABLE = new Set(['http', 'dns', 'ct', 'blocklist']);
const flagOf = (key) => Object.keys(FLAGS).find(f => FLAGS[f][0] === key);

function usage() {
  const text = fs.readFileSync(__filename, 'utf8');
  return text.slice(text.indexOf(' *   monitor baseline'), text.indexOf(" */\n\n'use strict'")).replace(/^ \* ?/gm, '');
}

function parse(argv) {
  const out = { sub: null, errors: [], v: {} };
  if (!argv.length || argv[0] === '--help' || argv[0] === '-h') { out.sub = 'help'; return out; }
  out.sub = argv[0];
  if (!SUBS[out.sub]) { out.errors.push(`Unknown monitor sub-command "${argv[0]}" (expected ${Object.keys(SUBS).join(', ')}).`); return out; }
  for (let i = 1; i < argv.length; i++) {
    let a = String(argv[i]); let inline;
    if (a.startsWith('--') && a.includes('=')) { inline = a.slice(a.indexOf('=') + 1); a = a.slice(0, a.indexOf('=')); }
    const spec = FLAGS[a];
    if (!spec) { out.errors.push(/^--?[A-Za-z]/.test(a) ? `Unknown option: "${a}".` : `Unexpected argument: "${a}".`); continue; }
    const [key, kind, lo, hi] = spec;
    if (!SUBS[out.sub].includes(key)) { out.errors.push(`${a} is not valid for "monitor ${out.sub}".`); if (kind !== 'bool' && inline === undefined) i++; continue; }
    if (kind === 'bool') { if (inline !== undefined) out.errors.push(`Option ${a} does not take a value.`); else if (out.v[key]) out.errors.push(`Option ${a} was given more than once.`); else out.v[key] = true; continue; }
    let val = inline;
    if (val === undefined) { val = argv[i + 1]; if (val === undefined || /^--?[A-Za-z]/.test(val)) { out.errors.push(`Option ${a} requires a value.`); continue; } i++; }
    if (val === '') { out.errors.push(`Option ${a} requires a non-empty value.`); continue; }
    if (kind === 'list') { out.v[key] = out.v[key] || []; if (out.v[key].includes(val)) out.errors.push(`Option ${a} was given the same value twice: "${val}".`); else out.v[key].push(val); continue; }
    if (out.v[key] !== undefined) { out.errors.push(`Option ${a} was given more than once.`); continue; }
    if (kind === 'int') { const n = /^\d+$/.test(val) ? Number(val) : NaN; if (!Number.isInteger(n) || n < lo || n > hi) { out.errors.push(`Option ${a} expects an integer between ${lo} and ${hi}, got "${val}".`); continue; } out.v[key] = n; continue; }
    out.v[key] = val;
  }
  for (const r of REQUIRED[out.sub]) if (out.v[r] === undefined) out.errors.push(`monitor ${out.sub} requires ${flagOf(r)}.`);
  for (const s of out.v.skip || []) if (!SKIPPABLE.has(s)) out.errors.push(`--skip accepts ${Array.from(SKIPPABLE).join(', ')} (got "${s}").`);
  if (out.v.ct !== undefined && out.v.ct !== 'crtsh') out.errors.push('--ct accepts only "crtsh" (online, opt-in); use --ct-fixture for a local file.');
  if (out.v.ct && out.v.ctFixture) out.errors.push('--ct and --ct-fixture are mutually exclusive.');
  if (out.v.notifyMinSeverity && !SEVERITIES.includes(String(out.v.notifyMinSeverity).toUpperCase())) out.errors.push(`--notify-min-severity must be one of ${SEVERITIES.join(', ')}.`);
  if (out.v.notifyMinSeverity && !out.v.notifyWebhook) out.errors.push('--notify-min-severity requires --notify-webhook.');
  if (out.v.level && !/^C[1-6]$/i.test(out.v.level)) out.errors.push(`--level must be C1..C6 (got "${out.v.level}").`);
  if (out.v.expectHead && !/^[0-9a-f]{64}$/.test(out.v.expectHead)) out.errors.push('--expect-head must be a 64-hex entry_sha256.');
  if (out.v.siteUrl) {
    let u = null; try { u = new URL(out.v.siteUrl); } catch (e) { /* invalid */ }
    if (!u || u.protocol !== 'https:' || u.username || u.password || !u.hostname) out.errors.push(`--site-url must be an absolute https:// URL without credentials (got "${out.v.siteUrl}").`);
  }
  if (out.sub === 'vulns' && out.v.siteUrl && out.v.stream) out.errors.push('--site-url and --stream are mutually exclusive.');
  if (out.sub === 'backups' && (!!out.v.stateDir !== !!out.v.key)) out.errors.push('monitor backups: --state-dir and --key go together (signed history of the backup checks).');
  if (out.sub === 'backups' && out.v.stream && !out.v.stateDir) out.errors.push('--stream requires --state-dir.');
  if (out.v.rdap && out.v.rdapFixture) out.errors.push('--rdap and --rdap-fixture are mutually exclusive.');
  if ((out.v.rdapDomain || out.v.dkimSelector || out.v.rdapAccept) && !out.v.rdap && !out.v.rdapFixture) out.errors.push('--rdap-domain/--dkim-selector/--rdap-accept require --rdap or --rdap-fixture.');
  if (out.v.osvApiUrl && !/^(https:\/\/|http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\/?)/.test(out.v.osvApiUrl)) out.errors.push('--osv-api-url must be https:// (http only for loopback).');
  return out;
}

function err(msg) { console.error(`[CLI ERROR] ${msg}`); return 3; }

function privateKey(p) {
  let k;
  try { k = loadKey(p); } catch (e) { throw new Error(`cannot load key ${p}: ${e.message}`); }
  if (k.type !== 'private') throw new Error(`${p} must be an Ed25519 PRIVATE key (operator signing key)`);
  if (require('crypto').createPrivateKey(k.privateKeyPem).asymmetricKeyType !== 'ed25519') throw new Error(`${p} is not an Ed25519 key`);
  return k;
}
function publicKey(p) {
  const k = loadKey(p);
  const pem = k.publicKeyPem;
  if (require('crypto').createPublicKey(pem).asymmetricKeyType !== 'ed25519') throw new Error(`${p} is not an Ed25519 key`);
  return pem;
}

function commonOpts(v) {
  // Env keys (Web Risk / Safe Browsing / URLhaus / HIBP) are read by the CLI only; library callers pass opts.env.
  const o = { version: undefined, env: process.env };
  if (v.ca) o.ca = live.internals.readLiveCa(v.ca);
  if (v.httpPort) o.httpPort = v.httpPort;
  if (v.dnsServer) o.dnsServers = v.dnsServer;
  if (v.maxRequests) o.maxRequests = v.maxRequests;
  o.skip = new Set(v.skip || []);
  if (v.ct === 'crtsh') o.ctProvider = monitor.providers.crtshProvider();
  if (v.ctFixture) o.ctProvider = monitor.providers.fixtureCtProvider(v.ctFixture);
  if (v.blocklistFixture) o.blocklistProvider = monitor.providers.fixtureBlocklistProvider(v.blocklistFixture);
  else o.blocklistProvider = monitor.providers.blocklistFromEnv();
  if (v.notifyWebhook) o.notifier = monitor.alerts.createWebhookNotifier(v.notifyWebhook, { minSeverity: (v.notifyMinSeverity || 'MEDIUM').toUpperCase(), secret: process.env.CASTLE_GATE_WEBHOOK_SECRET || null });
  return o;
}

function intelFiles(dir, v) {
  const pick = (names) => names.map(n => path.join(dir, n)).find(p => fs.existsSync(p)) || null;
  return { kev: v.kev || pick(['known_exploited_vulnerabilities.json', 'kev.json']), epss: v.epss || pick(['epss.csv', 'epss_scores-current.csv', 'epss.json']) };
}

function printAlerts(res, json) {
  if (json) { process.stdout.write(JSON.stringify({ stream: res.stream, entry: { seq: res.entry.seq, entry_sha256: res.entry.entry_sha256, merkle_root: res.entry.merkle_root, recorded_at: res.entry.recorded_at }, alerts: res.alerts, resolved: res.resolved, notification: res.notification, coverage: res.observation.site ? res.observation.site.coverage : undefined }, null, 2) + '\n'); return; }
  console.log(`[MONITOR] ${res.stream}: entry #${res.entry.seq} ${res.entry.entry_sha256} signed and appended (merkle root ${res.entry.merkle_root}).`);
  if (res.observation.site) for (const [k, s] of Object.entries(res.observation.site.coverage)) console.log(`  coverage ${k}: ${s}`);
  const shown = res.alerts.filter(a => a.severity !== 'INFO');
  console.log(`[MONITOR] ${shown.length} alert(s)${res.alerts.length - shown.length ? ` (+${res.alerts.length - shown.length} info)` : ''}, ${res.resolved.length} resolved since the last run.`);
  for (const a of res.alerts) console.log(JSON.stringify({ severity: a.severity, status: a.status, type: a.type, title: a.title, dedup_key: a.dedup_key, first_seen: a.first_seen }));
  console.log(`[MONITOR] notification: ${res.notification.delivered ? `delivered (${res.notification.count})` : res.notification.reason || res.notification.error || `not delivered (HTTP ${res.notification.status})`}`);
}

async function runMonitorCli(argv) {
  const p = parse(argv);
  if (p.errors.length) { for (const e of p.errors) console.error(`[CLI ERROR] ${e}`); console.error('Run "castle-gate monitor help" for usage.'); return 3; }
  const v = p.v;
  try {
    if (p.sub === 'help') { process.stdout.write(usage()); return 0; }

    if (p.sub === 'verify') {
      const pub = publicKey(v.pubkey);
      const r = monitor.history.verifyHistory(v.stateDir, pub, { stream: v.stream, expectHead: v.expectHead });
      if (v.json) process.stdout.write(JSON.stringify(r, null, 2) + '\n');
      else {
        for (const s of r.streams) {
          console.log(`[MONITOR VERIFY] ${s.stream}: ${s.valid ? 'VALID' : 'INVALID'} — ${s.entries} entr${s.entries === 1 ? 'y' : 'ies'}, head #${s.head_seq} ${s.head_entry_sha256 || '-'}, merkle ${s.merkle_root}`);
          for (const e of s.errors) console.log(`  - ${e}`);
        }
        if (!r.streams.length) console.log('[MONITOR VERIFY] INVALID — no history streams found.');
        console.log(`[MONITOR VERIFY] key ${deriveKeyId(pub)}`);
      }
      return r.valid ? 0 : 1;
    }

    if (p.sub === 'remediate') {
      const res = await monitor.remediate.prepareRemediation({ repo: v.repo, advisory: v.advisory, intelSource: v.intel, level: v.level.toUpperCase(), out: v.out, allowNpm: !!v.allowNpm, kevPath: v.kev, epssPath: v.epss, osvApiUrl: v.osvApiUrl });
      if (v.json) process.stdout.write(JSON.stringify(res.plan, null, 2) + '\n');
      else {
        console.log(`[REMEDIATE] ${res.plan.status}${res.plan.branch ? `: local branch ${res.plan.branch} (${res.plan.commit}) — ${res.plan.package} -> ${res.plan.target_version}` : ''}`);
        if (res.plan.files_changed) console.log(`[REMEDIATE] files changed: ${res.plan.files_changed.join(', ')}; lockfile regenerated: ${res.plan.lockfile_regenerated}; gate: ${res.plan.gate_scan && res.plan.gate_scan.gate_state}`);
        console.log(`[REMEDIATE] plan: ${path.join(res.outDir, 'remediation-plan.json')}${res.plan.branch ? `; PR description: ${path.join(res.outDir, 'PR-DESCRIPTION.md')}` : ''}`);
        console.log('[REMEDIATE] Nothing was pushed, merged or deployed. Opening the draft PR is a separate step for the owner to approve.');
      }
      return res.exitCode;
    }

    if (p.sub === 'backups') {
      const res = monitor.backupCheck.runBackupCheck({ manifestPath: v.manifest, publicKeyPem: v.manifestPubkey ? publicKey(v.manifestPubkey) : null });
      let alerts = res.alerts; let resolved = []; let entry = null; const stream = v.stream || 'backups';
      if (v.stateDir) {
        const key = privateKey(v.key);
        const previous = monitor.history.loadVerifiedEntries(v.stateDir, stream, monitor.history.publicPemOf(key.privateKeyPem)).filter(e => e.kind === 'backup-check');
        const nowIso = res.observation.checked_at;
        alerts = monitor.alerts.annotate(res.alerts, previous, stream, nowIso);
        resolved = monitor.alerts.resolvedSince(alerts, previous);
        entry = monitor.history.appendEntry(v.stateDir, stream, { kind: 'backup-check', observation: { ...res.observation, resolved_alerts: resolved }, alerts }, key.privateKeyPem);
      }
      const notifier = v.notifyWebhook ? monitor.alerts.createWebhookNotifier(v.notifyWebhook, { minSeverity: (v.notifyMinSeverity || 'MEDIUM').toUpperCase(), secret: process.env.CASTLE_GATE_WEBHOOK_SECRET || null }) : null;
      const notification = notifier && entry ? await notifier.notify(stream, alerts) : { delivered: false, reason: notifier ? 'notifications need --state-dir (new/escalated status comes from the signed history)' : 'no notifier configured (opt-in --notify-webhook)' };
      if (v.alertsOut) monitor.writeAlertsFile(v.alertsOut, { schema: 'castle-gate/monitor-alerts/v1', stream, entry_seq: entry ? entry.seq : null, entry_sha256: entry ? entry.entry_sha256 : null, generated_at: res.observation.checked_at, alerts, resolved });
      if (v.json) process.stdout.write(JSON.stringify({ stream, entry: entry ? { seq: entry.seq, entry_sha256: entry.entry_sha256 } : null, result: res.observation, alerts, resolved, notification }, null, 2) + '\n');
      else {
        for (const b of res.observation.backups) console.log(`[BACKUPS] ${b.status.padEnd(10)} ${b.name} (${b.kind})${b.reasons.length ? ` — ${b.reasons.join('; ')}` : ''}`);
        console.log(`[BACKUPS] manifest ${res.observation.manifest_signed ? 'signature verified' : (res.observation.manifest_signature_present ? 'signed but NOT verified (pass --manifest-pubkey)' : 'unsigned')}; ${alerts.length} alert(s).${entry ? ` Signed history ${stream} #${entry.seq} ${entry.entry_sha256}.` : ''}`);
        for (const a of alerts) console.log(JSON.stringify({ severity: a.severity, type: a.type, title: a.title }));
      }
      return monitor.exitCodeFor(alerts);
    }

    const key = privateKey(v.key);
    const common = commonOpts(v);

    if (p.sub === 'baseline') {
      let config = {};
      if (v.config) { try { config = JSON.parse(fs.readFileSync(v.config, 'utf8')); } catch (e) { return err(`--config ${v.config}: ${e.message}`); } }
      if (v.subdomain) config.subdomains = Array.from(new Set((config.subdomains || []).concat(v.subdomain)));
      const { doc, observation } = await monitor.createBaseline({ ...common, siteUrl: v.siteUrl, config, privateKeyPem: key.privateKeyPem });
      if (fs.existsSync(v.out)) return err(`${v.out} already exists; Castle Gate does not overwrite a baseline (approve a new one with a new file name).`);
      fs.writeFileSync(v.out, JSON.stringify(doc, null, 2) + '\n', { encoding: 'utf8', flag: 'wx' });
      if (v.json) process.stdout.write(JSON.stringify({ baseline: v.out, key_id: doc.key_id, observation_sha256: doc.baseline.observation_sha256, coverage: observation.coverage }, null, 2) + '\n');
      else {
        console.log(`[MONITOR] baseline for ${observation.site_url} signed (${doc.key_id}) -> ${v.out}`);
        for (const [k, s] of Object.entries(observation.coverage)) console.log(`  coverage ${k}: ${s}`);
        console.log(`  pages: ${observation.pages.map(pg => pg.path).join(', ')}; scripts in inventory: ${observation.script_inventory.length}; resources hashed: ${observation.resources.filter(r => r.fetched).length}`);
      }
      return 0;
    }

    if (p.sub === 'run') {
      let intelOpts = {};
      if (v.sbom) {
        if (!v.offlineIntel && !v.osvApiUrl) return err('--sbom needs --offline-intel <dir> (OSV dump) for the vulnerability watch.');
        const f = v.offlineIntel ? intelFiles(v.offlineIntel, v) : { kev: v.kev, epss: v.epss };
        intelOpts = { sbomPath: v.sbom, intelSource: v.offlineIntel || 'osv-api', osvApiUrl: v.osvApiUrl, kevPath: f.kev, epssPath: f.epss };
      } else if (v.offlineIntel || v.kev || v.epss) return err('--offline-intel/--kev/--epss require --sbom.');
      let basePub;
      if (v.baselinePubkey) basePub = publicKey(v.baselinePubkey);
      if (v.rdap || v.rdapFixture) {
        const dw = monitor.domainWatch;
        common.domainWatch = { provider: v.rdapFixture ? dw.fixtureProvider(v.rdapFixture) : dw.rdapHttpProvider(), domain: v.rdapDomain || dw.registrableDomain(new URL(v.siteUrl).hostname), dkimSelectors: v.dkimSelector || [], accept: !!v.rdapAccept };
      }
      const res = await monitor.runSiteMonitor({ ...common, ...intelOpts, siteUrl: v.siteUrl, baselinePath: v.baseline, baselinePublicKeyPem: basePub, stateDir: v.stateDir, privateKeyPem: key.privateKeyPem });
      const alertsFile = v.alertsOut || path.join(monitor.history.streamDir(v.stateDir, res.stream), 'alerts-latest.json');
      monitor.writeAlertsFile(alertsFile, { schema: 'castle-gate/monitor-alerts/v1', stream: res.stream, entry_seq: res.entry.seq, entry_sha256: res.entry.entry_sha256, generated_at: res.entry.recorded_at, alerts: res.alerts, resolved: res.resolved });
      printAlerts(res, v.json);
      if (!v.json) console.log(`[MONITOR] alerts written to ${alertsFile}. No alert triggers a deploy or rollback.`);
      return monitor.exitCodeFor(res.alerts);
    }

    if (p.sub === 'vulns') {
      const stream = v.stream || (v.siteUrl ? monitor.history.streamFor(v.siteUrl) : `sbom-${path.basename(path.resolve(v.sbom, '..')).toLowerCase().replace(/[^a-z0-9._-]+/g, '-') || 'default'}`);
      const res = await monitor.runVulnsOnly({ sbomPath: v.sbom, intelSource: v.intel, osvApiUrl: v.osvApiUrl, kevPath: v.kev, epssPath: v.epss, stateDir: v.stateDir, privateKeyPem: key.privateKeyPem, stream, notifier: common.notifier });
      const alertsFile = v.alertsOut || path.join(monitor.history.streamDir(v.stateDir, res.stream), 'vuln-alerts-latest.json');
      monitor.writeAlertsFile(alertsFile, { schema: 'castle-gate/monitor-alerts/v1', stream: res.stream, entry_seq: res.entry.seq, entry_sha256: res.entry.entry_sha256, generated_at: res.entry.recorded_at, new_keys: res.observation.vulns.new_keys, alerts: res.alerts, resolved: res.resolved });
      printAlerts(res, v.json);
      return monitor.exitCodeFor(res.alerts);
    }
    return err(`unhandled sub-command ${p.sub}`);
  } catch (e) {
    if (e && e.code === 'HISTORY_INVALID') { console.error(`[MONITOR SECURITY] ${e.message}. Nothing was appended. Investigate the state directory (castle-gate monitor verify).`); return 1; }
    if (e instanceof BaselineError) { console.error(`[MONITOR SECURITY] ${e.message}`); return 1; }
    if (e instanceof monitor.backupCheck.BackupCheckError && /signature|key_id|not signed/.test(e.message)) { console.error(`[MONITOR SECURITY] ${e.message}`); return 1; }
    return err(e && e.message ? e.message : String(e));
  }
}

module.exports = { runMonitorCli, parseMonitorArgs: parse };
