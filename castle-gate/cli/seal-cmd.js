/**
 * Castle Gate CLI — `castle-gate seal <issue|verify|widget|page>`
 *
 * Exit codes (same fail-closed contract as the rest of the CLI):
 *   0 PROTECTED (issue/verify) or utility success (widget/page)
 *   1 SUSPENDED or INVALID / NOT VERIFIED
 *   2 ATTENTION
 *   3 CLI/configuration error (unknown flag, missing value, unreadable input, crash)
 */

'use strict';

const fs = require('fs');
const path = require('path');
const seal = require('../seal');

const EXIT = { OK: 0, BAD: 1, HELD: 2, CLI: 3 };

const USAGE = `
castle-gate seal — verifiable "Protegido por Castle Gate" seal

  seal issue   --site <https origin> --cert <release-certificate.json> --gate-key <gate-public.pem>
               --monitor <monitor-state.json> --monitor-key <monitor-public.pem>
               --key <seal-authority-private.pem> --log <transparency.jsonl> --out <statement.json>
               [--project <name>] [--valid-hours <1..48>] [--max-observation-age-hours <1..168>]
               [--authority-url <https origin>] [--publish-dir <dir>] [--json]
      Derives the status (PROTECTED / ATTENTION / SUSPENDED) from the verified inputs — it can
      never be chosen — signs it, appends it to the transparency log and writes the statement.
      --publish-dir also writes <dir>/v1/<host>.json and <dir>/v/<host>.html for static hosting.

  seal verify  --statement <statement.json> --authority-key <authority-public.pem> --site <https origin>
               [--log <transparency.jsonl> [--log-head <head.json>]] [--json]
      Offline: pinned-key signature, origin binding, expiry (<= 48 h), status and log inclusion.

  seal widget  --authority <https origin> --authority-key <authority-public.pem> --out-dir <dir>
               [--style default|guardian]
      Builds seal.js (authority + key pinned), seal.svg and an embed snippet with SRI.
      --style guardian: expanded card with the dragon-guard mark ("Sitio vigilado por Castle Gate").

  seal page    --statement <statement.json> --authority-key <authority-public.pem> --site <https origin> --out <page.html>
      Static public verification page (only for a statement that verifies).

Exit: 0 PROTECTED / success; 1 SUSPENDED / INVALID; 2 ATTENTION; 3 usage or input error.
`;

/**
 * Strict sub-command argument parser: unknown flags, positional arguments, duplicates, missing
 * values and out-of-range numbers are errors.
 * @param {string[]} args
 * @param {Object} specs { '--flag': { key, kind: 'string'|'bool'|'number'|'int', range?: [min,max], required?: bool } }
 */
function parseSubArgs(args, specs) {
  const out = { errors: [], help: false };
  const seen = new Set();
  for (const spec of Object.values(specs)) out[spec.key] = spec.kind === 'bool' ? false : null;
  for (let i = 0; i < args.length; i++) {
    let arg = String(args[i]);
    let inline;
    if (arg === '--help' || arg === '-h') { out.help = true; continue; }
    if (arg.startsWith('--') && arg.includes('=')) { inline = arg.slice(arg.indexOf('=') + 1); arg = arg.slice(0, arg.indexOf('=')); }
    const spec = specs[arg];
    if (!spec) { out.errors.push(/^--?[A-Za-z]/.test(arg) ? `Unknown option: "${arg}".` : `Unexpected argument: "${arg}".`); continue; }
    if (seen.has(spec.key)) { out.errors.push(`Option ${arg} given more than once.`); continue; }
    seen.add(spec.key);
    if (spec.kind === 'bool') {
      if (inline !== undefined) out.errors.push(`Option ${arg} does not take a value.`);
      else out[spec.key] = true;
      continue;
    }
    let value = inline;
    if (value === undefined) {
      const next = args[i + 1];
      if (next === undefined || /^--?[A-Za-z]/.test(String(next))) { out.errors.push(`Option ${arg} requires a value.`); continue; }
      value = String(next);
      i++;
    }
    if (value === '') { out.errors.push(`Option ${arg} requires a non-empty value.`); continue; }
    if (spec.kind === 'number' || spec.kind === 'int') {
      const n = Number(value);
      if (!/^-?\d+(\.\d+)?$/.test(value) || !Number.isFinite(n) || (spec.kind === 'int' && !Number.isInteger(n))) {
        out.errors.push(`Option ${arg} expects a number (got "${value}").`); continue;
      }
      if (spec.range && (n < spec.range[0] || n > spec.range[1])) { out.errors.push(`Option ${arg} must be between ${spec.range[0]} and ${spec.range[1]}.`); continue; }
      out[spec.key] = n;
    } else {
      out[spec.key] = value;
    }
  }
  if (!out.help) {
    for (const [flag, spec] of Object.entries(specs)) {
      if (spec.required && (out[spec.key] === null || out[spec.key] === false)) out.errors.push(`Missing required option ${flag}.`);
    }
  }
  return out;
}

function cliError(msg) {
  console.error(`[CLI ERROR] ${msg}`);
  return EXIT.CLI;
}

function readJsonFile(file, label) {
  if (!fs.existsSync(file) || !fs.statSync(file).isFile()) throw new seal.SealError(`${label} not found: ${file}`, 'INPUT');
  if (fs.statSync(file).size > 8 * 1024 * 1024) throw new seal.SealError(`${label} is too large.`, 'INPUT');
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { throw new seal.SealError(`${label} is not valid JSON.`, 'INPUT'); }
}

function exitForStatus(status) {
  if (status === 'PROTECTED') return EXIT.OK;
  if (status === 'ATTENTION') return EXIT.HELD;
  return EXIT.BAD;
}

const ISSUE_SPECS = {
  '--site': { key: 'site', kind: 'string', required: true },
  '--cert': { key: 'cert', kind: 'string', required: true },
  '--gate-key': { key: 'gateKey', kind: 'string', required: true },
  '--monitor': { key: 'monitor', kind: 'string', required: true },
  '--monitor-key': { key: 'monitorKey', kind: 'string', required: true },
  '--key': { key: 'key', kind: 'string', required: true },
  '--log': { key: 'log', kind: 'string', required: true },
  '--out': { key: 'out', kind: 'string', required: true },
  '--project': { key: 'project', kind: 'string' },
  '--valid-hours': { key: 'validHours', kind: 'number', range: [1, 48] },
  '--max-observation-age-hours': { key: 'maxObsAge', kind: 'number', range: [1, 168] },
  '--authority-url': { key: 'authorityUrl', kind: 'string' },
  '--publish-dir': { key: 'publishDir', kind: 'string' },
  '--json': { key: 'json', kind: 'bool' }
};

const VERIFY_SPECS = {
  '--statement': { key: 'statement', kind: 'string', required: true },
  '--authority-key': { key: 'authorityKey', kind: 'string', required: true },
  '--site': { key: 'site', kind: 'string', required: true },
  '--log': { key: 'log', kind: 'string' },
  '--log-head': { key: 'logHead', kind: 'string' },
  '--json': { key: 'json', kind: 'bool' }
};

const WIDGET_SPECS = {
  '--authority': { key: 'authority', kind: 'string', required: true },
  '--authority-key': { key: 'authorityKey', kind: 'string', required: true },
  '--out-dir': { key: 'outDir', kind: 'string', required: true },
  '--style': { key: 'style', kind: 'string' }
};

const PAGE_SPECS = {
  '--statement': { key: 'statement', kind: 'string', required: true },
  '--authority-key': { key: 'authorityKey', kind: 'string', required: true },
  '--site': { key: 'site', kind: 'string', required: true },
  '--out': { key: 'out', kind: 'string', required: true }
};

function cmdIssue(a, now) {
  const monitorState = readJsonFile(a.monitor, 'Monitor state');
  const authorityPriv = seal.loadPrivateKeyPem(a.key);
  const res = seal.issueSealStatement({
    site: a.site,
    certificatePath: a.cert,
    gatePublicKeyPem: seal.loadPublicKeyPem(a.gateKey),
    monitorState,
    monitorPublicKeyPem: seal.loadPublicKeyPem(a.monitorKey),
    authorityPrivateKeyPem: authorityPriv,
    logPath: a.log,
    project: a.project,
    validityHours: a.validHours,
    maxObservationAgeHours: a.maxObsAge,
    authorityBaseUrl: a.authorityUrl,
    now
  });
  const body = JSON.stringify(res.envelope, null, 2) + '\n';
  fs.mkdirSync(path.dirname(path.resolve(a.out)), { recursive: true });
  seal.writeFileAtomic(a.out, body);
  if (a.publishDir) {
    const name = seal.originFileName(res.statement.site.origin);
    fs.mkdirSync(path.join(a.publishDir, 'v1'), { recursive: true });
    fs.mkdirSync(path.join(a.publishDir, 'v'), { recursive: true });
    seal.writeFileAtomic(path.join(a.publishDir, 'v1', `${name}.json`), body);
    seal.writeFileAtomic(path.join(a.publishDir, 'v', `${name}.html`), seal.page.renderVerificationPage(res));
  }
  if (a.json) {
    console.log(JSON.stringify({ status: res.status, reasons: res.reasons, statement_sha256: res.statement_sha256, sequence: res.statement.sequence, log_index: res.entry.index, expires_at: res.statement.expires_at, diagnostics: res.diagnostics }, null, 2));
  } else {
    console.log(`Seal statement for ${res.statement.site.origin}: ${res.status}`);
    for (const r of res.reasons) console.log(`  - ${r}: ${seal.reasonText(r)}`);
    for (const d of res.diagnostics) console.log(`  · ${d}`);
    console.log(`  sequence ${res.statement.sequence} · log entry ${res.entry.index} · expires ${res.statement.expires_at}`);
    console.log(`  statement sha256 ${res.statement_sha256}`);
    if (res.status !== 'PROTECTED') console.log('  PROTECTED was NOT issued: the site is not eligible right now.');
  }
  return exitForStatus(res.status);
}

function cmdVerify(a, now) {
  const env = readJsonFile(a.statement, 'Seal statement');
  if (a.logHead && !a.log) return cliError('--log-head requires --log.');
  const res = seal.verifySealStatement(env, {
    authorityPublicKeyPem: seal.loadPublicKeyPem(a.authorityKey), site: a.site, now, logPath: a.log, logHeadPath: a.logHead
  });
  if (a.json) {
    console.log(JSON.stringify({ valid: res.valid, effective_status: res.effective_status, signed_status: res.status, errors: res.errors, statement_sha256: res.statement_sha256, superseded_by: res.inclusion ? res.inclusion.superseded_by : null }, null, 2));
  } else {
    console.log(`Seal ${res.valid ? 'VALID' : 'NOT VERIFIED'} for ${a.site}: ${res.effective_status}`);
    for (const e of res.errors) console.log(`  - ${e}`);
    if (res.inclusion && res.inclusion.included) console.log(`  logged at entry ${res.inclusion.entry.index}${res.inclusion.superseded_by !== null ? ` (superseded by entry ${res.inclusion.superseded_by})` : ''}`);
  }
  return res.valid ? exitForStatus(res.effective_status) : EXIT.BAD;
}

function cmdWidget(a) {
  if (a.style !== null && !seal.widget.STYLES.includes(a.style)) return cliError(`--style must be ${seal.widget.STYLES.join(' or ')} (got "${a.style}").`);
  const res = seal.widget.writeWidget({ authorityOrigin: a.authority, authorityPublicKeyPem: seal.loadPublicKeyPem(a.authorityKey), outDir: a.outDir, style: a.style || 'default' });
  console.log(`Widget built for authority ${res.authority} (key ${res.key_id}, style ${res.style}).`);
  for (const f of res.files) console.log(`  ${f}`);
  console.log(`  SRI ${res.sri}`);
  return EXIT.OK;
}

function cmdPage(a, now) {
  const env = readJsonFile(a.statement, 'Seal statement');
  const res = seal.verifySealStatement(env, { authorityPublicKeyPem: seal.loadPublicKeyPem(a.authorityKey), site: a.site, now });
  if (!res.valid) {
    console.error('[SEAL] Statement does not verify; no verification page generated.');
    for (const e of res.errors) console.error(`  - ${e}`);
    return EXIT.BAD;
  }
  fs.mkdirSync(path.dirname(path.resolve(a.out)), { recursive: true });
  fs.writeFileSync(a.out, seal.page.renderVerificationPage({ envelope: env, statement: res.statement, statement_sha256: res.statement_sha256 }));
  console.log(`Verification page written: ${a.out}`);
  return EXIT.OK;
}

const SUBCOMMANDS = {
  issue: [ISSUE_SPECS, cmdIssue],
  verify: [VERIFY_SPECS, cmdVerify],
  widget: [WIDGET_SPECS, cmdWidget],
  page: [PAGE_SPECS, cmdPage]
};

/**
 * @param {string[]} args arguments after "seal"
 * @param {Object} [hooks] { now } — test clock only (not exposed as a flag)
 */
function runSeal(args, hooks = {}) {
  const sub = args[0];
  if (sub === undefined || sub === 'help' || sub === '--help' || sub === '-h') {
    (sub === undefined ? process.stderr : process.stdout).write(USAGE + '\n');
    return sub === undefined ? cliError('Missing seal subcommand.') : EXIT.OK;
  }
  const entry = SUBCOMMANDS[sub];
  if (!entry) return cliError(`Unknown seal subcommand: "${sub}".`);
  const parsed = parseSubArgs(args.slice(1), entry[0]);
  if (parsed.help) { process.stdout.write(USAGE + '\n'); return EXIT.OK; }
  if (parsed.errors.length) {
    for (const e of parsed.errors) console.error(`[CLI ERROR] ${e}`);
    return EXIT.CLI;
  }
  try {
    return entry[1](parsed, hooks.now);
  } catch (err) {
    return cliError(err && err.message ? err.message : String(err));
  }
}

module.exports = { runSeal, parseSubArgs, SEAL_USAGE: USAGE, EXIT };
