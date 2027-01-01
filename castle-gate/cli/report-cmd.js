/**
 * Castle Gate CLI — `castle-gate report <monthly|verify>`
 *
 * Exit codes: 0 report written / VALID; 1 INVALID; 3 usage or input error. Nothing is sent.
 */

'use strict';

const fs = require('fs');
const { parseSubArgs, EXIT } = require('./seal-cmd');
const report = require('../reports/monthly-report');
const { loadPublicKeyPem, loadPrivateKeyPem } = require('../seal/common');

const USAGE = `
castle-gate report — client reports

  report monthly --site <https origin> --month YYYY-MM --history <monitor state dir | history.json>
                 --certificates <dir> --gate-key <gate-public.pem> --key <report-signing-private.pem>
                 --out <report.html> [--project <name>] [--seal <statement.json> --authority-key <pem>]
                 [--monitor-state <signed monitor state dir> --monitor-key <monitor-public.pem>] [--json]
      Writes a self-contained HTML report (Spanish, print-friendly) and its signed JSON twin
      (<out without .html>.json). The HTML footer prints the twin's SHA-256. Nothing is sent.
      --monitor-state adds response_time (detection -> alert p50/p95) from the verified signed history.

  report verify  --report <report.json> --key <report-signing-public.pem> [--json]
      Verifies the signed JSON twin.
`;

const MONTHLY_SPECS = {
  '--site': { key: 'site', kind: 'string', required: true },
  '--month': { key: 'month', kind: 'string', required: true },
  '--history': { key: 'history', kind: 'string', required: true },
  '--certificates': { key: 'certificates', kind: 'string', required: true },
  '--gate-key': { key: 'gateKey', kind: 'string', required: true },
  '--key': { key: 'key', kind: 'string', required: true },
  '--out': { key: 'out', kind: 'string', required: true },
  '--project': { key: 'project', kind: 'string' },
  '--seal': { key: 'seal', kind: 'string' },
  '--authority-key': { key: 'authorityKey', kind: 'string' },
  '--monitor-state': { key: 'monitorState', kind: 'string' },
  '--monitor-key': { key: 'monitorKey', kind: 'string' },
  '--json': { key: 'json', kind: 'bool' }
};

const VERIFY_SPECS = {
  '--report': { key: 'report', kind: 'string', required: true },
  '--key': { key: 'key', kind: 'string', required: true },
  '--json': { key: 'json', kind: 'bool' }
};

function cliError(msg) {
  console.error(`[CLI ERROR] ${msg}`);
  return EXIT.CLI;
}

function readJson(file, label) {
  if (!fs.existsSync(file) || !fs.statSync(file).isFile()) throw new Error(`${label} not found: ${file}`);
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { throw new Error(`${label} is not valid JSON.`); }
}

function cmdMonthly(a, now) {
  if (Boolean(a.seal) !== Boolean(a.authorityKey)) return cliError('--seal and --authority-key must be given together.');
  if (!/\.html?$/i.test(a.out)) return cliError('--out must end in .html.');
  if (Boolean(a.monitorState) !== Boolean(a.monitorKey)) return cliError('--monitor-state and --monitor-key must be given together.');
  const res = report.writeMonthlyReport({
    site: a.site,
    month: a.month,
    historyPath: a.history,
    certificatesDir: a.certificates,
    gatePublicKeyPem: loadPublicKeyPem(a.gateKey),
    privateKeyPem: loadPrivateKeyPem(a.key),
    outPath: a.out,
    project: a.project,
    sealEnvelope: a.seal ? readJson(a.seal, 'Seal statement') : null,
    authorityPublicKeyPem: a.authorityKey ? loadPublicKeyPem(a.authorityKey) : null,
    monitorStateDir: a.monitorState || null,
    monitorPublicKeyPem: a.monitorKey ? loadPublicKeyPem(a.monitorKey) : null,
    now
  });
  if (a.json) {
    console.log(JSON.stringify({ html: res.html_path, json: res.json_path, sha256: res.payload_sha256, key_id: res.key_id, overall: res.data.overall }, null, 2));
  } else {
    console.log(`Monthly report (${res.data.period.label}) for ${res.data.site}: ${res.data.overall}`);
    console.log(`  HTML: ${res.html_path}`);
    console.log(`  Signed JSON twin: ${res.json_path}`);
    console.log(`  SHA-256: ${res.payload_sha256} (key ${res.key_id})`);
  }
  return EXIT.OK;
}

function cmdVerify(a) {
  const env = readJson(a.report, 'Report');
  const res = report.verifyMonthlyReport(env, loadPublicKeyPem(a.key));
  if (a.json) console.log(JSON.stringify({ valid: res.valid, error: res.error || null, sha256: res.payload_sha256 || null, site: res.valid ? res.document.site : null, month: res.valid ? res.document.month : null }, null, 2));
  else if (res.valid) console.log(`Report VALID: ${res.document.site} · ${res.document.month} · SHA-256 ${res.payload_sha256} (key ${res.key_id})`);
  else console.log(`Report INVALID: ${res.error}`);
  return res.valid ? EXIT.OK : EXIT.BAD;
}

const SUBCOMMANDS = { monthly: [MONTHLY_SPECS, cmdMonthly], verify: [VERIFY_SPECS, cmdVerify] };

function runReport(args, hooks = {}) {
  const sub = args[0];
  if (sub === undefined || sub === 'help' || sub === '--help' || sub === '-h') {
    (sub === undefined ? process.stderr : process.stdout).write(USAGE + '\n');
    return sub === undefined ? cliError('Missing report subcommand.') : EXIT.OK;
  }
  const entry = SUBCOMMANDS[sub];
  if (!entry) return cliError(`Unknown report subcommand: "${sub}".`);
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

module.exports = { runReport, REPORT_USAGE: USAGE };
