#!/usr/bin/env node

/**
 * Castle Security & Quality Gate — GitHub Action entry point.
 *
 * Reads the action inputs from the environment (GitHub exposes input "<name>" as
 * INPUT_<NAME> uppercased with spaces replaced by "_"; hyphens are kept, e.g. INPUT_OUTPUT-DIR),
 * runs `castle-gate scan`, writes the step outputs to $GITHUB_OUTPUT and exits with the gate
 * exit code so that anything but PASSED fails the job.
 *
 * Fail-closed contract: the process exits 0 ONLY when the gate decision is PASSED and the
 * outputs were written. Invalid inputs, crashes and output failures exit 3.
 */

'use strict';

const fs = require('fs');
const crypto = require('crypto');

const EXIT_CLI_ERROR = 3;
const VALID_LEVEL_RE = /^C[1-6]$/;

function readInput(name, env = process.env) {
  const key = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const value = env[key];
  return typeof value === 'string' ? value.trim() : '';
}

function parseBooleanInput(name, value) {
  if (value === '') return false;
  const v = value.toLowerCase();
  if (v === 'true') return true;
  if (v === 'false') return false;
  throw new Error(`Input "${name}" must be "true" or "false", got "${value}".`);
}

/**
 * Writes step outputs using GitHub's multiline-safe heredoc format with a random delimiter.
 * Values are additionally required to be single-line.
 */
function writeOutputs(outputs, env = process.env) {
  const file = env.GITHUB_OUTPUT;
  let block = '';
  for (const [name, raw] of Object.entries(outputs)) {
    if (!/^[A-Za-z0-9_-]+$/.test(name)) throw new Error(`Invalid output name "${name}".`);
    const value = raw === null || raw === undefined ? '' : String(raw);
    if (/[\r\n]/.test(value)) throw new Error(`Output "${name}" contains a newline; refusing to write it.`);
    const delimiter = `ghadelimiter_${crypto.randomUUID()}`;
    block += `${name}<<${delimiter}\n${value}\n${delimiter}\n`;
  }
  if (file) {
    fs.appendFileSync(file, block, { encoding: 'utf8' });
  } else {
    process.stderr.write('[CASTLE GATE ACTION] GITHUB_OUTPUT is not set; outputs:\n');
    for (const [name, value] of Object.entries(outputs)) process.stderr.write(`  ${name}=${value === null || value === undefined ? '' : value}\n`);
  }
}

/** Escapes a message for a GitHub workflow command (::error::). */
function escapeCommandData(s) {
  return String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

/**
 * Builds the `castle-gate scan` argv from the action inputs.
 * @returns {{argv: string[], level: string}}
 */
function buildScanArgs(env = process.env) {
  const level = readInput('level', env).toUpperCase();
  if (!VALID_LEVEL_RE.test(level)) {
    const err = new Error(`Input "level" must be one of C1, C2, C3, C4, C5, C6 (got "${readInput('level', env)}").`);
    err.exitCode = EXIT_CLI_ERROR;
    throw err;
  }
  const directory = readInput('directory', env) || '.';
  const outputDir = readInput('output-dir', env) || '.castle';
  const environment = readInput('environment', env) || 'production';
  const projectName = readInput('project-name', env);
  const commit = readInput('commit', env) || (typeof env.GITHUB_SHA === 'string' ? env.GITHUB_SHA.trim() : '');
  const signingKey = readInput('signing-key', env);
  const offline = parseBooleanInput('offline', readInput('offline', env));
  // Operator-supplied external reports (never discovered in the scanned repository).
  const lighthouse = readInput('lighthouse', env);
  const crux = readInput('crux', env);
  const sarifList = readInput('sarif', env).split(/\r?\n/).map(v => v.trim()).filter(Boolean);
  const siteUrl = readInput('site-url', env);
  const reportMaxAge = readInput('report-max-age-hours', env);
  // Live-site observation: opt-in only through the workflow input, never from repository config.
  const live = parseBooleanInput('live', readInput('live', env));
  const livePaths = readInput('live-path', env).split(/\r?\n/).map(v => v.trim()).filter(Boolean);
  // Signed manual-review attestations + the operator Approver Trust Ring that authorizes reviewers.
  const attestations = readInput('attestations', env);
  const trustRing = readInput('trust-ring', env);
  if (attestations && !trustRing) {
    throw Object.assign(new Error('Input "attestations" requires input "trust-ring" (operator Approver Trust Ring).'), { exitCode: EXIT_CLI_ERROR });
  }

  const checked = [['directory', directory], ['output-dir', outputDir], ['environment', environment], ['project-name', projectName], ['commit', commit], ['signing-key', signingKey],
    ['lighthouse', lighthouse], ['crux', crux], ['site-url', siteUrl], ['report-max-age-hours', reportMaxAge],
    ['attestations', attestations], ['trust-ring', trustRing], ...sarifList.map(v => ['sarif', v]), ...livePaths.map(v => ['live-path', v])];
  for (const [name, value] of checked) {
    if (/[\r\n\0]/.test(value)) throw Object.assign(new Error(`Input "${name}" contains control characters.`), { exitCode: EXIT_CLI_ERROR });
    if (value.startsWith('-')) throw Object.assign(new Error(`Input "${name}" may not start with "-".`), { exitCode: EXIT_CLI_ERROR });
  }

  const argv = ['scan', '--dir', directory, '--level', level, '--env', environment, '--output-dir', outputDir];
  if (projectName) argv.push('--project', projectName);
  if (commit) argv.push('--commit', commit);
  if (signingKey) argv.push('--key', signingKey);
  if (offline) argv.push('--offline');
  if (lighthouse) argv.push('--lighthouse', lighthouse);
  if (crux) argv.push('--crux', crux);
  for (const v of sarifList) argv.push('--sarif', v);
  if (siteUrl) argv.push('--site-url', siteUrl);
  if (reportMaxAge) argv.push('--report-max-age-hours', reportMaxAge);
  if (live) argv.push('--live');
  for (const v of livePaths) argv.push('--live-path', v);
  if (trustRing) argv.push('--trust-ring', trustRing);
  if (attestations) argv.push('--attestations', attestations);
  return { argv, level };
}

async function runAction(env = process.env) {
  let scan = null;
  let code = EXIT_CLI_ERROR;
  let error = null;
  try {
    const { argv } = buildScanArgs(env);
    const { runCli, normalizeExitCode } = require('./bin');
    code = normalizeExitCode(await runCli(argv, { onScanComplete: (info) => { scan = info; } }));
  } catch (err) {
    error = err;
    code = EXIT_CLI_ERROR;
  }

  let decision = scan ? String(scan.gate_state || 'UNKNOWN') : 'ERROR';
  if (!/^[A-Z_]{1,64}$/.test(decision)) decision = 'UNKNOWN';
  // Never report success unless the decision is PASSED.
  if (code === 0 && decision !== 'PASSED') code = scan ? 2 : EXIT_CLI_ERROR;
  if (decision === 'PASSED' && code !== 0) decision = 'ERROR';

  let score = '';
  if (scan && scan.execution && scan.execution.cqs_result && scan.execution.cqs_result.summary) {
    const s = scan.execution.cqs_result.summary.cqs_display_score;
    if (typeof s === 'number' && Number.isFinite(s)) score = s.toFixed(2);
  }
  const certificatePath = (code === 0 && scan && scan.certificate_path) ? scan.certificate_path : '';

  try {
    writeOutputs({
      'gate-decision': decision,
      'cqs-score': score,
      'exit-code': String(code),
      'certificate-path': certificatePath
    }, env);
  } catch (err) {
    process.stderr.write(`[CASTLE GATE ACTION] Failed to write step outputs: ${err.message}\n`);
    code = EXIT_CLI_ERROR;
  }

  if (error) {
    process.stderr.write(`[CASTLE GATE ACTION] ${error.message}\n`);
    process.stdout.write(`::error title=Castle Gate::${escapeCommandData(error.message)}\n`);
  } else if (code !== 0) {
    process.stdout.write(`::error title=Castle Gate::${escapeCommandData(`Gate decision ${decision} (exit ${code}); release not authorized.`)}\n`);
  }
  return code;
}

if (require.main === module) {
  const { installFatalHandlers } = (() => {
    try { return require('./bin'); } catch (err) {
      process.stderr.write(`[CASTLE GATE ACTION FATAL] failed to load engine: ${(err && (err.stack || err.message)) || err}\n`);
      process.exit(EXIT_CLI_ERROR);
      return {};
    }
  })();
  installFatalHandlers('CASTLE GATE ACTION');
  runAction().then(
    (code) => process.exit(typeof code === 'number' && Number.isInteger(code) && code >= 0 && code <= 3 ? code : EXIT_CLI_ERROR),
    (err) => {
      process.stderr.write(`[CASTLE GATE ACTION FATAL] ${(err && (err.stack || err.message)) || err}\n`);
      process.exit(EXIT_CLI_ERROR);
    }
  );
}

module.exports = {
  runAction,
  buildScanArgs,
  writeOutputs,
  readInput
};
