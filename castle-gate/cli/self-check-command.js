/**
 * Castle Gate CLI — `self-check` subcommand (offline Scorecard-style repository hygiene).
 * Logic lives in ../governance/repo-hygiene.js; this module only does I/O.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { runSelfCheck, formatSelfCheck } = require('../governance/repo-hygiene');

const EXIT_CLI_ERROR = 3;

function cmdSelfCheck(args) {
  const dir = args.scanDir || '.';
  let report;
  try {
    report = runSelfCheck(dir);
  } catch (err) {
    process.stderr.write(`[CASTLE GATE ERROR] self-check: ${err.message}\n`);
    return EXIT_CLI_ERROR;
  }
  if (args.outPath) {
    try {
      fs.mkdirSync(path.dirname(path.resolve(args.outPath)), { recursive: true });
      fs.writeFileSync(args.outPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
    } catch (err) {
      process.stderr.write(`[CASTLE GATE ERROR] self-check: cannot write ${args.outPath}: ${err.message}\n`);
      return EXIT_CLI_ERROR;
    }
  }
  if (args.jsonOutput) process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  else process.stdout.write(formatSelfCheck(report) + '\n');
  return report.exit_code;
}

module.exports = { cmdSelfCheck };
