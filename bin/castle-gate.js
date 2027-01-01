#!/usr/bin/env node

/**
 * Castle Security & Quality Gate — Global Binary Entrypoint
 *
 * Invoked by npm / npx / global symlink:
 *   npx @grupo-castillo/castle-gate <command> [options]
 *
 * Exit codes: 0 PASSED only; 1 BLOCKED; 2 REQUIRES_REMEDIATION / EVIDENCE_PENDING / CONDITIONAL;
 * 3 CLI/config error, uncaught exception, unhandled rejection or non-numeric result (never 0).
 */

'use strict';

let cli;
try {
  cli = require('../castle-gate/cli/bin');
} catch (err) {
  process.stderr.write(`[CASTLE GATE FATAL] failed to load engine: ${(err && (err.stack || err.message)) || err}\n`);
  process.exit(3);
}

cli.main(process.argv.slice(2), 'CASTLE GATE');
