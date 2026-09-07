#!/usr/bin/env node

/**
 * Castle Security & Quality Gate — Global Binary Entrypoint
 * 
 * Invoked by npm / npx / global symlink:
 *   npx @grupo-castillo/castle-gate <command> [options]
 */

'use strict';

const { runCli } = require('../castle-gate/cli/bin');

const result = runCli(process.argv.slice(2));
if (result && typeof result.then === 'function') {
  result.then(code => process.exit(typeof code === 'number' ? code : 0)).catch(err => {
    console.error(`[FATAL] ${err.message}`);
    process.exit(1);
  });
} else if (typeof result === 'number') {
  process.exit(result);
}
