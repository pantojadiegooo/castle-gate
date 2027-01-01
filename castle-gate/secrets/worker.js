/**
 * Castle Gate — isolated secrets scan worker.
 *
 * Runs in its own Node process (spawned by index.js scanSecretsIsolated) so that the parent can
 * enforce a hard wall-clock limit: a pathological regex or a git process that hangs is killed with
 * the worker, and the probe reports UNEXECUTED instead of hanging the gate.
 * Protocol: one JSON request on stdin ({ targetDir, options }), one JSON result on stdout.
 */

'use strict';

const { scanSecrets } = require('./scanner');

let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (d) => { input += d; });
process.stdin.on('end', async () => {
  let out;
  try {
    const req = JSON.parse(input);
    out = { ok: true, result: await scanSecrets(req.targetDir, req.options || {}) };
  } catch (err) {
    out = { ok: false, error: String(err && err.message ? err.message : err) };
  }
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
});
