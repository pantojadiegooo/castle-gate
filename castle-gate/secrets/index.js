/**
 * Castle Gate — native secrets scanner (public API).
 *
 *   scanSecrets(dir, options)          async, in-process (tests, library use)
 *   scanSecretsIsolated(dir, options)  sync, in a child Node process with a hard timeout (probe)
 *   loadOperatorAllowlist(file, opts)  operator-only fingerprint allowlist (--secrets-allowlist)
 *   buildSecretsSarif(result)          SARIF 2.1.0 log for the findings
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { scanSecrets, DEFAULTS } = require('./scanner');
const engine = require('./engine');
const { SARIF_SCHEMA, SARIF_VERSION } = require('../reports/sarif-generator');

const WORKER = path.join(__dirname, 'worker.js');
const HARD_KILL_GRACE_MS = 5000;

/**
 * Runs the scan in a child process. Returns { ok, result?, error?, timed_out? }.
 * The worker enforces options.timeoutMs itself (soft, returns partial results flagged timed_out);
 * the parent kills it at timeoutMs + grace (hard).
 */
function scanSecretsIsolated(targetDir, options = {}) {
  const timeoutMs = Number.isFinite(options.timeoutMs) && options.timeoutMs > 0 ? options.timeoutMs : DEFAULTS.timeoutMs;
  const hardMs = timeoutMs + (Number.isFinite(options.hardKillGraceMs) ? options.hardKillGraceMs : HARD_KILL_GRACE_MS);
  const r = spawnSync(process.execPath, ['--max-old-space-size=2048', WORKER], {
    input: JSON.stringify({ targetDir: path.resolve(targetDir), options: { ...options, timeoutMs } }),
    encoding: 'utf8',
    timeout: hardMs,
    killSignal: 'SIGKILL',
    maxBuffer: 256 * 1024 * 1024,
    windowsHide: true
  });
  if (r.error && r.error.code === 'ETIMEDOUT') return { ok: false, timed_out: true, error: `secrets scan exceeded ${hardMs} ms and was killed` };
  if (r.error) return { ok: false, error: `secrets worker failed to run: ${r.error.message}` };
  if (r.signal) return { ok: false, timed_out: r.signal === 'SIGKILL', error: `secrets worker terminated by ${r.signal}` };
  let parsed;
  try { parsed = JSON.parse(r.stdout || ''); } catch (e) {
    return { ok: false, error: `secrets worker returned no result (exit ${r.status}): ${(r.stderr || '').trim().slice(0, 300)}` };
  }
  if (!parsed.ok) return { ok: false, error: parsed.error || 'secrets worker error' };
  return { ok: true, result: parsed.result };
}

/**
 * Operator allowlist file. Accepted shapes:
 *   { "schema": "castle-gate/secrets-allowlist/v1", "entries": [ { "fingerprint": "<sha256 hex>",
 *       "reason": "rotated 2026-12-01", "rule": "<optional rule id>", "path": "<optional file>",
 *       "expires": "<optional ISO date>" } ] }
 *   or a bare array of fingerprints / entries.
 * The file must not live inside the scanned target: a repository can never allowlist its own secrets.
 */
function loadOperatorAllowlist(file, { targetDir, now = new Date() } = {}) {
  const abs = path.resolve(file);
  let real;
  try { real = fs.realpathSync(abs); } catch (e) { throw new Error(`secrets allowlist not found: ${file}`); }
  if (!fs.statSync(real).isFile()) throw new Error(`secrets allowlist is not a regular file: ${file}`);
  if (targetDir) {
    let realTarget;
    try { realTarget = fs.realpathSync(path.resolve(targetDir)); } catch (e) { realTarget = path.resolve(targetDir); }
    const rel = path.relative(realTarget, real);
    if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) {
      throw new Error('secrets allowlist lives inside the scanned target; only an operator file outside the repository is accepted');
    }
  }
  const raw = fs.readFileSync(real, 'utf8');
  let doc;
  try { doc = JSON.parse(raw); } catch (e) { throw new Error(`secrets allowlist is not valid JSON: ${e.message}`); }
  const list = Array.isArray(doc) ? doc : (doc && Array.isArray(doc.entries) ? doc.entries : null);
  if (!list) throw new Error('secrets allowlist must be an array or an object with "entries"');
  const entries = [];
  let expired = 0;
  for (const item of list) {
    const e = typeof item === 'string' ? { fingerprint: item } : item;
    if (!e || typeof e.fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(e.fingerprint)) {
      throw new Error('every secrets allowlist entry needs a 64-hex SHA-256 "fingerprint"');
    }
    if (e.expires !== undefined) {
      const t = Date.parse(e.expires);
      if (!Number.isFinite(t)) throw new Error(`invalid "expires" for ${e.fingerprint.slice(0, 12)}`);
      if (t < now.getTime()) { expired++; continue; }
    }
    entries.push({ fingerprint: e.fingerprint, reason: typeof e.reason === 'string' ? e.reason.slice(0, 300) : null,
      rule: typeof e.rule === 'string' ? e.rule : null, path: typeof e.path === 'string' ? e.path : null });
  }
  const sha256 = require('crypto').createHash('sha256').update(raw, 'utf8').digest('hex');
  return { entries, expired, sha256, path: real };
}

/** SARIF 2.1.0 for the secrets findings (also merged into the run-wide sarif.json by the generator). */
function buildSecretsSarif(result, { toolVersion } = {}) {
  const findings = (result && result.findings) || [];
  const rules = new Map();
  const results = findings.map(f => {
    if (!rules.has(f.rule)) {
      rules.set(f.rule, {
        id: f.rule,
        name: f.rule.replace(/[^A-Za-z0-9]/g, '_'),
        shortDescription: { text: f.description.replace(/ \[[^\]]+\] .*$/, '') },
        defaultConfiguration: { level: 'error' },
        properties: { tags: ['security', 'secret', 'castle-gate', 'SEC-05.1'], precision: 'high' }
      });
    }
    const region = f.line ? { startLine: f.line, startColumn: f.column || 1 } : undefined;
    return {
      ruleId: f.rule,
      level: 'error',
      message: { text: `${f.source === 'history' ? 'Secret in git history' : 'Secret in working tree'}: ${f.preview}` +
        (f.commit ? ` (commit ${f.commit.slice(0, 12)})` : '') + (f.decoded_from ? ` [decoded: ${f.decoded_from}]` : '') },
      locations: [{ physicalLocation: { artifactLocation: { uri: f.file, uriBaseId: '%SRCROOT%' }, ...(region ? { region } : {}) } }],
      partialFingerprints: { 'castleSecretSha256/v1': f.fingerprint, 'castleLocation/v1': f.location_fingerprint },
      properties: { source: f.source, commit: f.commit || null, blob: f.blob || null, decoded_from: f.decoded_from || null, cqs_control_id: 'SEC-05.1' }
    };
  });
  return {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [{
      tool: { driver: { name: 'Castle Gate Secrets Scanner', version: toolVersion || engine.ENGINE_VERSION,
        informationUri: 'https://grupocastillo.com/castle-gate', rules: Array.from(rules.values()) } },
      automationDetails: { id: `castle-secrets/${(result && result.engine && result.engine.catalog_sha256) || 'unknown'}` },
      results
    }]
  };
}

module.exports = { scanSecrets, scanSecretsIsolated, loadOperatorAllowlist, buildSecretsSarif, DEFAULTS, engine };
