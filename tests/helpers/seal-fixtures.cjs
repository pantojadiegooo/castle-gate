'use strict';
/**
 * Fixtures for the seal and monthly-report tests. They also document, by example, the JSON the
 * monitor (castle-gate/monitor/) is expected to emit: monitor-state/v1 and monitor-history/v1.
 */

const fs = require('fs');
const path = require('path');
const { generateKeyPair } = require('../../castle-gate/crypto/signing-key');
const { generateReleaseCertificate } = require('../../castle-gate/engine/release-authorizer');
const { signMonitorState } = require('../../castle-gate/seal/monitor-state');
const { observationHash } = require('../../castle-gate/reports/monitor-history');

const COMMIT = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678';

function writeKeys(dir, name) {
  const kp = generateKeyPair();
  const priv = path.join(dir, `${name}-private.pem`);
  const pub = path.join(dir, `${name}-public.pem`);
  fs.writeFileSync(priv, kp.privateKeyPem, { mode: 0o600 });
  fs.writeFileSync(pub, kp.publicKeyPem);
  return { priv, pub, privPem: kp.privateKeyPem, pubPem: kp.publicKeyPem, keyId: kp.keyId };
}

function makeKeys(dir) {
  return { gate: writeKeys(dir, 'gate'), monitor: writeKeys(dir, 'monitor'), authority: writeKeys(dir, 'authority'), report: writeKeys(dir, 'report') };
}

function writeCertificate(file, gateKey, { commit = COMMIT, level = 'C4', project = 'cliente-web' } = {}) {
  const cert = generateReleaseCertificate({
    gate_decision: { gate_state: 'PASSED', gate_level: level, environment: 'production', cqs_score: 100, versioning: {} },
    cqs_evaluation_result: { gate_breakers: { status: 'CLEARED' }, cqs_score: 100 },
    target_system: { name: project, environment: 'production' },
    commit_sha: commit,
    private_key_pem: gateKey.privPem,
    public_key_pem: gateKey.pubPem
  });
  fs.writeFileSync(file, JSON.stringify(cert, null, 2));
  return cert;
}

function monitorState(origin, monitorKey, overrides = {}) {
  const now = Date.now();
  const state = {
    schema: 'castle-gate/monitor-state/v1',
    site: origin,
    generated_at: new Date(now - 60000).toISOString(),
    latest_observation: {
      hash: 'sha256:' + 'ab'.repeat(32),
      observed_at: new Date(now - 2 * 3600000).toISOString(),
      availability: { up: true, status_code: 200 },
      tls: { valid_to: new Date(now + 80 * 86400000).toISOString() }
    },
    open_alerts: [],
    latest_gate_decision: { gate_state: 'PASSED', gate_level: 'C4', decided_at: new Date(now - 86400000).toISOString(), commit: COMMIT },
    ...overrides
  };
  return monitorKey ? signMonitorState(state, monitorKey.privPem) : state;
}

/** Writes a monitor-history/v1 directory for `month` (YYYY-MM) with a valid observation chain. */
function writeHistoryDir(dir, origin, month, { maliciousTitle = '<script>alert(1)</script>' } = {}) {
  fs.mkdirSync(dir, { recursive: true });
  const [y, m] = month.split('-').map(Number);
  const at = (day, hour = 12) => new Date(Date.UTC(y, m - 1, day, hour)).toISOString();
  const before = new Date(Date.UTC(y, m - 1, 0, 12)).toISOString(); // last day of previous month
  const headersA = {
    'strict-transport-security': 'max-age=63072000; includeSubDomains',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin'
  };
  const headersB = { ...headersA, 'content-security-policy': "default-src 'self'" };
  const specs = [
    { observed_at: before, up: true, headers: headersA, integrity: { '/app.js': 'sha256-aaa' } },
    { observed_at: at(3), up: true, headers: headersA, integrity: { '/app.js': 'sha256-aaa' } },
    { observed_at: at(10), up: false, headers: headersA, integrity: { '/app.js': 'sha256-aaa' } },
    { observed_at: at(15), up: true, headers: headersB, integrity: { '/app.js': 'sha256-bbb', '/x.js': 'sha256-ccc' } },
    { observed_at: at(28), up: true, headers: headersB, integrity: { '/app.js': 'sha256-bbb', '/x.js': 'sha256-ccc' } }
  ];
  let prev = null;
  const lines = specs.map(s => {
    const o = {
      schema: 'castle-gate/monitor-observation/v1',
      site: origin,
      observed_at: s.observed_at,
      prev_hash: prev,
      availability: { up: s.up, status_code: s.up ? 200 : 503, response_ms: 210 },
      tls: { valid_to: new Date(Date.now() + 20 * 86400000).toISOString(), issuer: "Let's Encrypt" },
      headers: s.headers,
      integrity: s.integrity,
      title: maliciousTitle
    };
    o.hash = observationHash(o);
    prev = o.hash;
    return JSON.stringify(o);
  });
  fs.writeFileSync(path.join(dir, 'site.json'), JSON.stringify({ site: origin }));
  fs.writeFileSync(path.join(dir, 'observations.jsonl'), lines.join('\n') + '\n');
  const alerts = [
    { id: 'ALR-1', severity: 'high', kind: 'availability', title: 'Sitio caído <img src=x onerror=alert(2)>', opened_at: at(10), resolved_at: at(10, 14), resolution: 'Se reinició el servidor del proveedor.' },
    { id: 'ALR-2', severity: 'medium', kind: 'integrity', title: 'Nuevo script /x.js', opened_at: at(15), resolved_at: at(16), resolution: 'Publicación autorizada (versión 1.3).' }
  ];
  fs.writeFileSync(path.join(dir, 'alerts.jsonl'), alerts.map(a => JSON.stringify(a)).join('\n') + '\n');
  const vulns = [
    { id: 'GHSA-xxxx-1111', package: 'lodash', severity: 'high', title: 'Prototype pollution', found_at: at(5), fixed_at: at(7) },
    { id: 'CVE-2026-0001', package: 'left-pad', severity: 'low', title: 'Denial of service', found_at: at(20), fixed_at: null }
  ];
  fs.writeFileSync(path.join(dir, 'vulnerabilities.jsonl'), vulns.map(v => JSON.stringify(v)).join('\n') + '\n');
  const decisions = [
    { decided_at: at(6), gate_state: 'BLOCKED', gate_level: 'C4', commit: 'f'.repeat(40), summary: 'Bloqueada: dependencia vulnerable' },
    { decided_at: at(7), gate_state: 'PASSED', gate_level: 'C4', commit: COMMIT }
  ];
  fs.writeFileSync(path.join(dir, 'gate-decisions.jsonl'), decisions.map(d => JSON.stringify(d)).join('\n') + '\n');
  return dir;
}

module.exports = { COMMIT, makeKeys, writeCertificate, monitorState, writeHistoryDir };
