/**
 * Castle Gate Seal — monitor state input (schema "castle-gate/monitor-state/v1").
 *
 * This is the contract between the site monitor (castle-gate/monitor/) and the seal authority.
 * The monitor emits one signed state document per site summarizing its LATEST observation; the
 * seal authority never trusts an unsigned or wrongly signed state. JSON Schema:
 * castle-gate/seal/schemas/monitor-state.schema.json
 *
 * {
 *   "schema": "castle-gate/monitor-state/v1",
 *   "site": "https://example.com",                    exact https origin
 *   "generated_at": "2026-12-28T10:00:00.000Z",
 *   "latest_observation": {
 *     "hash": "sha256:<64 hex>",                       hash of the observation record (chain head)
 *     "observed_at": "2026-12-28T09:58:00.000Z",
 *     "availability": { "up": true, "status_code": 200 },          optional
 *     "tls": { "valid_to": "2027-03-01T00:00:00.000Z" }           optional
 *   },
 *   "open_alerts": [ { "id": "ALR-1", "severity": "critical|high|medium|low", "title": "...", "opened_at": "..." } ],
 *   "latest_gate_decision": { "gate_state": "PASSED|BLOCKED|...", "gate_level": "C4",
 *                             "decided_at": "...", "commit": "<40/64 hex>" },
 *   "integrity": { "state_sha256": "<hex of RFC 8785 payload without integrity>",
 *                  "signature": { "algorithm": "ed25519", "key_id": "ed25519:...", "signature_base64": "..." } }
 * }
 */

'use strict';

const { signPayload, verifySignature } = require('../crypto/signer');
const { canonicalSha256, normalizeOrigin, parseTime, isPlainObject, GATE_LEVEL_RE } = require('./common');

const MONITOR_STATE_SCHEMA = 'castle-gate/monitor-state/v1';
const ALERT_SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low']);
const OBS_HASH_RE = /^sha256:[0-9a-f]{64}$/;
const COMMIT_RE = /^[0-9a-f]{40}([0-9a-f]{24})?$/;

/** Signs a monitor state (used by the monitor and by test fixtures). */
function signMonitorState(state, privateKeyPem) {
  const { integrity: _drop, ...payload } = state;
  const sig = signPayload(payload, privateKeyPem);
  return {
    ...payload,
    integrity: {
      state_sha256: sig.canonical_sha256,
      signature: { algorithm: 'ed25519', key_id: sig.key_id, signature_base64: sig.signature_base64 }
    }
  };
}

/** Structural validation. @returns {string[]} errors */
function validateMonitorStateShape(state) {
  const errors = [];
  if (!isPlainObject(state)) return ['Monitor state is not a JSON object.'];
  if (state.schema !== MONITOR_STATE_SCHEMA) errors.push(`schema must be "${MONITOR_STATE_SCHEMA}".`);
  try { normalizeOrigin(state.site); } catch (e) { errors.push(`site: ${e.message}`); }
  if (parseTime(state.generated_at) === null) errors.push('generated_at must be a strict ISO-8601 timestamp.');
  const obs = state.latest_observation;
  if (!isPlainObject(obs)) {
    errors.push('latest_observation is required.');
  } else {
    if (typeof obs.hash !== 'string' || !OBS_HASH_RE.test(obs.hash)) errors.push('latest_observation.hash must be "sha256:<64 hex>".');
    if (parseTime(obs.observed_at) === null) errors.push('latest_observation.observed_at must be a strict ISO-8601 timestamp.');
    if (obs.availability !== undefined && (!isPlainObject(obs.availability) || typeof obs.availability.up !== 'boolean')) {
      errors.push('latest_observation.availability.up must be a boolean.');
    }
    if (obs.tls !== undefined && obs.tls !== null && (!isPlainObject(obs.tls) || parseTime(obs.tls.valid_to) === null)) {
      errors.push('latest_observation.tls.valid_to must be a strict ISO-8601 timestamp.');
    }
  }
  if (!Array.isArray(state.open_alerts)) {
    errors.push('open_alerts must be an array.');
  } else {
    state.open_alerts.forEach((a, i) => {
      if (!isPlainObject(a) || typeof a.id !== 'string' || !ALERT_SEVERITIES.includes(a.severity)) {
        errors.push(`open_alerts[${i}] needs an id and a severity (${ALERT_SEVERITIES.join('|')}).`);
      }
    });
  }
  const gd = state.latest_gate_decision;
  if (gd !== null && gd !== undefined) {
    if (!isPlainObject(gd) || typeof gd.gate_state !== 'string') errors.push('latest_gate_decision.gate_state is required.');
    else {
      if (gd.gate_level !== undefined && !GATE_LEVEL_RE.test(gd.gate_level)) errors.push('latest_gate_decision.gate_level must be C1..C6.');
      if (gd.commit !== undefined && gd.commit !== null && !COMMIT_RE.test(gd.commit)) errors.push('latest_gate_decision.commit must be a 40/64-hex SHA.');
      if (parseTime(gd.decided_at) === null) errors.push('latest_gate_decision.decided_at must be a strict ISO-8601 timestamp.');
    }
  }
  return errors;
}

/**
 * Authenticates a monitor state with the operator-supplied monitor public key.
 * @returns {{ valid: boolean, errors: string[], state?: Object }}
 */
function verifyMonitorState(state, monitorPublicKeyPem) {
  const errors = validateMonitorStateShape(state);
  if (errors.length) return { valid: false, errors };
  const integrity = state.integrity;
  const { integrity: _drop, ...payload } = state;
  if (!isPlainObject(integrity) || !isPlainObject(integrity.signature)) {
    return { valid: false, errors: ['Monitor state is unsigned; an Ed25519 signature by the monitor key is required.'] };
  }
  if (integrity.state_sha256 !== canonicalSha256(payload)) {
    return { valid: false, errors: ['Monitor state digest mismatch (state modified after signing).'] };
  }
  if (!monitorPublicKeyPem) return { valid: false, errors: ['No operator-supplied monitor public key.'] };
  const res = verifySignature(payload, integrity.signature.signature_base64, monitorPublicKeyPem);
  if (!res.valid) return { valid: false, errors: [`Monitor state signature invalid: ${res.error}`] };
  return { valid: true, errors: [], state: payload };
}

module.exports = {
  MONITOR_STATE_SCHEMA,
  ALERT_SEVERITIES,
  signMonitorState,
  validateMonitorStateShape,
  verifyMonitorState
};
