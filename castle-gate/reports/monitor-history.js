/**
 * Castle Gate — monitor history loader for client reports (schema castle-gate/monitor-history/v1).
 *
 * Accepts either one JSON file { schema, site, observations, alerts, vulnerabilities, gate_decisions }
 * or a directory with observations.jsonl, alerts.jsonl, vulnerabilities.jsonl, gate-decisions.jsonl.
 * The observation hash chain is recomputed: a broken chain is reported, never silently accepted.
 * JSON Schema: castle-gate/seal/schemas/monitor-history.schema.json
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { canonicalSha256, normalizeOrigin, parseTime, isPlainObject } = require('../seal/common');

const HISTORY_SCHEMA = 'castle-gate/monitor-history/v1';
const MAX_FILE_BYTES = 64 * 1024 * 1024;
const SEVERITIES = ['critical', 'high', 'medium', 'low'];

class HistoryError extends Error {}

function readJsonl(file) {
  if (!fs.existsSync(file)) return [];
  const st = fs.statSync(file);
  if (st.size > MAX_FILE_BYTES) throw new HistoryError(`${file} is too large.`);
  return fs.readFileSync(file, 'utf8').split('\n').filter(l => l.trim() !== '').map((l, i) => {
    try { return JSON.parse(l); } catch (e) { throw new HistoryError(`${path.basename(file)} line ${i + 1} is not JSON.`); }
  });
}

/** Observation hash as the monitor computes it. */
function observationHash(obs) {
  const { hash: _drop, ...rest } = obs;
  return `sha256:${canonicalSha256(rest)}`;
}

function loadHistory(source) {
  if (!source || !fs.existsSync(source)) throw new HistoryError(`History not found: ${source}`);
  let doc;
  if (fs.statSync(source).isDirectory()) {
    let site = null;
    const meta = path.join(source, 'site.json');
    if (fs.existsSync(meta)) site = JSON.parse(fs.readFileSync(meta, 'utf8')).site || null;
    doc = {
      schema: HISTORY_SCHEMA,
      site,
      observations: readJsonl(path.join(source, 'observations.jsonl')),
      alerts: readJsonl(path.join(source, 'alerts.jsonl')),
      vulnerabilities: readJsonl(path.join(source, 'vulnerabilities.jsonl')),
      gate_decisions: readJsonl(path.join(source, 'gate-decisions.jsonl'))
    };
  } else {
    if (fs.statSync(source).size > MAX_FILE_BYTES) throw new HistoryError('History file is too large.');
    try { doc = JSON.parse(fs.readFileSync(source, 'utf8')); } catch (e) { throw new HistoryError('History file is not JSON.'); }
    if (!isPlainObject(doc) || doc.schema !== HISTORY_SCHEMA) throw new HistoryError(`History schema must be "${HISTORY_SCHEMA}".`);
  }
  for (const k of ['observations', 'alerts', 'vulnerabilities', 'gate_decisions']) {
    if (doc[k] === undefined) doc[k] = [];
    if (!Array.isArray(doc[k])) throw new HistoryError(`"${k}" must be an array.`);
  }
  return doc;
}

/**
 * Validates records for one site and verifies the observation chain.
 * @returns {{ observations, alerts, vulnerabilities, gate_decisions, integrity: { chain_ok, errors, count } }}
 */
function normalizeHistory(doc, origin) {
  const errors = [];
  const observations = [];
  let prev = null;
  doc.observations.forEach((o, i) => {
    if (!isPlainObject(o) || parseTime(o.observed_at) === null) { errors.push(`Observación ${i + 1}: fecha inválida.`); return; }
    let site = null;
    try { site = normalizeOrigin(o.site); } catch (e) { /* reported below */ }
    if (site !== origin) { errors.push(`Observación ${i + 1}: pertenece a otro sitio.`); return; }
    if (o.hash !== observationHash(o)) errors.push(`Observación ${i + 1}: la huella no coincide (registro alterado).`);
    if ((o.prev_hash || null) !== prev) errors.push(`Observación ${i + 1}: rompe la cadena de historial.`);
    prev = o.hash;
    observations.push(o);
  });
  for (let i = 1; i < observations.length; i++) {
    if (parseTime(observations[i].observed_at) < parseTime(observations[i - 1].observed_at)) {
      errors.push(`Observación ${i + 1}: fuera de orden.`);
    }
  }
  const alerts = doc.alerts.filter(a => isPlainObject(a) && typeof a.id === 'string' && SEVERITIES.includes(a.severity) && parseTime(a.opened_at) !== null);
  const vulnerabilities = doc.vulnerabilities.filter(v => isPlainObject(v) && typeof v.id === 'string' && SEVERITIES.includes(v.severity) && parseTime(v.found_at) !== null);
  const gate_decisions = doc.gate_decisions.filter(g => isPlainObject(g) && typeof g.gate_state === 'string' && parseTime(g.decided_at) !== null);
  const dropped = (doc.alerts.length - alerts.length) + (doc.vulnerabilities.length - vulnerabilities.length) + (doc.gate_decisions.length - gate_decisions.length);
  if (dropped) errors.push(`${dropped} registro(s) inválido(s) se omitieron.`);
  return { observations, alerts, vulnerabilities, gate_decisions, integrity: { chain_ok: errors.length === 0, errors, count: observations.length } };
}

module.exports = { HISTORY_SCHEMA, HistoryError, loadHistory, normalizeHistory, observationHash };
