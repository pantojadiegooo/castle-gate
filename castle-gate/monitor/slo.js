/**
 * Castle Gate — response-time SLO ("tiempo de respuesta del guardia").
 *
 * Detection-to-alert latency, computed ONLY from verified signed history entries:
 *
 *   monitor  (kind "site-observation", stream <host>):
 *       detected_at = observation.site.finished_at   (the moment the check finished = detection)
 *       alerted_at  = entry.recorded_at              (the moment the alert was signed into history)
 *     Only entries that raised a NEW or ESCALATED non-INFO alert count as samples.
 *   shield   (kind "shield-event", stream "shield-<host>", same signed history format):
 *       detected_at = observation.detected_at        (when the shield saw the event)
 *       alerted_at  = entry.recorded_at
 *     Every shield-event entry is a sample. Contract for the shield writer:
 *       history.appendEntry(stateDir, `shield-${stream}`, { kind: 'shield-event',
 *         observation: { schema: 'castle-gate/shield-event/v1', detected_at: <ISO>, event_type, ... },
 *         alerts: [...] }, monitorPrivateKeyPem)
 *
 * Output (field names are part of the panel status.json and monthly report contract):
 *   { samples, p50_seconds, p95_seconds, max_seconds, target_seconds, met, window: {from, to} }
 *   met = p95_seconds <= target_seconds (null when there are no samples).
 * Targets: monitor checks < 60 s once scheduled; shield events: seconds (5 s).
 * Percentiles use the nearest-rank method. Negative latencies (clock skew) are clamped to 0 and
 * counted in `clock_skew_samples`.
 */

'use strict';

const SLO_TARGETS = Object.freeze({ monitor: 60, shield: 5 });
const SHIELD_EVENT_SCHEMA = 'castle-gate/shield-event/v1';

function percentile(sorted, p) {
  if (!sorted.length) return null;
  const rank = Math.ceil((p / 100) * sorted.length);
  return sorted[Math.min(sorted.length, Math.max(1, rank)) - 1];
}

const r1 = (n) => (n === null ? null : Math.round(n * 10) / 10);

function summarize(latencies, target, window) {
  const skew = latencies.filter(x => x < 0).length;
  const s = latencies.map(x => Math.max(0, x)).sort((a, b) => a - b);
  const p95 = percentile(s, 95);
  return {
    samples: s.length,
    p50_seconds: r1(percentile(s, 50)),
    p95_seconds: r1(p95),
    max_seconds: s.length ? r1(s[s.length - 1]) : null,
    target_seconds: target,
    met: s.length ? p95 <= target : null,
    clock_skew_samples: skew,
    window
  };
}

function inWindow(ms, w) {
  return Number.isFinite(ms) && (!w || ((w.from === undefined || w.from === null || ms >= w.from) && (w.to === undefined || w.to === null || ms < w.to)));
}

/** Latency samples (seconds) of monitor alert runs, from verified entries. */
function monitorLatencies(entries, window) {
  const out = [];
  for (const e of entries || []) {
    if (e.kind !== 'site-observation') continue;
    const fin = Date.parse(e.observation && e.observation.site && e.observation.site.finished_at);
    const rec = Date.parse(e.recorded_at);
    if (!Number.isFinite(fin) || !Number.isFinite(rec) || !inWindow(rec, window)) continue;
    const raised = (e.alerts || []).some(a => a.severity !== 'INFO' && (a.status === 'new' || a.status === 'escalated'));
    if (raised) out.push((rec - fin) / 1000);
  }
  return out;
}

function shieldLatencies(entries, window) {
  const out = [];
  for (const e of entries || []) {
    if (e.kind !== 'shield-event') continue;
    const det = Date.parse(e.observation && e.observation.detected_at);
    const rec = Date.parse(e.recorded_at);
    if (!Number.isFinite(det) || !Number.isFinite(rec) || !inWindow(rec, window)) continue;
    out.push((rec - det) / 1000);
  }
  return out;
}

/**
 * @param {{monitorEntries?: Object[], shieldEntries?: Object[], window?: {from?: number, to?: number}}} p
 *        entries MUST come from history.verifyStream / loadVerifiedEntries (verified chain).
 */
function computeResponseTimes(p = {}) {
  const w = p.window ? { from: p.window.from ? new Date(p.window.from).toISOString() : null, to: p.window.to ? new Date(p.window.to).toISOString() : null } : null;
  return {
    monitor: summarize(monitorLatencies(p.monitorEntries, p.window), SLO_TARGETS.monitor, w),
    shield: summarize(shieldLatencies(p.shieldEntries, p.window), SLO_TARGETS.shield, w)
  };
}

/**
 * Verifies the monitor stream (and the optional shield-<stream>) with the monitor public key and
 * computes the response times. Unverifiable history => { verified: false, errors } (no numbers).
 */
function responseTimesFromState(stateDir, stream, publicKeyPem, window) {
  const history = require('./history');
  const m = history.verifyStream(stateDir, stream, publicKeyPem);
  const shieldStream = `shield-${stream}`;
  const sh = history.listStreams(stateDir).includes(shieldStream) ? history.verifyStream(stateDir, shieldStream, publicKeyPem) : null;
  const errors = [];
  if (m.missing || !m.entries) errors.push('no monitor history for this site');
  if (!m.valid) errors.push(...m.errors.slice(0, 5));
  if (sh && !sh.valid) errors.push(...sh.errors.slice(0, 5).map(e => `shield: ${e}`));
  if (errors.length) return { verified: false, errors };
  return { verified: true, ...computeResponseTimes({ monitorEntries: m.parsed, shieldEntries: sh ? sh.parsed : [], window }) };
}

module.exports = { SLO_TARGETS, SHIELD_EVENT_SCHEMA, percentile, computeResponseTimes, responseTimesFromState };
