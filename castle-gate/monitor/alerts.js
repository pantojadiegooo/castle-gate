/**
 * Castle Gate Monitor — alert events, de-duplication and the (opt-in) webhook notifier.
 *
 * Alert: { schema, dedup_key, type, severity, title, site, evidence, standards, recommended_action,
 *          first_seen, last_seen, occurrences, status: new|ongoing|escalated, auto_action: "none" }
 * first_seen/occurrences come from the VERIFIED signed history, so a tampered history cannot hide
 * how long a problem has been open. auto_action is always "none": an alert never deploys, rolls
 * back, merges or changes anything; humans act on it.
 */

'use strict';

const https = require('https');
const http = require('http');
const crypto = require('crypto');

const ALERT_SCHEMA = 'castle-gate/monitor-alert/v1';
const SEVERITIES = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const sevRank = (s) => SEVERITIES.indexOf(s);

function makeAlert({ type, severity, title, subject, evidence, standards, action }) {
  if (!SEVERITIES.includes(severity)) throw new Error(`bad severity ${severity}`);
  return {
    schema: ALERT_SCHEMA,
    dedup_key: `${type}:${subject || ''}`,
    type,
    severity,
    title,
    evidence: evidence || {},
    standards: standards || [],
    recommended_action: action || null,
    auto_action: 'none'
  };
}

/** Fills first_seen / last_seen / occurrences / status from previous verified entries of the stream. */
function annotate(alerts, previousEntries, site, nowIso) {
  const last = previousEntries.length ? previousEntries[previousEntries.length - 1] : null;
  const lastAlerts = new Map(((last && last.alerts) || []).map(a => [a.dedup_key, a]));
  const out = [];
  const byKey = new Map();
  for (const a of alerts) {
    const prev = byKey.get(a.dedup_key);
    if (prev) { if (sevRank(a.severity) > sevRank(prev.severity)) Object.assign(prev, a, { first_seen: prev.first_seen, occurrences: prev.occurrences, status: prev.status, id: prev.id }); continue; }
    const l = lastAlerts.get(a.dedup_key);
    const status = !l ? 'new' : (sevRank(a.severity) > sevRank(l.severity) ? 'escalated' : 'ongoing');
    const firstSeen = l && l.first_seen ? l.first_seen : nowIso;
    const full = { ...a, site, first_seen: firstSeen, last_seen: nowIso, occurrences: (l && Number.isInteger(l.occurrences) ? l.occurrences : 0) + 1, status };
    full.id = crypto.createHash('sha256').update(`${full.dedup_key}|${full.first_seen}`).digest('hex').slice(0, 16);
    byKey.set(a.dedup_key, full);
    out.push(full);
  }
  out.sort((x, y) => sevRank(y.severity) - sevRank(x.severity) || x.dedup_key.localeCompare(y.dedup_key));
  return out;
}

/** Alerts that were open last run and are gone now (reported as resolved, informational). */
function resolvedSince(alerts, previousEntries) {
  if (!previousEntries.length) return [];
  const now = new Set(alerts.map(a => a.dedup_key));
  return (previousEntries[previousEntries.length - 1].alerts || []).filter(a => !now.has(a.dedup_key) && a.severity !== 'INFO').map(a => ({ dedup_key: a.dedup_key, type: a.type, severity: a.severity, first_seen: a.first_seen }));
}

/**
 * Webhook notifier (opt-in). POSTs JSON { schema, site, alerts } of NEW/ESCALATED alerts >= minSeverity.
 * https only (http allowed for loopback addresses so tests stay local). No redirects followed,
 * 10 s timeout, never throws: the delivery result is returned and recorded.
 */
function createWebhookNotifier(urlStr, { minSeverity = 'MEDIUM', timeoutMs = 10000, secret = null } = {}) {
  const u = new URL(urlStr);
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) throw new Error('--notify-webhook must be an https:// URL');
  if (u.username || u.password) throw new Error('--notify-webhook must not embed credentials');
  return {
    kind: 'webhook',
    target: `${u.protocol}//${u.host}${u.pathname}`,
    async notify(site, alerts) {
      const send = alerts.filter(a => (a.status === 'new' || a.status === 'escalated') && sevRank(a.severity) >= sevRank(minSeverity));
      if (!send.length) return { delivered: false, reason: 'nothing new at or above threshold', count: 0 };
      const body = JSON.stringify({ schema: 'castle-gate/monitor-notification/v1', site, sent_at: new Date().toISOString(), alerts: send });
      const headers = { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'User-Agent': 'Castle-Gate-Monitor' };
      if (secret) headers['X-Castle-Gate-Signature'] = `sha256=${crypto.createHmac('sha256', secret).update(body).digest('hex')}`;
      return new Promise((resolve) => {
        const req = (u.protocol === 'https:' ? https : http).request(u, { method: 'POST', agent: false, timeout: timeoutMs, headers }, (res) => {
          res.resume();
          res.on('end', () => resolve({ delivered: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, count: send.length }));
        });
        req.on('timeout', () => req.destroy(new Error('timeout')));
        req.on('error', (e) => resolve({ delivered: false, error: String(e.message).slice(0, 200), count: send.length }));
        req.end(body);
      });
    }
  };
}

module.exports = { ALERT_SCHEMA, SEVERITIES, sevRank, makeAlert, annotate, resolvedSince, createWebhookNotifier };
