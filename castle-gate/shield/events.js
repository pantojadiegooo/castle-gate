/**
 * Castle Shield — signed event envelopes (site adapters -> collector -> `shield ingest`).
 *
 * Envelope (one JSON object per line in event files):
 *   { "v": 1, "kid": "<16 hex>", "payload": "<event JSON text>", "sig": "<64 hex>", "received_at"?: ISO }
 *   sig = HMAC-SHA256(per-site secret, "castle-shield/v1\n" + payload)   (exact payload bytes: no
 *         re-serialisation ambiguity between the dependency-free middleware and Node)
 *   kid = first 16 hex of SHA-256("castle-shield-kid\n" + secret)  (lets the collector rotate secrets)
 *   received_at is added by the collector, is NOT signed and is only used for latency metrics.
 *
 * Data minimisation: events never carry query VALUES, form contents, cookies or raw account names
 * (accounts are HMAC-hashed with the site secret by the adapter before they leave the site).
 */

'use strict';

const crypto = require('crypto');
const { parseIp } = require('./ip');

const ENVELOPE_VERSION = 1;
const SIG_CONTEXT = 'castle-shield/v1\n';
const EVENT_TYPES = new Set(['request', 'honeypot', 'auth_failure', 'auth_success', 'decoy_field', 'blocklist_unavailable']);
const HP_KINDS = new Set(['path', 'trap_link', 'decoy_field']);
const MAX_LINE_BYTES = 16 * 1024;
const MIN_SECRET_LEN = 32;
const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const ALLOWED_KEYS = new Set(['v', 'id', 'site', 'ts', 'type', 'ip', 'source', 'method', 'path', 'query_keys', 'status', 'ua', 'h', 'verified_bot', 'hp_kind', 'account', 'asn', 'detail']);
const H_KEYS = new Set(['accept', 'accept_language', 'sec_ch_ua', 'sec_fetch_mode']);

class EventError extends Error {}

function checkSecret(secret) {
  if (typeof secret !== 'string' || secret.length < MIN_SECRET_LEN) throw new EventError(`the per-site shield secret must be at least ${MIN_SECRET_LEN} characters`);
  return secret;
}
const keyId = (secret) => crypto.createHash('sha256').update(`castle-shield-kid\n${secret}`).digest('hex').slice(0, 16);
const hmacHex = (secret, payload) => crypto.createHmac('sha256', secret).update(SIG_CONTEXT + payload).digest('hex');
const hashAccount = (secret, account) => crypto.createHmac('sha256', checkSecret(secret)).update(`acct\n${String(account).trim().toLowerCase()}`).digest('hex').slice(0, 32);

function sealEvent(event, secret) {
  checkSecret(secret);
  const payload = JSON.stringify(event);
  return { v: ENVELOPE_VERSION, kid: keyId(secret), payload, sig: hmacHex(secret, payload) };
}

const isStr = (v, max) => typeof v === 'string' && v.length <= max;

/** Validates the decoded event. Returns a list of problems (empty = valid). */
function validateEvent(ev, { site } = {}) {
  const p = [];
  if (!ev || typeof ev !== 'object' || Array.isArray(ev)) return ['event is not an object'];
  for (const k of Object.keys(ev)) if (!ALLOWED_KEYS.has(k)) p.push(`unexpected field "${k}"`);
  if (ev.v !== 1) p.push('v must be 1');
  if (!isStr(ev.id, 64) || !/^[A-Za-z0-9-]{8,64}$/.test(ev.id)) p.push('id must be 8-64 [A-Za-z0-9-]');
  if (!isStr(ev.site, 253) || !HOST_RE.test(ev.site)) p.push('site must be a lower-case host name');
  else if (site && ev.site !== site) p.push(`event is for site "${ev.site}", not "${site}"`);
  if (!isStr(ev.ts, 40) || !Number.isFinite(Date.parse(ev.ts)) || !/^\d{4}-\d\d-\d\dT/.test(ev.ts)) p.push('ts must be an ISO-8601 timestamp');
  if (!EVENT_TYPES.has(ev.type)) p.push(`type must be one of ${Array.from(EVENT_TYPES).join(', ')}`);
  if (!isStr(ev.ip, 64) || !parseIp(ev.ip)) p.push('ip must be an IPv4/IPv6 address');
  if (!isStr(ev.source, 40) || !ev.source) p.push('source must be a short string');
  if (ev.method !== undefined && (!isStr(ev.method, 10) || !/^[A-Z]+$/.test(ev.method))) p.push('method must be an upper-case HTTP method');
  if (ev.path !== undefined && (!isStr(ev.path, 2048) || !ev.path.startsWith('/'))) p.push('path must start with / (max 2048)');
  if (ev.query_keys !== undefined && (!Array.isArray(ev.query_keys) || ev.query_keys.length > 20 || !ev.query_keys.every(k => isStr(k, 64)))) p.push('query_keys must be <= 20 names of <= 64 chars');
  if (ev.status !== undefined && (!Number.isInteger(ev.status) || ev.status < 100 || ev.status > 599)) p.push('status must be an HTTP status code');
  if (ev.ua !== undefined && !isStr(ev.ua, 512)) p.push('ua must be <= 512 chars');
  if (ev.h !== undefined) {
    if (!ev.h || typeof ev.h !== 'object' || Array.isArray(ev.h)) p.push('h must be an object');
    else {
      for (const k of Object.keys(ev.h)) if (!H_KEYS.has(k)) p.push(`unexpected header field "h.${k}"`);
      for (const k of ['accept', 'accept_language']) if (ev.h[k] !== undefined && typeof ev.h[k] !== 'boolean') p.push(`h.${k} must be boolean`);
      for (const k of ['sec_ch_ua', 'sec_fetch_mode']) if (ev.h[k] !== undefined && !isStr(ev.h[k], 256)) p.push(`h.${k} must be <= 256 chars`);
    }
  }
  if (ev.verified_bot !== undefined && typeof ev.verified_bot !== 'boolean') p.push('verified_bot must be boolean');
  if (ev.hp_kind !== undefined && !HP_KINDS.has(ev.hp_kind)) p.push('hp_kind must be path, trap_link or decoy_field');
  if (ev.type === 'honeypot' && !ev.hp_kind) p.push('honeypot events need hp_kind');
  if (ev.account !== undefined && (!isStr(ev.account, 32) || !/^[0-9a-f]{32}$/.test(ev.account))) p.push('account must be the 32-hex HMAC hash of the account (never the raw name)');
  if ((ev.type === 'auth_failure' || ev.type === 'auth_success') && !ev.account) p.push(`${ev.type} events need account`);
  if (ev.asn !== undefined && (!Number.isInteger(ev.asn) || ev.asn < 0 || ev.asn > 4294967295)) p.push('asn must be an integer');
  if (ev.detail !== undefined && !isStr(ev.detail, 200)) p.push('detail must be <= 200 chars');
  return p;
}

/**
 * Verifies one envelope against the accepted secrets (current + previous during rotation).
 * Never throws: returns { ok, event?, error?, received_at? }.
 */
function openEnvelope(env, secrets, opts = {}) {
  const list = (Array.isArray(secrets) ? secrets : [secrets]).filter(Boolean);
  if (!env || typeof env !== 'object' || Array.isArray(env)) return { ok: false, error: 'envelope is not an object' };
  if (env.v !== ENVELOPE_VERSION) return { ok: false, error: 'unsupported envelope version' };
  if (typeof env.payload !== 'string' || env.payload.length > MAX_LINE_BYTES) return { ok: false, error: 'payload missing or too large' };
  if (typeof env.sig !== 'string' || !/^[0-9a-f]{64}$/.test(env.sig)) return { ok: false, error: 'signature missing or malformed' };
  const given = Buffer.from(env.sig, 'hex');
  const match = list.some(s => crypto.timingSafeEqual(Buffer.from(hmacHex(s, env.payload), 'hex'), given));
  if (!match) return { ok: false, error: 'HMAC signature does not verify (forged, altered or signed with another site secret)' };
  let ev;
  try { ev = JSON.parse(env.payload); } catch (e) { return { ok: false, error: 'payload is not JSON' }; }
  const problems = validateEvent(ev, { site: opts.site });
  if (problems.length) return { ok: false, error: `invalid event: ${problems.slice(0, 3).join('; ')}` };
  let receivedAt = null;
  if (env.received_at !== undefined) {
    if (typeof env.received_at === 'string' && Number.isFinite(Date.parse(env.received_at))) receivedAt = env.received_at;
  }
  return { ok: true, event: ev, received_at: receivedAt };
}

/**
 * Parses an event file: JSON lines of envelopes, or log lines "castle-shield-event <envelope JSON>"
 * (what the middleware prints when no collector URL is configured), or a JSON array of envelopes.
 */
function parseEventText(text) {
  const t = text.trim();
  if (!t) return [];
  if (t.startsWith('[')) {
    const arr = JSON.parse(t);
    if (!Array.isArray(arr)) throw new EventError('event file array expected');
    return arr.map((e, i) => ({ line: i + 1, env: e }));
  }
  const out = [];
  t.split(/\r?\n/).forEach((raw, i) => {
    let line = raw.trim();
    if (!line) return;
    const at = line.indexOf('castle-shield-event ');
    if (at >= 0) line = line.slice(at + 'castle-shield-event '.length).trim();
    if (!line.startsWith('{')) return; // unrelated log line
    if (Buffer.byteLength(line) > MAX_LINE_BYTES + 1024) { out.push({ line: i + 1, error: 'line too large' }); return; }
    try { out.push({ line: i + 1, env: JSON.parse(line) }); } catch (e) { out.push({ line: i + 1, error: 'unparseable JSON line' }); }
  });
  return out;
}

module.exports = {
  ENVELOPE_VERSION, SIG_CONTEXT, EVENT_TYPES, MAX_LINE_BYTES, MIN_SECRET_LEN, HOST_RE, EventError,
  checkSecret, keyId, hmacHex, hashAccount, sealEvent, validateEvent, openEnvelope, parseEventText
};
