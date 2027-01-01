/**
 * Castle Hunter — Scope of Engagement (SoE): the signed authorization registry.
 *
 * Castle Hunter never touches a host unless a valid SoE names it. An SoE is a JSON document signed
 * (Ed25519 over RFC 8785 canonical JSON without its `signature` member) by an OPERATOR key that is
 * registered in the operator's Approver Trust Ring with role SECURITY_OFFICER or higher, inside its
 * registration validity window. It records:
 *
 *   client.name                    who authorized the testing
 *   client_authorization.sha256    SHA-256 of the client's own signed authorization document
 *                                  (signed by the client out of band; Castle Hunter stores only the
 *                                  hash and can re-check it with `hunter run --client-authorization`)
 *   hosts                          exact hostnames, optionally "host:port" (no wildcards here)
 *   wildcard_hosts                 "*.example.com" entries, each one written out explicitly
 *   subdomains                     names whose DNS is checked for takeover leads (DNS only, no HTTP)
 *   families                       allowed test families (see checks.js FAMILY_IDS)
 *   window                         {start "HH:MM", end "HH:MM" | "24:00", time_zone IANA}
 *   limits                         {max_requests_per_second <= 5, max_requests_per_run <= 1000,
 *                                   max_run_seconds <= 14400}
 *   issued_at / expires_at         expires_at <= issued_at + 365 days
 *
 * Unknown members are rejected, so nothing in an SoE can enable test-only behaviour (there is no
 * field for loopback targets, plain HTTP, faster rates or extra methods).
 */

'use strict';

const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const { signPayload, verifySignature } = require('../crypto/signer');
const { deriveKeyId } = require('../crypto/signing-key');
const { parseStrictIsoTimestamp, MAX_CLOCK_SKEW_MS, DAY_MS } = require('../crypto/timestamps');
const { isRoleSufficient } = require('../policy/approver-trust-ring');
const { FAMILY_IDS } = require('./families');

const SCOPE_SCHEMA = 'castle-gate/hunter-scope/v1';
const REQUIRED_ROLE = 'SECURITY_OFFICER';
const MAX_VALIDITY_DAYS = 365;
const LIMIT_BOUNDS = Object.freeze({
  max_requests_per_second: [0.05, 5],
  max_requests_per_run: [10, 1000],
  max_run_seconds: [60, 14400]
});
const DEFAULT_LIMITS = Object.freeze({ max_requests_per_second: 2, max_requests_per_run: 300, max_run_seconds: 1800 });
const TOP_KEYS = ['client', 'client_authorization', 'expires_at', 'families', 'hosts', 'issued_at', 'limits', 'operator', 'schema',
  'scope_id', 'signature', 'subdomains', 'wildcard_hosts', 'window'];
const HOST_LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const TIME_RE = /^([01]\d|2[0-3]):([0-5]\d)$/;

class ScopeError extends Error {
  constructor(message) { super(message); this.name = 'ScopeError'; }
}

/** Lower-case DNS hostname with an optional :port. Rejects IP literals, wildcards, userinfo, paths. */
function normalizeHostEntry(entry) {
  if (typeof entry !== 'string' || entry.length > 260) return null;
  const m = /^([a-z0-9.-]+)(?::(\d{1,5}))?$/.exec(entry.trim().toLowerCase());
  if (!m) return null;
  const host = m[1].replace(/\.$/, '');
  if (net.isIP(host)) return null;
  const labels = host.split('.');
  if (labels.length < 1 || !labels.every(l => HOST_LABEL.test(l))) return null;
  const port = m[2] ? Number(m[2]) : 443;
  if (!(port >= 1 && port <= 65535)) return null;
  return { hostname: host, port, key: port === 443 ? host : `${host}:${port}` };
}

function normalizeWildcard(entry) {
  if (typeof entry !== 'string') return null;
  const m = /^\*\.([a-z0-9.-]+)$/.exec(entry.trim().toLowerCase());
  if (!m) return null;
  const base = normalizeHostEntry(m[1]);
  if (!base || base.port !== 443 || !base.hostname.includes('.')) return null;
  return `*.${base.hostname}`;
}

function checkTimeZone(tz) {
  if (typeof tz !== 'string' || !tz) return false;
  try { new Intl.DateTimeFormat('en-US', { timeZone: tz }).format(0); return true; } catch (e) { return false; }
}

function minutesOf(hhmm) {
  if (hhmm === '24:00') return 1440;
  const m = TIME_RE.exec(hhmm);
  return m ? Number(m[1]) * 60 + Number(m[2]) : null;
}

/** Local minute-of-day of `nowMs` in the IANA time zone. */
function localMinutes(nowMs, tz) {
  const parts = new Intl.DateTimeFormat('en-US', { timeZone: tz, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(nowMs));
  const h = Number(parts.find(p => p.type === 'hour').value);
  const mi = Number(parts.find(p => p.type === 'minute').value);
  return (h % 24) * 60 + mi;
}

/**
 * Is `nowMs` inside the window? Supports windows that cross midnight (22:00-04:00).
 * @returns {{inside: boolean, local: string, minutes_left: number}}
 */
function windowStatus(window, nowMs) {
  const s = minutesOf(window.start); const e = minutesOf(window.end);
  const cur = localMinutes(nowMs, window.time_zone);
  const local = `${String(Math.floor(cur / 60)).padStart(2, '0')}:${String(cur % 60).padStart(2, '0')}`;
  let inside; let left;
  if (s < e) { inside = cur >= s && cur < e; left = e - cur; } else { inside = cur >= s || cur < e; left = cur >= s ? (1440 - cur) + e : e - cur; }
  return { inside, local, minutes_left: inside ? left : 0 };
}

function validateWindow(w) {
  if (!w || typeof w !== 'object' || Array.isArray(w)) return 'window must be an object';
  if (Object.keys(w).sort().join(',') !== 'end,start,time_zone') return 'window must have exactly start, end, time_zone';
  if (!TIME_RE.test(w.start)) return 'window.start must be HH:MM';
  if (!TIME_RE.test(w.end) && w.end !== '24:00') return 'window.end must be HH:MM or 24:00';
  if (minutesOf(w.start) === minutesOf(w.end) % 1440 && w.end !== '24:00') return 'window.start and window.end must differ';
  if (!checkTimeZone(w.time_zone)) return `window.time_zone "${w.time_zone}" is not a valid IANA time zone`;
  return null;
}

function validateLimits(l) {
  if (!l || typeof l !== 'object' || Array.isArray(l)) return 'limits must be an object';
  for (const k of Object.keys(l)) if (!LIMIT_BOUNDS[k]) return `unknown limit "${k}"`;
  for (const [k, [lo, hi]] of Object.entries(LIMIT_BOUNDS)) {
    const v = l[k];
    if (typeof v !== 'number' || !Number.isFinite(v) || v < lo || v > hi) return `limits.${k} must be a number in [${lo}, ${hi}]`;
    if (k !== 'max_requests_per_second' && !Number.isInteger(v)) return `limits.${k} must be an integer`;
  }
  return null;
}

/** Structural checks shared by create and validate. Returns an error string or null. */
function structuralError(doc) {
  if (doc.schema !== SCOPE_SCHEMA) return `schema must be "${SCOPE_SCHEMA}"`;
  if (typeof doc.scope_id !== 'string' || !/^SOE-[A-Za-z0-9_-]{4,80}$/.test(doc.scope_id)) return 'invalid scope_id';
  if (!doc.client || typeof doc.client !== 'object' || Object.keys(doc.client).join(',') !== 'name' ||
      typeof doc.client.name !== 'string' || !doc.client.name.trim() || doc.client.name.length > 200) return 'client must be {name}';
  const ca = doc.client_authorization;
  if (!ca || typeof ca !== 'object' || Object.keys(ca).sort().join(',') !== 'reference,sha256' || !/^[0-9a-f]{64}$/.test(ca.sha256) ||
      typeof ca.reference !== 'string' || ca.reference.length > 300) return 'client_authorization must be {sha256: <64 hex>, reference}';
  if (!Array.isArray(doc.hosts) || doc.hosts.length < 1 || doc.hosts.length > 50) return 'hosts must list 1..50 exact hostnames';
  for (const h of doc.hosts) { const n = normalizeHostEntry(h); if (!n || n.key !== h) return `host "${h}" is not an exact, normalized hostname[:port] (wildcards go in wildcard_hosts)`; }
  if (new Set(doc.hosts).size !== doc.hosts.length) return 'hosts contains duplicates';
  if (!Array.isArray(doc.wildcard_hosts) || doc.wildcard_hosts.length > 20) return 'wildcard_hosts must be an array (max 20)';
  for (const w of doc.wildcard_hosts) if (normalizeWildcard(w) !== w) return `wildcard host "${w}" must be written exactly as "*.domain.tld"`;
  if (!Array.isArray(doc.subdomains) || doc.subdomains.length > 50) return 'subdomains must be an array (max 50)';
  for (const s of doc.subdomains) { const n = normalizeHostEntry(s); if (!n || n.key !== s) return `subdomain "${s}" is not a normalized hostname`; }
  if (!Array.isArray(doc.families) || !doc.families.length) return 'families must list at least one test family';
  for (const f of doc.families) if (!FAMILY_IDS.includes(f)) return `unknown test family "${f}"`;
  if (new Set(doc.families).size !== doc.families.length) return 'families contains duplicates';
  const we = validateWindow(doc.window); if (we) return we;
  const le = validateLimits(doc.limits); if (le) return le;
  if (!doc.operator || typeof doc.operator !== 'object' || Object.keys(doc.operator).join(',') !== 'key_id' || typeof doc.operator.key_id !== 'string') return 'operator must be {key_id}';
  return null;
}

/**
 * Builds and signs a Scope of Engagement.
 * @param {{client, hosts, wildcardHosts?, subdomains?, families, window, limits?, expiresDays,
 *          clientAuthorizationBytes: Buffer, clientAuthorizationReference?, privateKeyPem, now?}} p
 */
function createScope(p) {
  const priv = typeof p.privateKeyPem === 'string' ? crypto.createPrivateKey(p.privateKeyPem) : p.privateKeyPem;
  if (priv.asymmetricKeyType !== 'ed25519') throw new ScopeError('operator key must be an Ed25519 private key');
  if (!Buffer.isBuffer(p.clientAuthorizationBytes) || p.clientAuthorizationBytes.length === 0) {
    throw new ScopeError('the client\'s signed authorization document is required (its SHA-256 is stored in the scope)');
  }
  if (!Number.isInteger(p.expiresDays) || p.expiresDays < 1 || p.expiresDays > MAX_VALIDITY_DAYS) throw new ScopeError(`expires-days must be an integer in [1, ${MAX_VALIDITY_DAYS}]`);
  const now = p.now ? new Date(p.now) : new Date();
  const hosts = (p.hosts || []).map(h => { const n = normalizeHostEntry(h); if (!n) throw new ScopeError(`invalid host "${h}" (exact hostname[:port], no IP literals or wildcards)`); return n.key; });
  const wildcards = (p.wildcardHosts || []).map(w => { const n = normalizeWildcard(w); if (!n) throw new ScopeError(`invalid wildcard host "${w}"`); return n; });
  const subdomains = (p.subdomains || []).map(s => { const n = normalizeHostEntry(s); if (!n || n.port !== 443) throw new ScopeError(`invalid subdomain "${s}"`); return n.key; });
  const families = p.families === 'all' || (Array.isArray(p.families) && p.families.includes('all')) ? FAMILY_IDS.slice() : Array.from(new Set(p.families || []));
  const doc = {
    schema: SCOPE_SCHEMA,
    scope_id: `SOE-${now.toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomBytes(6).toString('hex')}`,
    client: { name: String(p.client || '').trim() },
    client_authorization: {
      sha256: crypto.createHash('sha256').update(p.clientAuthorizationBytes).digest('hex'),
      reference: String(p.clientAuthorizationReference || 'client-signed authorization (kept out of band)').slice(0, 300)
    },
    hosts: Array.from(new Set(hosts)),
    wildcard_hosts: Array.from(new Set(wildcards)),
    subdomains: Array.from(new Set(subdomains)),
    families,
    window: { start: p.window && p.window.start, end: p.window && p.window.end, time_zone: p.window && p.window.time_zone },
    limits: { ...DEFAULT_LIMITS, ...(p.limits || {}) },
    issued_at: now.toISOString(),
    expires_at: new Date(now.getTime() + p.expiresDays * DAY_MS).toISOString(),
    operator: { key_id: deriveKeyId(crypto.createPublicKey(priv)) }
  };
  const err = structuralError(doc);
  if (err) throw new ScopeError(err);
  const sig = signPayload(doc, priv);
  return { ...doc, signature: { algorithm: 'ed25519', signature_base64: sig.signature_base64 } };
}

/**
 * Validates a scope against the operator trust ring and the clock. Never throws for content
 * problems: returns {valid:false, reason}.
 */
function validateScope(doc, { trustRing, nowMs = Date.now() } = {}) {
  const reject = (reason) => ({ valid: false, reason });
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return reject('scope is not a JSON object');
  for (const k of Object.keys(doc)) if (!TOP_KEYS.includes(k)) return reject(`unknown field "${k}" (scope documents cannot carry extra options)`);
  for (const k of TOP_KEYS) if (!(k in doc)) return reject(`missing field "${k}"`);
  const se = structuralError(doc);
  if (se) return reject(se);
  if (!trustRing || !Array.isArray(trustRing.approvers)) return reject('no operator trust ring configured (fail-closed)');
  const sig = doc.signature;
  if (!sig || typeof sig !== 'object' || sig.algorithm !== 'ed25519' || typeof sig.signature_base64 !== 'string' || Object.keys(sig).length !== 2) {
    return reject('missing or malformed ed25519 signature');
  }
  const { signature, ...payload } = doc;
  const approver = trustRing.approvers.find(a => a && a.public_key_pem && verifySignature(payload, sig.signature_base64, a.public_key_pem).valid);
  if (!approver) return reject('signature does not verify against any operator key in the trust ring (forged or modified scope)');
  if (doc.operator.key_id !== deriveKeyId(approver.public_key_pem)) return reject('operator.key_id does not match the verifying key');
  if (!isRoleSufficient(approver.identity && approver.identity.role, REQUIRED_ROLE)) {
    return reject(`operator role "${approver.identity && approver.identity.role}" cannot authorize security testing (requires ${REQUIRED_ROLE})`);
  }
  const issued = parseStrictIsoTimestamp(doc.issued_at); const expires = parseStrictIsoTimestamp(doc.expires_at);
  if (issued === null || expires === null) return reject('issued_at/expires_at must be strict ISO-8601 timestamps');
  if (issued - nowMs > MAX_CLOCK_SKEW_MS) return reject('scope is issued in the future');
  if (expires <= issued) return reject('expires_at is not after issued_at');
  if (expires - issued > MAX_VALIDITY_DAYS * DAY_MS) return reject(`validity exceeds ${MAX_VALIDITY_DAYS} days`);
  if (nowMs >= expires) return reject(`scope expired on ${doc.expires_at}`);
  const vf = parseStrictIsoTimestamp(approver.validity && approver.validity.valid_from);
  const vu = parseStrictIsoTimestamp(approver.validity && approver.validity.valid_until);
  if (vf === null || vu === null || nowMs < vf || nowMs >= vu || issued < vf || issued >= vu) return reject('operator registration in the trust ring is not valid now / at issuance');
  return { valid: true, scope: doc, operator: { key_id: doc.operator.key_id, name: approver.identity.name, role: approver.identity.role } };
}

/** Does the scope authorize this target (hostname + port)? Exact entries or explicit wildcards only. */
function hostInScope(scope, target) {
  const n = normalizeHostEntry(target);
  if (!n) return false;
  if (scope.hosts.includes(n.key)) return true;
  if (n.port !== 443) return false;
  return scope.wildcard_hosts.some(w => n.hostname.endsWith(w.slice(1)) && n.hostname.length > w.length - 1);
}

function loadScopeFile(file) {
  let st;
  try { st = fs.lstatSync(file); } catch (e) { throw new ScopeError(`scope file not found: ${file}`); }
  if (!st.isFile() || st.size > 1024 * 1024) throw new ScopeError(`scope ${file} must be a regular file under 1 MiB`);
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { throw new ScopeError(`scope ${file} is not valid JSON: ${e.message}`); }
}

module.exports = {
  SCOPE_SCHEMA, REQUIRED_ROLE, MAX_VALIDITY_DAYS, LIMIT_BOUNDS, DEFAULT_LIMITS, ScopeError,
  createScope, validateScope, hostInScope, windowStatus, normalizeHostEntry, loadScopeFile, checkTimeZone
};
