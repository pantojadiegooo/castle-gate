/**
 * Castle Gate Seal — shared helpers (origins, hashing, strict encodings, HTML escaping).
 */

'use strict';

const crypto = require('crypto');
const fs = require('fs');
const { canonicalize } = require('../crypto/canonicalizer');
const { deriveKeyId } = require('../crypto/signing-key');
const { parseStrictIsoTimestamp } = require('../crypto/timestamps');

const SEAL_PAYLOAD_TYPE = 'application/vnd.castle-gate.seal-statement+json';
const LOG_HEAD_PAYLOAD_TYPE = 'application/vnd.castle-gate.seal-log-head+json';
const REPORT_PAYLOAD_TYPE = 'application/vnd.castle-gate.monthly-report+json';
const SEAL_STATEMENT_TYPE = 'https://grupocastillo.lat/castle-gate/seal-statement/v1';
const SEAL_STATUSES = Object.freeze(['PROTECTED', 'ATTENTION', 'SUSPENDED']);
const GATE_LEVEL_RE = /^C[1-6]$/;
/** Hard ceiling on a seal statement's lifetime. */
const MAX_SEAL_VALIDITY_HOURS = 48;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;
const STRICT_B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

class SealError extends Error {
  constructor(message, code = 'SEAL_ERROR') {
    super(message);
    this.name = 'SealError';
    this.code = code;
  }
}

/**
 * Normalizes a site to its exact https origin. Only `https://<dns-name>[:port]` with no path,
 * query, fragment or credentials is accepted (IP literals and plain http are refused).
 * @returns {string} e.g. "https://example.com"
 */
function normalizeOrigin(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 300) {
    throw new SealError('Site origin is required (https://host).', 'BAD_ORIGIN');
  }
  let url;
  try { url = new URL(value); } catch (e) { throw new SealError(`Invalid site origin "${value}".`, 'BAD_ORIGIN'); }
  if (url.protocol !== 'https:') throw new SealError(`Site origin must use https (got "${value}").`, 'BAD_ORIGIN');
  if (url.username || url.password) throw new SealError('Site origin must not contain credentials.', 'BAD_ORIGIN');
  if ((url.pathname && url.pathname !== '/') || url.search || url.hash) {
    throw new SealError(`Site origin must not contain a path, query or fragment (got "${value}").`, 'BAD_ORIGIN');
  }
  if (!HOSTNAME_RE.test(url.hostname)) {
    throw new SealError(`Site host "${url.hostname}" is not a DNS name (IP literals are not sealable).`, 'BAD_ORIGIN');
  }
  return url.origin;
}

/** File-system/URL-safe name for an origin's statement: host with ":" (port) replaced by "_". */
function originFileName(origin) {
  return new URL(normalizeOrigin(origin)).host.replace(':', '_');
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function canonicalSha256(value) {
  return sha256Hex(Buffer.from(canonicalize(value), 'utf8'));
}

function strictBase64Decode(value) {
  if (typeof value !== 'string' || value.length === 0 || !STRICT_B64.test(value)) return null;
  return Buffer.from(value, 'base64');
}

function isoTime(ms) {
  return new Date(ms).toISOString();
}

function parseTime(value) {
  return parseStrictIsoTimestamp(value);
}

function resolveNowMs(now) {
  if (now === undefined || now === null) return Date.now();
  if (now instanceof Date) return Number.isFinite(now.getTime()) ? now.getTime() : null;
  if (typeof now === 'number') return Number.isFinite(now) ? now : null;
  return parseTime(now);
}

/** Loads an Ed25519 PUBLIC key PEM (a private key file yields its public half). */
function loadPublicKeyPem(source) {
  let pem = source;
  if (typeof source === 'string' && !source.includes('-----BEGIN')) {
    pem = fs.readFileSync(source, 'utf8');
  }
  const obj = pem && pem.includes('PRIVATE KEY') ? crypto.createPublicKey(crypto.createPrivateKey(pem)) : crypto.createPublicKey(pem);
  if (obj.asymmetricKeyType !== 'ed25519') throw new SealError('Only Ed25519 keys are accepted.', 'BAD_KEY');
  return obj.export({ type: 'spki', format: 'pem' });
}

/** Loads an Ed25519 PRIVATE key PEM. */
function loadPrivateKeyPem(source) {
  let pem = source;
  if (typeof source === 'string' && !source.includes('-----BEGIN')) {
    pem = fs.readFileSync(source, 'utf8');
  }
  if (!pem || !pem.includes('PRIVATE KEY')) throw new SealError('A private key PEM is required for signing.', 'BAD_KEY');
  const obj = crypto.createPrivateKey(pem);
  if (obj.asymmetricKeyType !== 'ed25519') throw new SealError('Only Ed25519 keys are accepted.', 'BAD_KEY');
  return pem;
}

function keyIdOf(publicKeyPem) {
  return deriveKeyId(publicKeyPem);
}

/** Raw 32-byte Ed25519 public key as base64url (what the browser widget pins). */
function rawPublicKeyB64Url(publicKeyPem) {
  const jwk = crypto.createPublicKey(publicKeyPem).export({ format: 'jwk' });
  return jwk.x;
}

function escapeHtml(value) {
  const s = value === undefined || value === null ? '' : String(value);
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/`/g, '&#96;');
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** Writes a file atomically (temp file + rename) so readers never see a partial document. */
function writeFileAtomic(filePath, data, mode = 0o644) {
  const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, data, { mode });
  fs.renameSync(tmp, filePath);
}

module.exports = {
  SEAL_PAYLOAD_TYPE,
  LOG_HEAD_PAYLOAD_TYPE,
  REPORT_PAYLOAD_TYPE,
  SEAL_STATEMENT_TYPE,
  SEAL_STATUSES,
  GATE_LEVEL_RE,
  MAX_SEAL_VALIDITY_HOURS,
  MAX_CLOCK_SKEW_MS,
  HOUR_MS,
  SealError,
  normalizeOrigin,
  originFileName,
  sha256Hex,
  canonicalSha256,
  strictBase64Decode,
  isoTime,
  parseTime,
  resolveNowMs,
  loadPublicKeyPem,
  loadPrivateKeyPem,
  keyIdOf,
  rawPublicKeyB64Url,
  escapeHtml,
  isPlainObject,
  writeFileAtomic
};
