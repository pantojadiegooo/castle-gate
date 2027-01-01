/**
 * Castle Security & Quality Gate — Strict timestamp handling
 *
 * Security-relevant timestamps (certificate issuance/expiry, waiver expiry,
 * approver validity) must never be parsed leniently: `new Date('garbage')`
 * yields an Invalid Date whose comparisons are always false, which silently
 * turns "expired?" checks into "never expires". Everything here fails closed.
 */

'use strict';

const ISO_8601_UTC_OR_OFFSET = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/;

/** Default validity of a release certificate when the signer does not specify one. */
const DEFAULT_CERTIFICATE_VALIDITY_DAYS = 30;
/** Hard upper bound for any certificate validity window chosen by a signer. */
const MAX_CERTIFICATE_VALIDITY_DAYS = 365;
/** Maximum tolerated clock skew for "issued in the future" checks. */
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Parses a strict ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SS[.fff](Z|±HH:MM)).
 *
 * @param {*} value
 * @returns {number|null} Epoch milliseconds, or null when the value is not a valid timestamp.
 */
function parseStrictIsoTimestamp(value) {
  if (typeof value !== 'string') return null;
  const m = ISO_8601_UTC_OR_OFFSET.exec(value);
  if (!m) return null;

  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);

  if (month < 1 || month > 12) return null;
  const daysInMonth = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (day < 1 || day > daysInMonth) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;
  if (m[8] !== 'Z') {
    const offH = Number(m[10]);
    const offM = Number(m[11]);
    if (offH > 23 || offM > 59) return null;
  }

  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
}

/**
 * Normalizes a "now" input (Date, ISO string, epoch ms) into epoch ms. Fails closed.
 *
 * @param {Date|string|number} [now]
 * @returns {number|null}
 */
function resolveNow(now) {
  if (now === undefined || now === null) return Date.now();
  if (now instanceof Date) return Number.isFinite(now.getTime()) ? now.getTime() : null;
  if (typeof now === 'number') return Number.isFinite(now) ? now : null;
  if (typeof now === 'string') {
    const strict = parseStrictIsoTimestamp(now);
    return strict;
  }
  return null;
}

/**
 * Evaluates the temporal validity window of a signed release certificate payload.
 *
 * Rules (fail-closed):
 *  - issued_at is mandatory and must be strict ISO-8601.
 *  - issued_at may not be more than MAX_CLOCK_SKEW_MS in the future.
 *  - expires_at, if present, must be strict ISO-8601, strictly after issued_at and in the future.
 *  - if expires_at is absent (legacy), the certificate expires issued_at + defaultValidityDays.
 *
 * @param {Object} payload Certificate payload (signed fields)
 * @param {Object} [options] { now, defaultValidityDays, maxValidityDays }
 * @returns {{ valid: boolean, reason?: string, issued_at_ms?: number, expires_at_ms?: number, expiry_source?: string }}
 */
function evaluateCertificateValidityWindow(payload, options = {}) {
  const nowMs = resolveNow(options.now);
  if (nowMs === null) {
    return { valid: false, reason: 'Verification clock is invalid (fail-closed).' };
  }

  const defaultDays = Number.isFinite(options.defaultValidityDays) && options.defaultValidityDays > 0
    ? options.defaultValidityDays
    : DEFAULT_CERTIFICATE_VALIDITY_DAYS;
  const maxDays = Number.isFinite(options.maxValidityDays) && options.maxValidityDays > 0
    ? options.maxValidityDays
    : MAX_CERTIFICATE_VALIDITY_DAYS;

  const issuedMs = parseStrictIsoTimestamp(payload && payload.issued_at);
  if (issuedMs === null) {
    return { valid: false, reason: `Certificate issued_at is missing or not a strict ISO-8601 timestamp ("${payload && payload.issued_at}").` };
  }
  if (issuedMs - nowMs > MAX_CLOCK_SKEW_MS) {
    return {
      valid: false,
      reason: `Certificate issued_at (${payload.issued_at}) is in the future beyond the ${MAX_CLOCK_SKEW_MS / 60000}-minute clock-skew tolerance.`
    };
  }

  let expiresMs;
  let expirySource;
  if (payload.expires_at !== undefined && payload.expires_at !== null) {
    expiresMs = parseStrictIsoTimestamp(payload.expires_at);
    if (expiresMs === null) {
      return { valid: false, reason: `Certificate expires_at is not a strict ISO-8601 timestamp ("${payload.expires_at}").` };
    }
    if (expiresMs <= issuedMs) {
      return { valid: false, reason: `Certificate expires_at (${payload.expires_at}) is not after issued_at (${payload.issued_at}).` };
    }
    if (expiresMs - issuedMs > maxDays * DAY_MS) {
      return { valid: false, reason: `Certificate validity window exceeds the maximum of ${maxDays} days.` };
    }
    expirySource = 'expires_at';
  } else {
    expiresMs = issuedMs + defaultDays * DAY_MS;
    expirySource = `issued_at+${defaultDays}d (legacy certificate without expires_at)`;
  }

  if (nowMs >= expiresMs) {
    return {
      valid: false,
      reason: `Certificate EXPIRED at ${new Date(expiresMs).toISOString()} (${expirySource}).`,
      issued_at_ms: issuedMs,
      expires_at_ms: expiresMs,
      expiry_source: expirySource
    };
  }

  return { valid: true, issued_at_ms: issuedMs, expires_at_ms: expiresMs, expiry_source: expirySource };
}

module.exports = {
  DEFAULT_CERTIFICATE_VALIDITY_DAYS,
  MAX_CERTIFICATE_VALIDITY_DAYS,
  MAX_CLOCK_SKEW_MS,
  DAY_MS,
  parseStrictIsoTimestamp,
  resolveNow,
  evaluateCertificateValidityWindow
};
