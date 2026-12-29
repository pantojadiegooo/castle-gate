/**
 * Castle Security & Quality Gate — Operator report ingestion: shared helpers.
 *
 * Reports are only ever read from paths the OPERATOR passed on the command line (never
 * discovered inside the scanned repository). Every file is read exactly once; the SHA-256 of
 * those exact bytes is what gets bound into the evidence package.
 *
 * Errors:
 *   - IngestionError: the report is malformed, of an unsupported kind, for another site/commit,
 *     or unreadable. The CLI maps it to exit 3 (configuration/input error), never to a verdict.
 *   - A well-formed report that cannot prove anything (stale, tool failed, no field data, ...)
 *     is NOT an error: it yields UNEXECUTED or an evidence-based N/A.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const MAX_REPORT_BYTES = 64 * 1024 * 1024;
const MAX_REPORTS_PER_FLAG = 50;
const FUTURE_SKEW_MS = 5 * 60 * 1000;

class IngestionError extends Error {
  constructor(message, flag) {
    super(flag ? `${flag}: ${message}` : message);
    this.name = 'IngestionError';
    this.flag = flag || null;
  }
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/** Reads one operator-supplied report (regular file, size-capped) and returns bytes + digest. */
function readOperatorFile(filePath, flag) {
  if (typeof filePath !== 'string' || filePath === '') throw new IngestionError('report path is empty.', flag);
  let st;
  try { st = fs.statSync(filePath); } catch (e) { throw new IngestionError(`report not found: ${filePath}`, flag); }
  if (!st.isFile()) throw new IngestionError(`not a regular file: ${filePath}`, flag);
  if (st.size > MAX_REPORT_BYTES) throw new IngestionError(`report exceeds ${MAX_REPORT_BYTES} bytes: ${filePath}`, flag);
  let bytes;
  try { bytes = fs.readFileSync(filePath); } catch (e) { throw new IngestionError(`cannot read ${filePath}: ${e.message}`, flag); }
  if (bytes.length > MAX_REPORT_BYTES) throw new IngestionError(`report exceeds ${MAX_REPORT_BYTES} bytes: ${filePath}`, flag);
  return { path: filePath, bytes, sha256: sha256Hex(bytes), size_bytes: bytes.length };
}

/** Strict JSON parse of report bytes (UTF-8, optional BOM), top level must be an object. */
function parseJsonObject(file, flag) {
  let text = file.bytes.toString('utf8');
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  let data;
  try { data = JSON.parse(text); } catch (e) { throw new IngestionError(`invalid JSON in ${file.path}: ${e.message}`, flag); }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new IngestionError(`${file.path} must contain a JSON object.`, flag);
  }
  return data;
}

/** Expands a file-or-directory argument into a sorted list of *.json regular files (non-recursive). */
function expandFileOrDir(p, flag) {
  let st;
  try { st = fs.statSync(p); } catch (e) { throw new IngestionError(`path not found: ${p}`, flag); }
  if (st.isFile()) return [p];
  if (!st.isDirectory()) throw new IngestionError(`not a file or directory: ${p}`, flag);
  const entries = fs.readdirSync(p).filter(n => n.toLowerCase().endsWith('.json')).sort();
  const files = [];
  for (const n of entries) {
    const full = path.join(p, n);
    let s;
    try { s = fs.lstatSync(full); } catch (e) { throw new IngestionError(`cannot stat ${full}: ${e.message}`, flag); }
    // Never silently drop a run: a symlinked or special *.json entry is an input error.
    if (!s.isFile()) throw new IngestionError(`${full} is not a regular file (symlinks are not followed inside report directories).`, flag);
    files.push(full);
  }
  if (files.length === 0) throw new IngestionError(`directory contains no *.json reports: ${p}`, flag);
  if (files.length > MAX_REPORTS_PER_FLAG) throw new IngestionError(`directory holds ${files.length} reports (max ${MAX_REPORTS_PER_FLAG}): ${p}`, flag);
  return files;
}

/** Parses an https URL; returns the URL or null. Credentials in the URL are rejected. */
function parseHttpsUrl(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 4096) return null;
  let u;
  try { u = new URL(value); } catch (e) { return null; }
  if (u.protocol !== 'https:' || !u.hostname || u.username || u.password) return null;
  return u;
}

/** Validates --site-url; returns its canonical host (hostname[:port], lower case). */
function resolveSiteHost(siteUrl) {
  const u = parseHttpsUrl(siteUrl);
  if (!u) throw new IngestionError(`must be an absolute https:// URL without credentials (got "${siteUrl}").`, '--site-url');
  return u.host.toLowerCase();
}

/**
 * Validates an operator https ORIGIN (scheme + host[:port] only: no path other than "/", no query,
 * fragment or credentials). Returns the canonical origin, e.g. "https://grupocastillo.lat".
 */
function resolveOrigin(value, flag) {
  const u = parseHttpsUrl(value);
  if (!u || (u.pathname !== '/' && u.pathname !== '') || u.search || u.hash || /[?#]/.test(String(value))) {
    throw new IngestionError(`must be an https origin without path, query, fragment or credentials (got "${value}").`, flag);
  }
  if (String(value).replace(/\/$/, '').toLowerCase() !== u.origin.toLowerCase()) {
    throw new IngestionError(`"${value}" is not in canonical origin form (expected "${u.origin}").`, flag);
  }
  return u.origin.toLowerCase();
}

/** True when `child` resolves inside `parent` (used to flag reports stored in the scanned target). */
function isInside(parent, child) {
  if (!parent || !child) return false;
  const real = (p) => { try { return fs.realpathSync(path.resolve(p)); } catch (e) { return path.resolve(p); } };
  const rel = path.relative(real(parent), real(child));
  return rel === '' || (!!rel && !rel.startsWith('..') && !path.isAbsolute(rel));
}

/** Upper median (for an even count the worse of the two middle values; fail-closed). */
function upperMedian(values) {
  const sorted = values.slice().sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

const CONTROL_RANK = { 'N/A': 1, PASS: 2, UNEXECUTED: 3, FAIL: 4 };
function rankOf(ctrl) {
  if (!ctrl || typeof ctrl !== 'object') return 0;
  if (ctrl.unexecuted === true) return CONTROL_RANK.UNEXECUTED;
  return CONTROL_RANK[ctrl.status] || CONTROL_RANK.UNEXECUTED;
}

/** Worst-of merge between two control verdicts (FAIL > UNEXECUTED > PASS > N/A). */
function worstOf(a, b) {
  if (!a) return b;
  if (!b) return a;
  return rankOf(b) > rankOf(a) ? b : a;
}

function unexecuted(details, extra = {}) {
  return { status: 'UNEXECUTED', unexecuted: true, details, ...extra };
}

module.exports = {
  IngestionError,
  MAX_REPORT_BYTES,
  MAX_REPORTS_PER_FLAG,
  FUTURE_SKEW_MS,
  sha256Hex,
  readOperatorFile,
  parseJsonObject,
  expandFileOrDir,
  parseHttpsUrl,
  resolveSiteHost,
  resolveOrigin,
  isInside,
  upperMedian,
  rankOf,
  worstOf,
  unexecuted
};
