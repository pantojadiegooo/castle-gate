/**
 * Castle Gate Seal — public transparency log of issued seal statements.
 *
 * Append-only JSON Lines; every issued statement (PROTECTED, ATTENTION or SUSPENDED) gets one
 * entry. Each entry is hash-chained to the previous one and the current tip is published as a
 * signed head ("<log>.head.json", DSSE, payloadType application/vnd.castle-gate.seal-log-head+json).
 * Anyone holding the log can recompute the chain, check the head signature with the authority
 * key and prove that a statement they were shown was publicly logged (inclusion) — a seal the
 * authority issued "quietly" for one visitor would be missing from the public history.
 *
 * Entry (schema castle-gate/seal-log-entry/v1, canonical JSON, one per line):
 * { "schema", "log_id", "index", "logged_at", "origin", "sequence", "status",
 *   "statement_sha256", "issued_at", "expires_at", "prev_entry_hash", "entry_hash" }
 * entry_hash = SHA-256(RFC 8785(entry without entry_hash)); genesis prev_entry_hash = 64 x "0".
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { canonicalize } = require('../crypto/canonicalizer');
const { signEnvelope, verifyEnvelope } = require('./envelope');
const {
  LOG_HEAD_PAYLOAD_TYPE, SEAL_STATUSES, SealError, canonicalSha256, keyIdOf, normalizeOrigin,
  parseTime, isPlainObject, writeFileAtomic
} = require('./common');

const LOG_ENTRY_SCHEMA = 'castle-gate/seal-log-entry/v1';
const LOG_HEAD_SCHEMA = 'castle-gate/seal-log-head/v1';
const GENESIS_HASH = '0'.repeat(64);
const HEX64 = /^[0-9a-f]{64}$/;
const ENTRY_KEYS = ['entry_hash', 'expires_at', 'index', 'issued_at', 'log_id', 'logged_at', 'origin',
  'prev_entry_hash', 'schema', 'sequence', 'statement_sha256', 'status'].join(',');

function logIdFor(authorityPublicKeyPem) {
  return `castle-gate-seal-log/${keyIdOf(authorityPublicKeyPem)}`;
}

function headPathFor(logPath) {
  return `${logPath}.head.json`;
}

function computeEntryHash(entry) {
  const { entry_hash: _drop, ...rest } = entry;
  return canonicalSha256(rest);
}

/** Parses JSONL text. Every non-final line must be canonical JSON; no blank lines inside. */
function parseLogText(text) {
  const errors = [];
  const entries = [];
  if (text.length === 0) return { entries, errors };
  if (!text.endsWith('\n')) errors.push('Log does not end with a newline (truncated or partial write).');
  const lines = text.split('\n');
  if (lines[lines.length - 1] === '') lines.pop();
  lines.forEach((line, i) => {
    let entry;
    try { entry = JSON.parse(line); } catch (e) { errors.push(`Line ${i + 1}: not JSON.`); return; }
    if (canonicalize(entry) !== line) errors.push(`Line ${i + 1}: not canonical JSON.`);
    entries.push(entry);
  });
  return { entries, errors };
}

/** Verifies the hash chain and per-entry structure. @returns {string[]} errors */
function verifyChain(entries, expectedLogId) {
  const errors = [];
  let prev = GENESIS_HASH;
  const lastSeq = new Map();
  entries.forEach((e, i) => {
    const where = `Entry ${i}`;
    if (!isPlainObject(e)) { errors.push(`${where}: not an object.`); return; }
    if (Object.keys(e).sort().join(',') !== ENTRY_KEYS) errors.push(`${where}: unexpected fields.`);
    if (e.schema !== LOG_ENTRY_SCHEMA) errors.push(`${where}: wrong schema.`);
    if (e.log_id !== expectedLogId) errors.push(`${where}: log_id "${e.log_id}" is not this authority's log.`);
    if (e.index !== i) errors.push(`${where}: index ${e.index} out of order (entries removed or reordered).`);
    if (e.prev_entry_hash !== prev) errors.push(`${where}: prev_entry_hash breaks the chain (log rewritten).`);
    if (!HEX64.test(String(e.statement_sha256))) errors.push(`${where}: bad statement_sha256.`);
    if (!SEAL_STATUSES.includes(e.status)) errors.push(`${where}: bad status.`);
    if (parseTime(e.logged_at) === null || parseTime(e.issued_at) === null || parseTime(e.expires_at) === null) errors.push(`${where}: bad timestamp.`);
    let origin = null;
    try { origin = normalizeOrigin(e.origin); } catch (err) { errors.push(`${where}: bad origin.`); }
    if (origin !== null && origin !== e.origin) errors.push(`${where}: origin not normalized.`);
    if (!Number.isInteger(e.sequence) || e.sequence < 1) errors.push(`${where}: bad sequence.`);
    else if (origin) {
      const before = lastSeq.get(origin) || 0;
      if (e.sequence <= before) errors.push(`${where}: sequence ${e.sequence} for ${origin} is not increasing.`);
      lastSeq.set(origin, Math.max(before, e.sequence));
    }
    const h = computeEntryHash(e);
    if (e.entry_hash !== h) errors.push(`${where}: entry_hash mismatch (entry modified).`);
    prev = e.entry_hash;
  });
  return errors;
}

/**
 * Loads and fully verifies a log and its signed head.
 * @returns {{ ok: boolean, entries: Object[], head: Object|null, errors: string[], log_id: string }}
 */
function loadLog(logPath, authorityPublicKeyPem, options = {}) {
  const logId = logIdFor(authorityPublicKeyPem);
  const errors = [];
  let text = '';
  if (fs.existsSync(logPath)) text = fs.readFileSync(logPath, 'utf8');
  else if (!options.allowMissing) return { ok: false, entries: [], head: null, errors: [`Transparency log not found: ${logPath}`], log_id: logId };

  const parsed = parseLogText(text);
  errors.push(...parsed.errors);
  const entries = parsed.entries;
  errors.push(...verifyChain(entries, logId));

  const headPath = options.headPath || headPathFor(logPath);
  let head = null;
  if (fs.existsSync(headPath)) {
    let env;
    try { env = JSON.parse(fs.readFileSync(headPath, 'utf8')); } catch (e) { errors.push('Log head is not JSON.'); }
    if (env) {
      const res = verifyEnvelope(env, authorityPublicKeyPem, LOG_HEAD_PAYLOAD_TYPE);
      if (!res.valid) errors.push(`Log head signature invalid: ${res.error}`);
      else {
        head = res.document;
        if (head.schema !== LOG_HEAD_SCHEMA || head.log_id !== logId) errors.push('Log head belongs to another log.');
        if (head.size !== entries.length) errors.push(`Log head size ${head.size} != ${entries.length} entries (entries appended without signing, or removed).`);
        const tip = entries.length ? entries[entries.length - 1].entry_hash : GENESIS_HASH;
        if (head.head_entry_hash !== tip) errors.push('Log head hash does not match the last entry (log rewritten).');
      }
    }
  } else if (entries.length > 0) {
    errors.push(`Signed log head missing (${headPath}).`);
  }

  return { ok: errors.length === 0, entries, head, errors, log_id: logId };
}

/** Runs fn while holding an exclusive lock file next to the log. */
function withLogLock(logPath, fn) {
  fs.mkdirSync(path.dirname(path.resolve(logPath)), { recursive: true });
  const lockPath = `${logPath}.lock`;
  let fd;
  try {
    fd = fs.openSync(lockPath, 'wx');
  } catch (e) {
    throw new SealError(`Transparency log is locked (${lockPath}); another issuance is running or a stale lock must be removed by the operator.`, 'LOG_LOCKED');
  }
  try {
    return fn();
  } finally {
    try { fs.closeSync(fd); } catch (e) { /* ignore */ }
    try { fs.unlinkSync(lockPath); } catch (e) { /* ignore */ }
  }
}

function nextSequence(entries, origin) {
  let max = 0;
  for (const e of entries) if (e.origin === origin && e.sequence > max) max = e.sequence;
  return max + 1;
}

/** Builds (does not write) the next entry for a statement. */
function buildEntry(entries, logId, fields, loggedAtIso) {
  const prev = entries.length ? entries[entries.length - 1].entry_hash : GENESIS_HASH;
  const entry = {
    schema: LOG_ENTRY_SCHEMA,
    log_id: logId,
    index: entries.length,
    logged_at: loggedAtIso,
    origin: fields.origin,
    sequence: fields.sequence,
    status: fields.status,
    statement_sha256: fields.statement_sha256,
    issued_at: fields.issued_at,
    expires_at: fields.expires_at,
    prev_entry_hash: prev
  };
  entry.entry_hash = computeEntryHash(entry);
  return entry;
}

/** Appends an entry and re-signs the head. Must be called inside withLogLock. */
function appendEntry(logPath, entry, entriesBefore, authorityPrivateKeyPem, updatedAtIso) {
  const line = canonicalize(entry) + '\n';
  fs.appendFileSync(logPath, line, { mode: 0o644 });
  const head = {
    schema: LOG_HEAD_SCHEMA,
    log_id: entry.log_id,
    size: entriesBefore.length + 1,
    head_entry_hash: entry.entry_hash,
    updated_at: updatedAtIso
  };
  writeFileAtomic(headPathFor(logPath), JSON.stringify(signEnvelope(head, authorityPrivateKeyPem, LOG_HEAD_PAYLOAD_TYPE), null, 2) + '\n');
  return head;
}

/**
 * Proves a statement is in the verified log at the index it claims, with matching fields.
 * @returns {{ included: boolean, errors: string[], entry?: Object }}
 */
function checkInclusion(logState, statement, statementSha256) {
  if (!logState.ok) return { included: false, errors: logState.errors.slice() };
  const t = statement && statement.transparency;
  if (!t || !Number.isInteger(t.index)) return { included: false, errors: ['Statement carries no transparency index.'] };
  if (t.log_id !== logState.log_id) return { included: false, errors: [`Statement names log "${t.log_id}", not this authority's log.`] };
  const entry = logState.entries[t.index];
  if (!entry) return { included: false, errors: [`Log has no entry ${t.index} (statement not logged).`] };
  const errors = [];
  if (entry.statement_sha256 !== statementSha256) errors.push(`Log entry ${t.index} records a different statement.`);
  if (entry.origin !== (statement.site && statement.site.origin)) errors.push('Log entry origin differs.');
  if (entry.sequence !== statement.sequence) errors.push('Log entry sequence differs.');
  if (entry.status !== statement.status) errors.push('Log entry status differs.');
  if (t.previous_entry_hash !== entry.prev_entry_hash) errors.push('Statement previous_entry_hash differs from the log.');
  // A newer statement for the same origin supersedes this one.
  const newer = logState.entries.find(e => e.index > t.index && e.origin === entry.origin);
  return { included: errors.length === 0, errors, entry, superseded_by: newer ? newer.index : null };
}

module.exports = {
  LOG_ENTRY_SCHEMA,
  LOG_HEAD_SCHEMA,
  GENESIS_HASH,
  logIdFor,
  headPathFor,
  computeEntryHash,
  parseLogText,
  verifyChain,
  loadLog,
  withLogLock,
  nextSequence,
  buildEntry,
  appendEntry,
  checkInclusion
};
