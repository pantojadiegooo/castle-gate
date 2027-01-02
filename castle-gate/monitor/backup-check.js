/**
 * Castle Gate Monitor — backup verification (`castle-gate monitor backups --manifest <file>`).
 *
 * The operator lists the backups in a manifest (optionally Ed25519-signed with the operator key):
 *
 *   { "manifest": { "schema": "castle-gate/backup-manifest/v1", "backups": [
 *       { "name": "db-nightly", "path": "db/nightly.sql.gz", "kind": "sql.gz", "max_age_hours": 26,
 *         "sha256": "<64 hex>", "expected_files": [], "expected_keys": [] } ] },
 *     "signature_base64": "...", "key_id": "ed25519:..." }        (or the bare manifest object)
 *
 * Per backup: EXISTS (regular file, symlinks refused), FRESH (mtime within max_age_hours),
 * CHECKSUM (sha256 streamed; UNEXECUTED when the manifest gives none) and a RESTORE TEST in a
 * throwaway temp dir using Node built-ins only (no dependency is added):
 *   - tar / tar.gz / tgz: built-in ustar reader (pax `path`, GNU long names; header checksums
 *     verified; links are never created);
 *   - zip: built-in central-directory reader (stored/deflate, CRC-32 and sizes verified; zip64 and
 *     encrypted entries => PARTIAL);
 *   - sqlite: no SQLite reader exists in the dependencies, so only the 100-byte header (magic,
 *     page size, file size multiple of the page size) is checked => PARTIAL at best;
 *   - sql / sql.gz: PostgreSQL / MySQL / MariaDB plain dump header and completion footer;
 *   - pg_dump-custom: "PGDMP" magic => PARTIAL (a full restore needs pg_restore, never run here);
 *   - json: parses, expected top-level keys present.
 * Archive safety: absolute paths, drive letters and ".." segments (zip-slip) are rejected before
 * anything is written; total extracted bytes and entry count are capped (archive bombs), gzip and
 * deflate output is capped by zlib's maxOutputLength.
 *
 * Result per backup: PASS / FAIL / PARTIAL / UNEXECUTED with reasons. Alerts: backup-missing
 * CRITICAL, backup-stale HIGH, backup-corrupt CRITICAL, backup-restore-failed CRITICAL.
 * Local files only: no cloud call is made (S3 & co. are documented future work).
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
const { makeAlert } = require('./alerts');
const { verifySignature } = require('../crypto/signer');
const { deriveKeyId } = require('../crypto/signing-key');

const MANIFEST_SCHEMA = 'castle-gate/backup-manifest/v1';
const RESULT_SCHEMA = 'castle-gate/backup-check/v1';
const KINDS = ['tar', 'tar.gz', 'tgz', 'zip', 'sqlite', 'sql', 'sql.gz', 'pg_dump-custom', 'json'];
const DEFAULTS = { max_extract_bytes: 512 * 1024 * 1024, max_entries: 20000 };
const HARD = { max_extract_bytes: 4 * 1024 * 1024 * 1024, max_entries: 200000, max_read_bytes: 1024 * 1024 * 1024, max_json_bytes: 64 * 1024 * 1024, max_backups: 100 };
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

class BackupCheckError extends Error {}
class UnsafeArchiveError extends Error {}
class CapExceededError extends Error {}
class CorruptError extends Error {}
class UnsupportedError extends Error {}

// ---------------------------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------------------------

function validateEntry(b, i) {
  const where = `backups[${i}]`;
  if (!b || typeof b !== 'object' || Array.isArray(b)) throw new BackupCheckError(`${where} must be an object`);
  const known = ['name', 'path', 'kind', 'max_age_hours', 'sha256', 'expected_files', 'expected_keys', 'max_extract_bytes', 'max_entries', 'min_bytes'];
  const unknown = Object.keys(b).filter(k => !known.includes(k));
  if (unknown.length) throw new BackupCheckError(`${where}: unknown key(s) ${unknown.join(', ')}`);
  if (typeof b.name !== 'string' || !NAME_RE.test(b.name)) throw new BackupCheckError(`${where}.name must match ${NAME_RE}`);
  if (typeof b.path !== 'string' || !b.path || b.path.includes('\0')) throw new BackupCheckError(`${where}.path must be a file path`);
  if (!KINDS.includes(b.kind)) throw new BackupCheckError(`${where}.kind must be one of ${KINDS.join(', ')}`);
  if (typeof b.max_age_hours !== 'number' || !(b.max_age_hours > 0) || b.max_age_hours > 24 * 366) throw new BackupCheckError(`${where}.max_age_hours must be a number of hours (0 < h <= 8784)`);
  if (b.sha256 !== undefined && !/^[0-9a-f]{64}$/i.test(String(b.sha256))) throw new BackupCheckError(`${where}.sha256 must be 64 hex characters`);
  for (const k of ['expected_files', 'expected_keys']) if (b[k] !== undefined && (!Array.isArray(b[k]) || b[k].length > 1000 || b[k].some(x => typeof x !== 'string' || !x || x.length > 512))) throw new BackupCheckError(`${where}.${k} must be an array of strings`);
  for (const k of ['max_extract_bytes', 'max_entries', 'min_bytes']) if (b[k] !== undefined && (!Number.isInteger(b[k]) || b[k] < 0 || b[k] > (HARD[k] || Number.MAX_SAFE_INTEGER))) throw new BackupCheckError(`${where}.${k} must be an integer within the hard cap`);
  return b;
}

/**
 * Reads and validates a manifest. With publicKeyPem the manifest MUST be signed by that key
 * (fail closed). Returns { manifest, signed: true|false, key_id, dir }.
 */
function loadManifest(file, { publicKeyPem = null } = {}) {
  let st;
  try { st = fs.lstatSync(file); } catch (e) { throw new BackupCheckError(`manifest not found: ${file}`); }
  if (!st.isFile()) throw new BackupCheckError(`${file} is not a regular file (symlinks are not followed)`);
  if (st.size > 4 * 1024 * 1024) throw new BackupCheckError(`${file} is larger than 4 MiB`);
  let doc;
  try { doc = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { throw new BackupCheckError(`${file}: ${e.message}`); }
  const wrapped = doc && doc.manifest && typeof doc.manifest === 'object';
  const m = wrapped ? doc.manifest : doc;
  if (!m || m.schema !== MANIFEST_SCHEMA) throw new BackupCheckError(`${file} is not a ${MANIFEST_SCHEMA} document`);
  if (!Array.isArray(m.backups) || !m.backups.length || m.backups.length > HARD.max_backups) throw new BackupCheckError(`manifest.backups must list 1..${HARD.max_backups} backups`);
  m.backups.forEach(validateEntry);
  const names = m.backups.map(b => b.name);
  if (new Set(names).size !== names.length) throw new BackupCheckError('backup names must be unique');
  let signed = false; let keyId = null;
  if (wrapped && doc.signature_base64) {
    if (publicKeyPem) {
      const v = verifySignature(m, doc.signature_base64, publicKeyPem);
      if (!v.valid) throw new BackupCheckError(`manifest signature invalid: ${v.error}`);
      if (doc.key_id && doc.key_id !== deriveKeyId(publicKeyPem)) throw new BackupCheckError('manifest key_id does not match the verification key');
      signed = true; keyId = deriveKeyId(publicKeyPem);
    }
  } else if (publicKeyPem) throw new BackupCheckError('a manifest public key was given but the manifest is not signed');
  return { manifest: m, signed, signature_present: !!(wrapped && doc.signature_base64), key_id: keyId, dir: path.dirname(path.resolve(file)) };
}

// ---------------------------------------------------------------------------------------------
// Safe extraction helpers
// ---------------------------------------------------------------------------------------------

/** Archive member name -> safe path inside root (throws UnsafeArchiveError for zip-slip shapes). */
function safeJoin(root, name) {
  const raw = String(name);
  if (!raw || raw.includes('\0')) throw new UnsafeArchiveError('empty or NUL-containing entry name');
  const n = raw.replace(/\\/g, '/');
  if (n.startsWith('/') || /^[A-Za-z]:/.test(n)) throw new UnsafeArchiveError(`absolute path entry rejected: ${raw.slice(0, 120)}`);
  const parts = n.split('/').filter(p => p && p !== '.');
  if (parts.some(p => p === '..')) throw new UnsafeArchiveError(`path traversal entry rejected: ${raw.slice(0, 120)}`);
  if (!parts.length) return { full: root, rel: '' };
  const full = path.resolve(root, ...parts);
  if (full !== root && !full.startsWith(root + path.sep)) throw new UnsafeArchiveError(`entry escapes the restore directory: ${raw.slice(0, 120)}`);
  return { full, rel: parts.join('/') };
}

function writeMember(root, rel, full, data) {
  fs.mkdirSync(path.dirname(full), { recursive: true });
  let st = null;
  try { st = fs.lstatSync(full); } catch (e) { /* new */ }
  if (st && !st.isFile()) throw new UnsafeArchiveError(`entry ${rel} would overwrite a non-file`);
  fs.writeFileSync(full, data, { mode: 0o600 });
}

function capped(cap) {
  const state = { bytes: 0, entries: 0 };
  return {
    state,
    entry() { if (++state.entries > cap.max_entries) throw new CapExceededError(`more than ${cap.max_entries} entries (archive bomb guard)`); },
    bytes(n) { state.bytes += n; if (state.bytes > cap.max_extract_bytes) throw new CapExceededError(`extracted size exceeds ${cap.max_extract_bytes} bytes (archive bomb guard)`); }
  };
}

function gunzipCapped(buf, maxBytes) {
  try { return zlib.gunzipSync(buf, { maxOutputLength: Math.max(1, maxBytes) }); } catch (e) {
    if (e instanceof RangeError || e.code === 'ERR_BUFFER_TOO_LARGE') throw new CapExceededError(`decompressed size exceeds ${maxBytes} bytes (archive bomb guard)`);
    throw new CorruptError(`gzip stream is corrupt (${e.code || e.message})`);
  }
}

// ---------------------------------------------------------------------------------------------
// ustar reader
// ---------------------------------------------------------------------------------------------

function tarNumber(field) {
  if (field[0] & 0x80) { // base-256 (GNU) for large values
    let v = 0;
    for (let i = 1; i < field.length; i++) v = v * 256 + field[i];
    return v;
  }
  const s = field.toString('ascii').replace(/\0.*$/s, '').trim();
  if (!s) return 0;
  if (!/^[0-7]+$/.test(s)) throw new CorruptError(`bad octal field "${s.slice(0, 20)}"`);
  return parseInt(s, 8);
}

const cstr = (b) => b.toString('utf8').replace(/\0.*$/s, '');

function parsePax(buf) {
  const out = {};
  let i = 0;
  while (i < buf.length) {
    const sp = buf.indexOf(0x20, i);
    if (sp < 0) break;
    const len = parseInt(buf.slice(i, sp).toString('ascii'), 10);
    if (!Number.isFinite(len) || len <= 0 || i + len > buf.length) throw new CorruptError('bad pax header');
    const rec = buf.slice(sp + 1, i + len - 1).toString('utf8');
    const eq = rec.indexOf('=');
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    i += len;
  }
  return out;
}

/** Extract a tar buffer into root. Returns { entries, files:[rel], bytes, links_skipped }. */
function extractTar(buf, root, cap) {
  const guard = capped(cap);
  const files = []; let links = 0;
  let off = 0; let longName = null; let pax = {};
  let sawEnd = false;
  while (off + 512 <= buf.length) {
    const h = buf.subarray(off, off + 512);
    if (h.every(x => x === 0)) { sawEnd = true; break; }
    const stored = tarNumber(h.subarray(148, 156));
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += (i >= 148 && i < 156) ? 0x20 : h[i];
    if (sum !== stored) throw new CorruptError(`tar header checksum mismatch at offset ${off}`);
    const size = tarNumber(h.subarray(124, 136));
    const type = String.fromCharCode(h[156] || 0x30);
    const magic = h.subarray(257, 262).toString('ascii');
    let name = cstr(h.subarray(0, 100));
    if (magic === 'ustar') { const prefix = cstr(h.subarray(345, 500)); if (prefix) name = `${prefix}/${name}`; }
    const dataStart = off + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > buf.length) throw new CorruptError(`tar entry "${name.slice(0, 80)}" is truncated`);
    const data = buf.subarray(dataStart, dataEnd);
    off = dataStart + Math.ceil(size / 512) * 512;
    if (type === 'L') { longName = cstr(data); continue; }
    if (type === 'x') { pax = parsePax(data); continue; }
    if (type === 'g') continue;
    if (longName) { name = longName; longName = null; }
    if (pax.path) name = pax.path;
    pax = {};
    guard.entry();
    const target = safeJoin(root, name); // zip-slip guard for EVERY member, links included
    if (type === '5') { fs.mkdirSync(target.full, { recursive: true }); continue; }
    if (type === '1' || type === '2') { links++; continue; } // links are never created
    if (type !== '0' && type !== '\0' && type !== '7') continue; // devices, fifos: skipped
    guard.bytes(size);
    if (target.rel) { writeMember(root, target.rel, target.full, data); files.push(target.rel); }
  }
  if (!sawEnd && off < buf.length) throw new CorruptError('tar archive ends inside a header');
  if (!guard.state.entries && !sawEnd) throw new CorruptError('not a tar archive (no entries, no end marker)');
  return { entries: guard.state.entries, files, bytes: guard.state.bytes, links_skipped: links };
}

// ---------------------------------------------------------------------------------------------
// zip reader
// ---------------------------------------------------------------------------------------------

const CRC_TABLE = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(buf) { let c = 0xFFFFFFFF; for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xFF] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }

function extractZip(buf, root, cap) {
  const guard = capped(cap);
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new CorruptError('not a zip archive (no end-of-central-directory record)');
  const total = buf.readUInt16LE(eocd + 10);
  const cdSize = buf.readUInt32LE(eocd + 12);
  const cdOff = buf.readUInt32LE(eocd + 16);
  if (total === 0xFFFF || cdOff === 0xFFFFFFFF || cdSize === 0xFFFFFFFF) throw new UnsupportedError('zip64 archive: not supported by the built-in reader');
  if (cdOff + cdSize > eocd) throw new CorruptError('central directory out of bounds');
  if (total > cap.max_entries) throw new CapExceededError(`more than ${cap.max_entries} entries (archive bomb guard)`);
  const entries = [];
  let p = cdOff; let declared = 0;
  for (let i = 0; i < total; i++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) throw new CorruptError('bad central directory entry');
    const e = { flags: buf.readUInt16LE(p + 8), method: buf.readUInt16LE(p + 10), crc: buf.readUInt32LE(p + 16), csize: buf.readUInt32LE(p + 20), usize: buf.readUInt32LE(p + 24), local: buf.readUInt32LE(p + 42), mode: buf.readUInt32LE(p + 38) >>> 16 };
    const nl = buf.readUInt16LE(p + 28); const el = buf.readUInt16LE(p + 30); const cl = buf.readUInt16LE(p + 32);
    e.name = buf.subarray(p + 46, p + 46 + nl).toString('utf8');
    p += 46 + nl + el + cl;
    if (e.csize === 0xFFFFFFFF || e.usize === 0xFFFFFFFF || e.local === 0xFFFFFFFF) throw new UnsupportedError('zip64 entry: not supported by the built-in reader');
    safeJoin(root, e.name); // reject zip-slip before anything is written
    declared += e.usize;
    entries.push(e);
  }
  if (declared > cap.max_extract_bytes) throw new CapExceededError(`declared uncompressed size ${declared} exceeds ${cap.max_extract_bytes} bytes (archive bomb guard)`);
  const files = []; let links = 0; let encrypted = 0;
  for (const e of entries) {
    guard.entry();
    const target = safeJoin(root, e.name);
    if (e.name.endsWith('/')) { fs.mkdirSync(target.full, { recursive: true }); continue; }
    if ((e.mode & 0o170000) === 0o120000) { links++; continue; }
    if (e.flags & 1) { encrypted++; continue; }
    if (e.local + 30 > buf.length || buf.readUInt32LE(e.local) !== 0x04034b50) throw new CorruptError(`bad local header for ${e.name.slice(0, 80)}`);
    const start = e.local + 30 + buf.readUInt16LE(e.local + 26) + buf.readUInt16LE(e.local + 28);
    if (start + e.csize > buf.length) throw new CorruptError(`entry ${e.name.slice(0, 80)} is truncated`);
    const comp = buf.subarray(start, start + e.csize);
    let data;
    if (e.method === 0) data = comp;
    else if (e.method === 8) {
      try { data = zlib.inflateRawSync(comp, { maxOutputLength: Math.max(1, e.usize) }); } catch (err) {
        if (err instanceof RangeError || err.code === 'ERR_BUFFER_TOO_LARGE') throw new CapExceededError(`entry ${e.name.slice(0, 80)} inflates past its declared size (archive bomb guard)`);
        throw new CorruptError(`entry ${e.name.slice(0, 80)}: deflate stream corrupt`);
      }
    } else throw new UnsupportedError(`compression method ${e.method} not supported by the built-in reader`);
    if (data.length !== e.usize) throw new CorruptError(`entry ${e.name.slice(0, 80)}: size ${data.length} != declared ${e.usize}`);
    if (crc32(data) !== e.crc) throw new CorruptError(`entry ${e.name.slice(0, 80)}: CRC-32 mismatch`);
    guard.bytes(data.length);
    writeMember(root, target.rel, target.full, data);
    files.push(target.rel);
  }
  return { entries: guard.state.entries, files, bytes: guard.state.bytes, links_skipped: links, encrypted_skipped: encrypted };
}

// ---------------------------------------------------------------------------------------------
// Per-kind restore tests
// ---------------------------------------------------------------------------------------------

function readHeadTail(file, size, n = 65536) {
  const fd = fs.openSync(file, 'r');
  try {
    const head = Buffer.alloc(Math.min(n, size)); fs.readSync(fd, head, 0, head.length, 0);
    const tl = Math.min(n, size); const tail = Buffer.alloc(tl); fs.readSync(fd, tail, 0, tl, size - tl);
    return { head: head.toString('utf8'), tail: tail.toString('utf8') };
  } finally { fs.closeSync(fd); }
}

function sqlSanity(head, tail) {
  const dialects = [
    { name: 'PostgreSQL', head: /^--\s*PostgreSQL database dump/m, foot: /--\s*PostgreSQL database dump complete/ },
    { name: 'MySQL', head: /^--\s*MySQL dump/m, foot: /--\s*Dump completed/ },
    { name: 'MariaDB', head: /^--\s*MariaDB dump/m, foot: /--\s*Dump completed/ }
  ];
  const d = dialects.find(x => x.head.test(head));
  if (!d) return { status: head.trim() ? 'PARTIAL' : 'FAIL', kind: 'restore', reason: head.trim() ? 'unrecognised SQL dump dialect: only checked that it is non-empty text' : 'empty SQL dump' };
  if (!d.foot.test(tail)) return { status: 'FAIL', kind: 'restore', reason: `${d.name} dump has no completion footer: the dump is truncated or was interrupted` };
  return { status: 'PASS', reason: `${d.name} dump header and completion footer present` };
}

function checkExpected(root, files, expected) {
  const missing = [];
  for (const f of expected || []) {
    let t;
    try { t = safeJoin(root, f); } catch (e) { missing.push(f); continue; }
    if (!files.includes(t.rel) || !fs.existsSync(t.full)) missing.push(f);
  }
  return missing;
}

function restoreTest(entry, file, size, cap, tmpRoot) {
  const k = entry.kind;
  if (k === 'sqlite') {
    const fd = fs.openSync(file, 'r'); const h = Buffer.alloc(100);
    try { fs.readSync(fd, h, 0, 100, 0); } finally { fs.closeSync(fd); }
    if (size < 100 || h.subarray(0, 16).toString('latin1') !== 'SQLite format 3\0') return { status: 'FAIL', kind: 'corrupt', reason: 'not an SQLite 3 database (bad 16-byte header)' };
    const ps = h.readUInt16BE(16) === 1 ? 65536 : h.readUInt16BE(16);
    if (ps < 512 || ps > 65536 || (ps & (ps - 1))) return { status: 'FAIL', kind: 'corrupt', reason: `invalid SQLite page size ${ps}` };
    if (size % ps) return { status: 'FAIL', kind: 'corrupt', reason: `file size ${size} is not a multiple of the page size ${ps} (truncated)` };
    return { status: 'PARTIAL', reason: `SQLite header valid (page size ${ps}, ${size / ps} pages); no SQLite reader is available in the dependencies, so no query was run` };
  }
  if (k === 'pg_dump-custom') {
    const fd = fs.openSync(file, 'r'); const h = Buffer.alloc(5);
    try { fs.readSync(fd, h, 0, 5, 0); } finally { fs.closeSync(fd); }
    if (h.toString('latin1') !== 'PGDMP') return { status: 'FAIL', kind: 'corrupt', reason: 'not a pg_dump custom-format archive (no PGDMP magic)' };
    return { status: 'PARTIAL', reason: 'PGDMP header valid; a full restore test needs pg_restore, which Castle Gate does not run' };
  }
  if (k === 'sql') { if (!size) return { status: 'FAIL', kind: 'restore', reason: 'empty SQL dump' }; const { head, tail } = readHeadTail(file, size); return sqlSanity(head, tail); }
  if (size > HARD.max_read_bytes) return { status: 'UNEXECUTED', reason: `file larger than ${HARD.max_read_bytes} bytes: too large for the in-process restore test` };
  const buf = fs.readFileSync(file);
  if (k === 'sql.gz') { const txt = gunzipCapped(buf, cap.max_extract_bytes).toString('utf8'); return sqlSanity(txt.slice(0, 65536), txt.slice(-65536)); }
  if (k === 'json') {
    if (size > HARD.max_json_bytes) return { status: 'UNEXECUTED', reason: `JSON backup larger than ${HARD.max_json_bytes} bytes` };
    let j; try { j = JSON.parse(buf.toString('utf8')); } catch (e) { return { status: 'FAIL', kind: 'corrupt', reason: 'not valid JSON' }; }
    const missing = (entry.expected_keys || []).filter(key => !(j && typeof j === 'object' && !Array.isArray(j) && Object.prototype.hasOwnProperty.call(j, key)));
    return missing.length ? { status: 'FAIL', kind: 'restore', reason: `expected top-level key(s) missing: ${missing.join(', ')}`, missing } : { status: 'PASS', reason: 'valid JSON' + ((entry.expected_keys || []).length ? ' with every expected key' : '') };
  }
  const root = fs.realpathSync(fs.mkdtempSync(path.join(tmpRoot, 'castle-restore-')));
  try {
    let r;
    if (k === 'zip') r = extractZip(buf, root, cap);
    else r = extractTar(k === 'tar' ? buf : gunzipCapped(buf, cap.max_extract_bytes), root, cap);
    const missing = checkExpected(root, r.files, entry.expected_files);
    const facts = { entries: r.entries, files: r.files.length, bytes: r.bytes, links_skipped: r.links_skipped };
    if (missing.length) return { status: 'FAIL', kind: 'restore', reason: `expected file(s) missing after extraction: ${missing.slice(0, 10).join(', ')}`, missing, ...facts };
    if (r.encrypted_skipped) return { status: 'PARTIAL', reason: `${r.encrypted_skipped} encrypted entr(y/ies) could not be restored`, ...facts };
    if (!r.files.length) return { status: 'FAIL', kind: 'restore', reason: 'archive restored no file', ...facts };
    return { status: 'PASS', reason: `extracted ${r.files.length} file(s), ${r.bytes} bytes${(entry.expected_files || []).length ? '; every expected file present' : ''}`, ...facts };
  } catch (e) {
    if (e instanceof UnsafeArchiveError) return { status: 'FAIL', kind: 'restore', unsafe: true, reason: e.message };
    if (e instanceof CapExceededError) return { status: 'FAIL', kind: 'restore', cap: true, reason: e.message };
    if (e instanceof CorruptError) return { status: 'FAIL', kind: 'corrupt', reason: e.message };
    if (e instanceof UnsupportedError) return { status: 'PARTIAL', reason: e.message };
    return { status: 'FAIL', kind: 'restore', reason: `restore failed: ${String(e.message).slice(0, 200)}` };
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

function sha256File(file) {
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  const chunk = Buffer.alloc(1024 * 1024);
  try { let n; while ((n = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) h.update(chunk.subarray(0, n)); } finally { fs.closeSync(fd); }
  return h.digest('hex');
}

/** Verify one manifest entry. */
function checkBackup(entry, { dir, nowMs, tmpRoot = os.tmpdir(), signed = false }) {
  const file = path.resolve(dir, entry.path);
  const cap = { max_extract_bytes: Math.min(entry.max_extract_bytes || DEFAULTS.max_extract_bytes, HARD.max_extract_bytes), max_entries: Math.min(entry.max_entries || DEFAULTS.max_entries, HARD.max_entries) };
  const res = { name: entry.name, kind: entry.kind, path: entry.path, checks: {}, alerts: [] };
  const unexec = (why) => ({ status: 'UNEXECUTED', reason: why });
  let st = null;
  try { st = fs.lstatSync(file); } catch (e) { st = null; }
  if (!st || !st.isFile()) {
    res.checks.exists = { status: 'FAIL', reason: !st ? 'file not found' : 'not a regular file (symlinks are not followed)' };
    res.checks.freshness = unexec('backup missing'); res.checks.checksum = unexec('backup missing'); res.checks.restore = unexec('backup missing');
    res.alerts.push({ type: 'backup-missing', severity: 'CRITICAL', reason: res.checks.exists.reason });
  } else {
    res.checks.exists = { status: 'PASS', bytes: st.size };
    if (entry.min_bytes !== undefined && st.size < entry.min_bytes) { res.checks.exists = { status: 'FAIL', bytes: st.size, reason: `only ${st.size} bytes (min_bytes ${entry.min_bytes})` }; res.alerts.push({ type: 'backup-corrupt', severity: 'CRITICAL', reason: res.checks.exists.reason }); }
    const ageH = Math.round(((nowMs - st.mtimeMs) / 3600000) * 10) / 10;
    res.checks.freshness = ageH <= entry.max_age_hours ? { status: 'PASS', age_hours: ageH, max_age_hours: entry.max_age_hours, modified_at: new Date(st.mtimeMs).toISOString() } : { status: 'FAIL', age_hours: ageH, max_age_hours: entry.max_age_hours, modified_at: new Date(st.mtimeMs).toISOString(), reason: `last written ${ageH} h ago (limit ${entry.max_age_hours} h)` };
    if (res.checks.freshness.status === 'FAIL') res.alerts.push({ type: 'backup-stale', severity: 'HIGH', reason: res.checks.freshness.reason });
    if (entry.sha256) {
      const actual = sha256File(file);
      res.checks.checksum = actual === entry.sha256.toLowerCase() ? { status: 'PASS', sha256: actual, manifest_signed: signed } : { status: 'FAIL', expected: entry.sha256.toLowerCase(), sha256: actual, manifest_signed: signed, reason: 'sha256 does not match the manifest' };
      if (res.checks.checksum.status === 'FAIL') res.alerts.push({ type: 'backup-corrupt', severity: 'CRITICAL', reason: res.checks.checksum.reason });
    } else res.checks.checksum = unexec('the manifest gives no sha256 for this backup');
    if (res.checks.checksum.status === 'FAIL') res.checks.restore = unexec('skipped: checksum mismatch (the file is not the backup that was recorded)');
    else {
      const r = restoreTest(entry, file, st.size, cap, tmpRoot);
      res.checks.restore = Object.fromEntries(Object.entries(r).filter(([k]) => k !== 'kind'));
      if (r.status === 'FAIL') res.alerts.push({ type: r.kind === 'corrupt' ? 'backup-corrupt' : 'backup-restore-failed', severity: 'CRITICAL', reason: r.reason });
    }
  }
  const sts = Object.values(res.checks).map(c => c.status);
  res.status = sts.includes('FAIL') ? 'FAIL' : sts.every(s => s === 'PASS') ? 'PASS' : sts.every(s => s === 'UNEXECUTED') ? 'UNEXECUTED' : 'PARTIAL';
  res.reasons = Object.entries(res.checks).filter(([, c]) => c.status !== 'PASS' && c.reason).map(([k, c]) => `${k}: ${c.reason}`);
  return res;
}

const TITLES = {
  'backup-missing': (r) => `Backup "${r.name}" is missing (${r.reason})`,
  'backup-stale': (r) => `Backup "${r.name}" is stale: ${r.reason}`,
  'backup-corrupt': (r) => `Backup "${r.name}" is corrupt: ${r.reason}`,
  'backup-restore-failed': (r) => `Restore test of backup "${r.name}" failed: ${r.reason}`
};
const ACTIONS = {
  'backup-missing': 'Check the backup job and its destination now; until a backup exists the site cannot be restored.',
  'backup-stale': 'Check why the scheduled backup did not run (job, credentials, disk space).',
  'backup-corrupt': 'Do not rely on this file: run a fresh backup and find out what damaged it (transfer, disk, tampering).',
  'backup-restore-failed': 'Run a fresh backup and repeat the restore test; a backup that cannot be restored is not a backup.'
};

/**
 * @param {{manifestPath, publicKeyPem?, now?, tmpRoot?}} opts
 * @returns {{observation, alerts}}
 */
function runBackupCheck(opts) {
  const nowMs = opts.now ? opts.now() : Date.now();
  const m = loadManifest(opts.manifestPath, { publicKeyPem: opts.publicKeyPem || null });
  const results = m.manifest.backups.map(b => checkBackup(b, { dir: m.dir, nowMs, tmpRoot: opts.tmpRoot, signed: m.signed }));
  const alerts = [];
  for (const r of results) for (const a of r.alerts) alerts.push(makeAlert({ type: a.type, severity: a.severity, subject: r.name, title: TITLES[a.type]({ name: r.name, reason: a.reason }), evidence: { backup: r.name, kind: r.kind, path: r.path, checks: r.checks }, standards: ['ISO/IEC 27001:2022 A.8.13 (information backup)', 'NIST SP 800-34 (contingency planning)'], action: ACTIONS[a.type] }));
  for (const r of results) delete r.alerts;
  const counts = { PASS: 0, FAIL: 0, PARTIAL: 0, UNEXECUTED: 0 };
  for (const r of results) counts[r.status]++;
  const observation = { schema: RESULT_SCHEMA, checked_at: new Date(nowMs).toISOString(), manifest_sha256: crypto.createHash('sha256').update(fs.readFileSync(opts.manifestPath)).digest('hex'), manifest_signed: m.signed, manifest_signature_present: m.signature_present, manifest_key_id: m.key_id, counts, backups: results };
  return { observation, alerts };
}

module.exports = { MANIFEST_SCHEMA, RESULT_SCHEMA, KINDS, BackupCheckError, loadManifest, checkBackup, runBackupCheck, safeJoin, extractTar, extractZip, crc32, restoreTest };
