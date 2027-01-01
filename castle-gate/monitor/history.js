/**
 * Castle Gate Monitor — signed, hash-chained, append-only observation history (one stream per site).
 *
 * Layout:  <state-dir>/streams/<stream>/history.jsonl   one JSON line per entry
 *          <state-dir>/streams/<stream>/head.json       signed pointer to the last entry + Merkle root
 *
 * Line:    { "entry": <body>, "entry_sha256": hex, "signature_base64": b64 }
 * Body:    { schema, stream, seq, prev_entry_sha256, kind, recorded_at, tool_version,
 *            observation_sha256, observation, alerts, signer: { key_id, algorithm } }
 *   entry_sha256      = SHA-256 of the RFC 8785 canonical body
 *   signature_base64  = Ed25519 over the RFC 8785 canonical body (castle-gate/crypto/signer)
 *   prev_entry_sha256 = entry_sha256 of entry seq-1 (64 zeros for seq 0)  => any edit, deletion,
 *                       insertion or reordering breaks the chain; seq must equal the line index (gaps);
 *                       recorded_at must never go backwards.
 * Head:    signed { stream, seq, entry_sha256, merkle_root, entries } — detects tail truncation.
 *   merkle_root: RFC 6962 tree hash over entry_sha256 values (leaf = H(0x00||h), node = H(0x01||l||r)),
 *   suitable for anchoring in an external transparency log. Restoring an OLD (validly signed) head
 *   together with a truncated file can only be detected against an externally recorded head
 *   (verify --expect-head <entry_sha256>), which is why publishing the head is recommended.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { canonicalize } = require('../crypto/canonicalizer');
const { signPayload, verifySignature } = require('../crypto/signer');
const { deriveKeyId } = require('../crypto/signing-key');

const ENTRY_SCHEMA = 'castle-gate/monitor-entry/v1';
const HEAD_SCHEMA = 'castle-gate/monitor-head/v1';
const GENESIS = '0'.repeat(64);
const MAX_HISTORY_BYTES = 256 * 1024 * 1024;
const STREAM_RE = /^[a-z0-9][a-z0-9._-]{0,200}$/;

const sha256Hex = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

/** Stream name for a site: lower-case host, port appended with "_" (never a path, never traversal). */
function streamFor(siteUrl) {
  const u = new URL(siteUrl);
  const name = (u.hostname.replace(/^\[|\]$/g, '').replace(/:/g, '-') + (u.port ? `_${u.port}` : '')).toLowerCase();
  if (!STREAM_RE.test(name)) throw new Error(`cannot derive a safe history stream name from ${siteUrl}`);
  return name;
}

function streamDir(stateDir, stream) {
  if (!STREAM_RE.test(stream)) throw new Error(`invalid stream name "${stream}"`);
  return path.join(stateDir, 'streams', stream);
}

function merkleRoot(hexLeaves) {
  if (!hexLeaves.length) return sha256Hex('');
  let level = hexLeaves.map(h => crypto.createHash('sha256').update(Buffer.concat([Buffer.from([0]), Buffer.from(h, 'hex')])).digest());
  const node = (l, r) => crypto.createHash('sha256').update(Buffer.concat([Buffer.from([1]), l, r])).digest();
  // RFC 6962: split at the largest power of two smaller than n.
  const build = (arr) => {
    if (arr.length === 1) return arr[0];
    let k = 1;
    while (k * 2 < arr.length) k *= 2;
    return node(build(arr.slice(0, k)), build(arr.slice(k)));
  };
  return build(level).toString('hex');
}

function readLines(file) {
  let st;
  try { st = fs.lstatSync(file); } catch (e) { return { missing: true, lines: [] }; }
  if (!st.isFile()) return { error: `${file} is not a regular file (symlinks are not followed)`, lines: [] };
  if (st.size > MAX_HISTORY_BYTES) return { error: `${file} exceeds ${MAX_HISTORY_BYTES} bytes`, lines: [] };
  const text = fs.readFileSync(file, 'utf8');
  if (text.length && !text.endsWith('\n')) return { error: `${file} does not end with a newline (torn or truncated write)`, lines: text.split('\n') };
  return { lines: text.split('\n').slice(0, -1) };
}

function publicPemOf(keyPem) {
  const k = crypto.createPublicKey(keyPem);
  return k.export({ type: 'spki', format: 'pem' });
}

/**
 * Verifies one stream. Never throws for content problems: they are returned as errors.
 * @returns {{stream, valid, entries, errors: string[], head_seq, head_entry_sha256, merkle_root, last_recorded_at, parsed: Object[]}}
 */
function verifyStream(stateDir, stream, publicKeyPem, opts = {}) {
  const dir = streamDir(stateDir, stream);
  const errors = [];
  const parsed = [];
  const expectedKeyId = deriveKeyId(publicKeyPem);
  const { lines, error, missing } = readLines(path.join(dir, 'history.jsonl'));
  if (error) errors.push(error);
  let prev = GENESIS;
  let prevTime = null;
  lines.forEach((line, i) => {
    let rec;
    try { rec = JSON.parse(line); } catch (e) { errors.push(`entry line ${i}: unparseable JSON`); prev = null; return; }
    const body = rec && rec.entry;
    if (!body || typeof body !== 'object') { errors.push(`entry line ${i}: no entry body`); prev = null; return; }
    if (body.schema !== ENTRY_SCHEMA) errors.push(`entry ${i}: unexpected schema "${body.schema}"`);
    if (body.stream !== stream) errors.push(`entry ${i}: belongs to stream "${body.stream}", found in "${stream}" (moved between streams)`);
    if (body.seq !== i) errors.push(`entry ${i}: seq ${body.seq} != position ${i} (gap, deletion, insertion or reordering)`);
    if (prev !== null && body.prev_entry_sha256 !== prev) errors.push(`entry ${i}: prev_entry_sha256 does not match entry ${i - 1} (chain broken)`);
    const canonical = canonicalize(body);
    const h = sha256Hex(canonical);
    if (h !== rec.entry_sha256) errors.push(`entry ${i}: entry_sha256 mismatch (content modified)`);
    if (body.observation_sha256 !== sha256Hex(canonicalize(body.observation === undefined ? null : body.observation))) errors.push(`entry ${i}: observation_sha256 mismatch`);
    const sig = verifySignature(body, rec.signature_base64, publicKeyPem);
    if (!sig.valid) errors.push(`entry ${i}: signature invalid (${sig.error})`);
    if (!body.signer || body.signer.key_id !== expectedKeyId) errors.push(`entry ${i}: signer key_id ${body.signer && body.signer.key_id} is not the verification key ${expectedKeyId}`);
    const t = Date.parse(body.recorded_at);
    if (!Number.isFinite(t)) errors.push(`entry ${i}: recorded_at unreadable`);
    else if (prevTime !== null && t < prevTime) errors.push(`entry ${i}: recorded_at ${body.recorded_at} is earlier than entry ${i - 1} (reordered or back-dated)`);
    if (Number.isFinite(t)) prevTime = t;
    prev = rec.entry_sha256;
    parsed.push({ ...body, entry_sha256: rec.entry_sha256 });
  });

  const merkle = merkleRoot(parsed.map(p => p.entry_sha256).filter(h => /^[0-9a-f]{64}$/.test(h)));
  const headPath = path.join(dir, 'head.json');
  let head = null;
  try {
    const st = fs.lstatSync(headPath);
    if (!st.isFile()) errors.push('head.json is not a regular file');
    else head = JSON.parse(fs.readFileSync(headPath, 'utf8'));
  } catch (e) {
    if (e.code !== 'ENOENT') errors.push(`head.json unreadable: ${e.message}`);
  }
  if (lines.length && !head) errors.push('head.json is missing although entries exist (cannot rule out truncation)');
  if (head) {
    const hv = verifySignature(head.head, head.signature_base64, publicKeyPem);
    if (!hv.valid) errors.push(`head.json signature invalid (${hv.error})`);
    const hb = head.head || {};
    if (hb.schema !== HEAD_SCHEMA || hb.stream !== stream) errors.push('head.json does not describe this stream');
    if (hb.seq !== parsed.length - 1) errors.push(`head.json points at seq ${hb.seq} but the history has ${parsed.length} entr${parsed.length === 1 ? 'y' : 'ies'} (truncation or rollback)`);
    else if (parsed.length && hb.entry_sha256 !== parsed[parsed.length - 1].entry_sha256) errors.push('head.json entry_sha256 does not match the last entry');
    if (hb.merkle_root !== merkle) errors.push('head.json merkle_root does not match the entries');
  }
  if (opts.expectHead) {
    const found = parsed.some(p => p.entry_sha256 === opts.expectHead);
    if (!found) errors.push(`externally recorded head ${opts.expectHead} is not in the history (rollback or substitution)`);
  }
  const last = parsed[parsed.length - 1];
  return {
    stream,
    valid: errors.length === 0,
    missing: !!missing,
    entries: parsed.length,
    errors,
    head_seq: last ? last.seq : null,
    head_entry_sha256: last ? last.entry_sha256 : null,
    merkle_root: merkle,
    last_recorded_at: last ? last.recorded_at : null,
    parsed
  };
}

function listStreams(stateDir) {
  try {
    return fs.readdirSync(path.join(stateDir, 'streams'), { withFileTypes: true }).filter(d => d.isDirectory() && STREAM_RE.test(d.name)).map(d => d.name).sort();
  } catch (e) { return []; }
}

/** Verifies every stream in a state dir (or one stream). */
function verifyHistory(stateDir, publicKeyPem, opts = {}) {
  const streams = opts.stream ? [opts.stream] : listStreams(stateDir);
  const results = streams.map(s => {
    const r = verifyStream(stateDir, s, publicKeyPem, { expectHead: opts.expectHead });
    delete r.parsed;
    return r;
  });
  return { valid: results.length > 0 && results.every(r => r.valid), streams: results, errors: results.length ? results.flatMap(r => r.errors.map(e => `${r.stream}: ${e}`)) : ['no history streams found'] };
}

function withLock(dir, fn) {
  fs.mkdirSync(dir, { recursive: true });
  const lock = path.join(dir, '.lock');
  let fd;
  try { fd = fs.openSync(lock, 'wx'); } catch (e) {
    throw new Error(`history ${dir} is locked by another run (${lock}); remove it only if no monitor is running`);
  }
  try { return fn(); } finally { fs.closeSync(fd); try { fs.unlinkSync(lock); } catch (e) { /* ignore */ } }
}

/**
 * Appends a signed entry. Verifies the whole stream first with the signing key's public half and
 * refuses to extend a broken chain (fail closed).
 */
function appendEntry(stateDir, stream, { kind, observation, alerts }, privateKeyPem, opts = {}) {
  const dir = streamDir(stateDir, stream);
  return withLock(dir, () => {
    const pub = publicPemOf(privateKeyPem);
    const v = verifyStream(stateDir, stream, pub);
    if (!v.valid) {
      const err = new Error(`refusing to append to a history that does not verify: ${v.errors.slice(0, 5).join('; ')}`);
      err.code = 'HISTORY_INVALID';
      err.verification = v;
      throw err;
    }
    const nowIso = new Date(opts.now ? opts.now() : Date.now()).toISOString();
    const recordedAt = v.last_recorded_at && Date.parse(v.last_recorded_at) > Date.parse(nowIso) ? v.last_recorded_at : nowIso;
    const body = {
      schema: ENTRY_SCHEMA,
      stream,
      seq: v.entries,
      prev_entry_sha256: v.head_entry_sha256 || GENESIS,
      kind,
      recorded_at: recordedAt,
      tool_version: opts.toolVersion || null,
      observation_sha256: sha256Hex(canonicalize(observation === undefined ? null : observation)),
      observation: observation === undefined ? null : observation,
      alerts: alerts || [],
      signer: { key_id: deriveKeyId(pub), algorithm: 'ed25519' }
    };
    const entrySha = sha256Hex(canonicalize(body));
    const sig = signPayload(body, privateKeyPem);
    const line = JSON.stringify({ entry: body, entry_sha256: entrySha, signature_base64: sig.signature_base64 }) + '\n';
    fs.appendFileSync(path.join(dir, 'history.jsonl'), line, { encoding: 'utf8', mode: 0o644 });
    const leaves = v.parsed.map(p => p.entry_sha256).concat([entrySha]);
    const head = { schema: HEAD_SCHEMA, stream, seq: body.seq, entry_sha256: entrySha, merkle_root: merkleRoot(leaves), entries: leaves.length, updated_at: recordedAt };
    const hs = signPayload(head, privateKeyPem);
    const tmp = path.join(dir, `head.json.${process.pid}.tmp`);
    fs.writeFileSync(tmp, JSON.stringify({ head, signature_base64: hs.signature_base64, key_id: hs.key_id }, null, 2) + '\n', 'utf8');
    fs.renameSync(tmp, path.join(dir, 'head.json'));
    return { ...body, entry_sha256: entrySha, merkle_root: head.merkle_root };
  });
}

/** Verified entries of a stream (throws if the chain does not verify: never reason over a tampered past). */
function loadVerifiedEntries(stateDir, stream, publicKeyPem) {
  const v = verifyStream(stateDir, stream, publicKeyPem);
  if (!v.valid) {
    const err = new Error(`history stream "${stream}" does not verify: ${v.errors.slice(0, 5).join('; ')}`);
    err.code = 'HISTORY_INVALID';
    err.verification = v;
    throw err;
  }
  return v.parsed;
}

module.exports = {
  ENTRY_SCHEMA, HEAD_SCHEMA, GENESIS,
  streamFor, streamDir, merkleRoot, verifyStream, verifyHistory, appendEntry, loadVerifiedEntries, listStreams, publicPemOf
};
