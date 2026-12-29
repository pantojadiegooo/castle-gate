/**
 * Castle Hunter — signed, hash-chained run log.
 *
 * Uses EXACTLY the castle-gate monitor history format (castle-gate/monitor/history.js: RFC 8785
 * canonical entry bodies, Ed25519 signatures, prev_entry_sha256 chain, signed head.json with an
 * RFC 6962 Merkle root), so `castle-gate monitor verify` and `castle-gate hunter verify-log` both
 * verify a hunt. One stream per run ("hunt-<utc>-<rand>"); the stream is verified once when it is
 * opened and then extended in memory, so a run of N requests costs O(N) signatures, not O(N^2).
 * Every run also appends one summary entry (head hash + Merkle root of the run) to the per-client
 * index stream "hunter-index-<client>" through history.appendEntry, which re-verifies that chain.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const history = require('../monitor/history');
const { canonicalize } = require('../crypto/canonicalizer');
const { signPayload } = require('../crypto/signer');
const { deriveKeyId } = require('../crypto/signing-key');

const sha256Hex = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

class RunLog {
  constructor(stateDir, stream, privateKeyPem, opts = {}) {
    this.stateDir = stateDir;
    this.stream = stream;
    this.key = privateKeyPem;
    this.pub = history.publicPemOf(privateKeyPem);
    this.keyId = deriveKeyId(this.pub);
    this.dir = history.streamDir(stateDir, stream);
    this.toolVersion = opts.toolVersion || null;
    this.now = opts.now || Date.now;
    fs.mkdirSync(this.dir, { recursive: true });
    const lock = path.join(this.dir, '.lock');
    this.lockFd = fs.openSync(lock, 'wx');
    const v = history.verifyStream(stateDir, stream, this.pub);
    if (!v.valid) { this.close(); throw Object.assign(new Error(`run log ${stream} does not verify: ${v.errors.slice(0, 3).join('; ')}`), { code: 'HISTORY_INVALID' }); }
    this.leaves = v.parsed.map(p => p.entry_sha256);
    this.seq = v.entries;
    this.prev = v.head_entry_sha256 || history.GENESIS;
    this.lastAt = v.last_recorded_at;
  }

  append(kind, observation) {
    if (this.lockFd === null) throw new Error('run log is closed');
    let iso = new Date(this.now()).toISOString();
    if (this.lastAt && Date.parse(this.lastAt) > Date.parse(iso)) iso = this.lastAt;
    const obs = observation === undefined ? null : JSON.parse(JSON.stringify(observation));
    const body = {
      schema: history.ENTRY_SCHEMA,
      stream: this.stream,
      seq: this.seq,
      prev_entry_sha256: this.prev,
      kind,
      recorded_at: iso,
      tool_version: this.toolVersion,
      observation_sha256: sha256Hex(canonicalize(obs)),
      observation: obs,
      alerts: [],
      signer: { key_id: this.keyId, algorithm: 'ed25519' }
    };
    const entrySha = sha256Hex(canonicalize(body));
    const sig = signPayload(body, this.key);
    fs.appendFileSync(path.join(this.dir, 'history.jsonl'), JSON.stringify({ entry: body, entry_sha256: entrySha, signature_base64: sig.signature_base64 }) + '\n', 'utf8');
    this.leaves.push(entrySha);
    const head = { schema: history.HEAD_SCHEMA, stream: this.stream, seq: body.seq, entry_sha256: entrySha, merkle_root: history.merkleRoot(this.leaves), entries: this.leaves.length, updated_at: iso };
    const hs = signPayload(head, this.key);
    const tmp = path.join(this.dir, `head.json.${process.pid}.tmp`);
    fs.writeFileSync(tmp, JSON.stringify({ head, signature_base64: hs.signature_base64, key_id: hs.key_id }, null, 2) + '\n', 'utf8');
    fs.renameSync(tmp, path.join(this.dir, 'head.json'));
    this.seq++;
    this.prev = entrySha;
    this.lastAt = iso;
    return { seq: body.seq, entry_sha256: entrySha, merkle_root: head.merkle_root };
  }

  close() {
    if (this.lockFd === null) return;
    try { fs.closeSync(this.lockFd); } catch (e) { /* ignore */ }
    try { fs.unlinkSync(path.join(this.dir, '.lock')); } catch (e) { /* ignore */ }
    this.lockFd = null;
  }
}

function indexStreamFor(clientName) {
  const slug = String(clientName).toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'client';
  return `hunter-index-${slug}`;
}

function newRunStream(nowMs) {
  const t = new Date(nowMs).toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'z').toLowerCase();
  return `hunt-${t}-${crypto.randomBytes(4).toString('hex')}`;
}

/** Verifies every hunter stream (runs, per-client indexes, lessons) in a state dir. */
function verifyLogs(stateDir, publicKeyPem, opts = {}) {
  return history.verifyHistory(stateDir, publicKeyPem, { stream: opts.stream, expectHead: opts.expectHead });
}

module.exports = { RunLog, indexStreamFor, newRunStream, verifyLogs };
