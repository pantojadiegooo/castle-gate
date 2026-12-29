/**
 * Castle Gate — secrets scanner: working tree + full reachable git history.
 *
 * Working tree: every file (dotfiles included) found by security-guard's safeDiscoverFiles (symlink
 * jail, depth and file-count limits), except dependency / Castle output directories. Text files are
 * scanned with all rules and decoding layers; binaries (NUL bytes) are reduced to printable runs
 * (like `strings`); UTF-16 files are decoded. Files over the size cap are scanned up to the cap and
 * flagged as truncated.
 *
 * History: every blob reachable from any ref and the reflog (`git rev-list --objects --all --reflog`,
 * capped by commit count) is read once through `git cat-file --batch` and scanned like a file. This
 * covers deleted files, rewritten lines, merges (incl. "evil" merge resolutions), binaries and
 * .gitattributes tricks that hide diffs. Blobs identical to the scanned working tree are skipped.
 * The commit that introduced each offending blob comes from one `git log --raw` pass.
 *
 * All git invocations: argument vectors (no shell), hooks/fsmonitor/pager/signature/textconv off.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn, execFileSync } = require('child_process');
const readline = require('readline');
const { safeDiscoverFiles, DEFAULT_RESOURCE_LIMITS } = require('../analyzers/security-guard');
const engine = require('./engine');
const { decodeLayers } = require('./decoders');

const SECRETS_IGNORED_DIRS = new Set(['node_modules', 'bower_components', '.git', '.castle', '.castle-gate', '.castle-remediation']);
const DEFAULTS = Object.freeze({
  maxFileBytes: DEFAULT_RESOURCE_LIMITS.MAX_FILE_SIZE_BYTES,
  maxFiles: DEFAULT_RESOURCE_LIMITS.MAX_TOTAL_FILES,
  maxDepth: DEFAULT_RESOURCE_LIMITS.MAX_DIRECTORY_DEPTH,
  maxCommits: 10000,
  minHistoryDepth: 100,
  timeoutMs: 25000,
  regexBudgetMs: 250,
  maxFindings: 1000,
  maxAttributionCommits: 20000
});
const GIT_SAFE = ['-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', '-c', 'core.pager=cat', '-c', 'log.showSignature=false',
  '-c', 'color.ui=false', '-c', 'core.quotePath=false', '-c', 'log.decorate=false'];
const GIT_ENV = { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_PAGER: 'cat', GIT_OPTIONAL_LOCKS: '0' };
delete GIT_ENV.GIT_DIR;
delete GIT_ENV.GIT_WORK_TREE;
delete GIT_ENV.GIT_INDEX_FILE;

function isBinary(buf) {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

/** Decode a buffer to text; binaries become their printable runs (>= 8 chars) one per line. */
function bufferToText(buf) {
  if (buf.length >= 2 && ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff))) {
    const body = Buffer.from(buf.subarray(2, buf.length - ((buf.length - 2) % 2)));
    if (buf[0] === 0xfe) body.swap16();
    return { text: body.toString('utf16le'), binary: false, encoding: 'utf16' };
  }
  if (!isBinary(buf)) return { text: buf.toString('utf8'), binary: false, encoding: 'utf8' };
  const runs = [];
  let start = -1;
  for (let i = 0; i <= buf.length; i++) {
    const c = i < buf.length ? buf[i] : 0;
    const printable = (c >= 0x20 && c < 0x7f) || c === 0x09;
    if (printable) { if (start < 0) start = i; } else if (start >= 0) {
      if (i - start >= 8) runs.push(buf.toString('latin1', start, i));
      start = -1;
    }
  }
  return { text: runs.join('\n'), binary: true, encoding: 'binary-strings' };
}

function gitBlobSha(buf, format) {
  const h = crypto.createHash(format === 'sha256' ? 'sha256' : 'sha1');
  h.update(`blob ${buf.length}\0`);
  h.update(buf);
  return h.digest('hex');
}

class ScanState {
  constructor(opts) {
    this.opts = opts;
    this.started = Date.now();
    this.deadline = this.started + opts.timeoutMs;
    this.timedOut = false;
    this.regexBudgetMs = opts.regexBudgetMs;
    this.disabledRules = new Set();
    this.budgetEvents = [];
    this.skippedRuleRuns = 0;
    this.guarded = 0;
    this.findings = [];
    this.findingsDropped = 0;
    this.allowlisted = [];
    this.reviewed = [];
    this.limits = [];
    this.errors = [];
    this.decodeTruncated = [];
    this.layerHits = { base64: 0, hex: 0, url: 0, escape: 0, concat: 0 };
  }
  deadlineHit() {
    if (!this.timedOut && Date.now() > this.deadline) this.timedOut = true;
    return this.timedOut;
  }
}

/**
 * Scan one blob (working-tree file or history blob) and record redacted findings.
 * `where` = { source: 'worktree'|'history', file, commit?, blob? }
 */
function scanBuffer(buf, where, state, sizeTruncated = false) {
  const { text, binary, encoding } = bufferToText(buf);
  const findingsBefore = state.findings.length;
  const add = (cand, extra = {}) => recordFinding(state, {
    rule: cand.rule,
    description: cand.description,
    severity: cand.severity || 'CRITICAL',
    source: where.source,
    file: where.file,
    commit: where.commit || null,
    blob: where.blob || null,
    line: binary ? null : cand.line,
    column: binary ? null : cand.column,
    byte_offset: binary ? cand.start : undefined,
    encoding,
    ...extra
  }, cand.secret);

  // 1. credential files by name / content shape
  for (const hit of engine.credentialFileHits(where.file, binary ? '' : text, buf)) {
    add({ ...hit, line: 1, column: 1, start: 0, secret: `${where.file}\0${crypto.createHash('sha256').update(buf).digest('hex')}` },
      { kind: 'credential-file', preview_override: path.posix.basename(where.file) });
  }
  // 2. rules over the (decoded) text
  const ctx = { file: where.file, commit: where.commit || null };
  for (const cand of engine.scanText(text, ctx, state)) add(cand);
  // 3. decoding layers (text files only, one level)
  if (!binary && !state.deadlineHit()) {
    const { results, truncated } = decodeLayers(text, where.file);
    if (truncated) state.decodeTruncated.push({ source: where.source, file: where.file, commit: where.commit || null });
    let lineIdx = null;
    for (const d of results) {
      if (state.deadlineHit()) break;
      const cands = engine.scanText(d.text, ctx, state);
      if (!cands.length) continue;
      if (!lineIdx) lineIdx = buildLineStarts(text);
      const line = lineOfOffset(lineIdx, d.offset);
      for (const cand of cands) {
        state.layerHits[d.layer] = (state.layerHits[d.layer] || 0) + 1;
        add({ ...cand, line: line + 1, column: d.offset - lineIdx[line] + 1 }, { decoded_from: d.layer });
      }
    }
  }
  if (sizeTruncated) state.limits.push({ type: 'MAX_FILE_SIZE', limit: state.opts.maxFileBytes, path: where.file, source: where.source, commit: where.commit || null });
  return state.findings.length - findingsBefore;
}

function buildLineStarts(text) {
  const starts = [0];
  let i = -1;
  while ((i = text.indexOf('\n', i + 1)) !== -1) starts.push(i + 1);
  return starts;
}
function lineOfOffset(starts, off) {
  let lo = 0, hi = starts.length - 1;
  while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= off) lo = mid; else hi = mid - 1; }
  return lo;
}

function recordFinding(state, f, secret) {
  const fingerprint = engine.sha256(secret);
  const preview = f.preview_override ? f.preview_override : engine.redact(secret);
  delete f.preview_override;
  const key = [f.source, f.file, f.blob || '', f.line, f.rule, fingerprint].join('|');
  if (state.seen && state.seen.has(key)) return;
  (state.seen || (state.seen = new Set())).add(key);
  const finding = {
    ...f,
    cqs_control_id: 'SEC-05.1',
    fingerprint,
    location_fingerprint: engine.sha256([f.rule, f.file, f.commit || f.blob || 'worktree', f.line].join(':')),
    preview,
    secret_length: secret.length
  };
  if (finding.byte_offset === undefined) delete finding.byte_offset;
  finding.description = `${f.description} [${f.rule}] ${preview}`;

  // Operator allowlist (never repository content): fingerprint, optionally narrowed by rule/path.
  const allow = state.opts.allowlist;
  if (allow) {
    const entry = allow.byFingerprint.get(fingerprint) || allow.byFingerprint.get(finding.location_fingerprint);
    if (entry && (!entry.rule || entry.rule === f.rule) && (!entry.path || entry.path === f.file)) {
      state.allowlisted.push({ rule: f.rule, file: f.file, line: f.line, commit: f.commit, fingerprint, reason: entry.reason || null });
      return;
    }
  }
  // Castle-shipped reviewed synthetic test data (history only, bound to commit + file + exact line).
  if (f.source === 'history' && state.opts.reviewedHistory && state.reviewedLineCheck) {
    const reviewed = state.reviewedLineCheck(finding);
    if (reviewed) { state.reviewed.push({ rule: f.rule, file: f.file, commit: reviewed.commit, basis: reviewed.basis, fingerprint }); return; }
  }
  if (state.findings.length >= state.opts.maxFindings) { state.findingsDropped++; return; }
  state.findings.push(finding);
}

// ----------------------------------------------------------------------------------- worktree

function scanWorktree(root, state) {
  const discovery = safeDiscoverFiles(root, {
    ignoredDirs: SECRETS_IGNORED_DIRS,
    ignoredExtensions: new Set(),
    maxFiles: state.opts.maxFiles,
    maxDepth: state.opts.maxDepth,
    MAX_FILE_SIZE_BYTES: Number.MAX_SAFE_INTEGER
  });
  for (const l of discovery.limits_hit) state.limits.push({ ...l, source: 'worktree', path: l.path ? relPath(root, l.path) : null });
  let realRoot;
  try { realRoot = fs.realpathSync(path.resolve(root)); } catch (e) { realRoot = path.resolve(root); }
  const blobShas = new Set();
  let scanned = 0;
  let bytes = 0;
  for (const abs of discovery.files) {
    if (state.deadlineHit()) break;
    const rel = relPath(realRoot, abs);
    let buf;
    let truncated = false;
    try {
      const st = fs.statSync(abs);
      if (st.size > state.opts.maxFileBytes) {
        const fd = fs.openSync(abs, 'r');
        try { buf = Buffer.alloc(state.opts.maxFileBytes); fs.readSync(fd, buf, 0, buf.length, 0); } finally { fs.closeSync(fd); }
        truncated = true;
      } else {
        buf = fs.readFileSync(abs);
      }
    } catch (e) {
      state.limits.push({ type: 'UNREADABLE_FILE', limit: null, path: rel, source: 'worktree', reason: e.code || e.message });
      continue;
    }
    bytes += buf.length;
    if (!truncated && state.objectFormat) blobShas.add(gitBlobSha(buf, state.objectFormat));
    scanBuffer(buf, { source: 'worktree', file: rel }, state, truncated);
    scanned++;
  }
  return { files_discovered: discovery.files.length, files_scanned: scanned, bytes_scanned: bytes, blob_shas: blobShas };
}

function relPath(root, p) {
  const rel = path.relative(root, p);
  return (rel && !rel.startsWith('..') ? rel : p).split(path.sep).join('/');
}

// ----------------------------------------------------------------------------------- git

function gitSync(cwd, args, timeout = 10000) {
  return execFileSync('git', [...GIT_SAFE, ...args], { cwd, env: GIT_ENV, stdio: ['ignore', 'pipe', 'pipe'], timeout, maxBuffer: 16 * 1024 * 1024 }).toString().trim();
}

function gitStream(cwd, args, state, onLine) {
  return new Promise((resolve, reject) => {
    const child = spawn('git', [...GIT_SAFE, ...args], { cwd, env: GIT_ENV, stdio: ['ignore', 'pipe', 'pipe'] });
    const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
    let stderr = '';
    let stopped = false;
    child.stderr.on('data', d => { if (stderr.length < 4000) stderr += d.toString(); });
    rl.on('line', (line) => {
      if (stopped) return;
      if (state.deadlineHit() || onLine(line) === false) { stopped = true; child.kill('SIGKILL'); }
    });
    child.on('error', reject);
    child.on('close', (code, signal) => {
      if (stopped) return resolve({ stopped: true });
      if (code !== 0) return reject(new Error(`git ${args[0]} exited ${code}${signal ? ' ' + signal : ''}: ${stderr.trim().slice(0, 300)}`));
      resolve({ stopped: false });
    });
  });
}

/** Stream blobs through `git cat-file --batch`; calls onBlob(sha, buffer, truncated). */
function catFileBatch(cwd, entries, state, onBlob) {
  return new Promise((resolve, reject) => {
    const child = spawn('git', [...GIT_SAFE, 'cat-file', '--batch'], { cwd, env: GIT_ENV, stdio: ['pipe', 'pipe', 'pipe'] });
    const cap = state.opts.maxFileBytes;
    let pending = Buffer.alloc(0);
    let header = null; // { sha, size, received, chunks, truncated }
    let killed = false;
    let stderr = '';
    const finishKill = () => { if (!killed) { killed = true; child.kill('SIGKILL'); } };
    child.stderr.on('data', d => { if (stderr.length < 4000) stderr += d.toString(); });
    child.on('error', reject);
    child.stdin.on('error', () => { /* child died; reported via close */ });
    const consume = () => {
      for (;;) {
        if (!header) {
          const nl = pending.indexOf(10);
          if (nl < 0) return;
          const line = pending.subarray(0, nl).toString();
          pending = pending.subarray(nl + 1);
          const m = /^([0-9a-f]{40,64}) (\S+) (\d+)$/.exec(line);
          if (!m) continue; // "<sha> missing"
          header = { sha: m[1], type: m[2], size: Number(m[3]), received: 0, chunks: [], kept: 0 };
        }
        const need = header.size + 1 - header.received; // + trailing LF
        if (!pending.length) return;
        const take = Math.min(need, pending.length);
        const part = pending.subarray(0, take);
        pending = pending.subarray(take);
        header.received += take;
        const contentPart = header.received > header.size ? part.subarray(0, part.length - 1) : part;
        if (header.kept < cap) {
          const keep = contentPart.subarray(0, Math.min(contentPart.length, cap - header.kept));
          header.chunks.push(Buffer.from(keep));
          header.kept += keep.length;
        }
        if (header.received >= header.size + 1) {
          const h = header;
          header = null;
          if (h.type === 'blob') {
            try { onBlob(h.sha, Buffer.concat(h.chunks), h.size > cap); } catch (e) { state.errors.push(`blob ${h.sha.slice(0, 12)}: ${e.message}`); }
          }
          if (state.deadlineHit()) { finishKill(); return; }
        }
      }
    };
    child.stdout.on('data', (d) => {
      pending = pending.length ? Buffer.concat([pending, d]) : d;
      consume();
    });
    child.on('close', (code) => {
      if (killed) return resolve({ stopped: true });
      if (code !== 0) return reject(new Error(`git cat-file exited ${code}: ${stderr.trim().slice(0, 300)}`));
      resolve({ stopped: false });
    });
    child.stdin.end(entries.map(e => e.sha).join('\n') + (entries.length ? '\n' : ''));
  });
}

async function scanHistory(root, state, worktreeBlobs) {
  const info = {
    available: false, reason: null, shallow: false, object_format: state.objectFormat || null,
    commits_total: 0, commits_scanned: 0, first_parent_depth: 0, max_commits: state.opts.maxCommits,
    required_depth: state.opts.minHistoryDepth, blobs_listed: 0, blobs_scanned: 0, blobs_skipped_identical_to_worktree: 0,
    bytes_scanned: 0, cap_reached: false, coverage: 'unavailable', include_reflog: true
  };
  if (!state.gitDir) { info.reason = 'NOT_A_GIT_REPOSITORY'; return info; }
  try {
    info.shallow = gitSync(root, ['rev-parse', '--is-shallow-repository']) === 'true';
    let hasHead = true;
    try { gitSync(root, ['rev-parse', '--verify', '-q', 'HEAD^{commit}']); } catch (e) { hasHead = false; }
    if (!hasHead) {
      info.available = true; info.coverage = 'full'; info.reason = 'NO_COMMITS';
      return info;
    }
    info.commits_total = Number(gitSync(root, ['rev-list', '--count', '--all', '--reflog'], 60000)) || 0;
    info.first_parent_depth = Number(gitSync(root, ['rev-list', '--count', '--first-parent', 'HEAD'], 60000)) || 0;
  } catch (e) {
    info.reason = 'GIT_ERROR';
    state.errors.push(`git metadata: ${e.message.split('\n')[0]}`);
    return info;
  }

  // 1. reachable blobs (with the first path each was seen under), newest commits first
  const entries = [];
  const seenBlob = new Set();
  let commits = 0;
  const maxCommits = state.opts.maxCommits;
  const listObjects = (filter) => gitStream(root, ['rev-list', '--objects', '--all', '--reflog', ...(filter ? ['--filter=object:type=blob'] : []), `--max-count=${maxCommits}`], state, (line) => {
    const sp = line.indexOf(' ');
    if (sp < 0) return; // commit (the object-type filter hides most commit lines; counted separately)
    const sha = line.slice(0, sp);
    if (seenBlob.has(sha) || sp === line.length - 1) return; // root trees have no path
    seenBlob.add(sha);
    entries.push({ sha, path: line.slice(sp + 1) });
  });
  try {
    try {
      await listObjects(true);
    } catch (e) {
      // git < 2.32 has no object-type filter: list everything, cat-file keeps blobs only.
      entries.length = 0; seenBlob.clear();
      await listObjects(false);
    }
  } catch (e) {
    info.reason = 'GIT_ERROR';
    state.errors.push(`git rev-list: ${e.message.split('\n')[0]}`);
    return info;
  }
  if (state.timedOut) { info.reason = 'TIMEOUT'; return info; }
  try {
    commits = Number(gitSync(root, ['rev-list', '--count', '--all', '--reflog', `--max-count=${maxCommits}`], 60000)) || 0;
  } catch (e) {
    info.reason = 'GIT_ERROR';
    state.errors.push(`git rev-list --count: ${e.message.split('\n')[0]}`);
    return info;
  }
  info.commits_scanned = commits;
  info.blobs_listed = entries.length;
  info.cap_reached = info.commits_total > commits;

  const todo = [];
  for (const e of entries) {
    if (worktreeBlobs.has(e.sha)) { info.blobs_skipped_identical_to_worktree++; continue; }
    if (/(?:^|\/)(?:node_modules|bower_components)\//.test(e.path)) continue;
    todo.push(e);
  }
  const pathOf = new Map(todo.map(e => [e.sha, e.path]));
  const blobFindings = new Map();
  try {
    await catFileBatch(root, todo, state, (sha, buf, truncated) => {
      info.blobs_scanned++;
      info.bytes_scanned += buf.length;
      const before = state.findings.length;
      const n = scanBuffer(buf, { source: 'history', file: pathOf.get(sha), blob: sha }, state, truncated);
      if (n > 0) blobFindings.set(sha, state.findings.slice(before));
    });
  } catch (e) {
    info.reason = 'GIT_ERROR';
    state.errors.push(`git cat-file: ${e.message.split('\n')[0]}`);
    return info;
  }
  if (state.timedOut) { info.reason = 'TIMEOUT'; return info; }

  // 2. attribution: the oldest commit whose raw diff introduces each offending blob
  const wanted = new Set([...blobFindings.keys(), ...state.reviewCandidates()]);
  if (wanted.size) {
    const intro = new Map();
    try {
      let commit = null;
      await gitStream(root, ['log', '--all', '--reflog', '--no-renames', '--raw', '--no-abbrev', '--format=%x00%H', `--max-count=${state.opts.maxAttributionCommits}`], state, (line) => {
        if (line.charCodeAt(0) === 0) { commit = line.slice(1); return; }
        if (line[0] !== ':') return;
        const parts = line.split(/\s+/);
        const newSha = parts[3];
        if (wanted.has(newSha)) intro.set(newSha, commit); // log is newest-first: last write = oldest
      });
    } catch (e) {
      state.errors.push(`git log attribution: ${e.message.split('\n')[0]}`);
    }
    for (const [sha, list] of blobFindings) for (const f of list) f.commit = intro.get(sha) || null;
    state.applyReviewed(intro);
  }

  info.available = true;
  info.coverage = (info.shallow || info.cap_reached) ? 'partial' : 'full';
  return info;
}

// ----------------------------------------------------------------------------------- main

function normalizeOptions(o = {}) {
  const num = (v, d) => (Number.isFinite(v) && v > 0 ? v : d);
  return {
    maxFileBytes: num(o.maxFileBytes, DEFAULTS.maxFileBytes),
    maxFiles: num(o.maxFiles, DEFAULTS.maxFiles),
    maxDepth: num(o.maxDepth, DEFAULTS.maxDepth),
    maxCommits: num(o.maxCommits, DEFAULTS.maxCommits),
    minHistoryDepth: num(o.minHistoryDepth, DEFAULTS.minHistoryDepth),
    timeoutMs: num(o.timeoutMs, DEFAULTS.timeoutMs),
    regexBudgetMs: num(o.regexBudgetMs, DEFAULTS.regexBudgetMs),
    maxFindings: num(o.maxFindings, DEFAULTS.maxFindings),
    maxAttributionCommits: num(o.maxAttributionCommits, DEFAULTS.maxAttributionCommits),
    allowlist: o.allowlist ? indexAllowlist(o.allowlist) : null,
    reviewedHistory: Array.isArray(o.reviewedHistory) ? o.reviewedHistory : null,
    skipHistory: o.skipHistory === true
  };
}

function indexAllowlist(list) {
  const byFingerprint = new Map();
  for (const e of list.entries || []) byFingerprint.set(e.fingerprint, e);
  return { byFingerprint };
}

/**
 * Reviewed historical test data (castle-gate/analyzers/synthetic-history.json): honoured only for
 * history findings whose exact line text hashes to a record for the same file AND whose record
 * commit introduced that blob or exists in this repository's history.
 */
function installReviewed(root, state) {
  const records = state.opts.reviewedHistory || [];
  const pending = [];
  state.reviewCandidates = () => new Set(pending.map(p => p.finding.blob));
  state.reviewedLineCheck = (finding) => {
    if (!records.length || !finding.blob) return null;
    const recs = records.filter(r => r.file === finding.file);
    if (!recs.length) return null;
    pending.push({ finding, recs });
    return null; // decided after attribution (applyReviewed)
  };
  state.applyReviewed = () => {
    if (!pending.length) return;
    const lineCache = new Map();
    const commitExists = (c) => {
      try { gitSync(root, ['cat-file', '-e', `${c}^{commit}`]); return true; } catch (e) { return false; }
    };
    const existence = new Map();
    for (const { finding, recs } of pending) {
      let lines = lineCache.get(finding.blob);
      if (!lines) {
        try { lines = execFileSync('git', [...GIT_SAFE, 'cat-file', 'blob', finding.blob], { cwd: root, env: GIT_ENV, maxBuffer: 64 * 1024 * 1024 }).toString('utf8').split('\n'); } catch (e) { lines = []; }
        lineCache.set(finding.blob, lines);
      }
      const text = finding.line ? lines[finding.line - 1] : null;
      if (text === undefined || text === null) continue;
      const lineSha = crypto.createHash('sha256').update(text, 'utf8').digest('hex');
      const rec = recs.find(r => r.lineSha256 === lineSha);
      if (!rec) continue;
      if (!existence.has(rec.commit)) existence.set(rec.commit, commitExists(rec.commit));
      if (!existence.get(rec.commit)) continue;
      const idx = state.findings.indexOf(finding);
      if (idx >= 0) {
        state.findings.splice(idx, 1);
        state.reviewed.push({ rule: finding.rule, file: finding.file, commit: rec.commit, basis: rec.basis, fingerprint: finding.fingerprint });
      }
    }
  };
}

async function scanSecrets(targetDir, rawOptions = {}) {
  const opts = normalizeOptions(rawOptions);
  const state = new ScanState(opts);
  const root = path.resolve(targetDir);
  const rs = engine.loadRuleSet();

  // A repository counts only when .git is directly in the target (worktree .git files included).
  state.gitDir = fs.existsSync(path.join(root, '.git'));
  if (state.gitDir) {
    try { state.objectFormat = gitSync(root, ['rev-parse', '--show-object-format']) || 'sha1'; } catch (e) { state.objectFormat = 'sha1'; }
  }
  installReviewed(root, state);

  let worktree = { files_discovered: 0, files_scanned: 0, bytes_scanned: 0, blob_shas: new Set() };
  try {
    worktree = scanWorktree(root, state);
  } catch (e) {
    state.errors.push(`worktree: ${e.message}`);
  }
  let history;
  if (opts.skipHistory) {
    history = { available: false, reason: 'SKIPPED_BY_OPERATOR', coverage: 'unavailable' };
  } else {
    try {
      history = await scanHistory(root, state, worktree.blob_shas);
    } catch (e) {
      state.errors.push(`history: ${e.message}`);
      history = { available: false, reason: 'GIT_ERROR', coverage: 'unavailable' };
    }
  }
  if (state.timedOut) history.reason = history.reason || 'TIMEOUT';

  return {
    schema: 'castle-gate/secrets-scan/v1',
    engine: rs.stats,
    duration_ms: Date.now() - state.started,
    timed_out: state.timedOut,
    worktree: { files_discovered: worktree.files_discovered, files_scanned: worktree.files_scanned, bytes_scanned: worktree.bytes_scanned },
    history,
    findings: state.findings,
    findings_dropped: state.findingsDropped,
    allowlisted: state.allowlisted,
    reviewed_test_data: state.reviewed,
    limits_hit: state.limits,
    decode_truncated: state.decodeTruncated,
    decoding: state.layerHits,
    regex_budget_events: state.budgetEvents,
    guarded_matches: state.guarded,
    errors: state.errors
  };
}

module.exports = { scanSecrets, bufferToText, isBinary, gitBlobSha, DEFAULTS, SECRETS_IGNORED_DIRS, normalizeOptions };
