/**
 * Castle Gate — native secrets detection engine.
 *
 * Rule catalog = ported Gitleaks default rules (MIT, see THIRD_PARTY_NOTICES.md) + Castle rules.
 * Detection model (gitleaks-compatible semantics, re-implemented for a backtracking engine):
 *   1. one Aho-Corasick pass over the lower-cased content finds which rule keywords occur;
 *   2. only rules whose keyword occurs run, over windows of <= 20,000 chars (the security-guard
 *      ReDoS cap) that overlap by 4,096 chars, each regex execution timed against a budget;
 *   3. secret = secret group / first non-empty group; entropy, allowlists, value guards and
 *      validators decide; overlapping findings keep the most specific rule.
 * Findings never carry the secret: only a redacted preview and a SHA-256 fingerprint.
 */

'use strict';

const crypto = require('crypto');
const { performance } = require('perf_hooks');
const { DEFAULT_RESOURCE_LIMITS } = require('../analyzers/security-guard');
const gitleaksCatalog = require('./rules/gitleaks-rules.json');
const { RULES: CASTLE_RULES, CREDENTIAL_FILES } = require('./rules/castle-rules');

const ENGINE_VERSION = '1.0.0';
const WINDOW = DEFAULT_RESOURCE_LIMITS.MAX_LINE_LENGTH_FOR_REGEX; // 20,000 chars
const OVERLAP = 4096;
const DEFAULT_REGEX_BUDGET_MS = 250;

// --------------------------------------------------------------------------------------------
// helpers
// --------------------------------------------------------------------------------------------

function sha256(s) { return crypto.createHash('sha256').update(s, 'utf8').digest('hex'); }

function shannonEntropy(s) {
  if (!s) return 0;
  const counts = new Map();
  for (const ch of s) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  const len = [...s].length;
  for (const c of counts.values()) { const p = c / len; h -= p * Math.log2(p); }
  return h;
}

/** First up to 4 characters (never more than a quarter of the secret) + length. */
function redact(secret) {
  const shown = Math.min(4, Math.floor(secret.length / 4));
  return `${secret.slice(0, shown)}${'*'.repeat(Math.min(8, Math.max(3, secret.length - shown)))} (${secret.length} chars)`;
}

// --------------------------------------------------------------------------------------------
// Aho-Corasick keyword automaton (lower-case keywords; text is lower-cased by the caller)
// --------------------------------------------------------------------------------------------

class KeywordAutomaton {
  constructor(keywords) {
    this.goto = [new Map()];
    this.fail = [0];
    this.out = [[]];
    this.keywords = keywords;
    keywords.forEach((kw, idx) => {
      let s = 0;
      for (const ch of kw) {
        let next = this.goto[s].get(ch);
        if (next === undefined) {
          next = this.goto.length;
          this.goto.push(new Map());
          this.fail.push(0);
          this.out.push([]);
          this.goto[s].set(ch, next);
        }
        s = next;
      }
      this.out[s].push(idx);
    });
    const queue = [];
    for (const s of this.goto[0].values()) queue.push(s);
    while (queue.length) {
      const r = queue.shift();
      for (const [ch, s] of this.goto[r]) {
        queue.push(s);
        let f = this.fail[r];
        while (f !== 0 && !this.goto[f].has(ch)) f = this.fail[f];
        const g = this.goto[f].get(ch);
        this.fail[s] = g !== undefined && g !== s ? g : 0;
        if (this.out[this.fail[s]].length) this.out[s] = this.out[s].concat(this.out[this.fail[s]]);
      }
    }
  }

  /** Returns a Uint8Array flag per keyword index. */
  search(text) {
    const found = new Uint8Array(this.keywords.length);
    let s = 0;
    const g = this.goto, fail = this.fail, out = this.out;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      let next = g[s].get(ch);
      while (next === undefined && s !== 0) { s = fail[s]; next = g[s].get(ch); }
      s = next === undefined ? 0 : next;
      const o = out[s];
      for (let k = 0; k < o.length; k++) found[o[k]] = 1;
    }
    return found;
  }
}

// --------------------------------------------------------------------------------------------
// rule compilation
// --------------------------------------------------------------------------------------------

function compilePattern(p) {
  return new RegExp(p.source, (p.flags || '').replace(/[gy]/g, ''));
}

function compileAllowlist(al) {
  return {
    condition: al.condition === 'AND' ? 'AND' : 'OR',
    target: al.regex_target || 'secret',
    regexes: (al.regexes || []).map(compilePattern),
    stopwords: al.stopwords || [],
    paths: (al.paths || []).map(compilePattern),
    commits: al.commits || []
  };
}

function normalizeRule(r, source) {
  const rule = {
    id: r.id,
    description: r.description || r.id,
    source,
    keywords: (r.keywords || []).map(k => k.toLowerCase()),
    entropy: r.entropy || 0,
    secret_group: r.secret_group || 0,
    prefix_backscan: r.prefix_backscan || 0,
    priority: typeof r.priority === 'number' ? r.priority : (r.id.startsWith('generic') ? 10 : 50),
    validate: typeof r.validate === 'function' ? r.validate : null,
    allowlists: (r.allowlists || []).map(compileAllowlist),
    severity: r.severity || 'CRITICAL'
  };
  if (r.regex instanceof RegExp) {
    rule.re = new RegExp(r.regex.source, r.regex.flags.replace(/[gy]/g, '') + 'g');
  } else if (typeof r.regex === 'string') {
    rule.re = new RegExp(r.regex, (r.flags || '').replace(/[gy]/g, '') + 'g');
  }
  if (r.path instanceof RegExp) rule.path = r.path;
  else if (r.path && r.path.source) rule.path = compilePattern(r.path);
  rule.path_only = !rule.re && !!rule.path;
  return rule;
}

let CACHED = null;

function loadRuleSet() {
  if (CACHED) return CACHED;
  const rules = [];
  for (const r of gitleaksCatalog.rules) rules.push(normalizeRule(r, 'gitleaks'));
  for (const r of CASTLE_RULES) rules.push(normalizeRule(r, 'castle'));
  const ga = gitleaksCatalog.global_allowlist || {};
  const globalAllowlist = {
    regexes: (ga.regexes || []).map(compilePattern),
    stopwords: ga.stopwords || []
  };
  const keywordList = [];
  const keywordIndex = new Map();
  const keywordRules = [];
  const alwaysRules = [];
  rules.forEach((rule, idx) => {
    if (rule.path_only) return;
    if (!rule.keywords.length) { alwaysRules.push(idx); return; }
    for (const kw of rule.keywords) {
      let k = keywordIndex.get(kw);
      if (k === undefined) { k = keywordList.length; keywordList.push(kw); keywordIndex.set(kw, k); keywordRules.push([]); }
      keywordRules[k].push(idx);
    }
  });
  const catalogDigest = sha256(JSON.stringify({
    gitleaks: gitleaksCatalog.upstream.sha256,
    castle: CASTLE_RULES.map(r => [r.id, String(r.regex), r.keywords, r.entropy || 0, r.secret_group || 0]),
    files: CREDENTIAL_FILES.map(f => [f.id, String(f.path)]),
    engine: ENGINE_VERSION
  }));
  CACHED = {
    rules,
    globalAllowlist,
    automaton: new KeywordAutomaton(keywordList),
    keywordRules,
    alwaysRules,
    pathOnlyRules: rules.filter(r => r.path_only),
    credentialFiles: CREDENTIAL_FILES,
    stats: {
      engine_version: ENGINE_VERSION,
      catalog_sha256: catalogDigest,
      gitleaks_upstream: { commit: gitleaksCatalog.upstream.commit, sha256: gitleaksCatalog.upstream.sha256, license: 'MIT' },
      rules_total: rules.length + CREDENTIAL_FILES.length + 1,
      gitleaks_rules_ported: gitleaksCatalog.rules.length,
      gitleaks_rules_unconverted: gitleaksCatalog.unconverted.map(u => u.id),
      castle_rules: CASTLE_RULES.length,
      castle_credential_file_rules: CREDENTIAL_FILES.length,
      castle_entropy_detector: 1
    }
  };
  return CACHED;
}

// --------------------------------------------------------------------------------------------
// value guards (operator-independent false-positive guards on the SECRET VALUE, never on paths)
// --------------------------------------------------------------------------------------------

const RE_SRI = /^sha(?:1|224|256|384|512)-[A-Za-z0-9+/]{20,}={0,2}$/;
const RE_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RE_HEX_DIGEST = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
const RE_DIGEST_CONTEXT = /(?:sha|commit|revision|\brev\b|hash|digest|checksum|integrity|etag|object[_-]?id|oid)/i;
const RE_PLACEHOLDER = /^(?:x{3,}|\*{3,}|\.{3,}|-{3,}|_{3,}|0{8,}|<[^>]{1,80}>|\$\{[^}]{1,120}\}|\$\([^)]{1,120}\)|\{\{[^}]{1,120}\}\}|%[A-Za-z_][A-Za-z0-9_]{0,80}%|\$[A-Za-z_][A-Za-z0-9_]{0,80})$/i;
const RE_PLACEHOLDER_WORDS = /(?:your[_-]?(?:own[_-]?)?(?:api[_-]?)?(?:key|token|secret|password|pass)|changeme|change[_-]me|placeholder|replace[_-]?me|redacted|dummy|example[_-]?(?:key|token|secret|password)|insert[_-]?(?:your|key|token)|xxxxxxxx|\.\.\.\.|process\.env|import\.meta\.env|os\.environ|getenv)/i;

function valueGuard(secret, ctx, rule) {
  if (RE_SRI.test(secret)) return 'sri-or-integrity-hash';
  if (RE_PLACEHOLDER.test(secret)) return 'placeholder';
  if (RE_PLACEHOLDER_WORDS.test(secret)) return 'placeholder';
  // A bare 40/64-hex value on a line that talks about commits / digests is a git SHA or a hash.
  if (RE_HEX_DIGEST.test(secret) && RE_DIGEST_CONTEXT.test(ctx.line.replace(secret, ''))) return 'git-sha-or-digest';
  const generic = rule.id.startsWith('generic') || rule.id === 'castle-entropy-assignment' || rule.id === 'castle-hardcoded-password';
  if (generic) {
    if (RE_UUID.test(secret)) return 'uuid';
    if (RE_HEX_DIGEST.test(secret) && RE_DIGEST_CONTEXT.test(ctx.match)) return 'git-sha-or-digest';
    if (/^integrity$/i.test(ctx.name || '')) return 'sri-or-integrity-hash';
  }
  return null;
}

function allowlistHit(al, secret, ctx) {
  const checks = [];
  if (al.commits.length) checks.push(!!ctx.commit && al.commits.includes(ctx.commit));
  if (al.paths.length) checks.push(al.paths.some(p => p.test(ctx.file || '')));
  if (al.regexes.length) {
    const target = al.target === 'match' ? ctx.match : al.target === 'line' ? ctx.line : secret;
    checks.push(al.regexes.some(re => re.test(target)));
  }
  if (al.stopwords.length) {
    const lower = secret.toLowerCase();
    checks.push(al.stopwords.some(sw => lower.includes(sw)));
  }
  if (!checks.length) return false;
  return al.condition === 'AND' ? checks.every(Boolean) : checks.some(Boolean);
}

// --------------------------------------------------------------------------------------------
// line index
// --------------------------------------------------------------------------------------------

class LineIndex {
  constructor(text) { this.text = text; this.starts = null; }
  build() {
    if (this.starts) return;
    const starts = [0];
    let i = -1;
    while ((i = this.text.indexOf('\n', i + 1)) !== -1) starts.push(i + 1);
    this.starts = starts;
  }
  lineOf(offset) {
    this.build();
    let lo = 0, hi = this.starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (this.starts[mid] <= offset) lo = mid; else hi = mid - 1;
    }
    return lo; // 0-based
  }
  lineText(offset, maxLen = 4000) {
    const ln = this.lineOf(offset);
    const start = this.starts[ln];
    const nl = this.text.indexOf('\n', start);
    const end = nl === -1 ? this.text.length : nl;
    if (end - start <= maxLen) return this.text.slice(start, end);
    const a = Math.max(start, offset - (maxLen >> 1));
    return this.text.slice(a, Math.min(end, a + maxLen));
  }
}

// --------------------------------------------------------------------------------------------
// windows
// --------------------------------------------------------------------------------------------

function windowsFor(text) {
  if (text.length <= WINDOW) return [[0, text.length]];
  const out = [];
  let start = 0;
  while (start < text.length) {
    let end = Math.min(text.length, start + WINDOW);
    if (end < text.length) {
      const nl = text.lastIndexOf('\n', end);
      if (nl > start + WINDOW / 2) end = nl + 1;
    }
    out.push([start, end]);
    if (end >= text.length) break;
    let next = end - OVERLAP;
    const nl = text.lastIndexOf('\n', next);
    if (nl > end - 2 * OVERLAP && nl > start) next = nl + 1;
    start = Math.max(next, start + 1);
  }
  return out;
}

// --------------------------------------------------------------------------------------------
// entropy detector (Castle): high-entropy literal assigned to a secret-ish name
// --------------------------------------------------------------------------------------------

const ENTROPY_RULE = {
  id: 'castle-entropy-assignment',
  description: 'High-entropy literal assigned to a secret-like name (Shannon entropy detector).',
  source: 'castle',
  priority: 5,
  severity: 'HIGH',
  allowlists: [],
  secret_group: 1,
  prefix_backscan: 40,
  re: /(?:secret|token|passw(?:or)?d|pwd|api[_.-]?key|apikey|access[_.-]?key|private[_.-]?key|client[_.-]?secret|auth[_.-]?key|signing[_.-]?key|encryption[_.-]?key|credential|salt|bearer|session[_.-]?key|master[_.-]?key)[A-Za-z0-9_.-]{0,40}['"]?\s{0,3}(?:=|:|=>|:=)\s{0,3}['"\x60]([^'"\x60\s]{16,512})['"\x60]/gi,
  keywords: ['secret', 'token', 'passw', 'pwd', 'api', 'key', 'credential', 'salt', 'bearer']
};

function entropyAccept(value) {
  if (RE_UUID.test(value)) return false;
  if (!/^[A-Za-z0-9+/=_.~:@!#%^&*?-]+$/.test(value)) return false; // spaces/punctuation-heavy text is prose
  if (/^[a-z_.]+$/i.test(value)) return false; // identifiers / words
  if (/^[\d.]+$/.test(value)) return false;
  if (/^(?:https?|wss?|ftp):/i.test(value)) return false;
  if (/\.(?:js|ts|json|png|jpe?g|svg|css|html?|md|ya?ml)$/i.test(value)) return false;
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter(r => r.test(value)).length;
  const h = shannonEntropy(value);
  if (/^[0-9a-f]+$/i.test(value)) return value.length >= 32 && h >= 3.0 && /[a-f]/i.test(value) && /[0-9]/.test(value);
  if (!/[0-9]/.test(value) && classes < 3) return false;
  const threshold = Math.min(4.2, Math.log2(value.length) - 0.6);
  return classes >= 2 && h >= threshold;
}

// --------------------------------------------------------------------------------------------
// text scanning
// --------------------------------------------------------------------------------------------

/**
 * Scan one text blob. Returns raw candidates with absolute offsets (secret included — the caller
 * converts them to redacted findings immediately).
 */
function scanText(text, ctx, state) {
  const rs = loadRuleSet();
  const lower = text.toLowerCase();
  const kwFound = rs.automaton.search(lower);
  const candidateIdx = new Set(rs.alwaysRules);
  for (let k = 0; k < kwFound.length; k++) if (kwFound[k]) for (const idx of rs.keywordRules[k]) candidateIdx.add(idx);
  const lines = new LineIndex(text);
  const out = [];
  const windows = windowsFor(text);
  const budget = state.regexBudgetMs || DEFAULT_REGEX_BUDGET_MS;

  const runRule = (rule) => {
    if (state.disabledRules.has(rule.id)) { state.skippedRuleRuns++; return; }
    if (rule.path && !rule.path.test(ctx.file || '')) return;
    const seen = new Set();
    for (const [ws, we] of windows) {
      if (state.deadlineHit()) return;
      const chunk = ws === 0 && we === text.length ? text : text.slice(ws, we);
      const re = rule.re;
      re.lastIndex = 0;
      const t0 = performance.now();
      let m;
      while ((m = re.exec(chunk)) !== null) {
        if (m[0].length === 0) { re.lastIndex++; continue; }
        const absStart = ws + m.index;
        if (seen.has(absStart)) continue;
        seen.add(absStart);
        handleMatch(rule, m, absStart, text, lines, ctx, rs, out, state);
        if (performance.now() - t0 > budget) break;
      }
      const elapsed = performance.now() - t0;
      if (elapsed > budget) {
        state.disabledRules.add(rule.id);
        state.budgetEvents.push({ rule: rule.id, file: ctx.file || null, elapsed_ms: Math.round(elapsed) });
        return;
      }
    }
  };

  for (const idx of candidateIdx) runRule(rs.rules[idx]);
  if (ENTROPY_RULE.keywords.some(k => lower.includes(k))) runRule(ENTROPY_RULE);
  return dedupeOverlaps(out);
}

function handleMatch(rule, m, absStart, text, lines, ctx, rs, out, state) {
  let secret = null;
  let secretIndex = absStart;
  if (rule.secret_group && m[rule.secret_group] !== undefined) secret = m[rule.secret_group];
  else {
    for (let g = 1; g < m.length; g++) if (m[g]) { secret = m[g]; break; }
  }
  if (!secret) secret = m[0];
  const rel = m[0].indexOf(secret);
  if (rel >= 0) secretIndex = absStart + rel;
  let matchStart = absStart;
  if (rule.prefix_backscan) {
    let s = absStart;
    const limit = Math.max(0, absStart - rule.prefix_backscan);
    while (s > limit && /[\w.-]/.test(text[s - 1])) s--;
    matchStart = s;
  }
  const match = text.slice(matchStart, absStart + m[0].length);
  const line = lines.lineText(secretIndex);
  const mctx = { file: ctx.file, commit: ctx.commit, match, line, groups: m, name: rule === ENTROPY_RULE ? match.replace(/['"]?\s*(?:=|:|=>|:=)[\s\S]*$/, '') : null };

  if (rule.entropy) {
    if (shannonEntropy(secret) <= rule.entropy) return;
    if (rule.id.startsWith('generic') && !/[0-9]/.test(secret)) return;
  }
  if (rule === ENTROPY_RULE && !entropyAccept(secret)) return;
  if (valueGuard(secret, mctx, rule)) { state.guarded++; return; }
  for (const re of rs.globalAllowlist.regexes) if (re.test(secret)) { state.guarded++; return; }
  const lowerSecret = secret.toLowerCase();
  if (rs.globalAllowlist.stopwords.some(sw => lowerSecret.includes(sw))) { state.guarded++; return; }
  for (const al of rule.allowlists) if (allowlistHit(al, secret, mctx)) { state.guarded++; return; }
  let ruleId = rule.id;
  if (rule.validate) {
    let v;
    try { v = rule.validate(secret, mctx); } catch (e) { v = false; }
    if (!v) return;
    if (typeof v === 'object' && v.id) ruleId = v.id;
  }
  out.push({
    rule: ruleId,
    description: rule.description,
    source_catalog: rule.source,
    severity: rule.severity,
    priority: rule.priority,
    start: matchStart,
    end: absStart + m[0].length,
    secretIndex,
    line: lines.lineOf(secretIndex) + 1,
    column: secretIndex - lines.starts[lines.lineOf(secretIndex)] + 1,
    secret
  });
}

function dedupeOverlaps(cands) {
  if (cands.length < 2) return cands;
  const sorted = cands.slice().sort((a, b) => (b.priority - a.priority) || ((b.end - b.start) - (a.end - a.start)) || (a.start - b.start));
  const kept = [];
  for (const c of sorted) {
    if (kept.some(k => c.secretIndex < k.secretIndex + k.secret.length && k.secretIndex < c.secretIndex + c.secret.length)) continue;
    kept.push(c);
  }
  return kept.sort((a, b) => a.start - b.start);
}

/** Credential files by name (and optional content check). */
function credentialFileHits(relPath, text, buf) {
  const rs = loadRuleSet();
  const hits = [];
  for (const f of rs.credentialFiles) {
    if (!f.path.test(relPath)) continue;
    if (f.content_check && !f.content_check(text || '', buf)) continue;
    hits.push({ rule: f.id, description: f.description });
  }
  for (const r of rs.pathOnlyRules) if (r.path.test(relPath)) hits.push({ rule: r.id, description: r.description });
  return hits;
}

module.exports = {
  ENGINE_VERSION,
  WINDOW,
  OVERLAP,
  loadRuleSet,
  scanText,
  credentialFileHits,
  shannonEntropy,
  redact,
  sha256,
  windowsFor,
  entropyAccept,
  KeywordAutomaton,
  ENTROPY_RULE
};
