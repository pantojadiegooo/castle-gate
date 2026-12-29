#!/usr/bin/env node
/**
 * Castle Gate — Gitleaks default rule catalog converter.
 *
 * Usage: node convert-gitleaks.js <gitleaks.toml> <out.json> [--commit <upstream sha>]
 *
 * Reads the Gitleaks default configuration (config/gitleaks.toml, MIT License,
 * Copyright (c) 2019 Zachary Rice — see THIRD_PARTY_NOTICES.md) and writes the JSON
 * catalog consumed by castle-gate/secrets. Every rule is either converted (RE2 -> JS,
 * see re2-to-js.js) or listed in `unconverted` with the reason. Nothing is dropped silently.
 *
 * Deliberate deviations from upstream, recorded in the output:
 *   - The global PATH allowlist (lockfiles, vendor dirs, node_modules, images ...) is recorded but
 *     NOT applied: a secret pasted into package-lock.json or an image is still a leaked secret.
 *     Castle Gate handles those files with content guards (integrity/SRI hashes, binary strings).
 *   - Rules whose regex is a backtracking hazard in V8 are refused and replaced by Castle rules.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { translate, TranslationError } = require('./re2-to-js');

// ------------------------------------------------------------------------------------------
// Minimal TOML reader for the generated gitleaks.toml dialect: tables, array-of-tables,
// '''literal''' / "basic" strings, numbers, and (multi-line) arrays of strings.
// ------------------------------------------------------------------------------------------
function parseToml(text) {
  const root = {};
  let current = root;
  let i = 0;
  const n = text.length;
  const skipWs = (newlines) => {
    for (;;) {
      while (i < n && (text[i] === ' ' || text[i] === '\t' || (newlines && (text[i] === '\n' || text[i] === '\r')))) i++;
      if (text[i] === '#') { while (i < n && text[i] !== '\n') i++; if (newlines) continue; }
      return;
    }
  };
  const readString = () => {
    if (text.startsWith("'''", i)) {
      const end = text.indexOf("'''", i + 3);
      if (end < 0) throw new Error('unterminated literal string');
      let s = text.slice(i + 3, end);
      if (s.startsWith('\n')) s = s.slice(1);
      i = end + 3;
      return s;
    }
    if (text[i] === "'") {
      const end = text.indexOf("'", i + 1);
      const s = text.slice(i + 1, end);
      i = end + 1;
      return s;
    }
    if (text[i] === '"') {
      let s = '';
      i++;
      while (i < n && text[i] !== '"') {
        if (text[i] === '\\') {
          const e = text[i + 1];
          const map = { n: '\n', t: '\t', r: '\r', '"': '"', '\\': '\\', b: '\b', f: '\f' };
          if (e === 'u') { s += String.fromCharCode(parseInt(text.slice(i + 2, i + 6), 16)); i += 6; continue; }
          if (!(e in map)) throw new Error(`bad escape \\${e}`);
          s += map[e];
          i += 2;
          continue;
        }
        s += text[i++];
      }
      i++;
      return s;
    }
    throw new Error(`expected string at ${i}`);
  };
  const readValue = () => {
    skipWs(false);
    const ch = text[i];
    if (ch === '[') {
      i++;
      const arr = [];
      for (;;) {
        skipWs(true);
        if (text[i] === ']') { i++; return arr; }
        arr.push(readValue());
        skipWs(true);
        if (text[i] === ',') { i++; continue; }
        skipWs(true);
        if (text[i] === ']') { i++; return arr; }
        throw new Error(`bad array at ${i}`);
      }
    }
    if (ch === "'" || ch === '"') return readString();
    const m = /^(true|false|-?\d+(?:\.\d+)?)/.exec(text.slice(i, i + 40));
    if (!m) throw new Error(`unsupported value at ${i}: ${text.slice(i, i + 20)}`);
    i += m[0].length;
    return m[1] === 'true' ? true : m[1] === 'false' ? false : Number(m[1]);
  };
  while (i < n) {
    skipWs(true);
    if (i >= n) break;
    if (text.startsWith('[[', i)) {
      const end = text.indexOf(']]', i);
      const name = text.slice(i + 2, end).trim();
      i = end + 2;
      const parts = name.split('.');
      let obj = root;
      for (let p = 0; p < parts.length - 1; p++) {
        const v = obj[parts[p]];
        obj = Array.isArray(v) ? v[v.length - 1] : (obj[parts[p]] = obj[parts[p]] || {});
      }
      const last = parts[parts.length - 1];
      obj[last] = obj[last] || [];
      const entry = {};
      obj[last].push(entry);
      current = entry;
      continue;
    }
    if (text[i] === '[') {
      const end = text.indexOf(']', i);
      const name = text.slice(i + 1, end).trim();
      i = end + 1;
      current = root[name] = root[name] || {};
      continue;
    }
    const m = /^([A-Za-z0-9_-]+)\s*=/.exec(text.slice(i, i + 80));
    if (!m) throw new Error(`unexpected content at ${i}: ${text.slice(i, i + 30)}`);
    i += m[0].length;
    current[m[1]] = readValue();
  }
  return root;
}

// ------------------------------------------------------------------------------------------

function convertPattern(p, where) {
  const t = translate(p);
  return { source: t.source, flags: t.flags, redos_risk: t.redos_risk, where };
}

function convertAllowlist(al, ruleId) {
  const out = {
    condition: (al.condition || 'OR').toUpperCase(),
    regex_target: al.regexTarget || 'secret',
    regexes: [],
    stopwords: (al.stopwords || []).map(s => String(s).toLowerCase()),
    paths: []
  };
  if (al.description) out.description = al.description;
  for (const r of al.regexes || []) {
    const c = convertPattern(r, `${ruleId} allowlist`);
    out.regexes.push({ source: c.source, flags: c.flags });
  }
  for (const p of al.paths || []) {
    const c = convertPattern(p, `${ruleId} allowlist path`);
    out.paths.push({ source: c.source, flags: c.flags });
  }
  if (al.commits) out.commits = al.commits.slice();
  return out;
}

const GITLEAKS_NOTICE = [
  'Rules in this file are converted from the Gitleaks default configuration (config/gitleaks.toml),',
  'https://github.com/gitleaks/gitleaks, by castle-gate/secrets/tools/convert-gitleaks.js. See THIRD_PARTY_NOTICES.md.',
  'MIT License',
  'Copyright (c) 2019 Zachary Rice',
  'Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:',
  'The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.',
  'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.'
];

/** Rules refused on purpose, with the Castle rule that covers the same leak. */
const REFUSED = {
  'curl-auth-header': 'Nested lazy quantifiers across up to 5 lines ((?:.*?|.*?(?:[\\r\\n]{1,2}.*?){1,5})) backtrack polynomially in V8; replaced by castle-curl-auth-header (single command line, linear).',
  'curl-auth-user': 'Same multi-line backtracking hazard; replaced by castle-curl-auth-user.'
};

function convert(tomlText, meta = {}) {
  const doc = parseToml(tomlText);
  const rules = [];
  const unconverted = [];
  for (const r of doc.rules || []) {
    const notes = [];
    try {
      if (REFUSED[r.id]) throw new TranslationError(REFUSED[r.id]);
      const rule = {
        id: r.id,
        description: r.description || r.id,
        source: 'gitleaks',
        keywords: (r.keywords || []).map(k => String(k).toLowerCase()),
        entropy: typeof r.entropy === 'number' ? r.entropy : 0,
        secret_group: typeof r.secretGroup === 'number' ? r.secretGroup : 0
      };
      if (r.regex) {
        const c = convertPattern(r.regex, r.id);
        if (c.redos_risk) throw new TranslationError(`ReDoS risk in V8: ${c.redos_risk}`);
        rule.regex = c.source;
        rule.flags = c.flags;
        // Optimisation recorded explicitly: a leading lazy "[\w.-]{0,N}?" prefix only widens the
        // reported match; the engine re-creates it by scanning backwards (see engine.js).
        const pm = /^\[\.\\-\\w\]\{0,(\d+)\}\?/.exec(c.source);
        if (pm) {
          rule.regex = c.source.slice(pm[0].length);
          rule.prefix_backscan = Number(pm[1]);
          notes.push(`leading lazy [\\w.-]{0,${pm[1]}}? prefix removed and re-created by backscan`);
        }
      }
      if (rule.regex && new RegExp(rule.regex, rule.flags).test(rule.regex)) {
        // A pattern that is mostly a literal matches its own source: this catalog would then be a
        // "finding" wherever Castle Gate scans itself. Wrap the last literal character in a class.
        const m = /([A-Za-z0-9])$/.exec(rule.regex);
        if (m) {
          rule.regex = rule.regex.slice(0, -1) + '[' + m[1] + ']';
          notes.push('last literal character wrapped in a class so the catalog does not match itself');
        }
      }
      if (r.path) {
        const c = convertPattern(r.path, `${r.id} path`);
        rule.path = { source: c.source, flags: c.flags };
      }
      if (!rule.regex && !rule.path) throw new TranslationError('rule has neither regex nor path');
      rule.allowlists = (r.allowlists || []).map(al => convertAllowlist(al, r.id));
      if (notes.length) rule.conversion_notes = notes;
      rules.push(rule);
    } catch (err) {
      if (!(err instanceof TranslationError)) throw err;
      unconverted.push({ id: r.id, reason: err.message });
    }
  }
  const g = doc.allowlist || {};
  const globalAllowlist = {
    regexes: (g.regexes || []).map(p => { const c = convertPattern(p, 'global allowlist'); return { source: c.source, flags: c.flags }; }),
    stopwords: (g.stopwords || []).map(s => String(s).toLowerCase()),
    paths_not_applied: (g.paths || []).slice(),
    paths_not_applied_reason: 'Castle Gate scans lockfiles, vendored and binary files too; content guards replace path exclusions.'
  };
  return {
    notice: GITLEAKS_NOTICE,
    schema: 'castle-gate/secrets-rules/v1',
    generated_by: 'castle-gate/secrets/tools/convert-gitleaks.js',
    upstream: {
      project: 'Gitleaks',
      url: 'https://github.com/gitleaks/gitleaks',
      file: 'config/gitleaks.toml',
      commit: meta.commit || null,
      sha256: crypto.createHash('sha256').update(tomlText, 'utf8').digest('hex'),
      min_version: doc.minVersion || null,
      license: 'MIT',
      copyright: 'Copyright (c) 2019 Zachary Rice'
    },
    counts: { upstream_rules: (doc.rules || []).length, converted: rules.length, unconverted: unconverted.length },
    global_allowlist: globalAllowlist,
    rules,
    unconverted
  };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const commitIdx = args.indexOf('--commit');
  const commit = commitIdx >= 0 ? args[commitIdx + 1] : null;
  const [input, output] = args.filter((a, idx) => idx !== commitIdx && idx !== commitIdx + 1);
  if (!input || !output) {
    console.error('Usage: node convert-gitleaks.js <gitleaks.toml> <out.json> [--commit <sha>]');
    process.exit(2);
  }
  const result = convert(fs.readFileSync(input, 'utf8'), { commit });
  fs.writeFileSync(output, JSON.stringify(result, null, 1) + '\n');
  console.log(`converted ${result.counts.converted}/${result.counts.upstream_rules} rules -> ${path.relative(process.cwd(), output)}`);
  for (const u of result.unconverted) console.log(`  unconverted: ${u.id}: ${u.reason}`);
}

module.exports = { parseToml, convert };
