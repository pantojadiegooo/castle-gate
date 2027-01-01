/**
 * Castle Gate — decoding layers for the secrets scanner.
 *
 * Each layer finds encoded / split literals in a text blob and yields decoded text to re-scan,
 * together with the offset (in the original blob) every finding is attributed to. Decoding is
 * one level deep and bounded (candidate count and decoded bytes per blob), so a hostile file
 * cannot turn decoding into a resource attack.
 *
 *   base64 / base64url  runs of >= 20 chars that decode to mostly printable text
 *   hex                 runs of >= 20 hex digits that decode to mostly printable text
 *   url                 percent-encoded strings (>= 2 escapes)
 *   escape              JSON / JS escaped strings (\uXXXX, \xXX, \/)
 *   concat              JS/TS string literal joins: 'a' + "b", `a${'b'}`, ['a','b'].join('')
 *                       (acorn tokenizer; a regex fallback for other languages / tokenizer errors)
 */

'use strict';

let acorn = null;
try { acorn = require('acorn'); } catch (e) { acorn = null; }

const LIMITS = Object.freeze({
  MAX_CANDIDATES_PER_LAYER: 4000,
  MAX_DECODED_BYTES_PER_BLOB: 2 * 1024 * 1024,
  MAX_CANDIDATE_LENGTH: 64 * 1024,
  MAX_TOKENIZE_BYTES: 4 * 1024 * 1024
});

function printableRatio(s) {
  if (!s.length) return 0;
  let ok = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13) ok++;
  }
  return ok / s.length;
}

function* base64Candidates(text) {
  const re = /[A-Za-z0-9+/_-]{20,}={0,2}/g;
  let m, n = 0;
  while ((m = re.exec(text)) !== null) {
    const s = m[0];
    if (s.length > LIMITS.MAX_CANDIDATE_LENGTH) continue;
    if (/^[0-9a-fA-F]+$/.test(s)) continue; // hex layer
    if (/^[A-Za-z_]+$/.test(s) || /^[a-z0-9_-]+$/.test(s)) continue; // identifiers, slugs
    if (s.replace(/=+$/, '').length % 4 === 1) continue;
    if (++n > LIMITS.MAX_CANDIDATES_PER_LAYER) return;
    let decoded;
    try { decoded = Buffer.from(s, 'base64').toString('latin1'); } catch (e) { continue; }
    if (decoded.length < 12 || printableRatio(decoded) < 0.92) continue;
    yield { layer: 'base64', offset: m.index, text: decoded };
  }
}

function* hexCandidates(text) {
  const re = /(?:^|[^0-9A-Za-z])((?:[0-9a-fA-F]{2}){10,})(?![0-9A-Za-z])/g;
  let m, n = 0;
  while ((m = re.exec(text)) !== null) {
    const s = m[1];
    if (s.length > LIMITS.MAX_CANDIDATE_LENGTH) continue;
    if (++n > LIMITS.MAX_CANDIDATES_PER_LAYER) return;
    const decoded = Buffer.from(s, 'hex').toString('latin1');
    if (decoded.length < 10 || printableRatio(decoded) < 0.95) continue;
    yield { layer: 'hex', offset: m.index + m[0].length - s.length, text: decoded };
  }
}

function* urlCandidates(text) {
  if (text.indexOf('%') === -1) return;
  const re = /(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9._~+!*'()&=:;,/?@$-]){8,}/g;
  let m, n = 0;
  while ((m = re.exec(text)) !== null) {
    const s = m[0];
    if (s.length > LIMITS.MAX_CANDIDATE_LENGTH) continue;
    const escapes = s.match(/%[0-9A-Fa-f]{2}/g);
    if (!escapes || escapes.length < 2) continue;
    if (++n > LIMITS.MAX_CANDIDATES_PER_LAYER) return;
    let decoded;
    try { decoded = decodeURIComponent(s.replace(/\+/g, ' ')); } catch (e) {
      try { decoded = unescape(s); } catch (e2) { continue; }
    }
    if (decoded === s) continue;
    yield { layer: 'url', offset: m.index, text: decoded };
  }
}

function* escapeCandidates(text) {
  if (!/\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|\/)/.test(text)) return;
  const re = /(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|\\[\\/"'nrt]|[^\s"'`\\]){8,}/g;
  let m, n = 0;
  while ((m = re.exec(text)) !== null) {
    const s = m[0];
    if (!/\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|\/)/.test(s)) continue;
    if (s.length > LIMITS.MAX_CANDIDATE_LENGTH) continue;
    if (++n > LIMITS.MAX_CANDIDATES_PER_LAYER) return;
    const decoded = s
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\([\\/"'])/g, '$1')
      .replace(/\\n/g, '\n').replace(/\\r/g, '\r').replace(/\\t/g, '\t');
    if (decoded === s) continue;
    yield { layer: 'escape', offset: m.index, text: decoded };
  }
}

// ---------------------------------------------------------------------------------- concat

const JS_EXT = /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i;

function lineStart(text, offset) {
  const nl = text.lastIndexOf('\n', offset - 1);
  return Math.max(nl + 1, offset - 200);
}

/** Emit a joined literal with its left-hand context so keyword-shaped rules still see "name = '...'" */
function joined(text, firstStart, parts) {
  const value = parts.join('');
  if (value.length < 8) return null;
  const prefix = text.slice(lineStart(text, firstStart), firstStart);
  return { layer: 'concat', offset: firstStart, text: `${prefix}"${value}"` };
}

function concatWithAcorn(text) {
  const out = [];
  const tokens = [];
  let failed = false;
  try {
    const tk = acorn.tokenizer(text, { ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true });
    for (const t of tk) tokens.push(t);
  } catch (e) {
    failed = true; // TypeScript or other syntax acorn cannot lex: keep what was tokenized, fall back for the rest
  }
  const isStr = t => t && t.type.label === 'string';
  const isPlus = t => t && t.type.label === '+/-' && t.value === '+';
  let consumedTo = 0;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    // 'a' + 'b' + ...
    if (isStr(t) && isPlus(tokens[i + 1]) && isStr(tokens[i + 2])) {
      const parts = [String(t.value)];
      let j = i + 1;
      while (isPlus(tokens[j]) && isStr(tokens[j + 1]) && parts.length < 200) { parts.push(String(tokens[j + 1].value)); j += 2; }
      const j1 = joined(text, t.start, parts);
      if (j1) out.push(j1);
      i = j - 1;
      continue;
    }
    // `a${'b'}c`
    if (t.type.label === '`') {
      const parts = [];
      let j = i + 1, ok = true, hadExpr = false;
      while (j < tokens.length && tokens[j].type.label !== '`') {
        const u = tokens[j];
        if (u.type.label === 'template' || u.type.label === 'invalidTemplate') { parts.push(String(u.value || '')); j++; continue; }
        if (u.type.label === '${') {
          if ((isStr(tokens[j + 1]) || tokens[j + 1].type.label === 'num') && tokens[j + 2] && tokens[j + 2].type.label === '}') {
            parts.push(String(tokens[j + 1].value)); hadExpr = true; j += 3; continue;
          }
          ok = false; break;
        }
        ok = false; break;
      }
      if (ok && hadExpr) { const j1 = joined(text, t.start, parts); if (j1) out.push(j1); }
      continue;
    }
    // ['a', 'b'].join('')
    if (t.type.label === '[' && isStr(tokens[i + 1])) {
      const parts = [];
      let j = i + 1;
      while (isStr(tokens[j]) && parts.length < 200) {
        parts.push(String(tokens[j].value));
        if (tokens[j + 1] && tokens[j + 1].type.label === ',') j += 2; else { j += 1; break; }
      }
      const tail = tokens.slice(j, j + 5).map(x => x.type.label === 'name' ? x.value : x.type.label);
      if (parts.length > 1 && tail[0] === ']' && tail[1] === '.' && tail[2] === 'join' && tail[3] === '(' &&
          tokens[j + 4] && (tokens[j + 4].type.label === ')' || (isStr(tokens[j + 4]) && tokens[j + 4].value === ''))) {
        const j1 = joined(text, t.start, parts);
        if (j1) out.push(j1);
      }
    }
  }
  if (tokens.length) consumedTo = tokens[tokens.length - 1].end;
  return { out, failed, consumedTo };
}

/** Language-agnostic fallback: chains of quoted literals joined by + or . on one line. */
function concatWithRegex(text, from = 0) {
  const out = [];
  const re = /(["'])((?:[^"'\\\n]|\\.){1,300})\1(?:[ \t]{0,3}[+.][ \t]{0,3}(["'])(?:[^"'\\\n]|\\.){1,300}\3){1,50}/g;
  re.lastIndex = from;
  let m, n = 0;
  while ((m = re.exec(text)) !== null) {
    if (++n > LIMITS.MAX_CANDIDATES_PER_LAYER) break;
    const parts = [];
    const lit = /(["'])((?:[^"'\\\n]|\\.){1,300})\1/g;
    let p;
    while ((p = lit.exec(m[0])) !== null) parts.push(p[2]);
    const j = joined(text, m.index, parts);
    if (j) out.push(j);
  }
  return out;
}

function concatCandidates(text, file) {
  if (!/["'`][ \t]*\+|\+[ \t]*["'`]|\$\{[ \t]*["'`]|\]\s*\.join\(/.test(text)) return [];
  if (JS_EXT.test(file || '') && acorn && text.length <= LIMITS.MAX_TOKENIZE_BYTES) {
    const r = concatWithAcorn(text);
    if (!r.failed) return r.out;
    return r.out.concat(concatWithRegex(text, r.consumedTo));
  }
  return concatWithRegex(text);
}

/**
 * All decoding layers for one blob. Returns an array of { layer, offset, text }, bounded by
 * LIMITS.MAX_DECODED_BYTES_PER_BLOB (sets `truncated` when the budget stopped decoding).
 */
function decodeLayers(text, file) {
  const results = [];
  let bytes = 0;
  let truncated = false;
  const push = (c) => {
    if (truncated) return false;
    if (bytes + c.text.length > LIMITS.MAX_DECODED_BYTES_PER_BLOB) { truncated = true; return false; }
    bytes += c.text.length;
    results.push(c);
    return true;
  };
  for (const gen of [base64Candidates(text), hexCandidates(text), urlCandidates(text), escapeCandidates(text)]) {
    for (const c of gen) if (!push(c)) break;
  }
  for (const c of concatCandidates(text, file)) if (!push(c)) break;
  return { results, truncated };
}

module.exports = { decodeLayers, concatCandidates, LIMITS, printableRatio };
