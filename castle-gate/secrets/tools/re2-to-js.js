/**
 * Castle Gate — Go RE2 -> JavaScript RegExp translator (secrets rule catalog builder).
 *
 * Gitleaks rules are written for Go's RE2 engine. JavaScript differs in ways that matter:
 *   - scoped inline flags  (?i) (?-i:...) (?s:...) (?m)  -> expanded by hand (Node 18 has no modifiers)
 *   - POSIX classes        [[:alnum:]]                    -> explicit ranges
 *   - \z \A \x{HH} (?P<n>)                                -> $ ^ \xHH / \uHHHH (unnamed group)
 *   - '.' never matches \n in RE2 (but does match \r)     -> [^\n]
 *   - a leading ']' in a class is a literal               -> \]
 * Constructs JavaScript cannot express faithfully (\p{..}, (?U), \C ...) raise TranslationError so
 * the converter lists the rule as unconverted instead of silently changing its meaning.
 *
 * The translator also runs a structural ReDoS check: RE2 is linear-time, V8's irregexp backtracks.
 * A quantified group that itself contains an unbounded quantifier ((a+)+, (?:x.*?){1,5}) is
 * reported as `redos_risk` so the caller can refuse it.
 */

'use strict';

class TranslationError extends Error {}

const POSIX = {
  alnum: [[48, 57], [65, 90], [97, 122]],
  alpha: [[65, 90], [97, 122]],
  ascii: [[0, 127]],
  blank: [[9, 9], [32, 32]],
  cntrl: [[0, 31], [127, 127]],
  digit: [[48, 57]],
  graph: [[33, 126]],
  lower: [[97, 122]],
  print: [[32, 126]],
  punct: [[33, 47], [58, 64], [91, 96], [123, 126]],
  space: [[9, 13], [32, 32]],
  upper: [[65, 90]],
  word: [[48, 57], [65, 90], [97, 122], [95, 95]],
  xdigit: [[48, 57], [65, 70], [97, 102]]
};

const CLASS_ESCAPES = new Set(['d', 'D', 'w', 'W', 's', 'S']);
const CONTROL_ESCAPES = { n: 10, r: 13, t: 9, f: 12, v: 11, a: 7 };

function hex2(cp) { return cp.toString(16).padStart(2, '0'); }

/** Escape one code point for use inside a JS character class. */
function classChar(cp) {
  if (cp < 32 || cp === 127) return '\\x' + hex2(cp);
  if (cp > 126) return cp <= 0xffff ? '\\u' + cp.toString(16).padStart(4, '0') : null;
  const ch = String.fromCharCode(cp);
  return '\\]^-['.includes(ch) ? '\\' + ch : ch;
}

/** Escape one code point outside a class. */
function literalChar(cp) {
  if (cp < 32 || cp === 127) return '\\x' + hex2(cp);
  if (cp > 126) return cp <= 0xffff ? '\\u' + cp.toString(16).padStart(4, '0') : null;
  const ch = String.fromCharCode(cp);
  return '\\^$.|?*+()[]{}/'.includes(ch) ? '\\' + ch : ch;
}

/** Add the ASCII case counterparts of a set of ranges (RE2 (?i) is Unicode simple folding; ASCII suffices here). */
function foldRanges(ranges) {
  const out = ranges.slice();
  for (const [lo, hi] of ranges) {
    const a = Math.max(lo, 97), b = Math.min(hi, 122);
    if (a <= b) out.push([a - 32, b - 32]);
    const c = Math.max(lo, 65), d = Math.min(hi, 90);
    if (c <= d) out.push([c + 32, d + 32]);
  }
  return out;
}

function translate(pattern) {
  if (typeof pattern !== 'string') throw new TranslationError('pattern is not a string');
  let flagsOut = '';
  let src = pattern;
  // Whole-pattern case-insensitivity with no local override maps to the JS 'i' flag directly.
  let globalI = false;
  if (src.startsWith('(?i)') && !/\(\?[a-zA-Z]*-[a-zA-Z]*i/.test(src)) {
    globalI = true;
    flagsOut = 'i';
    src = src.slice(4);
  }

  const out = [];
  const stack = [{ i: false, s: false, m: false, hasUnbounded: false, start: 0 }];
  const top = () => stack[stack.length - 1];
  let redos = null;
  let i = 0;
  // Positions (in `out`) where each closed group's text ended, to detect quantified groups.
  let lastClosedGroup = null;

  const readHexEscape = () => {
    // at src[i] === 'x' (after the backslash)
    if (src[i + 1] === '{') {
      const end = src.indexOf('}', i + 2);
      if (end < 0) throw new TranslationError('unterminated \\x{..}');
      const cp = parseInt(src.slice(i + 2, end), 16);
      if (!Number.isFinite(cp)) throw new TranslationError('bad \\x{..}');
      i = end + 1;
      return cp;
    }
    const h = src.slice(i + 1, i + 3);
    if (!/^[0-9a-fA-F]{2}$/.test(h)) throw new TranslationError('bad \\xHH');
    i += 3;
    return parseInt(h, 16);
  };

  const parseClass = () => {
    // src[i] === '['
    i++;
    let negate = false;
    if (src[i] === '^') { negate = true; i++; }
    const ranges = [];
    const escapes = [];
    let first = true;
    const readAtom = () => {
      // returns { cp } or { esc } or { posix }
      const ch = src[i];
      if (ch === undefined) throw new TranslationError('unterminated class');
      if (ch === '[' && src[i + 1] === ':') {
        const end = src.indexOf(':]', i + 2);
        if (end < 0) throw new TranslationError('bad POSIX class');
        let name = src.slice(i + 2, end);
        let neg = false;
        if (name.startsWith('^')) { neg = true; name = name.slice(1); }
        if (!POSIX[name] || neg) throw new TranslationError(`unsupported POSIX class [:${name}:]`);
        i = end + 2;
        return { posix: POSIX[name] };
      }
      if (ch === '\\') {
        const e = src[i + 1];
        if (e === undefined) throw new TranslationError('dangling escape');
        if (CLASS_ESCAPES.has(e)) { i += 2; return { esc: '\\' + e }; }
        if (e === 'x') { i += 1; return { cp: readHexEscape() }; }
        if (CONTROL_ESCAPES[e] !== undefined) { i += 2; return { cp: CONTROL_ESCAPES[e] }; }
        if (e === 'p' || e === 'P') throw new TranslationError('Unicode classes \\p are not supported');
        if (/[A-Za-z0-9]/.test(e)) throw new TranslationError(`unsupported class escape \\${e}`);
        i += 2;
        return { cp: e.charCodeAt(0) };
      }
      i++;
      return { cp: ch.charCodeAt(0) };
    };
    for (;;) {
      if (src[i] === undefined) throw new TranslationError('unterminated class');
      if (src[i] === ']' && !first) { i++; break; }
      first = false;
      const a = readAtom();
      if (a.posix) { ranges.push(...a.posix); continue; }
      if (a.esc) { escapes.push(a.esc); continue; }
      if (src[i] === '-' && src[i + 1] !== ']' && src[i + 1] !== undefined) {
        i++;
        const b = readAtom();
        if (b.cp === undefined) throw new TranslationError('bad class range');
        if (b.cp < a.cp) throw new TranslationError('inverted class range');
        ranges.push([a.cp, b.cp]);
      } else {
        ranges.push([a.cp, a.cp]);
      }
    }
    const effective = top().i ? foldRanges(ranges) : ranges;
    let body = '';
    for (const [lo, hi] of effective) {
      const l = classChar(lo), h = classChar(hi);
      if (l === null || h === null) throw new TranslationError('astral code point in class');
      body += lo === hi ? l : `${l}-${h}`;
    }
    body += escapes.join('');
    return (negate ? '[^' : '[') + body + ']';
  };

  const emitLiteral = (cp) => {
    const f = top();
    if (f.i && ((cp >= 65 && cp <= 90) || (cp >= 97 && cp <= 122))) {
      const lower = cp | 32;
      out.push('[' + String.fromCharCode(lower - 32) + String.fromCharCode(lower) + ']');
    } else {
      const lit = literalChar(cp);
      if (lit === null) throw new TranslationError('astral code point');
      out.push(lit);
    }
  };

  const markQuantifier = (unbounded, repeating, before) => {
    if (unbounded) top().hasUnbounded = true;
    if (repeating && lastClosedGroup && lastClosedGroup.end === before && lastClosedGroup.hasUnbounded) {
      redos = redos || 'quantified group contains an unbounded quantifier (exponential backtracking risk)';
    }
  };

  while (i < src.length) {
    const ch = src[i];
    if (ch === '\\') {
      const e = src[i + 1];
      if (e === undefined) throw new TranslationError('dangling escape');
      if (e === 'z') { out.push('$'); i += 2; continue; }
      if (e === 'A') { out.push('^'); i += 2; continue; }
      if (e === 'Q') {
        const end = src.indexOf('\\E', i + 2);
        const lit = end < 0 ? src.slice(i + 2) : src.slice(i + 2, end);
        for (const c of lit) emitLiteral(c.codePointAt(0));
        i = end < 0 ? src.length : end + 2;
        continue;
      }
      if (e === 'x') { i += 1; emitLiteral(readHexEscape()); continue; }
      if (e === 'p' || e === 'P' || e === 'C' || e === 'X') throw new TranslationError(`unsupported escape \\${e}`);
      if ('bBdDwWsS'.includes(e)) { out.push('\\' + e); i += 2; continue; }
      if (CONTROL_ESCAPES[e] !== undefined) { out.push('\\x' + hex2(CONTROL_ESCAPES[e])); i += 2; continue; }
      if (/[A-Za-z0-9]/.test(e)) throw new TranslationError(`unsupported escape \\${e}`);
      emitLiteral(e.charCodeAt(0));
      i += 2;
      continue;
    }
    if (ch === '[') { out.push(parseClass()); continue; }
    if (ch === '(') {
      if (src[i + 1] === '?') {
        const rest = src.slice(i + 2);
        let m;
        if (rest.startsWith(':')) {
          stack.push({ ...top(), hasUnbounded: false, start: out.length });
          out.push('(?:');
          i += 3;
          continue;
        }
        if ((m = /^P?<([A-Za-z_][A-Za-z0-9_]*)>/.exec(rest))) {
          stack.push({ ...top(), hasUnbounded: false, start: out.length });
          out.push('(');
          i += 2 + m[0].length;
          continue;
        }
        if ((m = /^([imsU]*)(?:-([imsU]*))?([:)])/.exec(rest))) {
          const set = m[1] || '', clear = m[2] || '';
          if ((set + clear).includes('U')) throw new TranslationError('ungreedy flag (?U) is not supported');
          const flags = { i: top().i, s: top().s, m: top().m };
          for (const f of set) flags[f] = true;
          for (const f of clear) flags[f] = false;
          if (globalI && clear.includes('i')) throw new TranslationError('internal: global i with local clear');
          if (m[3] === ')') {
            Object.assign(top(), flags);
            i += 2 + m[0].length;
          } else {
            stack.push({ ...flags, hasUnbounded: false, start: out.length });
            out.push('(?:');
            i += 2 + m[0].length;
          }
          continue;
        }
        throw new TranslationError(`unsupported group syntax (?${rest.slice(0, 6)}`);
      }
      stack.push({ ...top(), hasUnbounded: false, start: out.length });
      out.push('(');
      i++;
      continue;
    }
    if (ch === ')') {
      if (stack.length < 2) throw new TranslationError('unbalanced )');
      const closed = stack.pop();
      out.push(')');
      lastClosedGroup = { end: out.length, hasUnbounded: closed.hasUnbounded };
      if (closed.hasUnbounded) top().hasUnbounded = true;
      i++;
      continue;
    }
    if (ch === '.') { out.push(top().s ? '[\\s\\S]' : '[^\\n]'); i++; continue; }
    if (ch === '^') { out.push(top().m ? '(?<![^\\n])' : '^'); i++; continue; }
    if (ch === '$') { out.push(top().m ? '(?![^\\n])' : '$'); i++; continue; }
    if (ch === '*' || ch === '+') {
      const before = out.length;
      out.push(ch);
      i++;
      if (src[i] === '?') { out.push('?'); i++; }
      markQuantifier(true, true, before);
      continue;
    }
    if (ch === '?') {
      out.push('?');
      i++;
      if (src[i] === '?') { out.push('?'); i++; }
      continue;
    }
    if (ch === '{') {
      const m = /^\{(\d+)(,(\d*))?\}/.exec(src.slice(i));
      if (m) {
        const before = out.length;
        out.push(m[0]);
        i += m[0].length;
        if (src[i] === '?') { out.push('?'); i++; }
        const unbounded = m[2] !== undefined && m[3] === '';
        const max = m[2] === undefined ? Number(m[1]) : (m[3] === '' ? Infinity : Number(m[3]));
        markQuantifier(unbounded, max > 1, before);
        continue;
      }
      out.push('\\{');
      i++;
      continue;
    }
    if (ch === '|') { out.push('|'); i++; continue; }
    emitLiteral(src.codePointAt(i));
    i += src.codePointAt(i) > 0xffff ? 2 : 1;
  }
  if (stack.length !== 1) throw new TranslationError('unbalanced (');
  const source = out.join('');
  try {
    // eslint-disable-next-line no-new
    new RegExp(source, flagsOut);
  } catch (err) {
    throw new TranslationError(`translated pattern does not compile: ${err.message}`);
  }
  return { source, flags: flagsOut, redos_risk: redos };
}

module.exports = { translate, TranslationError };
