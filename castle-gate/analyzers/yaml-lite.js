/**
 * Castle Security & Quality Gate — YAML-lite (safe YAML subset parser)
 *
 * A small, dependency-free parser for the YAML subset that GitHub Actions workflows,
 * composite actions and Dependabot files use in practice:
 *   - block mappings and block sequences (including `key:\n- item` at the same indent)
 *   - flow sequences / flow mappings, possibly spanning several lines
 *   - plain, single-quoted and double-quoted scalars (multi-line plain continuation)
 *   - literal / folded block scalars (| |- |+ > >- >+ with optional indent indicator)
 *   - comments, document markers, anchors (&a), aliases (*a), merge keys (<<) and tags (!!str)
 *
 * Safety properties (this file reads attacker-controlled repositories):
 *   - Nothing is evaluated; every scalar is returned as a JavaScript string (or null for an
 *     empty value). `on`, `yes`, `no` are NOT coerced to booleans (unlike YAML 1.1 parsers).
 *   - Hard limits on input size, line count, nesting depth, alias expansion and flow length;
 *     exceeding a limit throws YamlLiteError (callers must treat that as "not parsed").
 *   - Keys `__proto__`, `constructor` and `prototype` are stored on null-prototype objects,
 *     so they cannot pollute Object.prototype.
 *
 * Every mapping/sequence carries non-enumerable line metadata: use `lineOf(node, key)`.
 * Written from scratch for Castle Gate (no code copied from any YAML library).
 */

'use strict';

const LINES = Symbol('castle.yaml.lines');
const LIMITS = Object.freeze({
  MAX_BYTES: 1024 * 1024,
  MAX_LINES: 20000,
  MAX_DEPTH: 64,
  MAX_ALIAS_EXPANSIONS: 1000,
  MAX_FLOW_CHARS: 64 * 1024
});

class YamlLiteError extends Error {
  constructor(message, line) {
    super(line ? `${message} (line ${line})` : message);
    this.name = 'YamlLiteError';
    this.line = line || null;
  }
}

function newMap() {
  const m = Object.create(null);
  Object.defineProperty(m, LINES, { value: Object.create(null), enumerable: false });
  return m;
}
function newSeq() {
  const s = [];
  Object.defineProperty(s, LINES, { value: [], enumerable: false });
  return s;
}

/** 1-based source line of `node[key]`, or null. */
function lineOf(node, key) {
  if (!node || typeof node !== 'object' || !node[LINES]) return null;
  const v = node[LINES][key];
  return typeof v === 'number' ? v : null;
}

function isMap(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

/** Removes a trailing comment from a line, honouring quotes and flow brackets. */
function stripComment(text) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inDouble) {
      if (ch === '\\') { i++; continue; }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        if (text[i + 1] === "'") { i++; continue; }
        inSingle = false;
      }
      continue;
    }
    if (ch === '"' && (i === 0 || /[\s\[\{,:-]/.test(text[i - 1]) || startsValue(text, i))) { inDouble = true; continue; }
    if (ch === "'" && (i === 0 || /[\s\[\{,:-]/.test(text[i - 1]) || startsValue(text, i))) { inSingle = true; continue; }
    if (ch === '#' && (i === 0 || /\s/.test(text[i - 1]))) return text.slice(0, i).replace(/\s+$/, '');
  }
  return text.replace(/\s+$/, '');
}
function startsValue(text, i) {
  return text.slice(0, i).trim() === '';
}

/**
 * Finds the `:` that separates a mapping key from its value at the top level of `text`
 * (outside quotes and brackets). Returns -1 when the text is not a mapping entry.
 */
function findMappingColon(text) {
  let i = 0;
  if (text[0] === '"' || text[0] === "'") {
    const q = text[0];
    i = 1;
    while (i < text.length) {
      if (q === '"' && text[i] === '\\') { i += 2; continue; }
      if (text[i] === q) {
        if (q === "'" && text[i + 1] === "'") { i += 2; continue; }
        break;
      }
      i++;
    }
    if (i >= text.length) return -1;
    i++;
    while (i < text.length && text[i] === ' ') i++;
    return text[i] === ':' && (i + 1 === text.length || /\s/.test(text[i + 1])) ? i : -1;
  }
  if (text[0] === '[' || text[0] === '{') return -1;
  for (; i < text.length; i++) {
    const ch = text[i];
    if (ch === ':' && (i + 1 === text.length || /\s/.test(text[i + 1]))) return i;
    if (ch === '#' && i > 0 && /\s/.test(text[i - 1])) return -1;
  }
  return -1;
}

function unquoteDouble(body, line) {
  let out = '';
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch !== '\\') { out += ch; continue; }
    const n = body[++i];
    switch (n) {
      case 'n': out += '\n'; break;
      case 't': out += '\t'; break;
      case 'r': out += '\r'; break;
      case '0': out += '\0'; break;
      case '"': out += '"'; break;
      case '\\': out += '\\'; break;
      case '/': out += '/'; break;
      case ' ': out += ' '; break;
      case 'x': out += String.fromCharCode(parseInt(body.substr(i + 1, 2), 16) || 0); i += 2; break;
      case 'u': out += String.fromCharCode(parseInt(body.substr(i + 1, 4), 16) || 0); i += 4; break;
      case '\n': break;
      default:
        if (n === undefined) throw new YamlLiteError('Dangling escape in double-quoted scalar', line);
        out += n;
    }
  }
  return out;
}

/** Parses a complete scalar token (already trimmed, comment already removed). */
function parseScalarToken(tok, line) {
  if (tok === '' || tok === '~' || tok === 'null' || tok === 'Null' || tok === 'NULL') return null;
  if (tok[0] === '"') {
    if (tok.length < 2 || tok[tok.length - 1] !== '"') throw new YamlLiteError('Unterminated double-quoted scalar', line);
    return unquoteDouble(tok.slice(1, -1), line);
  }
  if (tok[0] === "'") {
    if (tok.length < 2 || tok[tok.length - 1] !== "'") throw new YamlLiteError('Unterminated single-quoted scalar', line);
    return tok.slice(1, -1).replace(/''/g, "'");
  }
  return tok;
}

/** Strips leading tags (`!!str`, `!foo`) from a value token. */
function stripTag(tok) {
  const m = /^!!?[A-Za-z0-9_:\-./]*(?:\s+|$)/.exec(tok);
  return m ? tok.slice(m[0].length) : tok;
}

function quoteBalanced(text) {
  // True when every quote opened at a value position is closed.
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inDouble) {
      if (ch === '\\') { i++; continue; }
      if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") { if (text[i + 1] === "'") i++; else inSingle = false; }
    } else if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
  }
  return !inSingle && !inDouble;
}

function flowBalanced(text) {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inDouble) { if (ch === '\\') { i++; continue; } if (ch === '"') inDouble = false; continue; }
    if (inSingle) { if (ch === "'") { if (text[i + 1] === "'") i++; else inSingle = false; } continue; }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') depth--;
  }
  return depth <= 0 && !inSingle && !inDouble;
}

class Parser {
  constructor(text) {
    if (typeof text !== 'string') throw new YamlLiteError('Input must be a string');
    if (Buffer.byteLength(text, 'utf8') > LIMITS.MAX_BYTES) throw new YamlLiteError(`Input exceeds ${LIMITS.MAX_BYTES} bytes`);
    if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
    const raw = text.replace(/\r\n?/g, '\n').split('\n');
    if (raw.length > LIMITS.MAX_LINES) throw new YamlLiteError(`Input exceeds ${LIMITS.MAX_LINES} lines`);
    this.lines = raw.map((s, idx) => {
      const m = /^( *)/.exec(s);
      return { raw: s, indent: m[1].length, text: s.slice(m[1].length), no: idx + 1 };
    });
    this.i = 0;
    this.anchors = new Map();
    this.aliasExpansions = 0;
  }

  /** Index of the next line carrying content (skips blanks, comments and `---`). */
  peek() {
    while (this.i < this.lines.length) {
      const l = this.lines[this.i];
      const t = l.text;
      if (t === '' || t[0] === '#' || /^\s*$/.test(t)) { this.i++; continue; }
      if (l.indent === 0 && (t === '---' || t.startsWith('--- ') || t === '...')) {
        if (t.startsWith('--- ') && stripComment(t.slice(4)).trim() !== '') {
          // `--- value` on the marker line: treat the remainder as a line at column 0.
          this.lines[this.i] = { raw: t.slice(4), indent: 0, text: t.slice(4).trimStart(), no: l.no };
          return l;
        }
        this.i++;
        continue;
      }
      if (/^\t/.test(t)) throw new YamlLiteError('Tab character used for indentation', l.no);
      return l;
    }
    return null;
  }

  parseDocument() {
    const first = this.peek();
    if (!first) return null;
    const value = this.parseBlock(first.indent, 0);
    const rest = this.peek();
    if (rest) throw new YamlLiteError('Unexpected content after document root (bad indentation?)', rest.no);
    return value;
  }

  parseBlock(indent, depth) {
    if (depth > LIMITS.MAX_DEPTH) throw new YamlLiteError('Maximum nesting depth exceeded', this.peek() && this.peek().no);
    const l = this.peek();
    if (!l) return null;
    if (isSeqItem(l.text)) return this.parseSequence(l.indent, depth);
    const content = stripComment(l.text);
    if (findMappingColon(content) !== -1) return this.parseMapping(l.indent, depth);
    // A bare scalar block (rare: document root or nested under `key:`).
    this.i++;
    return this.parseInlineValue(content, l, indent, depth, false);
  }

  parseMapping(indent, depth) {
    const map = newMap();
    for (;;) {
      const l = this.peek();
      if (!l || l.indent < indent) break;
      if (l.indent > indent) throw new YamlLiteError('Unexpected indentation in mapping', l.no);
      if (isSeqItem(l.text)) break;
      const content = stripComment(l.text);
      const colon = findMappingColon(content);
      if (colon === -1) throw new YamlLiteError(`Expected "key: value" but found "${content.slice(0, 40)}"`, l.no);
      let keyTok = content.slice(0, colon).trim();
      if (keyTok.startsWith('? ')) throw new YamlLiteError('Complex mapping keys are not supported', l.no);
      keyTok = stripTag(keyTok);
      const key = String(parseScalarToken(keyTok, l.no) ?? '');
      const rest = content.slice(colon + 1).trim();
      this.i++;
      const value = this.parseInlineValue(rest, l, indent, depth, true);
      if (key === '<<') {
        const sources = Array.isArray(value) ? value : [value];
        for (const src of sources) {
          if (!isMap(src)) throw new YamlLiteError('Merge key "<<" must reference a mapping', l.no);
          for (const k of Object.keys(src)) if (!(k in map)) { map[k] = src[k]; map[LINES][k] = l.no; }
        }
        continue;
      }
      map[key] = value;
      map[LINES][key] = l.no;
    }
    return map;
  }

  parseSequence(indent, depth) {
    const seq = newSeq();
    for (;;) {
      const l = this.peek();
      if (!l || l.indent < indent) break;
      if (l.indent > indent) throw new YamlLiteError('Unexpected indentation in sequence', l.no);
      if (!isSeqItem(l.text)) break;
      const afterDash = l.text === '-' ? '' : l.text.slice(1);
      const pad = /^( *)/.exec(afterDash)[1].length;
      const itemText = afterDash.slice(pad);
      const lineNo = l.no;
      if (stripComment(itemText) === '') {
        this.i++;
        const next = this.peek();
        seq.push(next && next.indent > indent ? this.parseBlock(next.indent, depth + 1) : null);
      } else {
        // Re-anchor the item's content as a virtual line at its own column.
        const col = indent + 1 + pad;
        const content = stripComment(itemText);
        if (isSeqItem(itemText) || (findMappingColon(content) !== -1 && !/^[&*!]/.test(content))) {
          this.lines[this.i] = { raw: itemText, indent: col, text: itemText, no: lineNo };
          seq.push(this.parseBlock(col, depth + 1));
        } else {
          this.i++;
          seq.push(this.parseInlineValue(content, l, indent, depth, false, col));
        }
      }
      seq[LINES].push(lineNo);
    }
    return seq;
  }

  /**
   * Parses the value written after `key:` or `- ` (`rest`, comment removed) and, when needed,
   * the following more-indented lines. `ownerIndent` is the indent of the key/dash line.
   */
  parseInlineValue(rest, l, ownerIndent, depth, isMapValue, itemCol) {
    let anchor = null;
    rest = stripTag(rest);
    const am = /^&([^\s,\[\]{}]+)\s*/.exec(rest);
    if (am) { anchor = am[1]; rest = stripTag(rest.slice(am[0].length)); }

    let value;
    if (rest === '') {
      const next = this.peek();
      if (next && next.indent > ownerIndent) value = this.parseBlock(next.indent, depth + 1);
      else if (isMapValue && next && next.indent === ownerIndent && isSeqItem(next.text)) value = this.parseSequence(ownerIndent, depth + 1);
      else value = null;
    } else if (rest[0] === '*') {
      const name = rest.slice(1).trim();
      if (!this.anchors.has(name)) throw new YamlLiteError(`Unknown alias "*${name}"`, l.no);
      if (++this.aliasExpansions > LIMITS.MAX_ALIAS_EXPANSIONS) throw new YamlLiteError('Too many alias expansions', l.no);
      value = this.anchors.get(name);
    } else if (rest[0] === '|' || rest[0] === '>') {
      const hm = /^([|>])([+-]?)([1-9]?)([+-]?)$/.exec(rest);
      if (!hm) throw new YamlLiteError(`Invalid block scalar header "${rest}"`, l.no);
      const chomp = hm[2] || hm[4] || '';
      value = this.readBlockScalar(hm[1], chomp, hm[3] ? ownerIndent + Number(hm[3]) : null, ownerIndent, l.no);
    } else if (rest[0] === '[' || rest[0] === '{') {
      let text = rest;
      while (!flowBalanced(text)) {
        if (this.i >= this.lines.length) throw new YamlLiteError('Unterminated flow collection', l.no);
        const nl = this.lines[this.i++];
        text += ' ' + stripComment(nl.text);
        if (text.length > LIMITS.MAX_FLOW_CHARS) throw new YamlLiteError('Flow collection too long', l.no);
      }
      value = new FlowParser(text, l.no, this).parseAll();
    } else if (rest[0] === '"' || rest[0] === "'") {
      let text = rest;
      while (!quoteBalanced(text)) {
        if (this.i >= this.lines.length) throw new YamlLiteError('Unterminated quoted scalar', l.no);
        const nl = this.lines[this.i++];
        const t = nl.text.trim();
        text += t === '' ? '\n' : (text.endsWith('\n') ? '' : ' ') + t;
      }
      const tok = stripComment(text).trim();
      value = parseScalarToken(tok, l.no);
    } else {
      // Plain scalar, possibly continued on more-indented lines.
      let text = rest;
      const minIndent = itemCol !== undefined ? itemCol : ownerIndent + 1;
      for (;;) {
        if (this.i >= this.lines.length) break;
        const nl = this.lines[this.i];
        if (nl.text.trim() === '') { break; }
        if (nl.indent < minIndent || nl.text[0] === '#') break;
        if (findMappingColon(stripComment(nl.text)) !== -1 || isSeqItem(nl.text)) break;
        text += ' ' + stripComment(nl.text).trim();
        this.i++;
      }
      value = parseScalarToken(text.trim(), l.no);
    }
    if (anchor) this.anchors.set(anchor, value);
    return value;
  }

  readBlockScalar(style, chomp, explicitIndent, ownerIndent, headerLine) {
    const collected = [];
    let blockIndent = explicitIndent;
    while (this.i < this.lines.length) {
      const l = this.lines[this.i];
      const isBlank = l.raw.trim() === '';
      if (!isBlank) {
        if (blockIndent === null) {
          if (l.indent <= ownerIndent) break;
          blockIndent = l.indent;
        }
        if (l.indent < blockIndent) break;
      }
      collected.push(isBlank ? '' : l.raw.slice(blockIndent));
      this.i++;
    }
    // Trailing blank lines belong to the scalar only for keep chomping.
    let trailing = 0;
    while (collected.length && collected[collected.length - 1] === '') { collected.pop(); trailing++; }
    let body;
    if (style === '|') {
      body = collected.join('\n');
    } else {
      // Folding: a single break between two normal lines becomes a space; each blank line
      // becomes one newline; breaks around more-indented lines are kept.
      body = '';
      let lastText = null; // 'text' | 'indented' | null (nothing yet)
      let blanks = 0;
      for (const line of collected) {
        if (line === '') { blanks++; continue; }
        const type = /^\s/.test(line) ? 'indented' : 'text';
        if (lastText === null) body += '\n'.repeat(blanks) + line;
        else if (blanks > 0) body += '\n'.repeat(blanks + (lastText === 'indented' || type === 'indented' ? 1 : 0)) + line;
        else if (lastText === 'text' && type === 'text') body += ' ' + line;
        else body += '\n' + line;
        lastText = type;
        blanks = 0;
      }
    }
    if (collected.length === 0) return chomp === '+' ? '\n'.repeat(trailing) : '';
    if (chomp === '-') return body;
    if (chomp === '+') return body + '\n' + '\n'.repeat(trailing);
    return body + '\n';
  }
}

function isSeqItem(text) {
  return text === '-' || text.startsWith('- ') || text.startsWith('-\t');
}

/** Parser for flow collections (`[...]`, `{...}`) held in one string. */
class FlowParser {
  constructor(text, line, owner) {
    this.s = text;
    this.p = 0;
    this.line = line;
    this.owner = owner;
    this.depth = 0;
  }
  ws() { while (this.p < this.s.length && /\s/.test(this.s[this.p])) this.p++; }
  parseAll() {
    this.ws();
    const v = this.value();
    this.ws();
    if (this.p !== this.s.length) throw new YamlLiteError('Unexpected characters after flow collection', this.line);
    return v;
  }
  value() {
    this.ws();
    if (++this.depth > LIMITS.MAX_DEPTH) throw new YamlLiteError('Maximum nesting depth exceeded', this.line);
    let v;
    const ch = this.s[this.p];
    if (ch === '[') v = this.seq();
    else if (ch === '{') v = this.map();
    else v = this.scalar(false);
    this.depth--;
    return v;
  }
  seq() {
    this.p++;
    const out = newSeq();
    for (;;) {
      this.ws();
      if (this.s[this.p] === ']') { this.p++; return out; }
      if (this.p >= this.s.length) throw new YamlLiteError('Unterminated flow sequence', this.line);
      const save = this.p;
      const v = this.value();
      this.ws();
      if (this.s[this.p] === ':' ) {
        // Single-pair mapping inside a flow sequence: [a: b]
        this.p++;
        const m = newMap();
        m[String(v)] = this.value();
        m[LINES][String(v)] = this.line;
        out.push(m);
      } else {
        if (this.p === save) throw new YamlLiteError('Invalid flow sequence entry', this.line);
        out.push(v);
      }
      out[LINES].push(this.line);
      this.ws();
      if (this.s[this.p] === ',') { this.p++; continue; }
      if (this.s[this.p] === ']') { this.p++; return out; }
      throw new YamlLiteError('Expected "," or "]" in flow sequence', this.line);
    }
  }
  map() {
    this.p++;
    const out = newMap();
    for (;;) {
      this.ws();
      if (this.s[this.p] === '}') { this.p++; return out; }
      if (this.p >= this.s.length) throw new YamlLiteError('Unterminated flow mapping', this.line);
      const key = this.scalar(true);
      this.ws();
      let val = null;
      if (this.s[this.p] === ':') { this.p++; val = this.value(); }
      out[String(key ?? '')] = val;
      out[LINES][String(key ?? '')] = this.line;
      this.ws();
      if (this.s[this.p] === ',') { this.p++; continue; }
      if (this.s[this.p] === '}') { this.p++; return out; }
      throw new YamlLiteError('Expected "," or "}" in flow mapping', this.line);
    }
  }
  scalar(isKey) {
    this.ws();
    const ch = this.s[this.p];
    if (ch === '"' || ch === "'") {
      const start = this.p++;
      while (this.p < this.s.length) {
        const c = this.s[this.p];
        if (ch === '"' && c === '\\') { this.p += 2; continue; }
        if (c === ch) {
          if (ch === "'" && this.s[this.p + 1] === "'") { this.p += 2; continue; }
          this.p++;
          return parseScalarToken(this.s.slice(start, this.p), this.line);
        }
        this.p++;
      }
      throw new YamlLiteError('Unterminated quoted scalar in flow collection', this.line);
    }
    if (ch === '*') {
      const m = /^\*([^\s,\[\]{}]+)/.exec(this.s.slice(this.p));
      if (!m || !this.owner.anchors.has(m[1])) throw new YamlLiteError('Unknown alias in flow collection', this.line);
      this.p += m[0].length;
      return this.owner.anchors.get(m[1]);
    }
    const start = this.p;
    while (this.p < this.s.length) {
      const c = this.s[this.p];
      if (c === ',' || c === ']' || c === '}' || c === '[' || c === '{') break;
      if (c === ':' && (this.p + 1 >= this.s.length || /[\s,\]}]/.test(this.s[this.p + 1]))) break;
      this.p++;
    }
    const tok = this.s.slice(start, this.p).trim();
    if (tok === '' && !isKey) return null;
    return parseScalarToken(stripTag(tok), this.line);
  }
}

/**
 * Parses a YAML document (first document only when several are present is NOT supported:
 * a second document is a parse error, which callers treat as "not parsed").
 *
 * @param {string} text
 * @returns {*} mapping (null-prototype object), sequence, string or null
 */
function parseYaml(text) {
  return new Parser(text).parseDocument();
}

module.exports = { parseYaml, lineOf, isMap, YamlLiteError, LIMITS };
