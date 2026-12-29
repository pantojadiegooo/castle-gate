/**
 * Castle Security & Quality Gate — Rendered Site Probe
 *
 * Analyzes the BUILT site (the HTML/CSS/JS that is actually deployed), not the source:
 *   - CASTLE_RENDERED_DIR (set by the central release bridge after an isolated Astro build), or
 *   - when that variable is absent, a static fallback: dist/, public/ or the source root,
 *     whichever has an index.html. The fallback is always named in each control's details.
 *
 * Controls: SEO-01.1, SEO-01.2, SEO-02.1, SEO-02.2, SEO-02.3, SEO-03.1, SEO-03.2, SEO-04.1,
 * SEO-04.2, SEO-04.3, ACC-01.1, ACC-04.1, ACC-04.2, ACC-04.3 (axe-core in jsdom, layout-free rules
 * only), ACC-02.2 (static CSS, FAIL-only), UX-03.1, UX-03.2, UX-04.1, UX-04.2, PER-04.1, PER-05.2,
 * REL-02.2, MNT-01.2, SEC-04.2.
 *
 * Fail closed: an unparseable page, a missing/invalid CASTLE_RENDERED_DIR, a scan limit or any
 * exception makes every control UNEXECUTED with the reason (never PASS). Page scripts are never
 * executed: jsdom runs without `runScripts` and without `resources`.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { BaseAnalyzer, DEFAULT_IGNORED_DIRS } = require('./base-analyzer');

const LIMITS = Object.freeze({
  MAX_DEPTH: 16,
  MAX_ENTRIES: 20000,
  MAX_PAGES: 500,
  MAX_HTML_BYTES: 2 * 1024 * 1024,
  MAX_TOTAL_HTML_BYTES: 64 * 1024 * 1024,
  MAX_TEXT_ASSET_BYTES: 5 * 1024 * 1024,
  MAX_TOTAL_TEXT_ASSET_BYTES: 64 * 1024 * 1024,
  AXE_TIMEOUT_MS: 120000
});

// Normative ranges from cqs/registry/controls.json (SEO-02.1: 30–60, SEO-02.2: 120–160 characters).
const TITLE_RANGE = Object.freeze([30, 60]);
const DESCRIPTION_RANGE = Object.freeze([120, 160]);
const NEXT_GEN_MIN_BYTES = 10 * 1024;
const MINIFY_MIN_BYTES = 2048;
const TOKEN_MIN_USES = 5;

const SENTINEL_ORIGIN = 'https://castle-rendered-site.invalid';
const PRIVATE_SEGMENTS = new Set(['admin', 'portal', 'dashboard', 'login', 'account', 'cuenta', 'panel', 'private', 'privado', 'intranet', 'wp-admin']);

const AXE_RULE_MAP = Object.freeze({
  'ACC-01.1': ['region', 'landmark-banner-is-top-level', 'landmark-complementary-is-top-level',
    'landmark-contentinfo-is-top-level', 'landmark-main-is-top-level', 'landmark-no-duplicate-banner',
    'landmark-no-duplicate-contentinfo', 'landmark-no-duplicate-main', 'landmark-unique', 'bypass',
    'list', 'listitem', 'definition-list', 'dlitem', 'html-has-lang', 'html-lang-valid', 'valid-lang',
    'document-title'],
  'ACC-04.1': ['image-alt', 'input-image-alt', 'role-img-alt', 'svg-img-alt', 'area-alt', 'object-alt'],
  'ACC-04.2': ['label', 'button-name', 'link-name', 'select-name', 'input-button-name', 'aria-command-name',
    'aria-input-field-name', 'aria-toggle-field-name', 'aria-meter-name', 'aria-progressbar-name',
    'aria-tooltip-name', 'aria-treeitem-name', 'aria-dialog-name', 'frame-title', 'form-field-multiple-labels',
    'summary-name'],
  'ACC-04.3': ['aria-allowed-attr', 'aria-required-attr', 'aria-required-children', 'aria-required-parent',
    'aria-valid-attr', 'aria-valid-attr-value', 'aria-roles', 'aria-hidden-body', 'aria-hidden-focus',
    'aria-prohibited-attr', 'aria-deprecated-role', 'aria-conditional-attr', 'duplicate-id-aria',
    'nested-interactive']
});

const PRODUCED_CONTROLS = Object.freeze([
  'SEO-01.1', 'SEO-01.2', 'SEO-02.1', 'SEO-02.2', 'SEO-02.3', 'SEO-03.1', 'SEO-03.2', 'SEO-04.1', 'SEO-04.2',
  'SEO-04.3', 'ACC-01.1', 'ACC-04.1', 'ACC-04.2', 'ACC-04.3', 'UX-03.1', 'UX-03.2', 'UX-04.1', 'UX-04.2',
  'PER-04.1', 'PER-05.2', 'REL-02.2', 'MNT-01.2', 'SEC-04.2'
]);
// Controls another native probe also measures from source; when no built site exists at all,
// this probe stays silent on them instead of overriding that evidence with UNEXECUTED.
const SHARED_WITH_SOURCE_PROBES = new Set(['ACC-01.1', 'ACC-04.3', 'SEO-02.1', 'SEC-04.2']);
// ACC-02.2 is FAIL-only here (a static CSS check cannot prove visible focus); never emitted otherwise.

const STOPWORDS = new Set(('para como esta este esto estos estas desde hasta sobre entre donde cuando porque pero ' +
  'nuestro nuestra nuestros nuestras usted ustedes todo todos todas cada tambien mas muy sitio pagina inicio ' +
  'with your from that this these those about have will what when where which while into over more most ' +
  'home page site official the and for are our you').split(/\s+/));

class SiteError extends Error {
  constructor(message, integrityType) {
    super(message);
    this.integrityType = integrityType || 'RENDERED_SITE_UNEXECUTED';
  }
}

// ---------------------------------------------------------------------------------------------
// Small pure helpers
// ---------------------------------------------------------------------------------------------

const utf8 = new TextDecoder('utf-8', { fatal: true });

function decodeText(buf, rel) {
  if (buf.includes(0)) throw new SiteError(`Unparseable file (NUL byte): ${rel}`, 'UNPARSEABLE_FILE');
  let text;
  try {
    text = utf8.decode(buf);
  } catch (e) {
    throw new SiteError(`Unparseable file (invalid UTF-8): ${rel}`, 'UNPARSEABLE_FILE');
  }
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

function normalizeWords(text) {
  return String(text || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().match(/[a-z0-9]+/g) || [];
}

function significantWords(text) {
  return normalizeWords(text).filter(w => w.length >= 4 && !STOPWORDS.has(w) && !/^\d+$/.test(w));
}

function wordsRelated(a, b) {
  if (a === b) return true;
  // Heuristic stemming: shared prefix of at least 5 characters (contacto/contactanos, cerrajeria/cerrajero).
  if (a.length >= 5 && b.length >= 5) {
    let i = 0;
    while (i < a.length && i < b.length && a[i] === b[i]) i++;
    return i >= 5;
  }
  return false;
}

function isAbsoluteHttpUrl(value, httpsOnly) {
  try {
    const u = new URL(String(value || '').trim());
    return httpsOnly ? u.protocol === 'https:' : (u.protocol === 'https:' || u.protocol === 'http:');
  } catch (e) {
    return false;
  }
}

function hostOf(value) {
  try { return new URL(String(value || '').trim()).host.toLowerCase(); } catch (e) { return null; }
}

function stripControl(value) {
  // Browsers ignore ASCII whitespace/control characters when parsing URL schemes.
  return String(value || '').replace(/[\u0000-\u0020\u007f]+/g, '').toLowerCase();
}

function detectImageFormat(head) {
  if (!head || head.length < 4) return 'unknown';
  if (head[0] === 0x89 && head[1] === 0x50 && head[2] === 0x4e && head[3] === 0x47) return 'png';
  if (head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff) return 'jpeg';
  if (head[0] === 0x47 && head[1] === 0x49 && head[2] === 0x46) return 'gif';
  if (head[0] === 0x42 && head[1] === 0x4d) return 'bmp';
  if ((head[0] === 0x49 && head[1] === 0x49 && head[2] === 0x2a) || (head[0] === 0x4d && head[1] === 0x4d && head[3] === 0x2a)) return 'tiff';
  if (head.length >= 12 && head.toString('ascii', 0, 4) === 'RIFF' && head.toString('ascii', 8, 12) === 'WEBP') return 'webp';
  if (head.length >= 12 && head.toString('ascii', 4, 8) === 'ftyp') {
    const brand = head.toString('ascii', 8, 12);
    if (brand === 'avif' || brand === 'avis') return 'avif';
  }
  const text = head.toString('utf8').replace(/^\ufeff/, '').trimStart().toLowerCase();
  if (text.startsWith('<svg') || text.startsWith('<?xml')) return 'svg';
  return 'unknown';
}
const LEGACY_RASTER = new Set(['png', 'jpeg', 'gif', 'bmp', 'tiff']);
const LEGACY_EXT = /\.(png|jpe?g|gif|bmp|tiff?)$/i;

function robotsPatternMatches(pattern, urlPath) {
  // RFC 9309 matching (prefix match, "*" wildcard, trailing "$" anchor) without regular
  // expressions, so a hostile robots.txt cannot trigger catastrophic backtracking.
  if (!pattern || pattern.length > 1024) return false;
  const anchored = pattern.endsWith('$');
  const pat = (anchored ? pattern.slice(0, -1) : pattern + '*').replace(/\*+/g, '*');
  const str = String(urlPath);
  let p = 0, s = 0, star = -1, mark = 0;
  while (s < str.length) {
    if (p < pat.length && pat[p] !== '*' && pat[p] === str[s]) { p++; s++; }
    else if (p < pat.length && pat[p] === '*') { star = p++; mark = s; }
    else if (star !== -1) { p = star + 1; s = ++mark; }
    else return false;
  }
  while (p < pat.length && pat[p] === '*') p++;
  return p === pat.length;
}

function parseRobots(text) {
  const groups = [];
  const sitemaps = [];
  const errors = [];
  let current = null;
  let lastWasAgent = false;
  const lines = text.split(/\r\n|\r|\n/);
  lines.forEach((raw, i) => {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) return;
    const m = /^([A-Za-z][A-Za-z-]*)\s*:\s*(.*)$/.exec(line);
    if (!m) { errors.push(`line ${i + 1}: not a "field: value" directive`); return; }
    const field = m[1].toLowerCase();
    const value = m[2].trim();
    if (field === 'user-agent') {
      if (!value) { errors.push(`line ${i + 1}: empty user-agent`); return; }
      if (!lastWasAgent || !current) { current = { agents: [], allow: [], disallow: [] }; groups.push(current); }
      current.agents.push(value.toLowerCase());
      lastWasAgent = true;
      return;
    }
    lastWasAgent = false;
    if (field === 'sitemap') { sitemaps.push(value); return; }
    if (field === 'allow' || field === 'disallow') {
      if (!current) { errors.push(`line ${i + 1}: ${field} before any user-agent`); return; }
      if (value) current[field].push(value);
      return;
    }
    // Unknown directives (crawl-delay, host, clean-param...) are tolerated per RFC 9309.
  });
  return { groups, sitemaps, errors };
}

function robotsBlocksAll(group) {
  const blocksRoot = group.disallow.some(d => d === '/' || d === '/*');
  const allowsRoot = group.allow.some(a => a === '/' || a === '/*' || a === '/$');
  return blocksRoot && !allowsRoot;
}

function robotsDisallows(group, urlPath) {
  // RFC 9309: the longest matching rule wins; allow wins ties.
  let best = null;
  for (const [kind, list] of [['disallow', group.disallow], ['allow', group.allow]]) {
    for (const p of list) {
      if (robotsPatternMatches(p, urlPath) && (!best || p.length > best.len || (p.length === best.len && kind === 'allow'))) {
        best = { kind, len: p.length };
      }
    }
  }
  return !!best && best.kind === 'disallow';
}

function stripCssComments(css) {
  // Linear comment removal (an unterminated comment runs to the end, as in browsers).
  let out = '';
  let i = 0;
  for (;;) {
    const start = css.indexOf('/*', i);
    if (start === -1) return out + css.slice(i);
    out += css.slice(i, start);
    const end = css.indexOf('*/', start + 2);
    if (end === -1) return out;
    i = end + 2;
  }
}

function cssRules(cssText) {
  // Single-pass brace scanner (no backtracking): returns innermost qualified rules with their
  // declarations, including rules nested in @media/@supports or CSS nesting.
  const text = stripCssComments(cssText);
  const rules = [];
  const stack = [];
  let seg = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '{') {
      if (stack.length) stack[stack.length - 1].nested = true;
      stack.push({ prelude: text.slice(seg, i).split(';').pop().trim(), start: i + 1, nested: false });
      seg = i + 1;
    } else if (ch === '}') {
      const b = stack.pop();
      if (b && !b.nested && b.prelude && !b.prelude.startsWith('@')) {
        rules.push({ selectors: b.prelude.split(',').map(x => x.trim()), decl: text.slice(b.start, i) });
      }
      seg = i + 1;
    }
  }
  return rules;
}

function declValue(decl, prop) {
  const re = new RegExp('(?:^|;)\\s*' + prop + '\\s*:\\s*([^;]*)', 'ig');
  let m, last = null;
  while ((m = re.exec(decl)) !== null) last = m[1].replace(/!important/i, '').trim().toLowerCase();
  return last;
}

function removesOutline(decl) {
  const outline = declValue(decl, 'outline');
  const style = declValue(decl, 'outline-style');
  const width = declValue(decl, 'outline-width');
  return (outline !== null && /^(none|0(px|em|rem)?)$/.test(outline)) ||
    (style !== null && style === 'none') || (width !== null && /^0(px|em|rem)?$/.test(width));
}

function providesVisibleFocus(decl) {
  const outline = declValue(decl, 'outline');
  const style = declValue(decl, 'outline-style');
  const shadow = declValue(decl, 'box-shadow');
  return (outline !== null && !/^(none|0(px|em|rem)?)$/.test(outline)) ||
    (style !== null && style !== 'none') || (shadow !== null && shadow !== 'none');
}

function plainFocusSelector(sel) {
  // ":focus" that is neither :focus-visible nor :focus-within and not ":focus:not(:focus-visible)".
  return /:focus(?![-\w])/.test(sel) && !/:focus:not\(\s*:focus-visible\s*\)/.test(sel);
}

function focusVisibleSelector(sel) {
  return /:focus-visible/.test(sel.replace(/:not\([^)]*\)/g, ''));
}

function minificationStats(text) {
  const bytes = Buffer.byteLength(text, 'utf8');
  const lines = (text.match(/\n/g) || []).length + 1;
  const ws = (text.match(/[ \t\r\n]/g) || []).length;
  return { bytes, lines, avg_line_length: Math.round(bytes / lines), whitespace_ratio: Number((ws / Math.max(1, text.length)).toFixed(3)) };
}

function looksUnminified(stats) {
  return stats.bytes > MINIFY_MIN_BYTES && stats.lines >= 10 && stats.avg_line_length < 200 && stats.whitespace_ratio > 0.10;
}

function cap(list, n = 50) {
  return list.length > n ? list.slice(0, n) : list;
}

// ---------------------------------------------------------------------------------------------
// Probe
// ---------------------------------------------------------------------------------------------

class RenderedSiteProbe extends BaseAnalyzer {
  constructor() {
    super('CastleRenderedSiteProbe', '1.0.0');
  }

  analyze(targetDir, options = {}) {
    let site;
    try {
      site = this.resolveSite(targetDir);
    } catch (err) {
      return this.unexecuted(err, targetDir, true);
    }
    if (!site) {
      const reason = 'No built site available: CASTLE_RENDERED_DIR is not set and none of dist/, public/ or the source root has an index.html. Built-site controls cannot be measured from source (fail closed: UNEXECUTED, never PASS).';
      const controls = {};
      for (const id of PRODUCED_CONTROLS) {
        if (SHARED_WITH_SOURCE_PROBES.has(id)) continue;
        controls[id] = { status: 'UNEXECUTED', unexecuted: true, details: reason, findings: [] };
      }
      return { scanned_files_count: 0, controls, gate_evidence: {}, findings: {} };
    }
    try {
      return this.analyzeSite(site, targetDir);
    } catch (err) {
      return this.unexecuted(err, site.root, false, site);
    }
  }

  unexecuted(err, where, siteLevel, site) {
    const msg = err && err.message ? err.message : String(err);
    this._integrityIssues.push({ type: (err && err.integrityType) || 'RENDERED_SITE_UNEXECUTED', limit: null, path: where, probe: this.name, reason: msg.slice(0, 300) });
    const prefix = site ? `[${site.mode}] ` : '';
    const details = `${prefix}Rendered-site analysis could not be completed: ${msg.slice(0, 300)} (fail closed: UNEXECUTED, never PASS).`;
    const controls = {};
    for (const id of PRODUCED_CONTROLS) controls[id] = { status: 'UNEXECUTED', unexecuted: true, details, findings: [] };
    return { scanned_files_count: 0, controls, gate_evidence: {}, findings: {} };
  }

  resolveSite(targetDir) {
    const env = process.env.CASTLE_RENDERED_DIR;
    if (env !== undefined) {
      if (!env || !path.isAbsolute(env)) throw new SiteError('CASTLE_RENDERED_DIR is set but is not an absolute path.', 'RENDERED_DIR_INVALID');
      let st;
      try { st = fs.lstatSync(env); } catch (e) { throw new SiteError('CASTLE_RENDERED_DIR is set but the build directory does not exist.', 'RENDERED_DIR_MISSING'); }
      if (!st.isDirectory()) throw new SiteError('CASTLE_RENDERED_DIR is set but is not a real directory (symlinks are refused).', 'RENDERED_DIR_INVALID');
      return { root: path.resolve(env), mode: 'rendered', ignored: new Set(), note: 'Analyzed the centrally rendered build (CASTLE_RENDERED_DIR).' };
    }
    const candidates = [
      ['dist', 'dist/', new Set()],
      ['public', 'public/', new Set()],
      ['.', 'the source root', DEFAULT_IGNORED_DIRS]
    ];
    for (const [rel, label, ignored] of candidates) {
      const dir = path.resolve(targetDir, rel);
      try {
        if (!fs.lstatSync(dir).isDirectory()) continue;
        if (!fs.lstatSync(path.join(dir, 'index.html')).isFile()) continue;
      } catch (e) {
        continue;
      }
      return {
        root: dir,
        mode: 'static-fallback',
        ignored,
        note: `CASTLE_RENDERED_DIR not set: fell back to static files under ${label} (not the centrally rendered build).`
      };
    }
    return null;
  }

  walk(site) {
    const files = new Map();
    let entries = 0;
    const visit = (dir, depth) => {
      if (depth > LIMITS.MAX_DEPTH) throw new SiteError(`Build tree deeper than ${LIMITS.MAX_DEPTH} levels.`, 'MAX_DIRECTORY_DEPTH');
      const items = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      for (const item of items) {
        if (++entries > LIMITS.MAX_ENTRIES) throw new SiteError(`Build tree has more than ${LIMITS.MAX_ENTRIES} entries.`, 'MAX_TOTAL_FILES');
        const abs = path.join(dir, item.name);
        if (item.isDirectory()) {
          if (site.ignored.has(item.name)) continue;
          visit(abs, depth + 1);
          continue;
        }
        if (!item.isFile()) {
          if (site.mode === 'static-fallback' && item.isSymbolicLink()) continue; // never followed
          throw new SiteError(`Unsafe entry in build output (symlink or special file): ${path.relative(site.root, abs)}`, 'UNSAFE_FILE_TYPE');
        }
        const rel = path.relative(site.root, abs).split(path.sep).join('/');
        files.set(rel, { abs, size: fs.lstatSync(abs).size });
      }
    };
    visit(site.root, 0);
    return files;
  }

  readText(file, rel, maxBytes) {
    if (file.size > maxBytes) throw new SiteError(`File exceeds ${maxBytes} bytes: ${rel}`, 'MAX_FILE_SIZE');
    return decodeText(fs.readFileSync(file.abs), rel);
  }

  readHead(file) {
    const fd = fs.openSync(file.abs, 'r');
    try {
      const buf = Buffer.alloc(32);
      const n = fs.readSync(fd, buf, 0, 32, 0);
      return buf.subarray(0, n);
    } finally {
      fs.closeSync(fd);
    }
  }

  analyzeSite(site, targetDir) {
    const { JSDOM, VirtualConsole } = require('jsdom');
    const files = this.walk(site);
    // Every detail line names the evidence source; the fallback is spelled out in full.
    const tag = site.mode === 'rendered' ? '[rendered] ' : `[static-fallback: ${site.note}] `;

    // ---- Read text assets ---------------------------------------------------------------------
    const pageRels = [...files.keys()].filter(r => /\.html?$/i.test(r)).sort();
    let htmlBytes = 0;
    const htmlTexts = new Map();
    for (const rel of pageRels) {
      const f = files.get(rel);
      if (f.size > LIMITS.MAX_HTML_BYTES) throw new SiteError(`Page exceeds ${LIMITS.MAX_HTML_BYTES} bytes: ${rel}`, 'MAX_FILE_SIZE');
      htmlBytes += f.size;
      if (htmlBytes > LIMITS.MAX_TOTAL_HTML_BYTES) throw new SiteError('Total HTML size exceeds the scan limit.', 'MAX_TOTAL_BYTES');
      const text = this.readText(f, rel, LIMITS.MAX_HTML_BYTES);
      const base = rel.split('/').pop();
      if (/^google[a-f0-9]+\.html$/.test(base) && text.trim() === 'google-site-verification: ' + base) continue;
      if (!text.trim()) throw new SiteError(`Unparseable page (empty document): ${rel}`, 'UNPARSEABLE_FILE');
      htmlTexts.set(rel, text);
    }
    if (htmlTexts.size === 0) throw new SiteError('Build output contains no HTML pages.', 'NO_PAGES');
    if (htmlTexts.size > LIMITS.MAX_PAGES) throw new SiteError(`Build output has more than ${LIMITS.MAX_PAGES} pages.`, 'MAX_TOTAL_FILES');
    if (!htmlTexts.has('index.html')) throw new SiteError('Build output has no home page (index.html).', 'NO_HOME_PAGE');

    let textBytes = 0;
    const cssFiles = new Map();
    const jsFiles = new Map();
    for (const [rel, f] of files) {
      const isCss = /\.css$/i.test(rel);
      const isJs = /\.(m?js|cjs)$/i.test(rel);
      if (!isCss && !isJs) continue;
      textBytes += f.size;
      if (textBytes > LIMITS.MAX_TOTAL_TEXT_ASSET_BYTES) throw new SiteError('Total CSS/JS size exceeds the scan limit.', 'MAX_TOTAL_BYTES');
      const text = this.readText(f, rel, LIMITS.MAX_TEXT_ASSET_BYTES);
      (isCss ? cssFiles : jsFiles).set(rel, text);
    }

    // ---- Parse pages (scripts never run) ------------------------------------------------------
    const pages = [];
    for (const [rel, html] of htmlTexts) {
      const dom = new JSDOM(html, { virtualConsole: new VirtualConsole() });
      try {
        pages.push(this.extractPage(rel, dom.window, html));
      } finally {
        dom.window.close();
      }
    }
    const pageByRel = new Map(pages.map(p => [p.rel, p]));
    const home = pageByRel.get('index.html');

    // Site hosts: the home page's canonical / og:url / robots Sitemap hosts.
    const siteHosts = new Set();
    for (const v of [home.canonicals[0], home.meta['og:url']]) { const h = isAbsoluteHttpUrl(v) ? hostOf(v) : null; if (h) siteHosts.add(h); }

    const robotsFile = files.get('robots.txt');
    const robotsText = robotsFile ? this.readText(robotsFile, 'robots.txt', LIMITS.MAX_TEXT_ASSET_BYTES) : null;
    const robots = robotsText !== null ? parseRobots(robotsText) : null;
    if (robots) for (const s of robots.sitemaps) { const h = isAbsoluteHttpUrl(s) ? hostOf(s) : null; if (h) siteHosts.add(h); }

    const serverOutput = this.detectServerOutput(site, files, targetDir);
    const ctx = { site, files, pages, pageByRel, home, siteHosts, robots, robotsText, cssFiles, jsFiles, serverOutput, tag };

    const controls = {};
    const findings = {};
    const put = (id, status, details, list, evidence) => {
      const entry = { status, details: tag + details, findings: cap(list || []), source: site.mode };
      if (status === 'N/A') entry.na_reason = tag + details;
      if (status === 'UNEXECUTED') entry.unexecuted = true;
      if (evidence) entry.evidence = evidence;
      controls[id] = entry;
      if (list && list.length) findings[id] = cap(list, 200);
    };

    this.evalRobots(ctx, put);
    this.evalSitemap(ctx, put, JSDOM);
    this.evalPageSeo(ctx, put);
    this.evalAxe(ctx, put);
    this.evalFocusCss(ctx, put);
    this.evalForms(ctx, put);
    this.evalFlow(ctx, put);
    this.evalImages(ctx, put);
    this.evalMinification(ctx, put);
    this.evalErrorPage(ctx, put, htmlTexts);
    this.evalTokens(ctx, put);
    this.evalXss(ctx, put);

    return {
      scanned_files_count: pages.length,
      controls,
      gate_evidence: {
        rendered_site: {
          schema: 'castle-gate/rendered-site/v1',
          mode: site.mode,
          note: site.note,
          pages_analyzed: pages.length,
          files_in_build: files.size,
          server_output: serverOutput.server,
          site_hosts: [...siteHosts].sort()
        }
      },
      findings
    };
  }

  extractPage(rel, window, html) {
    const doc = window.document;
    const q = sel => [...doc.querySelectorAll(sel)];
    const metaByName = {};
    for (const m of q('meta[name], meta[property]')) {
      const key = (m.getAttribute('property') || m.getAttribute('name') || '').trim().toLowerCase();
      if (key && !(key in metaByName)) metaByName[key] = (m.getAttribute('content') || '').trim();
    }
    const robotsMeta = (metaByName.robots || '') + ',' + (metaByName.googlebot || '');
    const refresh = q('meta[http-equiv]').find(m => /^refresh$/i.test((m.getAttribute('http-equiv') || '').trim()));
    const csp = q('meta[http-equiv]').filter(m => /^content-security-policy$/i.test((m.getAttribute('http-equiv') || '').trim()))
      .map(m => (m.getAttribute('content') || '').slice(0, 500));
    const base = rel.split('/').pop();
    const errorPage = /^(404|500)\.html?$/i.test(base) || /(^|\/)(404|500)\/index\.html?$/i.test(rel);

    const headings = q('h1,h2,h3,h4,h5,h6').map(el => ({ level: Number(el.localName[1]), text: el.textContent.trim().replace(/\s+/g, ' ') }));
    const main = doc.querySelector('main,[role=main]') || doc.body;
    const firstP = main ? main.querySelector('p') : null;

    const ids = new Set();
    for (const el of q('[id]')) ids.add(el.getAttribute('id'));
    for (const el of q('a[name]')) ids.add(el.getAttribute('name'));

    // Page base URL (honours a same-site <base href>).
    let pageUrl = new URL('/' + rel, SENTINEL_ORIGIN);
    const baseEl = doc.querySelector('base[href]');
    let externalBase = false;
    if (baseEl) {
      try {
        const b = new URL(baseEl.getAttribute('href'), pageUrl);
        if (b.origin === SENTINEL_ORIGIN) pageUrl = b; else externalBase = b.href;
      } catch (e) { /* invalid base is ignored like browsers do */ }
    }

    const refs = [];
    const addRef = (el, attr, value, kind) => refs.push({ tag: el.localName, attr, value: String(value), kind });
    for (const el of q('a[href], area[href]')) addRef(el, 'href', el.getAttribute('href'), 'link');
    for (const el of q('link[href]')) {
      const rels = (el.getAttribute('rel') || '').toLowerCase().split(/\s+/);
      if (rels.some(r => ['canonical', 'preconnect', 'dns-prefetch'].includes(r))) continue;
      addRef(el, 'href', el.getAttribute('href'), 'asset');
    }
    for (const [sel, attr] of [['img[src]', 'src'], ['script[src]', 'src'], ['source[src]', 'src'], ['video[src]', 'src'],
      ['video[poster]', 'poster'], ['audio[src]', 'src'], ['track[src]', 'src'], ['iframe[src]', 'src'], ['embed[src]', 'src'],
      ['object[data]', 'data'], ['input[type=image][src]', 'src']]) {
      for (const el of q(sel)) addRef(el, attr, el.getAttribute(attr), 'asset');
    }
    for (const el of q('img[srcset], source[srcset]')) {
      for (const cand of srcsetUrls(el.getAttribute('srcset'))) addRef(el, 'srcset', cand, 'asset');
    }
    for (const el of q('form[action]')) addRef(el, 'action', el.getAttribute('action'), 'endpoint');
    for (const el of q('[formaction]')) addRef(el, 'formaction', el.getAttribute('formaction'), 'endpoint');
    if (refresh) {
      const m = /url\s*=\s*['"]?([^'"]+)/i.exec(refresh.getAttribute('content') || '');
      if (m) addRef(refresh, 'content', m[1].trim(), 'link');
    }

    // Inline event handlers and script-scheme URLs (SEC-04.2).
    const inlineHandlers = [];
    const scriptUrls = [];
    for (const el of q('*')) {
      for (const a of [...el.attributes]) {
        const name = a.name.toLowerCase();
        if (/^on[a-z]+$/.test(name) && (name in el || name in window.HTMLElement.prototype)) {
          inlineHandlers.push(`<${el.localName} ${name}>`);
        }
        if (['href', 'src', 'action', 'formaction', 'data', 'poster', 'xlink:href', 'srcdoc'].includes(name)) {
          const v = stripControl(a.value);
          if (name === 'srcdoc' ? /<script|javascript:|\son[a-z]+=/i.test(a.value) :
            (v.startsWith('javascript:') || v.startsWith('vbscript:') || (v.startsWith('data:text/html') && ['a', 'iframe', 'object', 'embed', 'form'].includes(el.localName)))) {
            scriptUrls.push(`<${el.localName} ${name}="${a.value.slice(0, 60)}">`);
          }
        }
      }
    }

    // JSON-LD (read as text, never executed).
    const jsonLd = q('script[type]').filter(s => s.getAttribute('type').trim().toLowerCase() === 'application/ld+json').map(s => {
      try { return { ok: true, value: JSON.parse(s.textContent) }; } catch (e) { return { ok: false, error: e.message.slice(0, 120) }; }
    });

    // Images (PER-04.1).
    const images = q('img').map(img => {
      const picture = img.parentElement && img.parentElement.localName === 'picture' ? img.parentElement : null;
      const modernSource = !!picture && [...picture.querySelectorAll('source')].some(s => /^image\/(webp|avif)$/i.test((s.getAttribute('type') || '').trim()) ||
        srcsetUrls(s.getAttribute('srcset')).some(u => /\.(webp|avif)(\?|#|$)/i.test(u)));
      return { src: img.getAttribute('src'), srcset: srcsetUrls(img.getAttribute('srcset')), modernSource };
    });

    // Forms and editable controls (UX-03.2, UX-04.x, UX-03.1).
    const editableSel = 'input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=reset]):not([type=image]), select, textarea';
    const describe = el => {
      const labelled = (el.labels && el.labels.length > 0) || !!(el.getAttribute('aria-label') || '').trim() ||
        (el.getAttribute('aria-labelledby') || '').trim().split(/\s+/).filter(Boolean).some(id => doc.getElementById(id));
      const refIds = ['aria-describedby', 'aria-errormessage'].flatMap(a => (el.getAttribute(a) || '').trim().split(/\s+/).filter(Boolean));
      return {
        tag: el.localName,
        type: (el.getAttribute('type') || (el.localName === 'input' ? 'text' : el.localName)).toLowerCase(),
        name: el.getAttribute('name') || '',
        id: el.getAttribute('id') || '',
        autocomplete: (el.getAttribute('autocomplete') || '').trim().toLowerCase(),
        inputmode: (el.getAttribute('inputmode') || '').trim().toLowerCase(),
        constrained: ['required', 'pattern', 'minlength', 'min', 'max'].some(a => el.hasAttribute(a)),
        labelled,
        describedby: refIds.length > 0,
        brokenRefs: refIds.filter(id => !doc.getElementById(id)),
        ariaInvalid: el.hasAttribute('aria-invalid') ? el.getAttribute('aria-invalid') : null
      };
    };
    const liveSel = '[aria-live=polite], [aria-live=assertive], [role=alert], [role=status]';
    const forms = [];
    for (const form of q('form')) {
      const ctrls = [...form.querySelectorAll(editableSel)].map(describe);
      if (ctrls.length === 0) continue;
      forms.push({ controls: ctrls, live: !!form.querySelector(liveSel), novalidate: form.hasAttribute('novalidate') });
    }
    const orphans = q(editableSel).filter(el => !el.closest('form')).map(describe);
    if (orphans.length) forms.push({ controls: orphans, live: !!doc.querySelector(liveSel), novalidate: false, orphan: true });

    const styleText = q('style').map(s => s.textContent).join('\n');

    return {
      rel,
      html,
      title: (doc.querySelector('head > title, title') ? doc.title : '').trim().replace(/\s+/g, ' '),
      meta: metaByName,
      description: (metaByName.description || '').replace(/\s+/g, ' '),
      canonicals: q('link[rel]').filter(l => (l.getAttribute('rel') || '').toLowerCase().split(/\s+/).includes('canonical')).map(l => (l.getAttribute('href') || '').trim()),
      noindex: /(^|[,\s])(noindex|none)([,\s]|$)/i.test(robotsMeta),
      refresh: !!refresh,
      errorPage,
      headings,
      h1Text: headings.filter(h => h.level === 1).map(h => h.text).join(' '),
      firstParagraph: firstP ? firstP.textContent.trim().slice(0, 1000) : '',
      ids,
      pageUrl: pageUrl.href,
      externalBase,
      refs,
      inlineHandlers,
      scriptUrls,
      csp,
      jsonLd,
      images,
      forms,
      styleText
    };
  }

  /** Classifies and resolves a reference found on `page`. */
  resolveRef(page, raw, ctx) {
    const value = String(raw || '').trim();
    if (!value) return { kind: 'self' };
    const scheme = stripControl(value);
    if (/^(javascript|vbscript):/.test(scheme)) return { kind: 'script' };
    if (/^mailto:/.test(scheme)) return { kind: 'cta', cta: 'mailto' };
    if (/^tel:/.test(scheme)) return { kind: 'cta', cta: 'tel' };
    if (/^(sms|whatsapp):/.test(scheme)) return { kind: 'cta', cta: scheme.startsWith('sms') ? 'sms' : 'whatsapp' };
    if (/^(data|blob|about):/.test(scheme)) return { kind: 'other' };
    if (page.externalBase && !/^[a-z][a-z0-9+.-]*:|^\/\//i.test(value)) return { kind: 'external' };
    let u;
    try { u = new URL(value, page.pageUrl); } catch (e) { return { kind: 'broken', reason: 'invalid URL' }; }
    const host = u.host.toLowerCase();
    if (host === 'wa.me' || host === 'api.whatsapp.com' || host === 'web.whatsapp.com' || host === 'chat.whatsapp.com') return { kind: 'cta', cta: 'whatsapp' };
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return { kind: 'other' };
    if (u.origin !== SENTINEL_ORIGIN && !ctx.siteHosts.has(host)) return { kind: 'external' };
    let p, hash;
    try { p = decodeURIComponent(u.pathname); hash = decodeURIComponent(u.hash.replace(/^#/, '')); } catch (e) { return { kind: 'broken', reason: 'invalid percent-encoding' }; }
    const target = this.resolvePath(p, ctx.files);
    if (!target) return { kind: 'broken', reason: 'no such page or asset', path: p };
    if (hash && hash !== 'top' && /\.html?$/i.test(target)) {
      const tp = ctx.pageByRel.get(target);
      if (tp && !tp.ids.has(hash)) return { kind: 'broken', reason: `missing fragment #${hash}`, path: p, target };
    }
    return { kind: 'internal', target };
  }

  resolvePath(p, files) {
    if (p.includes('\0')) return null;
    const rel = p.replace(/^\/+/, '');
    const cands = !rel ? ['index.html'] : rel.endsWith('/') ? [rel + 'index.html'] : [rel, rel + '.html', rel + '/index.html'];
    return cands.find(c => files.has(c)) || null;
  }

  detectServerOutput(site, files, targetDir) {
    const signals = [];
    for (const rel of files.keys()) {
      if (/^server\/entry\.m?js$/.test(rel) || rel === '_worker.js' || rel.startsWith('_worker.js/') || /^\.vercel\/output\/functions\//.test(rel) ||
        /^\.netlify\/functions/.test(rel)) signals.push(rel);
    }
    // Astro server output keeps the server bundle next to the client assets.
    if (site.mode === 'rendered') {
      // When the bridge hands over dist/client, the server bundle sits in the sibling dist/server.
      try { if (fs.lstatSync(path.resolve(site.root, '../server/entry.mjs')).isFile()) signals.push('../server/entry.mjs'); } catch (e) { /* absent */ }
    }
    for (const name of ['astro.config.mjs', 'astro.config.js', 'astro.config.ts', 'astro.config.cjs', 'astro.config.mts']) {
      try {
        const cfg = fs.readFileSync(path.join(targetDir, name), 'utf8');
        if (/output\s*:\s*['"](server|hybrid)['"]/.test(cfg)) signals.push(`${name}: output server/hybrid`);
      } catch (e) { /* absent */ }
    }
    return { server: signals.length > 0, signals: cap(signals, 10) };
  }

  indexable(ctx) {
    return ctx.pages.filter(p => !p.errorPage && !p.noindex && !p.refresh);
  }

  cleanPath(rel) {
    if (rel === 'index.html') return '/';
    if (/\/index\.html?$/i.test(rel)) return '/' + rel.replace(/index\.html?$/i, '');
    return '/' + rel.replace(/\.html?$/i, '');
  }

  // ---- SEO-01.1 -------------------------------------------------------------------------------
  evalRobots(ctx, put) {
    if (!ctx.robots) return put('SEO-01.1', 'FAIL', 'robots.txt is missing from the build root.', [{ file: 'robots.txt', rule: 'ROBOTS_MISSING', description: 'robots.txt not found.', severity: 'HIGH' }]);
    const issues = [];
    for (const e of ctx.robots.errors) issues.push({ file: 'robots.txt', rule: 'ROBOTS_UNPARSEABLE', description: e, severity: 'HIGH' });
    if (ctx.robots.groups.length === 0) issues.push({ file: 'robots.txt', rule: 'ROBOTS_NO_GROUP', description: 'No user-agent group declared.', severity: 'HIGH' });
    const relevant = ctx.robots.groups.filter(g => g.agents.some(a => a === '*' || a === 'googlebot' || a === 'bingbot'));
    for (const g of relevant) {
      if (robotsBlocksAll(g)) issues.push({ file: 'robots.txt', rule: 'ROBOTS_DISALLOW_ALL', description: `"Disallow: /" for user-agent ${g.agents.join(', ')} blocks the production site.`, severity: 'CRITICAL' });
    }
    const star = ctx.robots.groups.find(g => g.agents.includes('*'));
    const exposedPrivate = [];
    for (const p of ctx.pages) {
      const seg = p.rel.split('/')[0].replace(/\.html?$/i, '').toLowerCase();
      if (!PRIVATE_SEGMENTS.has(seg) || p.noindex) continue;
      const cp = this.cleanPath(p.rel);
      const blocked = star && [cp, cp.endsWith('/') ? cp : cp + '/', '/' + p.rel].some(x => robotsDisallows(star, x));
      if (!blocked) exposedPrivate.push(p.rel);
    }
    for (const rel of exposedPrivate) issues.push({ file: rel, rule: 'ROBOTS_PRIVATE_PATH_EXPOSED', description: 'Private-looking page is neither disallowed in robots.txt nor marked noindex.', severity: 'MEDIUM' });
    const evidence = { groups: ctx.robots.groups.length, sitemaps: ctx.robots.sitemaps.slice(0, 10), private_pages_checked: exposedPrivate.length };
    if (issues.length) return put('SEO-01.1', 'FAIL', `robots.txt has ${issues.length} problem(s).`, issues, evidence);
    put('SEO-01.1', 'PASS', 'robots.txt is present, parseable (RFC 9309), does not block the site and keeps private-looking paths out of the index.', [], evidence);
  }

  // ---- SEO-01.2 -------------------------------------------------------------------------------
  evalSitemap(ctx, put, JSDOM) {
    const NS = 'http://www.sitemaps.org/schemas/sitemap/0.9';
    const sitemapRels = [...ctx.files.keys()].filter(r => /^sitemap[\w.-]*\.xml$/i.test(r)).sort();
    const issues = [];
    const add = (file, rule, description) => issues.push({ file, rule, description, severity: 'HIGH' });
    if (sitemapRels.length === 0) return put('SEO-01.2', 'FAIL', 'No sitemap*.xml found at the build root.', [{ file: 'sitemap.xml', rule: 'SITEMAP_MISSING', description: 'No sitemap.xml / sitemap-index.xml in the build.', severity: 'HIGH' }]);
    const parsed = new Map();
    let urlCount = 0;
    const locHosts = new Set();
    const listed = new Set();
    for (const rel of sitemapRels) {
      const xml = this.readText(ctx.files.get(rel), rel, LIMITS.MAX_TEXT_ASSET_BYTES);
      if (/<!DOCTYPE|<!ENTITY/i.test(xml)) { add(rel, 'SITEMAP_DTD', 'Sitemaps must not declare a DTD or entities.'); continue; }
      let xdom;
      try { xdom = new JSDOM(xml, { contentType: 'application/xml' }); } catch (e) { add(rel, 'SITEMAP_MALFORMED', `Not well-formed XML: ${String(e.message).slice(0, 120)}`); continue; }
      const doc = xdom.window.document;
      const root = doc.documentElement;
      if (!root || root.namespaceURI !== NS || !['urlset', 'sitemapindex'].includes(root.localName)) { add(rel, 'SITEMAP_INVALID_ROOT', 'Root element must be <urlset> or <sitemapindex> in the sitemaps.org 0.9 namespace.'); continue; }
      const entries = [...root.children].filter(c => c.localName === (root.localName === 'urlset' ? 'url' : 'sitemap'));
      if (entries.length === 0) add(rel, 'SITEMAP_EMPTY', `<${root.localName}> has no entries.`);
      for (const e of entries) {
        const loc = [...e.children].find(c => c.localName === 'loc');
        const v = loc ? loc.textContent.trim() : '';
        if (!isAbsoluteHttpUrl(v)) { add(rel, 'SITEMAP_BAD_LOC', `Entry without an absolute http(s) <loc>: "${v.slice(0, 80)}"`); continue; }
        locHosts.add(hostOf(v));
        if (root.localName === 'urlset') urlCount++;
      }
      parsed.set(rel, { kind: root.localName, locs: entries.map(e => { const l = [...e.children].find(c => c.localName === 'loc'); return l ? l.textContent.trim() : ''; }).filter(v => isAbsoluteHttpUrl(v)) });
      xdom.window.close();
    }
    if (ctx.siteHosts.size === 0) for (const h of locHosts) ctx.siteHosts.add(h);
    for (const [rel, info] of parsed) {
      for (const loc of info.locs) {
        const h = hostOf(loc);
        if (!ctx.siteHosts.has(h)) { add(rel, 'SITEMAP_HOST_MISMATCH', `<loc> host ${h} differs from the site host (${[...ctx.siteHosts].join(', ')}).`); continue; }
        let p;
        try { p = decodeURIComponent(new URL(loc).pathname); } catch (e) { add(rel, 'SITEMAP_BAD_LOC', `Invalid <loc>: ${loc.slice(0, 80)}`); continue; }
        const target = this.resolvePath(p, ctx.files);
        if (info.kind === 'sitemapindex') {
          if (!target || !parsed.has(target)) add(rel, 'SITEMAP_INDEX_DANGLING', `Sitemap index points to a sitemap missing from the build: ${p}`);
          continue;
        }
        const page = target ? ctx.pageByRel.get(target) : null;
        if (!page) add(rel, 'SITEMAP_DEAD_URL', `Listed URL has no page in the build: ${p}`);
        else if (page.noindex || page.errorPage || page.refresh) add(rel, 'SITEMAP_NON_INDEXABLE', `Listed URL is not indexable (noindex, redirect or error page): ${p}`);
        else listed.add(page.rel);
      }
    }
    // Referenced from robots.txt.
    const referenced = [];
    for (const s of (ctx.robots ? ctx.robots.sitemaps : [])) {
      if (!isAbsoluteHttpUrl(s)) { add('robots.txt', 'SITEMAP_REF_NOT_ABSOLUTE', `Sitemap directive must be an absolute URL: ${s.slice(0, 80)}`); continue; }
      let p;
      try { p = decodeURIComponent(new URL(s).pathname); } catch (e) { continue; }
      const target = this.resolvePath(p, ctx.files);
      if (target && parsed.has(target)) referenced.push(target);
      else add('robots.txt', 'SITEMAP_REF_DANGLING', `robots.txt references a sitemap that is missing or invalid in the build: ${p}`);
    }
    if (referenced.length === 0) add('robots.txt', 'SITEMAP_NOT_REFERENCED', 'robots.txt does not reference any valid sitemap of this build.');
    const unlisted = this.indexable(ctx).filter(p => !listed.has(p.rel)).map(p => p.rel);
    const evidence = { sitemaps: sitemapRels, urls: urlCount, referenced_from_robots: referenced, indexable_pages_not_listed: cap(unlisted, 20) };
    if (issues.length) return put('SEO-01.2', 'FAIL', `Sitemap has ${issues.length} problem(s).`, issues, evidence);
    put('SEO-01.2', 'PASS', `Well-formed sitemap(s) (${sitemapRels.join(', ')}) with ${urlCount} URL(s), all resolving to indexable pages, referenced from robots.txt.`, [], evidence);
  }

  // ---- SEO-02.x, SEO-03.x, SEO-04.x -----------------------------------------------------------
  evalPageSeo(ctx, put) {
    const pages = this.indexable(ctx);
    const none = pages.length === 0;
    const noneMsg = 'No indexable page in the build (every page is noindex, a redirect or an error page).';
    const f = (file, rule, description, severity = 'MEDIUM') => ({ file, rule, description, severity });

    // SEO-02.1 titles
    {
      const issues = [];
      const seen = new Map();
      for (const p of pages) {
        if (!p.title) { issues.push(f(p.rel, 'TITLE_MISSING', 'Missing or empty <title>.', 'HIGH')); continue; }
        if (p.title.length < TITLE_RANGE[0] || p.title.length > TITLE_RANGE[1]) issues.push(f(p.rel, 'TITLE_LENGTH', `Title has ${p.title.length} characters (registry range ${TITLE_RANGE[0]}–${TITLE_RANGE[1]}).`));
        const k = p.title.toLowerCase();
        if (seen.has(k)) issues.push(f(p.rel, 'TITLE_DUPLICATE', `Title duplicates ${seen.get(k)}: "${p.title.slice(0, 80)}"`, 'HIGH')); else seen.set(k, p.rel);
      }
      if (none) put('SEO-02.1', 'FAIL', noneMsg, [f('index.html', 'NO_INDEXABLE_PAGES', noneMsg, 'HIGH')]);
      else if (issues.length) put('SEO-02.1', 'FAIL', `${issues.length} title problem(s) across ${pages.length} indexable page(s).`, issues);
      else put('SEO-02.1', 'PASS', `All ${pages.length} indexable pages have unique titles of ${TITLE_RANGE[0]}–${TITLE_RANGE[1]} characters.`, []);
    }
    // SEO-02.2 descriptions
    {
      const issues = [];
      const seen = new Map();
      for (const p of pages) {
        const d = p.description;
        if (!d) { issues.push(f(p.rel, 'DESCRIPTION_MISSING', 'Missing or empty meta description.', 'HIGH')); continue; }
        if (d.length < DESCRIPTION_RANGE[0] || d.length > DESCRIPTION_RANGE[1]) issues.push(f(p.rel, 'DESCRIPTION_LENGTH', `Meta description has ${d.length} characters (registry range ${DESCRIPTION_RANGE[0]}–${DESCRIPTION_RANGE[1]}).`));
        const k = d.toLowerCase();
        if (seen.has(k)) issues.push(f(p.rel, 'DESCRIPTION_DUPLICATE', `Meta description duplicates ${seen.get(k)}.`, 'HIGH')); else seen.set(k, p.rel);
      }
      if (none) put('SEO-02.2', 'FAIL', noneMsg, [f('index.html', 'NO_INDEXABLE_PAGES', noneMsg, 'HIGH')]);
      else if (issues.length) put('SEO-02.2', 'FAIL', `${issues.length} meta description problem(s).`, issues);
      else put('SEO-02.2', 'PASS', `All ${pages.length} indexable pages have unique meta descriptions of ${DESCRIPTION_RANGE[0]}–${DESCRIPTION_RANGE[1]} characters.`, []);
    }
    // SEO-02.3 canonical
    {
      const issues = [];
      const homeCanon = ctx.home.canonicals[0];
      const homeHost = isAbsoluteHttpUrl(homeCanon, true) ? hostOf(homeCanon) : null;
      for (const p of pages) {
        if (p.canonicals.length !== 1) { issues.push(f(p.rel, 'CANONICAL_COUNT', `Expected exactly one canonical link, found ${p.canonicals.length}.`, 'HIGH')); continue; }
        const c = p.canonicals[0];
        if (!isAbsoluteHttpUrl(c, true)) { issues.push(f(p.rel, 'CANONICAL_NOT_ABSOLUTE_HTTPS', `Canonical must be an absolute https URL: "${c.slice(0, 80)}"`, 'HIGH')); continue; }
        const u = new URL(c);
        if (u.hash) issues.push(f(p.rel, 'CANONICAL_FRAGMENT', 'Canonical URL must not contain a fragment.'));
        if (homeHost && u.host.toLowerCase() !== homeHost) { issues.push(f(p.rel, 'CANONICAL_HOST_MISMATCH', `Canonical host ${u.host} differs from the home page canonical host ${homeHost}.`, 'HIGH')); continue; }
        let target = null;
        try { target = this.resolvePath(decodeURIComponent(u.pathname), ctx.files); } catch (e) { target = null; }
        const tp = target ? ctx.pageByRel.get(target) : null;
        if (!tp) issues.push(f(p.rel, 'CANONICAL_DEAD', `Canonical points to a page missing from the build: ${u.pathname}`, 'HIGH'));
        else if (tp.noindex || tp.errorPage) issues.push(f(p.rel, 'CANONICAL_NON_INDEXABLE', `Canonical points to a non-indexable page: ${u.pathname}`, 'HIGH'));
      }
      if (none) put('SEO-02.3', 'FAIL', noneMsg, [f('index.html', 'NO_INDEXABLE_PAGES', noneMsg, 'HIGH')]);
      else if (issues.length) put('SEO-02.3', 'FAIL', `${issues.length} canonical problem(s).`, issues);
      else put('SEO-02.3', 'PASS', `All ${pages.length} indexable pages declare one absolute https canonical on the site host that resolves to an indexable page.`, []);
    }
    // SEO-03.1 heading tree
    {
      const issues = [];
      for (const p of pages) {
        const levels = p.headings.map(h => h.level);
        const h1 = levels.filter(l => l === 1).length;
        if (h1 !== 1) issues.push(f(p.rel, 'H1_COUNT', `Expected exactly one <h1>, found ${h1}.`, 'HIGH'));
        let prev = 0;
        for (const l of levels) {
          if (l > prev + 1) { issues.push(f(p.rel, 'HEADING_SKIP', `Heading level jumps from h${prev || 0} to h${l}.`)); break; }
          prev = l;
        }
      }
      if (none) put('SEO-03.1', 'FAIL', noneMsg, [f('index.html', 'NO_INDEXABLE_PAGES', noneMsg, 'HIGH')]);
      else if (issues.length) put('SEO-03.1', 'FAIL', `${issues.length} heading-tree problem(s).`, issues);
      else put('SEO-03.1', 'PASS', `All ${pages.length} indexable pages have exactly one <h1> and no skipped heading levels.`, []);
    }
    // SEO-03.2 keyword relevancy (heuristic)
    {
      const issues = [];
      for (const p of pages) {
        const tw = significantWords(p.title);
        const cw = significantWords(p.h1Text + ' ' + p.firstParagraph);
        if (tw.length === 0) { issues.push(f(p.rel, 'TITLE_NO_KEYWORDS', 'Title has no significant words to match.')); continue; }
        if (!tw.some(a => cw.some(b => wordsRelated(a, b)))) issues.push(f(p.rel, 'KEYWORD_MISMATCH', `No significant title word appears in the <h1> or first paragraph (title words: ${tw.slice(0, 8).join(', ')}).`));
      }
      const h = 'Deterministic HEURISTIC (not a semantic judgement): at least one significant title word (≥4 letters, stopwords removed, accent-insensitive, ≥5-letter shared prefix) must appear in the <h1> or the first paragraph of <main>.';
      if (none) put('SEO-03.2', 'FAIL', noneMsg, [f('index.html', 'NO_INDEXABLE_PAGES', noneMsg, 'HIGH')], { heuristic: true });
      else if (issues.length) put('SEO-03.2', 'FAIL', `${issues.length} page(s) whose title keywords do not appear in the main copy. ${h}`, issues, { heuristic: true });
      else put('SEO-03.2', 'PASS', `All ${pages.length} indexable pages reuse a title keyword in the h1/first paragraph. ${h}`, [], { heuristic: true });
    }
    // SEO-04.1 JSON-LD
    {
      const issues = [];
      for (const p of ctx.pages) for (const b of p.jsonLd) if (!b.ok) issues.push(f(p.rel, 'JSONLD_UNPARSEABLE', `JSON-LD block is not valid JSON: ${b.error}`, 'HIGH'));
      const nodes = [];
      for (const b of ctx.home.jsonLd.filter(x => x.ok)) {
        const top = Array.isArray(b.value) ? b.value : [b.value];
        for (const n of top) {
          if (!n || typeof n !== 'object') continue;
          const ctxOk = schemaContext(n['@context']);
          const graph = Array.isArray(n['@graph']) ? n['@graph'] : [n];
          for (const g of graph) if (g && typeof g === 'object' && (ctxOk || schemaContext(g['@context'])) && g['@type']) nodes.push([].concat(g['@type']).join('/'));
        }
      }
      if (ctx.home.jsonLd.length === 0) issues.push(f('index.html', 'JSONLD_MISSING', 'Home page has no application/ld+json block.', 'HIGH'));
      else if (nodes.length === 0) issues.push(f('index.html', 'JSONLD_NO_SCHEMA_ORG', 'Home page JSON-LD has no node with a schema.org @context and an @type.', 'HIGH'));
      const evidence = { home_types: cap(nodes, 20) };
      if (issues.length) put('SEO-04.1', 'FAIL', `${issues.length} structured-data problem(s).`, issues, evidence);
      else put('SEO-04.1', 'PASS', `Home page declares schema.org JSON-LD (${nodes.slice(0, 5).join(', ')}); every JSON-LD block in the build parses. Full schema.org vocabulary validation is not performed.`, [], evidence);
    }
    // SEO-04.2 Open Graph
    {
      const issues = [];
      for (const p of pages) {
        const miss = ['og:title', 'og:description', 'og:image', 'og:url'].filter(k => !p.meta[k]);
        if (miss.length) { issues.push(f(p.rel, 'OG_INCOMPLETE', `Missing ${miss.join(', ')}.`)); continue; }
        for (const k of ['og:image', 'og:url']) if (!isAbsoluteHttpUrl(p.meta[k])) issues.push(f(p.rel, 'OG_NOT_ABSOLUTE', `${k} must be an absolute http(s) URL.`));
      }
      if (none) put('SEO-04.2', 'FAIL', noneMsg, [f('index.html', 'NO_INDEXABLE_PAGES', noneMsg, 'HIGH')]);
      else if (issues.length) put('SEO-04.2', 'FAIL', `${issues.length} Open Graph problem(s).`, issues);
      else put('SEO-04.2', 'PASS', `All ${pages.length} indexable pages declare og:title, og:description, og:image and og:url (absolute).`, []);
    }
    // SEO-04.3 Twitter card
    {
      const issues = [];
      for (const p of pages) {
        const card = p.meta['twitter:card'];
        if (!card || !['summary', 'summary_large_image', 'app', 'player'].includes(card)) issues.push(f(p.rel, 'TWITTER_CARD', `twitter:card missing or invalid ("${String(card || '').slice(0, 30)}").`));
        if (!p.meta['twitter:title']) issues.push(f(p.rel, 'TWITTER_TITLE', 'twitter:title missing.'));
        if (!isAbsoluteHttpUrl(p.meta['twitter:image'])) issues.push(f(p.rel, 'TWITTER_IMAGE', 'twitter:image missing or not an absolute URL.'));
      }
      if (none) put('SEO-04.3', 'FAIL', noneMsg, [f('index.html', 'NO_INDEXABLE_PAGES', noneMsg, 'HIGH')]);
      else if (issues.length) put('SEO-04.3', 'FAIL', `${issues.length} Twitter card problem(s) (registry requires twitter:card, twitter:title and twitter:image).`, issues);
      else put('SEO-04.3', 'PASS', `All ${pages.length} indexable pages declare twitter:card, twitter:title and twitter:image.`, []);
    }
  }

  // ---- ACC-01.1 / ACC-04.1 / ACC-04.2 / ACC-04.3 (axe-core in jsdom) --------------------------
  evalAxe(ctx, put) {
    const rules = [...new Set(Object.values(AXE_RULE_MAP).flat())];
    const worker = path.join(__dirname, 'rendered-site-axe-worker.js');
    const input = JSON.stringify({ rules, pages: ctx.pages.map(p => ({ rel: p.rel, html: p.html })) });
    const res = spawnSync(process.execPath, ['--disallow-code-generation-from-strings', '--no-addons', '--max-old-space-size=1536', worker], {
      input,
      env: {},
      cwd: __dirname,
      encoding: 'utf8',
      timeout: LIMITS.AXE_TIMEOUT_MS,
      maxBuffer: 64 * 1024 * 1024,
      windowsHide: true
    });
    let out = null;
    let failure = null;
    if (res.error) failure = `axe worker failed to run: ${res.error.code || res.error.message}`;
    else if (res.status !== 0) failure = `axe worker exited with status ${res.status}${res.signal ? ' (' + res.signal + ')' : ''}: ${String(res.stderr || '').slice(0, 200)}`;
    else {
      try { out = JSON.parse(res.stdout); } catch (e) { failure = 'axe worker returned invalid JSON.'; }
      if (out && (!Array.isArray(out.pages) || out.pages.length !== ctx.pages.length ||
        out.pages.some((p, i) => p.rel !== ctx.pages[i].rel))) failure = 'axe worker returned an incomplete page set.';
    }
    if (failure) {
      this._integrityIssues.push({ type: 'RENDERED_SITE_AXE_FAILED', limit: null, path: ctx.site.root, probe: this.name, reason: failure.slice(0, 300) });
      for (const id of Object.keys(AXE_RULE_MAP)) put(id, 'UNEXECUTED', `${failure} (fail closed: UNEXECUTED, never PASS).`, []);
      return;
    }
    const names = { 'ACC-01.1': 'landmark/document-structure', 'ACC-04.1': 'image alternative text', 'ACC-04.2': 'accessible name', 'ACC-04.3': 'ARIA validity' };
    for (const [id, ruleIds] of Object.entries(AXE_RULE_MAP)) {
      const set = new Set(ruleIds);
      const issues = [];
      const errors = [];
      let review = 0;
      for (const p of out.pages) {
        for (const v of p.violations) {
          if (!set.has(v.id)) continue;
          issues.push({ file: p.rel, rule: `AXE_${v.id.toUpperCase().replace(/-/g, '_')}`, description: `${v.help} (${v.count} node(s): ${v.nodes.slice(0, 3).map(n => n.target).join(' | ')})`, severity: ['critical', 'serious'].includes(v.impact) ? 'HIGH' : 'MEDIUM' });
        }
        for (const r of p.rule_errors) if (set.has(r)) errors.push(`${p.rel}:${r}`);
        for (const r of p.incomplete) if (set.has(r.id)) review += r.count;
      }
      const evidence = { engine: `axe-core ${out.axe_version}`, rules: ruleIds, needs_review_nodes: review, environment: 'jsdom (no layout; contrast, focus visibility and target size are NOT evaluated here)' };
      if (issues.length) put(id, 'FAIL', `axe-core found ${issues.length} ${names[id]} violation(s) across ${ctx.pages.length} page(s).`, issues, evidence);
      else if (errors.length) put(id, 'UNEXECUTED', `axe-core rule(s) could not run in jsdom: ${errors.slice(0, 5).join(', ')} (fail closed: UNEXECUTED, never PASS).`, [], evidence);
      else put(id, 'PASS', `axe-core (${ruleIds.length} layout-independent rules) found no ${names[id]} violations in ${ctx.pages.length} page(s)${review ? `; ${review} node(s) need manual review` : ''}.`, [], evidence);
    }
  }

  // ---- ACC-02.2 static CSS (FAIL-only) --------------------------------------------------------
  evalFocusCss(ctx, put) {
    const sheets = [...ctx.cssFiles.entries()].concat(ctx.pages.filter(p => p.styleText).map(p => [p.rel + ' <style>', p.styleText]));
    const offenders = [];
    let provider = false;
    for (const [rel, css] of sheets) {
      for (const r of cssRules(css)) {
        if (r.selectors.some(focusVisibleSelector) && providesVisibleFocus(r.decl)) provider = true;
        const sels = r.selectors.filter(plainFocusSelector);
        if (sels.length && removesOutline(r.decl) && !providesVisibleFocus(r.decl)) offenders.push({ file: rel, rule: 'FOCUS_OUTLINE_REMOVED', description: `"${sels.join(', ').slice(0, 80)}" removes the focus outline.`, severity: 'HIGH' });
      }
    }
    if (offenders.length && !provider) {
      put('ACC-02.2', 'FAIL', `${offenders.length} stylesheet rule(s) remove the :focus outline and no :focus-visible rule restores a visible outline or box-shadow (static CSS check).`, offenders);
    }
    // Otherwise intentionally silent: visible focus needs a real browser (layout) to be proven.
  }

  // ---- UX-03.2 / UX-04.1 / UX-04.2 ------------------------------------------------------------
  evalForms(ctx, put) {
    const all = [];
    for (const p of ctx.pages) for (const fm of p.forms) all.push({ page: p.rel, ...fm });
    const total = all.reduce((n, fm) => n + fm.controls.length, 0);
    if (total === 0) {
      const reason = `No form controls found in ${ctx.pages.length} built page(s); input ergonomics and validation feedback do not apply.`;
      for (const id of ['UX-03.2', 'UX-04.1', 'UX-04.2']) put(id, 'N/A', reason, []);
      return;
    }
    const tokens = c => (c.name + ' ' + c.id).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').split(/[^a-z0-9]+/).filter(Boolean);
    const purpose = c => {
      const t = tokens(c);
      const ac = c.autocomplete;
      if (c.type === 'email' || t.some(x => ['email', 'mail', 'correo'].includes(x)) || /email/.test(ac)) return 'email';
      if (c.type === 'tel' || t.some(x => ['tel', 'phone', 'telefono', 'celular', 'movil', 'whatsapp', 'mobile'].includes(x)) || /^tel/.test(ac)) return 'tel';
      if (t.some(x => ['name', 'nombre', 'fullname', 'firstname', 'lastname', 'apellido', 'apellidos', 'givenname', 'familyname'].includes(x))) return 'name';
      if (t.some(x => ['address', 'direccion', 'street', 'calle', 'domicilio', 'zip', 'postal', 'cp', 'ciudad', 'city', 'colonia'].includes(x))) return 'address';
      return null;
    };
    // UX-03.2
    {
      const issues = [];
      for (const fm of all) for (const c of fm.controls) {
        const label = `${c.tag}[name=${c.name || '?'}]`;
        if (!c.labelled) issues.push({ file: fm.page, rule: 'FIELD_UNLABELLED', description: `${label} has no associated label.`, severity: 'HIGH' });
        const pur = purpose(c);
        if (!pur) continue;
        if (!c.autocomplete || c.autocomplete === 'off') issues.push({ file: fm.page, rule: 'AUTOCOMPLETE_MISSING', description: `${label} (${pur}) lacks a usable autocomplete token.`, severity: 'MEDIUM' });
        if (pur === 'email' && c.type !== 'email' && c.inputmode !== 'email') issues.push({ file: fm.page, rule: 'INPUT_TYPE_EMAIL', description: `${label} should use type="email" or inputmode="email".`, severity: 'MEDIUM' });
        if (pur === 'tel' && c.type !== 'tel' && c.inputmode !== 'tel') issues.push({ file: fm.page, rule: 'INPUT_TYPE_TEL', description: `${label} should use type="tel" or inputmode="tel".`, severity: 'MEDIUM' });
      }
      if (issues.length) put('UX-03.2', 'FAIL', `${issues.length} input ergonomics problem(s) across ${total} form control(s).`, issues);
      else put('UX-03.2', 'PASS', `All ${total} form control(s) are labelled; email/tel/name/address fields declare autocomplete and the matching type/inputmode.`, []);
    }
    // UX-04.1 / UX-04.2
    {
      const v1 = [];
      const v2 = [];
      for (const fm of all) {
        const where = fm.orphan ? 'controls outside <form>' : 'form';
        const constrained = fm.controls.some(c => c.constrained);
        const described = fm.controls.some(c => c.describedby && c.brokenRefs.length === 0);
        const feedback = fm.live || described;
        if (!constrained) v1.push({ file: fm.page, rule: 'NO_CONSTRAINT_VALIDATION', description: `${where} has no required/pattern/minlength/min/max validation attribute.`, severity: 'MEDIUM' });
        if (!feedback) v1.push({ file: fm.page, rule: 'NO_RECOVERY_PROMPT', description: `${where} has no aria-describedby/aria-errormessage hint or aria-live/role=alert error region.`, severity: 'MEDIUM' });
        if (!feedback) v2.push({ file: fm.page, rule: 'NO_ACCESSIBLE_ERROR_REGION', description: `${where} exposes no programmatic error feedback (aria-live, role=alert/status or aria-describedby).`, severity: 'HIGH' });
        for (const c of fm.controls) {
          if (c.brokenRefs.length) v2.push({ file: fm.page, rule: 'BROKEN_ERROR_REFERENCE', description: `${c.tag}[name=${c.name || '?'}] references missing id(s): ${c.brokenRefs.join(', ')}.`, severity: 'HIGH' });
          if (c.ariaInvalid !== null && !['true', 'false', 'grammar', 'spelling'].includes(c.ariaInvalid)) v2.push({ file: fm.page, rule: 'INVALID_ARIA_INVALID', description: `aria-invalid="${c.ariaInvalid}" is not a valid token.`, severity: 'MEDIUM' });
        }
      }
      const note = 'Static interpretation: validation attributes and programmatic error regions in the built markup (runtime messages are not exercised).';
      if (v1.length) put('UX-04.1', 'FAIL', `${v1.length} validation/recovery problem(s) in ${all.length} form(s). ${note}`, v1);
      else put('UX-04.1', 'PASS', `All ${all.length} form(s) declare constraint validation and an error hint/region. ${note}`, []);
      if (v2.length) put('UX-04.2', 'FAIL', `${v2.length} accessible error-feedback problem(s) in ${all.length} form(s). ${note}`, v2);
      else put('UX-04.2', 'PASS', `All ${all.length} form(s) expose programmatic error feedback with valid references. ${note}`, []);
    }
  }

  // ---- UX-03.1 conversion / primary flow (static interpretation) ------------------------------
  evalFlow(ctx, put) {
    const broken = [];
    const ctas = {};
    let internal = 0;
    for (const p of ctx.pages) {
      for (const r of p.refs) {
        if (r.kind === 'endpoint' && ctx.serverOutput.server) continue; // server routes are not files
        const res = this.resolveRef(p, r.value, ctx);
        if (res.kind === 'cta') ctas[res.cta] = (ctas[res.cta] || 0) + 1;
        else if (res.kind === 'internal') internal++;
        else if (res.kind === 'broken') broken.push({ file: p.rel, rule: r.kind === 'endpoint' ? 'BROKEN_FORM_ENDPOINT' : 'BROKEN_INTERNAL_LINK', description: `<${r.tag} ${r.attr}="${r.value.slice(0, 100)}"> → ${res.reason}.`, severity: 'HIGH' });
      }
      const forms = p.forms.filter(fm => !fm.orphan).length;
      if (forms) ctas.form = (ctas.form || 0) + forms;
    }
    const evidence = { internal_references_resolved: internal, primary_ctas: ctas };
    const note = 'Static-site interpretation: every internal link/asset/fragment must resolve in the build and at least one primary contact CTA (tel:, mailto:, WhatsApp or a form) must exist; the flow is not executed in a browser.';
    const issues = broken.slice();
    if (Object.keys(ctas).length === 0) issues.push({ file: 'index.html', rule: 'NO_PRIMARY_CTA', description: 'No tel:, mailto:, WhatsApp link or form found in the site.', severity: 'HIGH' });
    if (issues.length) return put('UX-03.1', 'FAIL', `${broken.length} broken internal reference(s)${Object.keys(ctas).length ? '' : ' and no primary CTA'}. ${note}`, issues, evidence);
    put('UX-03.1', 'PASS', `${internal} internal reference(s) resolve; primary CTA(s): ${Object.entries(ctas).map(([k, v]) => `${k}×${v}`).join(', ')}. ${note}`, [], evidence);
  }

  // ---- PER-04.1 next-gen images ---------------------------------------------------------------
  evalImages(ctx, put) {
    let local = 0;
    let external = 0;
    let total = 0;
    const offenders = [];
    const formats = {};
    for (const p of ctx.pages) {
      for (const img of p.images) {
        total++;
        for (const src of [img.src].concat(img.srcset).filter(Boolean)) {
          const res = this.resolveRef(p, src, ctx);
          if (res.kind === 'external') { external++; continue; }
          if (res.kind !== 'internal') continue;
          const file = ctx.files.get(res.target);
          local++;
          let fmt = detectImageFormat(this.readHead(file));
          if (fmt === 'unknown' && LEGACY_EXT.test(res.target)) fmt = 'legacy-by-extension';
          formats[fmt] = (formats[fmt] || 0) + 1;
          const legacy = LEGACY_RASTER.has(fmt) || fmt === 'legacy-by-extension';
          if (legacy && file.size > NEXT_GEN_MIN_BYTES && !img.modernSource) {
            offenders.push({ file: p.rel, rule: 'LEGACY_IMAGE_FORMAT', description: `${res.target} is ${fmt.toUpperCase()} (${Math.round(file.size / 1024)} KB) without a WebP/AVIF <picture> source.`, severity: 'MEDIUM' });
          }
        }
      }
    }
    const evidence = { img_elements: total, local_sources: local, external_sources: external, formats_by_magic_bytes: formats };
    if (total === 0) return put('PER-04.1', 'N/A', `No <img> elements in ${ctx.pages.length} built page(s).`, [], evidence);
    if (local === 0) return put('PER-04.1', 'UNEXECUTED', `All ${external} image source(s) are hosted outside the build; their format cannot be measured here (fail closed).`, [], evidence);
    if (offenders.length) return put('PER-04.1', 'FAIL', `${offenders.length} raster image(s) over ${NEXT_GEN_MIN_BYTES / 1024} KB are served as PNG/JPEG/GIF without a modern alternative (format detected from file bytes, not extension).`, offenders, evidence);
    put('PER-04.1', 'PASS', `All ${local} local image source(s) over ${NEXT_GEN_MIN_BYTES / 1024} KB are WebP/AVIF/SVG or offered via <picture> (format detected from file bytes)${external ? `; ${external} external source(s) not measured` : ''}. CSS background images are not inspected.`, [], evidence);
  }

  // ---- PER-05.2 minification ------------------------------------------------------------------
  evalMinification(ctx, put) {
    const assets = [...ctx.cssFiles.entries(), ...ctx.jsFiles.entries()];
    if (assets.length === 0) return put('PER-05.2', 'N/A', 'The build ships no external CSS/JS bundles (inline code is not evaluated).', []);
    const offenders = [];
    let checked = 0;
    for (const [rel, text] of assets) {
      const s = minificationStats(text);
      if (s.bytes <= MINIFY_MIN_BYTES) continue;
      checked++;
      if (looksUnminified(s)) offenders.push({ file: rel, rule: 'UNMINIFIED_BUNDLE', description: `Looks unminified: ${s.bytes} bytes, ${s.lines} lines, avg line ${s.avg_line_length} chars, whitespace ${(s.whitespace_ratio * 100).toFixed(1)}%.`, severity: 'MEDIUM' });
    }
    const h = `Heuristic: a CSS/JS file over ${MINIFY_MIN_BYTES} bytes with ≥10 lines, average line < 200 chars and > 10% whitespace is treated as unminified.`;
    if (offenders.length) return put('PER-05.2', 'FAIL', `${offenders.length} of ${checked} bundle(s) over 2 KB look unminified. ${h}`, offenders, { heuristic: true });
    put('PER-05.2', 'PASS', `${assets.length} CSS/JS file(s) (${checked} over 2 KB) look minified. ${h}`, [], { heuristic: true });
  }

  // ---- REL-02.2 custom 500 page ---------------------------------------------------------------
  evalErrorPage(ctx, put, htmlTexts) {
    if (!ctx.serverOutput.server) {
      return put('REL-02.2', 'N/A', 'Fully static output: no server runtime (no server bundle, worker or functions, no output: server/hybrid) can emit an HTTP 500 page.', [], { server_signals: [] });
    }
    const rel = ['500.html', '500/index.html'].find(r => htmlTexts.has(r));
    const evidence = { server_signals: ctx.serverOutput.signals };
    if (!rel) return put('REL-02.2', 'FAIL', 'Server output detected but the build has no custom 500 page (500.html).', [{ file: '500.html', rule: 'CUSTOM_500_MISSING', description: 'No 500.html in the build.', severity: 'HIGH' }], evidence);
    if (/\bat\s+\S+\s+\(\S+:\d+:\d+\)|Traceback \(most recent call last\)|node_modules\//.test(htmlTexts.get(rel))) {
      return put('REL-02.2', 'FAIL', `${rel} appears to contain a stack trace or internal paths.`, [{ file: rel, rule: 'ERROR_PAGE_LEAKS_TRACE', description: 'Stack-trace-like content in the 500 page.', severity: 'HIGH' }], evidence);
    }
    put('REL-02.2', 'PASS', `Server output detected and a custom ${rel} without stack-trace content is present.`, [], evidence);
  }

  // ---- MNT-01.2 design tokens (heuristic) -----------------------------------------------------
  evalTokens(ctx, put) {
    const css = stripCssComments([...ctx.cssFiles.values()].concat(ctx.pages.map(p => p.styleText)).join('\n'));
    const h = 'Heuristic: counts CSS custom property definitions/var() uses and hard-coded colors in built CSS; it does not judge component structure.';
    if (!css.trim()) return put('MNT-01.2', 'N/A', `The build ships no CSS (files or <style>). ${h}`, [], { heuristic: true });
    const defs = new Set((css.match(/(?:^|[{;\s])--[A-Za-z0-9_-]+\s*:/g) || []).map(s => s.replace(/^[{;\s]+/, '').replace(/\s*:$/, '')));
    const uses = (css.match(/var\(\s*--[A-Za-z0-9_-]+/g) || []).length;
    const colors = (css.match(/#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(/g) || []).length;
    const evidence = { heuristic: true, custom_properties_defined: defs.size, var_uses: uses, hardcoded_colors: colors };
    if (defs.size > 0 && uses >= TOKEN_MIN_USES) return put('MNT-01.2', 'PASS', `${defs.size} CSS custom propert${defs.size === 1 ? 'y' : 'ies'} defined and used ${uses} times. ${h}`, [], evidence);
    if (defs.size === 0 && colors > 0) return put('MNT-01.2', 'FAIL', `${colors} hard-coded color value(s) and no CSS custom properties at all. ${h}`, [{ file: '(built CSS)', rule: 'NO_DESIGN_TOKENS', description: 'Colors are hard-coded; no CSS custom properties are defined.', severity: 'LOW' }], evidence);
    if (defs.size > 0) return put('MNT-01.2', 'FAIL', `Custom properties are defined (${defs.size}) but used only ${uses} time(s) (< ${TOKEN_MIN_USES}). ${h}`, [{ file: '(built CSS)', rule: 'TOKENS_UNDERUSED', description: `var() used ${uses} time(s).`, severity: 'LOW' }], evidence);
    put('MNT-01.2', 'N/A', `Built CSS has neither custom properties nor hard-coded colors to tokenize. ${h}`, [], evidence);
  }

  // ---- SEC-04.2 XSS hygiene -------------------------------------------------------------------
  evalXss(ctx, put) {
    const issues = [];
    const csp = [];
    for (const p of ctx.pages) {
      for (const h of p.inlineHandlers) issues.push({ file: p.rel, rule: 'INLINE_EVENT_HANDLER', description: `Inline event handler ${h}.`, severity: 'HIGH' });
      for (const u of p.scriptUrls) issues.push({ file: p.rel, rule: 'SCRIPT_URL', description: `Script-scheme URL ${u}.`, severity: 'HIGH' });
      if (p.csp.length) csp.push({ page: p.rel, policy: p.csp[0] });
    }
    const evidence = { meta_csp_pages: csp.length, meta_csp: cap(csp, 10), note: 'Header-based CSP is evaluated by SEC-02.1, not here.' };
    const scope = 'Built-HTML hygiene: no inline on* handlers and no javascript:/vbscript:/data:text/html URLs (server-side output encoding is not observable in a static build).';
    if (issues.length) return put('SEC-04.2', 'FAIL', `${issues.length} XSS-prone construct(s) in built HTML. ${scope}`, issues, evidence);
    put('SEC-04.2', 'PASS', `${ctx.pages.length} page(s) clean. ${scope}`, [], evidence);
  }
}

function srcsetUrls(srcset) {
  if (!srcset) return [];
  return String(srcset).split(',').map(s => s.trim().split(/\s+/)[0]).filter(Boolean);
}

function schemaContext(c) {
  const ok = v => typeof v === 'string' && /^https?:\/\/schema\.org\/?$/i.test(v.trim());
  if (ok(c)) return true;
  if (Array.isArray(c)) return c.some(x => ok(x) || (x && typeof x === 'object' && ok(x['@vocab'])));
  return !!(c && typeof c === 'object' && ok(c['@vocab']));
}

module.exports = {
  RenderedSiteProbe,
  SHARED_WITH_SOURCE_PROBES,
  PRODUCED_CONTROLS,
  AXE_RULE_MAP,
  LIMITS,
  TITLE_RANGE,
  DESCRIPTION_RANGE,
  _internals: { parseRobots, robotsDisallows, robotsPatternMatches, stripCssComments, detectImageFormat, minificationStats, looksUnminified, cssRules, significantWords }
};
