/**
 * Castle Security & Quality Gate — Deploy Configuration Native Probe
 *
 * Reads the deploy configuration that ships with a static/hybrid site (Astro on Vercel,
 * Netlify or any host that honours `public/_headers`) and turns it into CQS evidence:
 *
 * - SEC-02.1 .. SEC-02.6  security response headers, validated per route pattern
 * - SEC-01.2              HTTP→HTTPS (platform-enforced + HSTS; plaintext redirects fail)
 * - PER-05.1              Cache-Control for fingerprinted assets vs HTML
 * - SEC-05.3              version disclosure through configured headers
 * - Server-surface classification, used to mark server-only controls N/A honestly
 *   (SEC-03.1, SEC-03.2, SEC-04.3, SEC-04.4, SEC-04.5, REL-01.1, REL-01.2)
 *
 * Safety: this probe only READS files of the scanned tree. Nothing is ever required,
 * imported or executed: JSON is parsed with JSON.parse, TOML and `_headers` with small
 * line parsers, and `astro.config.*` is inspected as text with conservative regexes.
 * Every decision records a human-readable `details` and the files it came from.
 * A config that cannot be parsed never counts as absent: it is reported as an integrity
 * issue (the scan becomes incomplete) and the affected controls stay UNEXECUTED.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { BaseAnalyzer, DEFAULT_IGNORED_DIRS } = require('./base-analyzer');
const { validatePathWithinWorkspace } = require('./security-guard');

const PROBE_NAME = 'CastleDeployConfigProbe';
const EVIDENCE_KIND = 'static_deploy_config';

const HEADER_CONTROLS = ['SEC-02.1', 'SEC-02.2', 'SEC-02.3', 'SEC-02.4', 'SEC-02.5', 'SEC-02.6'];
const SERVER_ONLY_CONTROLS = ['SEC-03.1', 'SEC-04.3', 'SEC-04.4', 'SEC-04.5', 'REL-01.1', 'REL-01.2'];

const HSTS_MIN_MAX_AGE = 31536000; // CQS SEC-02.2: max-age >= 31536000; includeSubDomains
const LONG_CACHE_MIN_MAX_AGE = 31536000;
const STRICT_REFERRER_POLICIES = new Set(['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin']);
const REQUIRED_PERMISSIONS = ['camera', 'microphone', 'geolocation'];
const SCRIPT_DIRECTIVES = ['default-src', 'script-src', 'script-src-elem', 'script-src-attr'];
const WILDCARD_SCHEME_SOURCES = new Set(['*', 'http:', 'https:', 'data:', 'blob:', 'filesystem:', 'ws:', 'wss:']);

const SERVER_FRAMEWORK_DEPS = ['express', 'fastify', 'koa', 'hapi', '@hapi/hapi', 'next', 'nuxt', '@sveltejs/kit',
  '@remix-run/node', '@remix-run/serve', '@nestjs/core', 'hono', 'socket.io', '@astrojs/node'];

const SCAN_EXTENSIONS = ['.json', '.toml', '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx',
  '.astro', '.html', '.htm', '.vue', '.svelte', '.mdx', '.py', '.go', '.rb', '_headers', '_redirects'];
const ASTRO_CONFIG_NAMES = ['astro.config.mjs', 'astro.config.js', 'astro.config.ts', 'astro.config.mts', 'astro.config.cjs', 'astro.config.cts'];
const CODE_EXT = /\.(m?[jt]s|c[jt]s|[jt]sx|py|go|rb)$/i;
const MARKUP_EXT = /\.(astro|html?|[jt]sx|vue|svelte|mdx)$/i;

class DeployConfigProbe extends BaseAnalyzer {
  constructor() {
    super(PROBE_NAME, '1.0.0');
  }

  analyze(targetDir, options = {}) {
    let root;
    try { root = fs.realpathSync(path.resolve(targetDir)); } catch (e) { root = path.resolve(targetDir); }

    const ignoredDirs = new Set([...DEFAULT_IGNORED_DIRS, '.vercel', '.netlify', '.astro']);
    const files = this.discoverFiles(targetDir, { ...options, ignoredDirs, allowedExtensions: SCAN_EXTENSIONS });
    const byRel = new Map();
    for (const abs of files) byRel.set(toPosix(path.relative(root, abs)), abs);

    const ctx = {
      root,
      byRel,
      inspected: new Set(),
      parseErrors: [],
      notes: []
    };
    const cache = new Map();
    const read = (rel) => {
      if (cache.has(rel)) return cache.get(rel);
      const abs = byRel.get(rel);
      if (!abs) return null;
      const content = this.safeReadFile(abs);
      cache.set(rel, content);
      if (content === null) return null; // already recorded as an integrity issue
      ctx.inspected.add(rel);
      return content;
    };
    const malformed = (rel, reason) => {
      ctx.parseErrors.push({ file: rel, reason });
      this._integrityIssues.push({ type: 'MALFORMED_DEPLOY_CONFIG', limit: null, path: byRel.get(rel) || rel, probe: this.name, reason });
    };

    // ---------------------------------------------------------------- read configs
    const pkg = readPackageJson(read, malformed);
    const vercel = readVercelJson(read, malformed);
    const netlify = readNetlifyToml(read, malformed);
    const headersFile = readHeadersFile(read, malformed, 'public/_headers');
    const redirectsFile = readRedirectsFile(read, 'public/_redirects');
    const astro = readAstroConfig(read, pkg);
    const vercelProjectLinked = detectVercelProjectLink(root, ctx);

    // ---------------------------------------------------------------- platform
    const adapter = astro.adapter;
    const platform = {
      vercel: vercel.present || vercelProjectLinked || adapter === 'vercel',
      netlify: netlify.present || adapter === 'netlify',
      // Positive detection from deploy files only (used for platform-enforced HTTPS).
      vercelByFile: vercel.present || vercelProjectLinked,
      netlifyByFile: netlify.present,
      evidence: []
    };
    if (vercel.present) platform.evidence.push('vercel.json');
    if (vercelProjectLinked) platform.evidence.push('.vercel/project.json');
    if (netlify.present) platform.evidence.push('netlify.toml');
    if (adapter) platform.evidence.push(`astro adapter @astrojs/${adapter} (${astro.files.join(', ')})`);
    const platformByFile = platform.vercelByFile || platform.netlifyByFile;
    const anyPlatform = platform.vercel || platform.netlify;

    // ---------------------------------------------------------------- server surface
    const surface = classifySurface({ ctx, read, pkg, vercel, netlify, astro });

    // ---------------------------------------------------------------- header targets
    const targets = [];
    if (platform.vercel) {
      targets.push({ platform: 'vercel', ok: !vercel.malformed, files: vercel.present ? ['vercel.json'] : [], rules: vercel.rules });
    }
    if (platform.netlify) {
      const rules = netlify.rules.concat(headersFile.rules);
      const tfiles = [];
      if (netlify.present) tfiles.push('netlify.toml');
      if (headersFile.present) tfiles.push('public/_headers');
      targets.push({ platform: 'netlify', ok: !netlify.malformed && !headersFile.malformed, files: tfiles, rules });
    }
    if (!platform.vercel && !platform.netlify) {
      targets.push({ platform: 'generic (_headers host)', ok: !headersFile.malformed, files: headersFile.present ? ['public/_headers'] : [], rules: headersFile.rules });
    } else if (headersFile.present && !platform.netlify) {
      ctx.notes.push('public/_headers is ignored by Vercel (it only reads vercel.json headers); its rules were not counted for the Vercel deployment.');
    }
    const totalRules = targets.reduce((n, t) => n + t.rules.length, 0);
    const configFiles = Array.from(new Set(targets.flatMap(t => t.files)));

    const serverHeaderText = surface.serverFiles.map(rel => ({ rel, text: (read(rel) || '').toLowerCase() }));
    const serverCodeMentions = (headerKey) => serverHeaderText.filter(f => f.text.includes(headerKey)).map(f => f.rel);

    const shared = { targets, totalRules, configFiles, surface, serverCodeMentions, astro, notes: ctx.notes };

    const controls = {};

    // ---------------------------------------------------------------- SEC-02.x
    controls['SEC-02.1'] = evaluateHeaderControl(shared, 'content-security-policy', validateCsp, {
      label: 'Content-Security-Policy',
      alternative: () => astro.csp
        ? { reason: `astro config enables Astro's CSP feature (${astro.files.join(', ')}), which emits a <meta http-equiv="Content-Security-Policy"> in rendered pages; that must be confirmed by a rendered-page sensor.`, files: astro.files }
        : null
    });
    controls['SEC-02.2'] = evaluateHeaderControl(shared, 'strict-transport-security', validateHsts, { label: 'Strict-Transport-Security' });
    controls['SEC-02.3'] = evaluateFrameControl(shared);
    controls['SEC-02.4'] = evaluateHeaderControl(shared, 'x-content-type-options', validateNosniff, { label: 'X-Content-Type-Options' });
    controls['SEC-02.5'] = evaluateHeaderControl(shared, 'referrer-policy', validateReferrerPolicy, { label: 'Referrer-Policy' });
    controls['SEC-02.6'] = evaluateHeaderControl(shared, 'permissions-policy', validatePermissionsPolicy, { label: 'Permissions-Policy' });

    // Netlify header rules apply to static responses only, not to function/SSR responses.
    if (platform.netlify && surface.kind !== 'static') {
      for (const id of HEADER_CONTROLS) {
        if (controls[id].status === 'PASS') {
          controls[id] = unexecuted(`${controls[id].details} However Netlify header rules (netlify.toml / _headers) are not applied to function or SSR responses, and this site has a server surface (${surface.reasons.join('; ')}); those responses need dedicated evidence.`, controls[id].source_files);
        }
      }
    }

    // ---------------------------------------------------------------- SEC-01.2
    controls['SEC-01.2'] = evaluateHttpsRedirect({ platform, platformByFile, vercel, netlify, redirectsFile, hsts: controls['SEC-02.2'] });

    // ---------------------------------------------------------------- PER-05.1
    controls['PER-05.1'] = evaluateCacheControl({ targets, platform, astro, configFiles });

    // ---------------------------------------------------------------- SEC-05.3
    controls['SEC-05.3'] = evaluateVersionDisclosure({ targets, anyPlatform, platform, surface, serverCodeMentions, configFiles });

    // ---------------------------------------------------------------- server-only controls
    Object.assign(controls, evaluateServerControls({ surface, read, ctx }));

    // Absence is evidence only when the whole tree was seen and there is a site to judge.
    const discoveryIssues = this._integrityIssues.filter(i => i.type !== 'MALFORMED_DEPLOY_CONFIG');
    const rels = Array.from(byRel.keys());
    const siteDetected = pkg.present || astro.present || vercel.present || netlify.present || headersFile.present ||
      rels.some(r => MARKUP_EXT.test(r) || /^(public|src\/pages)\//.test(r));
    for (const id of Object.keys(controls)) {
      const c = controls[id];
      if (discoveryIssues.length > 0 && (c.status !== 'FAIL' || c.basis === 'absence')) {
        controls[id] = unexecuted(`The source tree scan was incomplete (${Array.from(new Set(discoveryIssues.map(i => i.type))).join(', ')}), so the deploy configuration may not have been fully seen. Previous evaluation: ${c.details}`, c.source_files);
      } else if (!siteDetected && c.basis === 'absence') {
        controls[id] = unexecuted(`No deployable web site detected (no package.json, astro config, deploy config, markup files, public/ or src/pages/), so missing headers cannot be attributed to a shipped site. Previous evaluation: ${c.details}`, c.source_files);
      }
    }

    // Any malformed deploy file makes every control that depends on it unprovable.
    if (ctx.parseErrors.length > 0) {
      const why = ctx.parseErrors.map(e => `${e.file}: ${e.reason}`).join('; ');
      for (const id of Object.keys(controls)) {
        if (controls[id].status === 'PASS' || controls[id].status === 'N/A' || controls[id].basis === 'absence') {
          controls[id] = unexecuted(`Deploy configuration could not be parsed (${why}); the configuration that will actually ship is unknown, so this control cannot be proven. Previous evaluation: ${controls[id].details}`, ctx.parseErrors.map(e => e.file));
        }
      }
    }

    return {
      scanned_files_count: ctx.inspected.size,
      controls,
      gate_evidence: {},
      findings: {
        platform: { vercel: platform.vercel, netlify: platform.netlify, evidence: platform.evidence },
        server_surface: { kind: surface.kind, reasons: surface.reasons, server_files: surface.serverFiles },
        astro: { config_files: astro.files, output: astro.output, adapter: astro.adapter, csp: astro.csp },
        header_rules: targets.map(t => ({ platform: t.platform, files: t.files, rules: t.rules.map(r => ({ file: r.file, source: r.source, catch_all: r.catchAll, conditional: r.conditional, headers: r.headers.map(h => h.remove ? `!${h.key}` : h.key) })) })),
        vercel: vercel.present ? { cleanUrls: vercel.cleanUrls, trailingSlash: vercel.trailingSlash, redirects: vercel.redirects.length, rewrites: vercel.rewrites.length } : null,
        forms: surface.forms,
        parse_errors: ctx.parseErrors,
        notes: ctx.notes,
        files_inspected: Array.from(ctx.inspected).sort()
      }
    };
  }
}

// =============================================================================
// Result helpers
// =============================================================================

function pass(details, files, extra) {
  return { status: 'PASS', type: 'automatic', evidence_kind: EVIDENCE_KIND, details, source_files: uniq(files), findings: [], ...(extra || {}) };
}
function fail(details, files, findings) {
  return { status: 'FAIL', type: 'automatic', evidence_kind: EVIDENCE_KIND, details, source_files: uniq(files), findings: findings || [] };
}
/** A FAIL concluded from the absence of a rule: only valid when the whole tree was seen. */
function absenceFail(details, files, findings) {
  return { ...fail(details, files, findings), basis: 'absence' };
}
function unexecuted(details, files) {
  return { status: 'UNEXECUTED', unexecuted: true, evidence_kind: EVIDENCE_KIND, details, source_files: uniq(files), findings: [] };
}
function notApplicable(reason, details, files) {
  return { status: 'N/A', not_applicable: true, type: 'automatic', evidence_kind: EVIDENCE_KIND, na_reason: reason, details, source_files: uniq(files), findings: [] };
}
const RANK = { 'N/A': 1, PASS: 2, UNEXECUTED: 3, FAIL: 4 };
function worst(results) {
  return results.reduce((a, b) => (RANK[b.status] > RANK[a.status] ? b : a));
}
function uniq(arr) { return Array.from(new Set((arr || []).filter(Boolean))).sort(); }
function toPosix(p) { return p.split(path.sep).join('/'); }

// =============================================================================
// Config readers (text only — never executed)
// =============================================================================

function readPackageJson(read, malformed) {
  const text = read('package.json');
  const out = { present: text !== null, deps: {} };
  if (text === null) return out;
  try {
    const pkg = JSON.parse(text);
    if (pkg && typeof pkg === 'object') {
      for (const key of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
        if (pkg[key] && typeof pkg[key] === 'object') Object.assign(out.deps, pkg[key]);
      }
    }
  } catch (e) {
    malformed('package.json', `invalid JSON (${e.message})`);
    out.malformed = true;
  }
  return out;
}

function readVercelJson(read, malformed) {
  const out = { present: false, malformed: false, rules: [], redirects: [], rewrites: [], functions: false, builds: [], crons: false, cleanUrls: undefined, trailingSlash: undefined, externalRewrites: [] };
  const text = read('vercel.json');
  if (text === null) return out;
  out.present = true;
  let cfg;
  try { cfg = JSON.parse(text); } catch (e) {
    out.malformed = true;
    malformed('vercel.json', `invalid JSON (${e.message})`);
    return out;
  }
  const bad = (reason) => { out.malformed = true; malformed('vercel.json', reason); };
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) { bad('top level must be a JSON object'); return out; }

  out.cleanUrls = cfg.cleanUrls;
  out.trailingSlash = cfg.trailingSlash;
  out.functions = !!(cfg.functions && typeof cfg.functions === 'object' && Object.keys(cfg.functions).length);
  out.crons = Array.isArray(cfg.crons) && cfg.crons.length > 0;

  if (cfg.headers !== undefined) {
    if (!Array.isArray(cfg.headers)) bad('"headers" must be an array');
    else cfg.headers.forEach((entry, i) => {
      if (!entry || typeof entry.source !== 'string' || !Array.isArray(entry.headers)) { bad(`headers[${i}] must have a string "source" and a "headers" array`); return; }
      const headers = [];
      for (const [j, h] of entry.headers.entries()) {
        if (!h || typeof h.key !== 'string' || typeof h.value !== 'string') { bad(`headers[${i}].headers[${j}] must have string "key" and "value"`); return; }
        headers.push({ key: h.key.trim().toLowerCase(), value: h.value.trim() });
      }
      const conditional = (Array.isArray(entry.has) && entry.has.length > 0) || (Array.isArray(entry.missing) && entry.missing.length > 0);
      out.rules.push({ file: 'vercel.json', source: entry.source, catchAll: isVercelCatchAll(entry.source), conditional, headers });
    });
  }
  for (const key of ['redirects', 'rewrites']) {
    if (cfg[key] === undefined) continue;
    if (!Array.isArray(cfg[key])) { bad(`"${key}" must be an array`); continue; }
    cfg[key].forEach((r, i) => {
      if (!r || typeof r.source !== 'string' || typeof r.destination !== 'string') { bad(`${key}[${i}] must have string "source" and "destination"`); return; }
      out[key].push({ source: r.source, destination: r.destination });
    });
  }
  out.externalRewrites = out.rewrites.filter(r => /^(https?:)?\/\//i.test(r.destination));
  if (cfg.routes !== undefined) {
    if (!Array.isArray(cfg.routes)) bad('"routes" must be an array');
    else cfg.routes.forEach((r, i) => {
      if (!r || typeof r !== 'object') { bad(`routes[${i}] must be an object`); return; }
      if (r.handle !== undefined) return;
      if (typeof r.src !== 'string') { bad(`routes[${i}] must have a string "src"`); return; }
      if (r.headers !== undefined) {
        if (!r.headers || typeof r.headers !== 'object' || Array.isArray(r.headers)) { bad(`routes[${i}].headers must be an object`); return; }
        const headers = [];
        for (const [k, v] of Object.entries(r.headers)) {
          if (typeof v !== 'string') { bad(`routes[${i}].headers["${k}"] must be a string`); return; }
          headers.push({ key: k.trim().toLowerCase(), value: v.trim() });
        }
        const conditional = !!(r.has || r.missing || r.methods);
        out.rules.push({ file: 'vercel.json', source: r.src, catchAll: isRegexCatchAll(r.src), conditional, headers });
      }
      if (typeof r.dest === 'string') {
        if (/^(https?:)?\/\//i.test(r.dest)) out.externalRewrites.push({ source: r.src, destination: r.dest });
        if ([301, 302, 303, 307, 308].includes(r.status)) out.redirects.push({ source: r.src, destination: r.dest });
        else out.rewrites.push({ source: r.src, destination: r.dest });
      }
      if (r.headers && typeof r.headers.Location === 'string') out.redirects.push({ source: r.src, destination: r.headers.Location });
    });
  }
  if (cfg.builds !== undefined) {
    if (!Array.isArray(cfg.builds)) bad('"builds" must be an array');
    else out.builds = cfg.builds.map(b => (b && typeof b.use === 'string') ? b.use : String(b && b.use));
  }
  return out;
}

function isVercelCatchAll(source) {
  const s = String(source).trim();
  return /^\/\(\.\*\)\??$/.test(s) ||
    /^\/:[A-Za-z_][A-Za-z0-9_]*\*$/.test(s) ||
    /^\/:[A-Za-z_][A-Za-z0-9_]*\(\.\*\)\??$/.test(s);
}
function isRegexCatchAll(src) {
  const s = String(src).trim().replace(/^\^/, '').replace(/\$$/, '');
  return /^\/?\(?\.\*\)?$/.test(s);
}
function isSplatCatchAll(source) {
  return String(source).trim() === '/*';
}

/** Minimal TOML reader for netlify.toml: [[headers]] (for, [headers.values], values = {..}) and [[redirects]] (to). */
function readNetlifyToml(read, malformed) {
  const out = { present: false, malformed: false, rules: [], redirects: [], functions: false, edgeFunctions: false };
  const text = read('netlify.toml');
  if (text === null) return out;
  out.present = true;
  const bad = (line, reason) => { out.malformed = true; malformed('netlify.toml', `line ${line}: ${reason}`); };

  const lines = text.replace(/\r\n?/g, '\n').split('\n');
  let section = 'root';
  let rule = null;
  let redirect = null;
  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const trimmed = lines[i].trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    if (trimmed.startsWith('[')) {
      const header = trimmed.replace(/\s*#.*$/, '');
      if (header === '[[headers]]') { section = 'headers'; rule = { file: 'netlify.toml', source: null, line: lineNo, headers: [] }; out.rules.push(rule); continue; }
      if (header === '[headers.values]') {
        if (!rule) { bad(lineNo, '[headers.values] without a preceding [[headers]]'); continue; }
        section = 'headers.values'; continue;
      }
      if (header === '[[redirects]]') { section = 'redirects'; redirect = {}; out.redirects.push(redirect); continue; }
      if (/^\[\s*functions\b/.test(header)) out.functions = true;
      if (/^\[\[\s*edge_functions\s*\]\]/.test(header)) out.edgeFunctions = true;
      if (/^\[\[?\s*[^\]]*headers/.test(header)) { bad(lineNo, `unsupported headers table "${header}"`); }
      section = 'other'; continue;
    }
    // key = value
    const kv = parseTomlKey(lines[i]);
    if (!kv) {
      if (section === 'headers' || section === 'headers.values' || section === 'redirects') bad(lineNo, 'expected key = value');
      continue;
    }
    const parsed = parseTomlValue(kv.rest, lines, i);
    if (section === 'other' || section === 'root') {
      if (parsed && parsed.endLine !== undefined) i = parsed.endLine;
      continue;
    }
    if (!parsed || parsed.error) { bad(lineNo, parsed && parsed.error ? parsed.error : 'unparseable value'); if (parsed && parsed.endLine !== undefined) i = parsed.endLine; continue; }
    i = parsed.endLine;
    if (section === 'headers') {
      if (kv.key === 'for') {
        if (typeof parsed.value !== 'string') { bad(lineNo, '"for" must be a string'); continue; }
        rule.source = parsed.value;
      } else if (kv.key === 'values') {
        if (!parsed.table) { bad(lineNo, '"values" must be an inline table'); continue; }
        for (const [k, v] of Object.entries(parsed.table)) rule.headers.push({ key: k.toLowerCase(), value: normalizeMultiline(v) });
      } else {
        bad(lineNo, `unsupported key "${kv.key}" in [[headers]]`);
      }
    } else if (section === 'headers.values') {
      if (typeof parsed.value !== 'string') { bad(lineNo, `header "${kv.key}" must be a string`); continue; }
      rule.headers.push({ key: kv.key.toLowerCase(), value: normalizeMultiline(parsed.value) });
    } else if (section === 'redirects') {
      if (typeof parsed.value === 'string') redirect[kv.key] = parsed.value;
      else if (parsed.raw !== undefined) redirect[kv.key] = parsed.raw;
    }
  }
  for (const r of out.rules) {
    if (typeof r.source !== 'string') { bad(r.line, '[[headers]] without a "for" path'); continue; }
    r.catchAll = isSplatCatchAll(r.source);
    r.conditional = false;
  }
  out.rules = out.rules.filter(r => typeof r.source === 'string');
  return out;
}

function normalizeMultiline(v) { return String(v).replace(/\s*\n\s*/g, ' ').trim(); }

function parseTomlKey(line) {
  const m = /^\s*("([^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_-]+)\s*=\s*(.*)$/.exec(line);
  if (!m) return null;
  let key = m[1];
  if (key.startsWith('"')) key = JSON.parse(key);
  else if (key.startsWith("'")) key = key.slice(1, -1);
  return { key, rest: m[3] };
}

/** Parses a TOML value starting at `text` (rest of line i). Returns { value|table|raw, endLine } or { error }. */
function parseTomlValue(text, lines, i) {
  const t = text.trimStart();
  const tail = (rest, endLine, result) => {
    const r = rest.trim();
    if (r !== '' && !r.startsWith('#')) return { error: `unexpected text after value: "${r.slice(0, 40)}"`, endLine };
    return { ...result, endLine };
  };
  for (const q of ['"""', "'''"]) {
    if (t.startsWith(q)) {
      let buf = t.slice(3);
      let line = i;
      let idx = buf.indexOf(q);
      while (idx === -1) {
        line++;
        if (line >= lines.length) return { error: `unterminated ${q} string`, endLine: lines.length - 1 };
        buf += '\n' + lines[line];
        idx = buf.indexOf(q);
      }
      let value = buf.slice(0, idx).replace(/^\n/, '');
      if (q === '"""') value = unescapeBasic(value.replace(/\\\n\s*/g, ''));
      return tail(buf.slice(idx + 3), line, { value });
    }
  }
  if (t.startsWith('"')) {
    const m = /^"((?:[^"\\]|\\.)*)"/.exec(t);
    if (!m) return { error: 'unterminated string', endLine: i };
    return tail(t.slice(m[0].length), i, { value: unescapeBasic(m[1]) });
  }
  if (t.startsWith("'")) {
    const end = t.indexOf("'", 1);
    if (end === -1) return { error: 'unterminated string', endLine: i };
    return tail(t.slice(end + 1), i, { value: t.slice(1, end) });
  }
  if (t.startsWith('{')) {
    const table = {};
    let rest = t.slice(1);
    for (;;) {
      rest = rest.trimStart();
      if (rest.startsWith('}')) return tail(rest.slice(1), i, { table });
      const km = /^("((?:[^"\\]|\\.)*)"|'([^']*)'|[A-Za-z0-9_-]+)\s*=\s*/.exec(rest);
      if (!km) return { error: 'malformed inline table', endLine: i };
      const key = km[2] !== undefined ? unescapeBasic(km[2]) : (km[3] !== undefined ? km[3] : km[1]);
      rest = rest.slice(km[0].length);
      const vm = /^"((?:[^"\\]|\\.)*)"|^'([^']*)'/.exec(rest);
      if (!vm) return { error: `inline table value for "${key}" must be a single-line string`, endLine: i };
      table[key] = vm[1] !== undefined ? unescapeBasic(vm[1]) : vm[2];
      rest = rest.slice(vm[0].length).trimStart();
      if (rest.startsWith(',')) rest = rest.slice(1);
    }
  }
  // number / boolean / array / date: not a header value; keep raw for non-header sections.
  if (t.startsWith('[')) {
    // Possibly multi-line array: skip to the closing bracket line (only used outside header tables).
    let depth = 0, line = i, buf = t;
    for (;;) {
      for (const ch of buf) { if (ch === '[') depth++; else if (ch === ']') depth--; }
      if (depth <= 0 || line + 1 >= lines.length) break;
      line++; buf = lines[line];
    }
    return { raw: t, endLine: line };
  }
  return { raw: t.replace(/\s*#.*$/, ''), endLine: i };
}

function unescapeBasic(s) {
  return s.replace(/\\(["\\btnfr]|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})/g, (m, e) => {
    switch (e[0]) {
      case '"': return '"'; case '\\': return '\\'; case 'b': return '\b'; case 't': return '\t';
      case 'n': return '\n'; case 'f': return '\f'; case 'r': return '\r';
      default: return String.fromCodePoint(parseInt(e.slice(1), 16));
    }
  });
}

/** `_headers` (Netlify / Cloudflare Pages): unindented path lines, indented `Name: value` lines, `! Name` removes. */
function readHeadersFile(read, malformed, rel) {
  const out = { present: false, malformed: false, rules: [] };
  const text = read(rel);
  if (text === null) return out;
  out.present = true;
  const lines = text.replace(/\r\n?/g, '\n').split('\n');
  let current = null;
  lines.forEach((line, i) => {
    if (/^\s*$/.test(line) || /^\s*#/.test(line)) return;
    if (/^\s/.test(line)) {
      if (!current) { out.malformed = true; malformed(rel, `line ${i + 1}: header line before any path`); return; }
      const rm = /^\s+!\s*([A-Za-z0-9-]+)\s*$/.exec(line);
      if (rm) { current.headers.push({ key: rm[1].toLowerCase(), value: '', remove: true }); return; }
      const m = /^\s+([A-Za-z0-9-]+)\s*:\s*(.*)$/.exec(line);
      if (!m) { out.malformed = true; malformed(rel, `line ${i + 1}: expected "Name: value"`); return; }
      current.headers.push({ key: m[1].toLowerCase(), value: m[2].trim() });
      return;
    }
    current = { file: rel, source: line.trim(), catchAll: isSplatCatchAll(line), conditional: false, headers: [] };
    out.rules.push(current);
  });
  return out;
}

function readRedirectsFile(read, rel) {
  const out = { present: false, rules: [] };
  const text = read(rel);
  if (text === null) return out;
  out.present = true;
  text.replace(/\r\n?/g, '\n').split('\n').forEach((line) => {
    const t = line.trim();
    if (!t || t.startsWith('#')) return;
    const parts = t.split(/\s+/);
    if (parts.length >= 2) out.rules.push({ source: parts[0], destination: parts[1], status: parts[2] || '301' });
  });
  return out;
}

/** astro.config.* inspected as TEXT. Never required, imported or evaluated. */
function readAstroConfig(read, pkg) {
  const out = { present: false, files: [], output: undefined, outputUncertain: false, outputReasons: [], adapter: null, adapterPackage: null, csp: false, inPackage: !!(pkg.deps && pkg.deps.astro) };
  const outputs = new Set();
  for (const name of ASTRO_CONFIG_NAMES) {
    const text = read(name);
    if (text === null) continue;
    out.present = true;
    out.files.push(name);
    const literal = /\boutput\s*:\s*(['"`])([A-Za-z]+)\1/g;
    let m, literalCount = 0;
    while ((m = literal.exec(text)) !== null) { outputs.add(m[2].toLowerCase()); literalCount++; }
    const anyOutput = (text.match(/\boutput\s*:\s*(?!\{)/g) || []).length;
    if (anyOutput > literalCount) { out.outputUncertain = true; out.outputReasons.push(`${name}: "output" is set by a non-literal expression`); }
    if (/\bsrcDir\s*:/.test(text)) { out.outputUncertain = true; out.outputReasons.push(`${name}: custom srcDir, so routes may live outside src/pages`); }
    if (/\.\.\.\s*[A-Za-z_$(]/.test(text)) { out.outputUncertain = true; out.outputReasons.push(`${name}: config uses object spread, so options may come from elsewhere`); }
    const adapterImport = /\bfrom\s+['"](@astrojs\/(vercel|netlify|node|cloudflare|deno)[^'"]*)['"]/.exec(text) ||
      /require\(\s*['"](@astrojs\/(vercel|netlify|node|cloudflare|deno)[^'"]*)['"]\s*\)/.exec(text);
    if (/\badapter\s*:/.test(text)) {
      out.adapter = adapterImport ? adapterImport[2] : 'unknown';
      out.adapterPackage = adapterImport ? adapterImport[1] : null;
    }
    if (/\bcsp\s*:\s*(true|\{)/.test(text)) out.csp = true;
  }
  if (outputs.size > 1) { out.outputUncertain = true; out.outputReasons.push(`conflicting output values: ${Array.from(outputs).join(', ')}`); }
  out.output = outputs.size === 1 ? Array.from(outputs)[0] : (outputs.size === 0 ? undefined : 'conflicting');
  return out;
}

function detectVercelProjectLink(root, ctx) {
  const p = path.join(root, '.vercel', 'project.json');
  try {
    const lst = fs.lstatSync(p);
    if (!lst.isFile()) return false;
    const containment = validatePathWithinWorkspace(root, p);
    if (!containment.safe) return false;
    if (lst.size > 64 * 1024) return false;
    const data = JSON.parse(fs.readFileSync(p, 'utf8'));
    if (data && typeof data.projectId === 'string') { ctx.inspected.add('.vercel/project.json'); return true; }
    ctx.notes.push('.vercel/project.json present but has no projectId; not counted as Vercel detection.');
  } catch (e) { /* absent or unreadable: not a positive detection */ }
  return false;
}

// =============================================================================
// Server surface
// =============================================================================

function classifySurface({ ctx, read, pkg, vercel, netlify, astro }) {
  const reasons = [];
  const serverFiles = [];
  const rels = Array.from(ctx.byRel.keys());

  for (const rel of rels) {
    if (/^src\/pages\/api\//.test(rel)) { serverFiles.push(rel); continue; }
    if (/^api\//.test(rel) && CODE_EXT.test(rel)) { serverFiles.push(rel); continue; }
    if (/^netlify\/(edge-)?functions\//.test(rel) && CODE_EXT.test(rel)) { serverFiles.push(rel); continue; }
    if (/^src\/middleware(\.[cm]?[jt]s|\/index\.[cm]?[jt]s)$/.test(rel)) { serverFiles.push(rel); continue; }
  }
  if (serverFiles.some(f => f.startsWith('src/pages/api/'))) reasons.push('src/pages/api/ routes present');
  if (serverFiles.some(f => f.startsWith('api/'))) reasons.push('api/ serverless functions present');
  if (serverFiles.some(f => f.startsWith('netlify/'))) reasons.push('netlify functions present');
  if (serverFiles.some(f => f.startsWith('src/middleware'))) reasons.push('src/middleware present');

  // On-demand pages (export const prerender = false) are server routes even with output static.
  for (const rel of rels) {
    if (!/^src\/pages\//.test(rel) || rel.startsWith('src/pages/api/')) continue;
    if (!/\.(astro|[cm]?[jt]s)$/.test(rel)) continue;
    const text = read(rel);
    if (text && /export\s+const\s+prerender\s*=\s*false/.test(text)) {
      serverFiles.push(rel);
      reasons.push(`${rel} opts out of prerendering`);
    }
  }

  const astroDetected = astro.present || astro.inPackage;
  if (!astroDetected) reasons.push('no Astro project detected (no astro.config.* and no "astro" dependency), so static output cannot be proven');
  if (astro.outputUncertain) reasons.push(...astro.outputReasons);
  if (astro.output && astro.output !== 'static') reasons.push(`astro output "${astro.output}" (${astro.files.join(', ')})`);
  if (astro.adapter === 'node') reasons.push('@astrojs/node adapter configured');
  if (vercel.functions) reasons.push('vercel.json declares "functions"');
  if (vercel.crons) reasons.push('vercel.json declares "crons"');
  if (vercel.builds.some(b => b !== '@vercel/static')) reasons.push(`vercel.json builds use ${vercel.builds.filter(b => b !== '@vercel/static').join(', ')}`);
  if (vercel.externalRewrites.length) reasons.push(`vercel.json proxies to external origins (${vercel.externalRewrites.map(r => r.destination).slice(0, 3).join(', ')})`);
  if (netlify.functions) reasons.push('netlify.toml configures [functions]');
  if (netlify.edgeFunctions) reasons.push('netlify.toml configures edge_functions');
  const serverDeps = SERVER_FRAMEWORK_DEPS.filter(d => pkg.deps && Object.prototype.hasOwnProperty.call(pkg.deps, d));
  if (serverDeps.length) reasons.push(`server framework dependencies: ${serverDeps.join(', ')}`);
  if (vercel.malformed || netlify.malformed || pkg.malformed) reasons.push('a deploy/package configuration file could not be parsed');

  // Forms (SEC-03.2): any form that submits to a backend keeps bot mitigation applicable.
  const forms = [];
  let scriptPosts = [];
  for (const rel of rels) {
    if (!/^(src|public)\//.test(rel)) continue;
    if (MARKUP_EXT.test(rel)) {
      const text = read(rel);
      if (!text) continue;
      const re = /<form\b([^>]{0,4000})>/gi;
      let m;
      while ((m = re.exec(text)) !== null) forms.push({ file: rel, ...classifyForm(m[1]) });
    }
    if (/\.(astro|html?|[cm]?[jt]sx?|vue|svelte)$/.test(rel)) {
      const text = read(rel);
      if (text && /(fetch\s*\(|XMLHttpRequest|sendBeacon|axios)/.test(text) && /method\s*:\s*['"`]post['"`]|\.post\s*\(|sendBeacon/i.test(text)) scriptPosts.push(rel);
    }
  }
  scriptPosts = uniq(scriptPosts);

  const positiveServer = serverFiles.length > 0 || (astro.output && astro.output !== 'static' && astro.output !== 'conflicting') ||
    astro.adapter === 'node' || vercel.functions || vercel.crons || vercel.builds.some(b => b !== '@vercel/static') ||
    vercel.externalRewrites.length > 0 || netlify.functions || netlify.edgeFunctions || serverDeps.length > 0;
  const kind = reasons.length === 0 ? 'static' : (positiveServer ? 'server' : 'unknown');
  return { kind, reasons, serverFiles: uniq(serverFiles), forms, scriptPosts, astroDetected };
}

function classifyForm(attrs) {
  const get = (name) => {
    const m = new RegExp(`(?:^|\\s)${name}\\s*=\\s*("([^"]*)"|'([^']*)'|\\{([^}]*)\\}|([^\\s>]+))`, 'i').exec(attrs);
    if (!m) return undefined;
    if (m[4] !== undefined) return { dynamic: true, value: m[4] };
    return { value: m[2] !== undefined ? m[2] : (m[3] !== undefined ? m[3] : m[5]) };
  };
  const action = get('action');
  const method = get('method');
  const netlifyAttr = /(?:^|\s)(data-)?netlify(\s|=|$)/i.test(attrs);
  const reasons = [];
  if (method && method.dynamic) reasons.push('dynamic method');
  else if (method && String(method.value).toLowerCase() === 'post') reasons.push('method=post');
  if (action && action.dynamic) reasons.push('dynamic action');
  else if (action) {
    const a = String(action.value).trim();
    if (/^(https?:)?\/\//i.test(a)) reasons.push(`external action ${a}`);
    else if (/(^|\/)api\//i.test(a)) reasons.push(`api action ${a}`);
  }
  if (netlifyAttr) reasons.push('Netlify Forms backend');
  if (/(?:^|\s)hx-(post|put|patch|delete)\s*=/i.test(attrs)) reasons.push('htmx request');
  return { posts_to_backend: reasons.length > 0, reasons, action: action ? action.value : null };
}

function evaluateServerControls({ surface }) {
  const out = {};
  const files = surface.serverFiles.length ? surface.serverFiles : [];
  if (surface.kind === 'static') {
    const reason = 'static output: no server routes';
    const basis = 'Astro output is static (default or explicit), no adapter in server/hybrid mode, no src/pages/api, no api/ or Netlify functions, no src/middleware, no prerender=false pages, no server framework dependency and no external proxy rewrites.';
    for (const id of SERVER_ONLY_CONTROLS) {
      const extra = id.startsWith('REL-01') ? ' Availability is provided by the platform-managed static CDN.' : '';
      out[id] = notApplicable(reason, `${reason}. ${basis}${extra}`, ['astro.config.*', 'src/pages']);
    }
    const backendForms = surface.forms.filter(f => f.posts_to_backend);
    if (backendForms.length > 0) {
      out['SEC-03.2'] = unexecuted(`Static output, but ${backendForms.length} form(s) submit to a backend (${backendForms.slice(0, 5).map(f => `${f.file}: ${f.reasons.join(', ')}`).join('; ')}); bot/abuse mitigation for that endpoint needs dedicated evidence.`, backendForms.map(f => f.file));
    } else if (surface.forms.length > 0 && surface.scriptPosts.length > 0) {
      out['SEC-03.2'] = unexecuted(`Static output with ${surface.forms.length} form(s) and client scripts that send POST requests (${surface.scriptPosts.slice(0, 5).join(', ')}); a script-driven submission may reach a backend, so bot mitigation needs dedicated evidence.`, surface.scriptPosts.concat(surface.forms.map(f => f.file)));
    } else {
      out['SEC-03.2'] = notApplicable(reason, `${reason}, and no form submits to a backend (${surface.forms.length} form(s) found, all same-site GET without backend action). DDoS absorption is platform-managed for static CDN content.`, surface.forms.map(f => f.file));
    }
    return out;
  }
  const why = surface.kind === 'server'
    ? `server routes present; requires dedicated evidence (${surface.reasons.join('; ')})`
    : `server surface could not be classified as static; requires dedicated evidence (${surface.reasons.join('; ')})`;
  for (const id of SERVER_ONLY_CONTROLS.concat(['SEC-03.2'])) {
    out[id] = unexecuted(why.charAt(0).toUpperCase() + why.slice(1) + '.', files);
  }
  if (surface.kind === 'server') {
    out['SEC-03.1'].details += ' Not marked FAIL: rate limits can be enforced by the platform firewall outside the repository, so absence in source is not proof of absence.';
  }
  return out;
}

// =============================================================================
// Header validators
// =============================================================================

function parseCsp(value) {
  const directives = {};
  for (const part of String(value).split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const name = tokens[0].toLowerCase();
    if (directives[name] === undefined) directives[name] = tokens.slice(1); // first occurrence wins (CSP spec)
  }
  return directives;
}

function validateCsp(value) {
  const d = parseCsp(value);
  if (!d['default-src'] && !d['script-src']) return { ok: false, reason: 'no default-src or script-src directive' };
  for (const name of SCRIPT_DIRECTIVES) {
    if (d[name] && d[name].some(t => t.toLowerCase() === "'unsafe-eval'")) return { ok: false, reason: `'unsafe-eval' in ${name}` };
  }
  const scriptLists = [];
  const effective = d['script-src'] ? 'script-src' : 'default-src';
  scriptLists.push([effective, d[effective]]);
  if (d['script-src-elem']) scriptLists.push(['script-src-elem', d['script-src-elem']]);
  for (const [name, list] of scriptLists) {
    const lower = list.map(t => t.toLowerCase());
    if (lower.some(t => t.startsWith("'nonce-"))) return { ok: false, reason: `${name} uses a nonce fixed in static deploy config; a nonce must be unique per response, so a static one is replayable` };
    const hasHash = lower.some(t => /^'sha(256|384|512)-/.test(t));
    const strictDynamic = lower.includes("'strict-dynamic'");
    if (lower.includes("'unsafe-inline'") && !hasHash) return { ok: false, reason: `'unsafe-inline' in ${name} without a hash` };
    const wild = lower.filter(t => WILDCARD_SCHEME_SOURCES.has(t) || /^http:\/\//.test(t) || t === "'unsafe-hashes'");
    if (wild.length && !(strictDynamic && hasHash)) return { ok: false, reason: `wildcard or insecure script source(s) in ${name}: ${wild.join(' ')}` };
  }
  return { ok: true, reason: `${effective} restricts scripts${d['frame-ancestors'] ? `; frame-ancestors ${d['frame-ancestors'].join(' ')}` : ''}` };
}

function validateHsts(value) {
  const parts = String(value).split(';').map(s => s.trim()).filter(Boolean);
  const maxAges = parts.filter(p => /^max-age\s*=/i.test(p));
  if (maxAges.length !== 1) return { ok: false, reason: maxAges.length ? 'duplicate max-age directive' : 'missing max-age' };
  const m = /^max-age\s*=\s*"?(\d+)"?$/i.exec(maxAges[0]);
  if (!m) return { ok: false, reason: `invalid max-age "${maxAges[0]}"` };
  const age = parseInt(m[1], 10);
  if (age < HSTS_MIN_MAX_AGE) return { ok: false, reason: `max-age=${age} is below ${HSTS_MIN_MAX_AGE}` };
  if (!parts.some(p => p.toLowerCase() === 'includesubdomains')) return { ok: false, reason: 'missing includeSubDomains' };
  return { ok: true, reason: `max-age=${age}; includeSubDomains${parts.some(p => p.toLowerCase() === 'preload') ? '; preload' : ''}` };
}

function validateNosniff(value) {
  return String(value).trim().toLowerCase() === 'nosniff' ? { ok: true, reason: 'nosniff' } : { ok: false, reason: `value "${value}" is not exactly nosniff` };
}

function validateReferrerPolicy(value) {
  const tokens = String(value).split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
  if (!tokens.length) return { ok: false, reason: 'empty value' };
  const weak = tokens.filter(t => !STRICT_REFERRER_POLICIES.has(t));
  if (weak.length) return { ok: false, reason: `policy "${weak.join(', ')}" is weaker than strict-origin-when-cross-origin` };
  return { ok: true, reason: tokens.join(', ') };
}

function validatePermissionsPolicy(value) {
  const features = {};
  for (const part of String(value).split(',')) {
    const m = /^\s*([a-z0-9-]+)\s*=\s*(.*?)\s*$/i.exec(part);
    if (!m) { if (part.trim()) return { ok: false, reason: `unparseable entry "${part.trim()}"` }; continue; }
    features[m[1].toLowerCase()] = m[2];
  }
  const missing = REQUIRED_PERMISSIONS.filter(f => features[f] === undefined);
  if (missing.length) return { ok: false, reason: `no explicit delegation for ${missing.join(', ')}` };
  const open = REQUIRED_PERMISSIONS.filter(f => /(^|[\s(])\*([\s)]|$)/.test(features[f]));
  if (open.length) return { ok: false, reason: `${open.join(', ')} delegated to every origin (*)` };
  return { ok: true, reason: REQUIRED_PERMISSIONS.map(f => `${f}=${features[f]}`).join(', ') };
}

function validateFrameAncestors(list) {
  const lower = list.map(t => t.toLowerCase());
  if (lower.length === 1 && (lower[0] === "'none'" || lower[0] === "'self'")) return { ok: true, reason: `frame-ancestors ${lower[0]}` };
  return { ok: false, reason: `frame-ancestors "${list.join(' ')}" allows framing beyond 'self'` };
}

function validateXfo(value) {
  const v = String(value).trim().toUpperCase();
  return (v === 'DENY' || v === 'SAMEORIGIN') ? { ok: true, reason: `X-Frame-Options ${v}` } : { ok: false, reason: `X-Frame-Options "${value}" is not DENY or SAMEORIGIN` };
}

// =============================================================================
// Control evaluators
// =============================================================================

function describeRule(r) { return `${r.file} "${r.source}"${r.conditional ? ' (conditional has/missing)' : ''}`; }

function evaluateHeaderControl(shared, key, validator, opts) {
  const { targets, totalRules, configFiles, serverCodeMentions } = shared;
  const label = opts.label;
  if (totalRules === 0) {
    const mentions = serverCodeMentions(key);
    if (mentions.length) return unexecuted(`No ${label} in any deploy header config, but server code references it (${mentions.join(', ')}); the header may be set at runtime and needs live evidence.`, mentions);
    const alt = opts.alternative && opts.alternative();
    if (alt) return unexecuted(`No ${label} response header configured. ${alt.reason}`, alt.files);
    return absenceFail(`Site ships without security headers: no header rules found in vercel.json, netlify.toml or public/_headers, so ${label} is never sent.`, configFiles.length ? configFiles : ['vercel.json', 'netlify.toml', 'public/_headers']);
  }
  const results = targets.map(t => evaluateHeaderOnTarget(t, key, validator, label, shared, opts));
  return worst(results);
}

function evaluateHeaderOnTarget(target, key, validator, label, shared, opts) {
  const prefix = `[${target.platform}]`;
  const setting = target.rules.filter(r => r.headers.some(h => h.key === key));
  if (setting.length === 0) {
    const mentions = shared.serverCodeMentions(key);
    if (mentions.length) return unexecuted(`${prefix} ${label} is not set by ${target.files.join(', ') || 'any header rule'}, but server code references it (${mentions.join(', ')}); needs live evidence.`, mentions);
    const alt = opts.alternative && opts.alternative();
    if (alt) return unexecuted(`${prefix} ${label} is not set by ${target.files.join(', ') || 'any header rule'}. ${alt.reason}`, alt.files);
    return absenceFail(`${prefix} ${label} is not set by any header rule in ${target.files.join(', ') || 'the deploy config'}.`, target.files);
  }
  const findings = [];
  for (const r of setting) {
    for (const h of r.headers.filter(x => x.key === key)) {
      if (h.remove) { findings.push({ file: r.file, source: r.source, reason: `${label} is removed for this pattern` }); continue; }
      const v = validator(h.value);
      if (!v.ok) findings.push({ file: r.file, source: r.source, value: h.value, reason: v.reason });
    }
  }
  if (findings.length) {
    return fail(`${prefix} Invalid ${label}: ${findings.map(f => `${f.file} "${f.source}": ${f.reason}`).join('; ')}.`, findings.map(f => f.file), findings);
  }
  const covering = setting.filter(r => r.catchAll && !r.conditional);
  if (covering.length === 0) {
    return absenceFail(`${prefix} ${label} is only set for ${setting.map(describeRule).join(', ')}; no unconditional rule covers all routes (e.g. "/(.*)" on Vercel or "/*" on Netlify), so every other route ships without it.`, setting.map(r => r.file),
      setting.map(r => ({ file: r.file, source: r.source, reason: 'pattern does not cover all routes' })));
  }
  const value = covering[covering.length - 1].headers.filter(h => h.key === key).pop().value;
  return pass(`${prefix} ${label} set for all routes by ${describeRule(covering[covering.length - 1])}: ${validator(value).reason}.`, covering.map(r => r.file));
}

function evaluateFrameControl(shared) {
  const { targets, totalRules, configFiles, serverCodeMentions } = shared;
  if (totalRules === 0) {
    const mentions = serverCodeMentions('x-frame-options').concat(serverCodeMentions('frame-ancestors'));
    if (mentions.length) return unexecuted(`No X-Frame-Options / frame-ancestors in any deploy header config, but server code references them (${uniq(mentions).join(', ')}); needs live evidence.`, mentions);
    return absenceFail('Site ships without security headers: no header rules found in vercel.json, netlify.toml or public/_headers, so neither X-Frame-Options nor CSP frame-ancestors is sent.', configFiles.length ? configFiles : ['vercel.json', 'netlify.toml', 'public/_headers']);
  }
  return worst(targets.map(t => {
    const prefix = `[${t.platform}]`;
    const findings = [];
    const xfoRules = t.rules.filter(r => r.headers.some(h => h.key === 'x-frame-options'));
    const cspRules = t.rules.filter(r => r.headers.some(h => h.key === 'content-security-policy'));
    for (const r of xfoRules) for (const h of r.headers.filter(x => x.key === 'x-frame-options')) {
      if (h.remove) { findings.push({ file: r.file, source: r.source, reason: 'X-Frame-Options removed for this pattern' }); continue; }
      const v = validateXfo(h.value); if (!v.ok) findings.push({ file: r.file, source: r.source, reason: v.reason });
    }
    const cspFa = [];
    for (const r of cspRules) for (const h of r.headers.filter(x => x.key === 'content-security-policy')) {
      if (h.remove) continue;
      const fa = parseCsp(h.value)['frame-ancestors'];
      if (fa) {
        // CSP frame-ancestors supersedes X-Frame-Options in modern browsers.
        const v = validateFrameAncestors(fa); if (!v.ok) findings.push({ file: r.file, source: r.source, reason: v.reason });
        else cspFa.push(r);
      } else cspFa.push(Object.assign({}, r, { noFa: true }));
    }
    if (findings.length) return fail(`${prefix} Framing protection is weakened: ${findings.map(f => `${f.file} "${f.source}": ${f.reason}`).join('; ')}.`, findings.map(f => f.file), findings);
    const xfoCover = xfoRules.find(r => r.catchAll && !r.conditional);
    if (xfoCover) return pass(`${prefix} X-Frame-Options ${xfoCover.headers.filter(h => h.key === 'x-frame-options').pop().value.toUpperCase()} set for all routes by ${describeRule(xfoCover)}.`, [xfoCover.file]);
    const faCover = cspFa.find(r => !r.noFa && r.catchAll && !r.conditional);
    if (faCover && !cspFa.some(r => r.noFa)) return pass(`${prefix} CSP frame-ancestors set for all routes by ${describeRule(faCover)} and no other CSP rule drops it.`, [faCover.file]);
    if (faCover) return absenceFail(`${prefix} CSP frame-ancestors is set by ${describeRule(faCover)}, but other CSP rules without frame-ancestors (${cspFa.filter(r => r.noFa).map(describeRule).join(', ')}) can replace it and no catch-all X-Frame-Options backs it up.`, cspFa.map(r => r.file));
    const partial = xfoRules.concat(cspFa.filter(r => !r.noFa));
    if (partial.length) return absenceFail(`${prefix} Framing protection is only set for ${partial.map(describeRule).join(', ')}; no unconditional rule covers all routes.`, partial.map(r => r.file));
    return absenceFail(`${prefix} Neither X-Frame-Options nor CSP frame-ancestors is set by ${t.files.join(', ') || 'the deploy config'}.`, t.files);
  }));
}

function evaluateHttpsRedirect({ platform, platformByFile, vercel, netlify, redirectsFile, hsts }) {
  const plaintext = [];
  for (const r of vercel.redirects.concat(vercel.rewrites)) if (/^http:\/\//i.test(r.destination)) plaintext.push({ file: 'vercel.json', source: r.source, destination: r.destination });
  for (const r of netlify.redirects) if (typeof r.to === 'string' && /^http:\/\//i.test(r.to)) plaintext.push({ file: 'netlify.toml', source: r.from, destination: r.to });
  for (const r of redirectsFile.rules) if (/^http:\/\//i.test(r.destination)) plaintext.push({ file: 'public/_redirects', source: r.source, destination: r.destination });
  if (plaintext.length) {
    return fail(`Deploy config sends traffic to plaintext HTTP: ${plaintext.map(p => `${p.file} "${p.source}" -> ${p.destination}`).join('; ')}.`, plaintext.map(p => p.file), plaintext);
  }
  const files = [];
  if (vercel.present) files.push('vercel.json');
  if (platform.vercelByFile && !vercel.present) files.push('.vercel/project.json');
  if (netlify.present) files.push('netlify.toml');
  if (platformByFile && hsts.status === 'PASS') {
    const who = [platform.vercelByFile ? 'Vercel (HTTP is answered with a 308 permanent redirect to HTTPS)' : null, platform.netlifyByFile ? 'Netlify (HTTPS is forced with a 301 redirect once the certificate is provisioned)' : null].filter(Boolean).join(' and ');
    return pass(`HTTP→HTTPS is enforced by the platform: ${who}, detected from ${files.join(', ')}; HSTS is set for all routes (${hsts.details}). No redirect or rewrite points to plaintext HTTP. Assumption: the production domain is served by that platform; a live check confirms it.`, files.concat(hsts.source_files || []));
  }
  const missing = !platformByFile ? 'the hosting platform is not positively detected from vercel.json, .vercel/project.json or netlify.toml' : 'HSTS is not validly set for all routes';
  return unexecuted(`HTTP→HTTPS redirection needs live check: ${missing}.`, files);
}

function cacheDirectives(value) {
  const out = {};
  for (const part of String(value).toLowerCase().split(',')) {
    const [k, v] = part.trim().split('=');
    if (k) out[k.trim()] = v === undefined ? true : v.trim().replace(/"/g, '');
  }
  return out;
}

function isHashedAssetPattern(source) {
  return /^\/(_astro|assets)\//.test(String(source).trim());
}
function isAssetScopedPattern(source) {
  const s = String(source).trim();
  if (/^\/(_astro|assets|_next\/static|fonts|images|img|static)\//.test(s)) return true;
  const ext = /\.\\?\.?\(?\??:?([a-z0-9|]+)\)?\$?$/i.exec(s) || /\*\.([a-z0-9]+)$/i.exec(s);
  return !!(ext && !/(^|\|)html?($|\|)/i.test(ext[1]));
}

function evaluateCacheControl({ targets, platform, astro, configFiles }) {
  const astroDetected = astro.present || astro.inPackage;
  return worst(targets.map(t => {
    const prefix = `[${t.platform}]`;
    const cc = [];
    for (const r of t.rules) for (const h of r.headers) if (h.key === 'cache-control' && !h.remove) cc.push({ rule: r, d: cacheDirectives(h.value), value: h.value });
    const htmlImmutable = cc.filter(c => c.d.immutable && !isAssetScopedPattern(c.rule.source));
    if (htmlImmutable.length) {
      return fail(`${prefix} HTML can be cached as immutable: ${htmlImmutable.map(c => `${describeRule(c.rule)} sets "${c.value}"`).join('; ')}. HTML must revalidate so new deploys reach users.`, htmlImmutable.map(c => c.rule.file),
        htmlImmutable.map(c => ({ file: c.rule.file, source: c.rule.source, value: c.value, reason: 'immutable on a pattern that matches HTML' })));
    }
    const hashed = cc.filter(c => isHashedAssetPattern(c.rule.source));
    const good = hashed.find(c => c.d.immutable && parseInt(c.d['max-age'], 10) >= LONG_CACHE_MIN_MAX_AGE);
    if (good) return pass(`${prefix} Fingerprinted assets cached long and immutable by ${describeRule(good.rule)} ("${good.value}"); no immutable caching on HTML patterns.`, [good.rule.file]);
    if (hashed.length) {
      return fail(`${prefix} Fingerprinted assets are not cached long and immutable: ${hashed.map(c => `${describeRule(c.rule)} "${c.value}"`).join('; ')} (expected max-age>=${LONG_CACHE_MIN_MAX_AGE}, immutable).`, hashed.map(c => c.rule.file));
    }
    if (t.platform === 'vercel' && astroDetected) {
      return pass(`${prefix} platform default: no Cache-Control rule for /_astro/ in vercel.json; Vercel serves Astro's fingerprinted /_astro/* assets with "public, max-age=31536000, immutable" and HTML with "public, max-age=0, must-revalidate". Assumption: this relies on Vercel's Astro framework preset / @astrojs/vercel adapter route for ^/_astro/(.*)$ and only covers /_astro/ fingerprinted assets; confirm with a live response check.`,
        t.files.length ? t.files : configFiles, { assumption: 'vercel-astro-platform-default-cache' });
    }
    return unexecuted(`${prefix} No Cache-Control rule for fingerprinted assets in ${t.files.join(', ') || 'the deploy config'} and the platform default is not known for this setup; needs live check.`, t.files);
  }));
}

function evaluateVersionDisclosure({ targets, anyPlatform, platform, surface, serverCodeMentions, configFiles }) {
  const findings = [];
  for (const t of targets) for (const r of t.rules) for (const h of r.headers) {
    if (h.remove) continue;
    if (h.key === 'x-powered-by') findings.push({ file: r.file, source: r.source, header: 'X-Powered-By', value: h.value });
    if (h.key === 'server' && /\d/.test(h.value)) findings.push({ file: r.file, source: r.source, header: 'Server', value: h.value });
  }
  if (findings.length) return fail(`Deploy config discloses server software: ${findings.map(f => `${f.file} "${f.source}" sets ${f.header}: ${f.value}`).join('; ')}.`, findings.map(f => f.file), findings);
  if (surface.kind !== 'static') {
    const mentions = serverCodeMentions('x-powered-by');
    return unexecuted(`No fingerprinting header in deploy config, but the site ${surface.kind === 'server' ? 'has a server surface' : 'could not be classified as static'} (${surface.reasons.join('; ')})${mentions.length ? ` and server code references X-Powered-By (${mentions.join(', ')})` : ''}; server responses need live evidence.`, surface.serverFiles);
  }
  if (anyPlatform) {
    const who = [platform.vercel ? 'Vercel sends "Server: Vercel"' : null, platform.netlify ? 'Netlify sends "Server: Netlify"' : null].filter(Boolean).join('; ');
    return pass(`No X-Powered-By or versioned Server header in deploy config; static output has no application server to add one, and ${who} without a version.`, configFiles);
  }
  return unexecuted('No fingerprinting header in deploy config, but the hosting platform is not detected, so the server\'s own headers need a live check.', configFiles);
}

module.exports = {
  DeployConfigProbe,
  // exported for unit tests
  validateCsp,
  validateHsts,
  validateReferrerPolicy,
  validatePermissionsPolicy,
  // shared with the live-site sensor so config and live observations use identical rules
  validateNosniff,
  validateXfo,
  validateFrameAncestors,
  parseCsp,
  cacheDirectives,
  LONG_CACHE_MIN_MAX_AGE,
  isVercelCatchAll,
  isAssetScopedPattern
};
