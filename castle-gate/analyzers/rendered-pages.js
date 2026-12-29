'use strict';

const fs = require('node:fs');
const path = require('node:path');

/**
 * Route set that the rendered build must contain.
 *
 * - Operator --config `required_routes` (e.g. ci/production-policy.json) is the authoritative
 *   baseline for a given site. A target-repository .castlegaterc.json may only ADD routes
 *   (config-loader unions them; it can never remove one).
 * - Without configured routes the set is derived from the site itself: the root document
 *   (index) plus every static page under src/pages. Nothing is hard-coded for a particular site.
 * - A route "a/b" is satisfied by a/b.html (build.format "file") or a/b/index.html
 *   (build.format "directory"); "index" is the root document.
 */

// servicios-castillo baseline (kept for compatibility; ci/production-policy.json carries the
// same list as required_routes, which is what the central C4 run enforces).
const SERVICIOS_CASTILLO_ROUTES = Object.freeze([
  '404', 'acuerdo-impact', 'admin', 'aviso-de-privacidad', 'castle-gate', 'castle-impact',
  'contacto', 'cotizacion', 'diagnostico', 'index', 'ingenieria', 'nosotros', 'paquetes',
  'paquetes/bronze', 'paquetes/diamond', 'paquetes/gold', 'paquetes/iron', 'paquetes/platinum',
  'paquetes/silver', 'porque-elegirnos', 'portal', 'privacidad', 'proceso', 'proyectos',
  'servicios', 'servicios/audit', 'servicios/care', 'servicios/checkup', 'servicios/emergency',
  'servicios/rescue', 'terminos'
]);
const routes = SERVICIOS_CASTILLO_ROUTES;

const MAX_REQUIRED_ROUTES = 1000;
const MAX_ROUTE_LENGTH = 200;
const SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._~-]*$/;
const SOURCE_PAGE_RE = /\.(astro|md|mdx|html)$/i;

class RouteConfigError extends Error {}

/** Normalizes one route ("/servicios/care/", "servicios/care.html" -> "servicios/care"); null if invalid. */
function normalizeRoute(value) {
  if (typeof value !== 'string') return null;
  let r = value.trim();
  if (r.length === 0 || r.length > MAX_ROUTE_LENGTH) return null;
  r = r.replace(/^\/+/, '').replace(/\/+$/, '');
  if (r === '') return 'index';
  r = r.replace(/\.html?$/i, '');
  if (r.endsWith('/index')) r = r.slice(0, -'/index'.length);
  const segments = r.split('/');
  for (const s of segments) {
    if (!SEGMENT_RE.test(s) || s.includes('..')) return null;
  }
  return segments.join('/');
}

/**
 * Validates a required_routes value. Throws RouteConfigError on anything that is not an array
 * of safe route strings (fail closed: a typo must not silently drop a route).
 */
function validateRequiredRoutes(list, label = 'required_routes') {
  if (!Array.isArray(list)) throw new RouteConfigError(`${label} must be an array of route strings.`);
  if (list.length > MAX_REQUIRED_ROUTES) throw new RouteConfigError(`${label} has ${list.length} entries (max ${MAX_REQUIRED_ROUTES}).`);
  const out = [];
  for (const item of list) {
    const r = normalizeRoute(item);
    if (r === null) throw new RouteConfigError(`${label} contains an invalid route: ${JSON.stringify(item)}.`);
    if (!out.includes(r)) out.push(r);
  }
  return out;
}

/** Union of route lists (order-preserving, normalized). Used for tighten-only merges. */
function unionRoutes(...lists) {
  const out = [];
  for (const list of lists) for (const r of (list || [])) if (!out.includes(r)) out.push(r);
  return out;
}

function routeCandidates(route) {
  if (route === 'index') return ['index.html'];
  return [route + '.html', route + '/index.html'];
}

function collect(root, pattern) {
  if (!path.isAbsolute(root) || !fs.lstatSync(root).isDirectory()) throw Error('Invalid root');
  const files = new Set();
  let entries = 0;
  function walk(dir, depth) {
    if (depth > 16) throw Error('Excessive depth');
    for (const item of fs.readdirSync(dir, {withFileTypes:true})) {
      if (++entries > 10000) throw Error('Excessive file count');
      const file = path.join(dir, item.name);
      if (item.isDirectory()) walk(file, depth + 1);
      else if (!item.isFile()) throw Error('Unsafe file type');
      else if (pattern.test(file)) files.add(path.relative(root, file).split(path.sep).join('/'));
    }
  }
  walk(root, 0);
  return files;
}

/**
 * Static routes declared by the site's own source (src/pages). Dynamic ([param]) and private
 * (_file) pages and on-demand pages (prerender = false) produce no fixed HTML file and are skipped.
 * A missing src/pages (non-Astro site) contributes no routes.
 */
function sourceRoutes(source) {
  const pagesDir = path.resolve(source, 'src/pages');
  let st;
  try { st = fs.lstatSync(pagesDir); } catch { return []; }
  if (!st.isDirectory()) throw Error('Invalid src/pages');
  const out = [];
  for (const page of collect(pagesDir, SOURCE_PAGE_RE)) {
    if (page.split('/').some(seg => seg.startsWith('_') || seg.includes('['))) continue;
    if (/\.astro$/i.test(page)) {
      const text = fs.readFileSync(path.join(pagesDir, page), 'utf8');
      if (/export\s+const\s+prerender\s*=\s*false\b/.test(text)) continue;
    }
    const r = normalizeRoute(page.replace(SOURCE_PAGE_RE, ''));
    if (r === null) throw Error('Unmappable source page: ' + page);
    if (!out.includes(r)) out.push(r);
  }
  return out;
}

/**
 * Resolves the route set the build must contain.
 * @returns {{routes: string[], mode: 'configured'|'derived'}}
 */
function resolveExpectedRoutes(source, requiredRoutes) {
  const configured = requiredRoutes === undefined || requiredRoutes === null ? null : validateRequiredRoutes(requiredRoutes);
  const derived = unionRoutes(['index'], sourceRoutes(source));
  if (configured && configured.length > 0) return {routes: unionRoutes(configured, derived), mode: 'configured'};
  return {routes: derived, mode: 'derived'};
}

function inspectRenderedPages(source, root, findings, probe, options = {}) {
  const {JSDOM, VirtualConsole} = require('jsdom');
  const {routes: expectedRoutes} = resolveExpectedRoutes(source, options.requiredRoutes);
  const actual = collect(root, /\.html?$/i);
  for (const route of expectedRoutes) {
    if (!routeCandidates(route).some(file => actual.has(file))) throw Error('Missing page for required route "' + route + '"');
  }
  let count = 0, bytes = 0;
  for (const file of [...actual].sort()) {
    const full = path.join(root, file);
    const size = fs.statSync(full).size;
    bytes += size;
    if (!size || bytes > 32*1024*1024 || size > 2*1024*1024 || count >= 250) throw Error('Invalid page size or count');
    const html = fs.readFileSync(full, 'utf8');
    if (/^google[a-f0-9]+\.html$/.test(file) && html.trim() === 'google-site-verification: ' + file) continue;
    // Scripts and subresource loading stay disabled. Never import site JavaScript.
    const dom = new JSDOM(html, {virtualConsole:new VirtualConsole()});
    try {
      const doc = dom.window.document;
      if (!doc.doctype || doc.doctype.name !== 'html' || !doc.body.textContent.trim()) throw Error('Incomplete HTML');
      const add = (list, rule, description) => findings[list].push({file,rule,description,severity:'HIGH'});
      if (!doc.querySelector('header') || doc.querySelectorAll('main,[role=main]').length !== 1 || !doc.querySelector('footer'))
        add('missing_landmarks','MISSING_SEMANTIC_LANDMARKS','Expected header, one main and footer.');
      const headings = [...doc.querySelectorAll('h1,h2,h3,h4,h5,h6')].map(el => Number(el.localName[1]));
      if (headings[0] !== 1 || headings.lastIndexOf(1) !== 0 || headings.some((h,i) => i && h > headings[i-1]+1))
        add('heading_hierarchy_violations','INVALID_HEADING_HIERARCHY','Expected a single leading H1 and no skipped levels.');
      if (!/^[a-z]{2,8}(-[a-z0-9]+)*$/i.test(doc.documentElement.lang))
        add('missing_lang','MISSING_HTML_LANG','Missing or invalid document language.');
      if (!doc.title.trim() || !doc.head.querySelector('meta[name=description]')?.content.trim())
        add('missing_seo_meta','INCOMPLETE_SEO_META','Missing document title or description.');
      if (!/(?:^|,)\s*width\s*=\s*device-width\s*(?:,|$)/i.test(doc.head.querySelector('meta[name=viewport]')?.content || ''))
        add('missing_viewport','MISSING_VIEWPORT_META','Missing responsive viewport.');
      if (doc.querySelector('img:not([alt]):not([role=presentation]):not([role=none])'))
        add('missing_alt_images','MISSING_IMG_ALT','Image lacks alt text or decorative role.');
      for (const el of doc.querySelectorAll('[tabindex]')) {
        if (el.tabIndex > 0) add('keyboard_focus_violations','POSITIVE_TABINDEX','Positive tabindex.');
      }
      for (const name of ['hidden','expanded','checked','disabled','selected','required','busy','pressed']) {
        const attr = 'aria-'+name;
        for (const el of doc.querySelectorAll('['+attr+']')) {
          if (!['true','false'].includes(el.getAttribute(attr))) add('aria_violations','INVALID_ARIA_VALUE','Invalid '+attr+'.');
        }
      }
      for (const el of doc.querySelectorAll('[style]')) {
        const ratio = probe.getContrastRatio(el.style.color || '', el.style.backgroundColor || '');
        if (ratio !== null && ratio < 4.5) add('color_contrast_violations','AXE_COLOR_CONTRAST','Inline contrast below 4.5:1.');
      }
      count++;
    } finally { dom.window.close(); }
  }
  return count;
}

module.exports = {
  inspectRenderedPages,
  routes,
  SERVICIOS_CASTILLO_ROUTES,
  RouteConfigError,
  normalizeRoute,
  validateRequiredRoutes,
  unionRoutes,
  resolveExpectedRoutes,
  sourceRoutes
};
