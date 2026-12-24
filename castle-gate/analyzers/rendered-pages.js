'use strict';

const fs = require('node:fs');
const path = require('node:path');

// Route baseline for servicios-castillo. Removing a route requires a policy review.
const routes = [
  '404', 'acuerdo-impact', 'admin', 'aviso-de-privacidad', 'castle-gate', 'castle-impact',
  'contacto', 'cotizacion', 'diagnostico', 'index', 'ingenieria', 'nosotros', 'paquetes',
  'paquetes/bronze', 'paquetes/diamond', 'paquetes/gold', 'paquetes/iron', 'paquetes/platinum',
  'paquetes/silver', 'porque-elegirnos', 'portal', 'privacidad', 'proceso', 'proyectos',
  'servicios', 'servicios/audit', 'servicios/care', 'servicios/checkup', 'servicios/emergency',
  'servicios/rescue', 'terminos'
];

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

function inspectRenderedPages(source, root, findings, probe) {
  const {JSDOM, VirtualConsole} = require('jsdom');
  const expected = new Set(routes.map(route => route + '.html'));
  const pages = collect(path.resolve(source, 'src/pages'), /\.astro$/i);
  for (const page of pages) expected.add(page.replace(/\.astro$/i, '.html'));
  const actual = collect(root, /\.html?$/i);
  for (const file of expected) if (!actual.has(file)) throw Error('Missing page');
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

module.exports = {inspectRenderedPages, routes};
