/**
 * Castle Gate — Rendered Site Probe (built-output sensors)
 *
 * Builds temporary "built" sites on disk and checks that the probe measures SEO, accessibility
 * (axe-core in jsdom), UX, performance, maintainability and XSS hygiene controls from the BUILT
 * HTML, fails the right controls on defects, never executes page scripts, and fails closed
 * (UNEXECUTED, never PASS) when the build is missing, unsafe or unparseable.
 */
'use strict';
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { RenderedSiteProbe, PRODUCED_CONTROLS, SHARED_WITH_SOURCE_PROBES, TITLE_RANGE, DESCRIPTION_RANGE } = require('../castle-gate/analyzers/rendered-site-probe');
const { AnalyzerOrchestrator } = require('../castle-gate/analyzers/analyzer-orchestrator');

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-rendered-site-'));
after(() => fs.rmSync(scratch, { recursive: true, force: true }));

const HOST = 'https://www.ejemplo-castillo.mx';
const pad = (text, min, max) => {
  let out = text;
  const filler = ' Atención profesional, garantía por escrito y cobertura en toda la Ciudad de México.';
  while (out.length < min) out += filler;
  out = out.slice(0, max).trim();
  assert.ok(out.length >= min && out.length <= max, `fixture text length ${out.length}`);
  return out;
};

const webp = size => {
  const b = Buffer.alloc(size, 7);
  b.write('RIFF', 0, 'ascii');
  b.writeUInt32LE(size - 8, 4);
  b.write('WEBPVP8 ', 8, 'ascii');
  return b;
};
const png = size => {
  const b = Buffer.alloc(size, 3);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(b, 0);
  return b;
};

const PAGES = {
  'index.html': { path: '/', title: 'Cerrajería Castillo | Cerrajeros en Iztapalapa 24 horas', h1: 'Cerrajería profesional en Iztapalapa', body: '<p>Somos cerrajeros certificados con servicio de emergencia.</p><h2>Servicios</h2><p><a href="/servicios/#urgencias">Urgencias</a> y <a href="contacto/">contacto</a>.</p>' },
  'servicios/index.html': { path: '/servicios/', title: 'Servicios de cerrajería residencial y comercial CDMX', h1: 'Servicios de cerrajería', body: '<p>Apertura de puertas, cambio de chapas y cajas fuertes.</p><h2 id="urgencias">Urgencias</h2><p><a href="/">Inicio</a> · <a href="../contacto/">Contacto</a></p>' },
  'contacto/index.html': { path: '/contacto/', title: 'Contacto y cotización de cerrajería en Iztapalapa', h1: 'Contacto y cotización', form: true, body: '<p>Escríbenos para tu cotización sin costo.</p>' }
};

function page(rel, spec, overrides = {}) {
  const title = overrides.title || spec.title;
  const description = overrides.description || pad(`${spec.h1}: ${title}.`, DESCRIPTION_RANGE[0], DESCRIPTION_RANGE[1]);
  const url = HOST + spec.path;
  const form = spec.form ? `
      <form action="https://formspree.io/f/abc123" method="post">
        <label for="nombre">Nombre</label>
        <input id="nombre" name="nombre" autocomplete="name" required aria-describedby="err-nombre">
        <p id="err-nombre">Escribe tu nombre completo.</p>
        <label for="correo">Correo</label>
        <input id="correo" name="correo" type="email" autocomplete="email" required>
        <label for="tel">Teléfono</label>
        <input id="tel" name="telefono" type="tel" autocomplete="tel" pattern="[0-9]{10}">
        <label for="msg">Mensaje</label>
        <textarea id="msg" name="mensaje" minlength="10"></textarea>
        <div role="alert" aria-live="assertive" id="form-errors"></div>
        <button type="submit">Enviar</button>
      </form>` : '';
  const jsonLd = rel === 'index.html' ? `<script type="application/ld+json">${JSON.stringify({ '@context': 'https://schema.org', '@type': 'Locksmith', name: 'Cerrajería Castillo', url: HOST + '/' })}</script>` : '';
  return `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title}</title>
  <meta name="description" content="${description}">
  <link rel="canonical" href="${url}">
  <meta property="og:title" content="${title}">
  <meta property="og:description" content="${description}">
  <meta property="og:image" content="${HOST}/img/hero.webp">
  <meta property="og:url" content="${url}">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="${title}">
  <meta name="twitter:image" content="${HOST}/img/hero.webp">
  <link rel="stylesheet" href="/assets/site.css">
  <link rel="icon" href="/favicon.svg">
  ${jsonLd}
</head>
<body>
  <header><nav aria-label="Principal"><ul><li><a href="/">Inicio</a></li><li><a href="/servicios/">Servicios</a></li><li><a href="/contacto/">Contacto</a></li></ul></nav></header>
  <main>
    <h1>${spec.h1}</h1>
    ${spec.body}
    <img src="/img/hero.webp" alt="Cerrajero abriendo una puerta" width="800" height="400">
    ${overrides.extra || ''}
    ${form}
  </main>
  <footer><p><a href="https://wa.me/525512345678">WhatsApp</a> · <a href="tel:+525512345678">Llamar</a></p></footer>
  <script type="module" src="/assets/app.js"></script>
</body>
</html>`;
}

const css = ':root{--c-bg:#000;--c-fg:#f5f5f5;--c-gold:#c9a227;--space:1rem}body{background:var(--c-bg);color:var(--c-fg);margin:0}a{color:var(--c-gold)}main{padding:var(--space)}h1{color:var(--c-gold)}a:focus:not(:focus-visible){outline:none}a:focus-visible{outline:2px solid var(--c-gold)}';
const js = 'const a=document.querySelectorAll("a");' + 'let x=0;for(const e of a){x+=e.href.length}'.repeat(80) + 'console.log(x);';

function buildGoodSite(dir) {
  const files = {
    'robots.txt': `User-agent: *\nAllow: /\nDisallow: /admin\n\nSitemap: ${HOST}/sitemap-index.xml\n`,
    'sitemap-index.xml': `<?xml version="1.0" encoding="UTF-8"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>${HOST}/sitemap-0.xml</loc></sitemap></sitemapindex>`,
    'sitemap-0.xml': `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${Object.values(PAGES).map(p => `<url><loc>${HOST}${p.path}</loc></url>`).join('')}</urlset>`,
    '404.html': '<!doctype html><html lang="es"><head><title>Página no encontrada</title><meta name="robots" content="noindex"></head><body><main><h1>404</h1><p><a href="/">Volver al inicio</a></p></main></body></html>',
    'assets/site.css': css,
    'assets/app.js': js,
    'favicon.svg': '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width="1" height="1"/></svg>'
  };
  for (const [rel, spec] of Object.entries(PAGES)) files[rel] = page(rel, spec);
  for (const [rel, content] of Object.entries(files)) write(dir, rel, content);
  write(dir, 'img/hero.webp', webp(24 * 1024));
  return dir;
}

function write(dir, rel, content) {
  const file = path.join(dir, rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
}

let counter = 0;
function freshSite(mutate) {
  const dir = path.join(scratch, `site-${++counter}`);
  buildGoodSite(dir);
  if (mutate) mutate(dir);
  return dir;
}

function withRendered(dir, fn) {
  const before = process.env.CASTLE_RENDERED_DIR;
  if (dir === undefined) delete process.env.CASTLE_RENDERED_DIR;
  else process.env.CASTLE_RENDERED_DIR = dir;
  try {
    return fn();
  } finally {
    if (before === undefined) delete process.env.CASTLE_RENDERED_DIR;
    else process.env.CASTLE_RENDERED_DIR = before;
  }
}

const source = path.join(scratch, 'source');
fs.mkdirSync(source, { recursive: true });
const scan = (dir, target = source) => withRendered(dir, () => new RenderedSiteProbe().run(target));

describe('Castle Gate — Rendered Site Probe', () => {
  const good = freshSite();
  const goodResult = scan(good);

  it('1. Good multi-page built site: every built-site control is measured and passes', () => {
    assert.equal(goodResult.complete, true, JSON.stringify(goodResult.integrity_issues));
    assert.equal(goodResult.scanned_files_count, 4);
    const expectPass = PRODUCED_CONTROLS.filter(id => !['UX-03.2', 'UX-04.1', 'UX-04.2', 'REL-02.2'].includes(id));
    for (const id of expectPass) {
      assert.equal(goodResult.controls[id].status, 'PASS', `${id}: ${goodResult.controls[id].details} ${JSON.stringify(goodResult.controls[id].findings)}`);
      assert.ok(goodResult.controls[id].details.startsWith('[rendered]'), id);
    }
    for (const id of ['UX-03.2', 'UX-04.1', 'UX-04.2']) assert.equal(goodResult.controls[id].status, 'PASS', `${id}: ${goodResult.controls[id].details}`);
    assert.equal(goodResult.controls['REL-02.2'].status, 'N/A');
    assert.match(goodResult.controls['REL-02.2'].na_reason, /static output/i);
    assert.equal(goodResult.controls['ACC-02.2'], undefined, 'ACC-02.2 is FAIL-only (needs a browser to PASS)');
    assert.match(goodResult.controls['SEO-03.2'].details, /HEURISTIC/);
    assert.equal(goodResult.controls['MNT-01.2'].evidence.heuristic, true);
    assert.equal(goodResult.controls['PER-05.2'].evidence.heuristic, true);
    assert.ok(goodResult.controls['UX-03.1'].evidence.primary_ctas.whatsapp >= 3);
    assert.match(goodResult.controls['ACC-04.1'].evidence.engine, /^axe-core 4\./);
  });

  it('2. Duplicate titles fail SEO-02.1 and name the offending page', () => {
    const dup = PAGES['index.html'].title;
    const site = freshSite(dir => write(dir, 'servicios/index.html', page('servicios/index.html', PAGES['servicios/index.html'], { title: dup })));
    const r = scan(site);
    assert.equal(r.controls['SEO-02.1'].status, 'FAIL');
    assert.ok(r.controls['SEO-02.1'].findings.some(f => f.rule === 'TITLE_DUPLICATE' && f.file === 'servicios/index.html'));
  });

  it('3. Titles outside the registry range fail SEO-02.1; short descriptions fail SEO-02.2', () => {
    const site = freshSite(dir => write(dir, 'contacto/index.html', page('contacto/index.html', PAGES['contacto/index.html'], { title: 'Contacto', description: 'Llámanos hoy mismo para una cotización.' })));
    const r = scan(site);
    assert.ok(TITLE_RANGE[0] > 'Contacto'.length);
    assert.ok(r.controls['SEO-02.1'].findings.some(f => f.rule === 'TITLE_LENGTH' && f.file === 'contacto/index.html'));
    assert.ok(r.controls['SEO-02.2'].findings.some(f => f.rule === 'DESCRIPTION_LENGTH'));
  });

  it('4. A broken internal link or fragment fails UX-03.1', () => {
    const site = freshSite(dir => write(dir, 'servicios/index.html', page('servicios/index.html', PAGES['servicios/index.html'], { extra: '<p><a href="/precios/">Precios</a> <a href="/#no-existe">Ancla</a></p>' })));
    const r = scan(site);
    assert.equal(r.controls['UX-03.1'].status, 'FAIL');
    const rules = r.controls['UX-03.1'].findings.map(f => f.description);
    assert.ok(rules.some(d => d.includes('/precios/')));
    assert.ok(rules.some(d => d.includes('#no-existe')));
  });

  it('5. robots.txt "Disallow: /" fails SEO-01.1; a missing robots.txt also fails', () => {
    const blocked = scan(freshSite(dir => write(dir, 'robots.txt', `User-agent: *\nDisallow: /\nSitemap: ${HOST}/sitemap-index.xml\n`)));
    assert.equal(blocked.controls['SEO-01.1'].status, 'FAIL');
    assert.ok(blocked.controls['SEO-01.1'].findings.some(f => f.rule === 'ROBOTS_DISALLOW_ALL'));
    const missing = scan(freshSite(dir => fs.unlinkSync(path.join(dir, 'robots.txt'))));
    assert.equal(missing.controls['SEO-01.1'].status, 'FAIL');
    assert.equal(missing.controls['SEO-01.2'].status, 'FAIL', 'sitemap is no longer referenced from robots.txt');
  });

  it('6. A private-looking page that robots.txt does not exclude fails SEO-01.1', () => {
    const site = freshSite(dir => {
      write(dir, 'robots.txt', `User-agent: *\nAllow: /\nSitemap: ${HOST}/sitemap-index.xml\n`);
      write(dir, 'portal/index.html', '<!doctype html><html lang="es"><head><title>Portal de clientes</title></head><body><main><h1>Portal</h1></main></body></html>');
    });
    const r = scan(site);
    assert.ok(r.controls['SEO-01.1'].findings.some(f => f.rule === 'ROBOTS_PRIVATE_PATH_EXPOSED' && f.file === 'portal/index.html'));
  });

  it('7. A missing alt attribute fails ACC-04.1 through axe-core', () => {
    const r = scan(freshSite(dir => write(dir, 'index.html', page('index.html', PAGES['index.html'], { extra: '<img src="/img/hero.webp">' }))));
    assert.equal(r.controls['ACC-04.1'].status, 'FAIL');
    assert.ok(r.controls['ACC-04.1'].findings.some(f => f.rule === 'AXE_IMAGE_ALT' && f.file === 'index.html'));
  });

  it('8. Unlabelled controls fail ACC-04.2/UX-03.2; invalid ARIA fails ACC-04.3', () => {
    const r = scan(freshSite(dir => write(dir, 'index.html', page('index.html', PAGES['index.html'], { extra: '<form><input name="email"><button></button></form><div role="button" aria-pressed="maybe">x</div>' }))));
    assert.equal(r.controls['ACC-04.2'].status, 'FAIL');
    assert.equal(r.controls['ACC-04.3'].status, 'FAIL');
    assert.equal(r.controls['UX-03.2'].status, 'FAIL');
    const rules = r.controls['UX-03.2'].findings.map(f => f.rule);
    assert.ok(rules.includes('FIELD_UNLABELLED') && rules.includes('AUTOCOMPLETE_MISSING') && rules.includes('INPUT_TYPE_EMAIL'));
    assert.equal(r.controls['UX-04.1'].status, 'FAIL');
    assert.equal(r.controls['UX-04.2'].status, 'FAIL');
  });

  it('9. Page scripts never execute (no file write, no global, no DOM mutation)', () => {
    const sentinel = path.join(scratch, 'pwned-sentinel.txt');
    const payload = `<script>
      try { require('fs').writeFileSync(${JSON.stringify(sentinel)}, 'x'); } catch (e) {}
      try { process.mainModule.require('fs').writeFileSync(${JSON.stringify(sentinel)}, 'x'); } catch (e) {}
      try { fetch('http://127.0.0.1:9/castle'); } catch (e) {}
      globalThis.__castlePwned = 1; window.top.__castlePwned = 1;
      document.title = 'PWNED'; document.write('<a href="/pwned-broken-link/">x</a>');
    </script>`;
    const site = freshSite(dir => write(dir, 'index.html', page('index.html', PAGES['index.html'], { extra: payload })));
    const r = scan(site);
    assert.equal(fs.existsSync(sentinel), false, 'page script wrote to disk');
    assert.equal(globalThis.__castlePwned, undefined, 'page script touched the gate process');
    assert.equal(r.controls['UX-03.1'].status, 'PASS', 'script-injected link must not exist (scripts did not run)');
    assert.equal(r.controls['SEO-02.1'].status, 'PASS', 'script-changed title must not be observed');
    assert.equal(r.controls['ACC-04.1'].status, 'PASS');
  });

  it('10. A malformed or DTD-bearing sitemap fails SEO-01.2', () => {
    const malformed = scan(freshSite(dir => write(dir, 'sitemap-0.xml', `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${HOST}/</loc></urlset>`)));
    assert.equal(malformed.controls['SEO-01.2'].status, 'FAIL');
    assert.ok(malformed.controls['SEO-01.2'].findings.some(f => f.rule === 'SITEMAP_MALFORMED'));
    const xxe = scan(freshSite(dir => write(dir, 'sitemap-0.xml', '<?xml version="1.0"?><!DOCTYPE u [<!ENTITY e SYSTEM "file:///etc/passwd">]><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>&e;</loc></url></urlset>')));
    assert.ok(xxe.controls['SEO-01.2'].findings.some(f => f.rule === 'SITEMAP_DTD'));
    const dead = scan(freshSite(dir => write(dir, 'sitemap-0.xml', `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${HOST}/no-existe/</loc></url></urlset>`)));
    assert.ok(dead.controls['SEO-01.2'].findings.some(f => f.rule === 'SITEMAP_DEAD_URL'));
  });

  it('11. Canonical, Open Graph, Twitter and JSON-LD defects fail their SEO controls', () => {
    const site = freshSite(dir => {
      const html = page('index.html', PAGES['index.html'])
        .replace(`<link rel="canonical" href="${HOST}/">`, '<link rel="canonical" href="/">')
        .replace(/<meta property="og:image"[^>]*>/, '')
        .replace(/<meta name="twitter:card"[^>]*>/, '')
        .replace(/<script type="application\/ld\+json">[^<]*<\/script>/, '<script type="application/ld+json">{"@context": "https://schema.org",</script>');
      write(dir, 'index.html', html);
    });
    const r = scan(site);
    for (const id of ['SEO-02.3', 'SEO-04.1', 'SEO-04.2', 'SEO-04.3']) assert.equal(r.controls[id].status, 'FAIL', id);
  });

  it('12. Heading skips fail SEO-03.1; unrelated h1/copy fails the SEO-03.2 heuristic', () => {
    const site = freshSite(dir => write(dir, 'servicios/index.html', page('servicios/index.html', { ...PAGES['servicios/index.html'], h1: 'Bienvenidos', body: '<p>Hola.</p><h4>Detalle</h4>' })));
    const r = scan(site);
    assert.ok(r.controls['SEO-03.1'].findings.some(f => f.rule === 'HEADING_SKIP'));
    assert.ok(r.controls['SEO-03.2'].findings.some(f => f.rule === 'KEYWORD_MISMATCH' && f.file === 'servicios/index.html'));
  });

  it('13. Legacy raster images (by magic bytes, even renamed .webp) fail PER-04.1; <picture> with WebP passes', () => {
    const renamed = scan(freshSite(dir => write(dir, 'img/hero.webp', png(40 * 1024))));
    assert.equal(renamed.controls['PER-04.1'].status, 'FAIL');
    const picture = scan(freshSite(dir => {
      write(dir, 'img/foto.png', png(40 * 1024));
      write(dir, 'index.html', page('index.html', PAGES['index.html'], { extra: '<picture><source type="image/webp" srcset="/img/hero.webp"><img src="/img/foto.png" alt="Foto"></picture>' }));
    }));
    assert.equal(picture.controls['PER-04.1'].status, 'PASS');
    const small = scan(freshSite(dir => {
      write(dir, 'img/icon.png', png(2 * 1024));
      write(dir, 'index.html', page('index.html', PAGES['index.html'], { extra: '<img src="/img/icon.png" alt="Icono">' }));
    }));
    assert.equal(small.controls['PER-04.1'].status, 'PASS', 'raster images up to 10 KB are allowed');
  });

  it('14. Unminified bundles fail PER-05.2; hard-coded colors without tokens fail MNT-01.2', () => {
    const pretty = Array.from({ length: 120 }, (_, i) => `function handler${i}(event) {\n    const value = event.target.value;\n    return value + ${i};\n}\n`).join('\n');
    const r = scan(freshSite(dir => {
      write(dir, 'assets/app.js', pretty);
      write(dir, 'assets/site.css', 'body{color:#fff;background:#000}a{color:#c9a227}');
    }));
    assert.equal(r.controls['PER-05.2'].status, 'FAIL');
    assert.equal(r.controls['MNT-01.2'].status, 'FAIL');
  });

  it('15. Removing the focus outline without a :focus-visible replacement fails ACC-02.2', () => {
    const r = scan(freshSite(dir => write(dir, 'assets/site.css', css.replace('a:focus:not(:focus-visible){outline:none}a:focus-visible{outline:2px solid var(--c-gold)}', '@media screen{a:focus,button:focus{outline:0}}'))));
    assert.equal(r.controls['ACC-02.2'].status, 'FAIL');
  });

  it('16. Inline handlers and javascript: URLs fail SEC-04.2; a meta CSP is recorded as evidence', () => {
    const r = scan(freshSite(dir => {
      write(dir, 'servicios/index.html', page('servicios/index.html', PAGES['servicios/index.html'], { extra: '<button type="button" onclick="alert(1)">Ver</button><a href=" JaVaScRiPt:alert(1)">x</a>' }));
      write(dir, 'index.html', page('index.html', PAGES['index.html']).replace('<meta charset="utf-8">', '<meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'self\'">'));
    }));
    assert.equal(r.controls['SEC-04.2'].status, 'FAIL');
    const rules = r.controls['SEC-04.2'].findings.map(f => f.rule);
    assert.ok(rules.includes('INLINE_EVENT_HANDLER') && rules.includes('SCRIPT_URL'));
    assert.equal(r.controls['SEC-04.2'].evidence.meta_csp_pages, 1);
  });

  it('17. Server output requires a custom 500 page (REL-02.2) and form endpoints are not checked as files', () => {
    const missing = scan(freshSite(dir => write(dir, 'server/entry.mjs', 'export const handler = 1;')));
    assert.equal(missing.controls['REL-02.2'].status, 'FAIL');
    const present = scan(freshSite(dir => {
      write(dir, 'server/entry.mjs', 'export const handler = 1;');
      write(dir, '500.html', '<!doctype html><html lang="es"><head><title>Error</title><meta name="robots" content="noindex"></head><body><main><h1>Algo salió mal</h1></main></body></html>');
    }));
    assert.equal(present.controls['REL-02.2'].status, 'PASS');
  });

  it('18. Fail closed: CASTLE_RENDERED_DIR missing, relative or symlinked ⇒ UNEXECUTED and incomplete scan', () => {
    const missingDir = scan(path.join(scratch, 'does-not-exist'));
    for (const id of PRODUCED_CONTROLS) {
      assert.equal(missingDir.controls[id].status, 'UNEXECUTED', id);
      assert.equal(missingDir.controls[id].unexecuted, true);
    }
    assert.equal(missingDir.complete, false);
    assert.equal(scan('relative/dist').controls['SEO-01.1'].status, 'UNEXECUTED');
    const link = path.join(scratch, 'link-to-good');
    fs.symlinkSync(good, link);
    assert.equal(scan(link).controls['SEO-01.1'].status, 'UNEXECUTED');
    const inner = freshSite(dir => fs.symlinkSync('/etc/hostname', path.join(dir, 'leak.txt')));
    const unsafe = scan(inner);
    assert.equal(unsafe.controls['UX-03.1'].status, 'UNEXECUTED');
    assert.equal(unsafe.complete, false);
  });

  it('19. Fail closed: an unparseable page (invalid UTF-8 / empty) ⇒ UNEXECUTED, never PASS', () => {
    const bad = scan(freshSite(dir => write(dir, 'servicios/index.html', Buffer.from([0x3c, 0x68, 0x31, 0x3e, 0xff, 0xfe, 0xfd]))));
    for (const id of PRODUCED_CONTROLS) assert.equal(bad.controls[id].status, 'UNEXECUTED', id);
    assert.match(bad.controls['SEO-01.1'].details, /invalid UTF-8/);
    const empty = scan(freshSite(dir => write(dir, 'contacto/index.html', '   ')));
    assert.equal(empty.controls['SEO-02.1'].status, 'UNEXECUTED');
  });

  it('20. Without CASTLE_RENDERED_DIR the probe falls back to dist/ and says so; with no site it stays UNEXECUTED', () => {
    const src = path.join(scratch, 'fallback-src');
    buildGoodSite(path.join(src, 'dist'));
    const r = scan(undefined, src);
    assert.equal(r.controls['SEO-01.1'].status, 'PASS');
    assert.match(r.controls['SEO-01.1'].details, /^\[static-fallback: CASTLE_RENDERED_DIR not set: fell back to static files under dist\/ \(not the centrally rendered build\)\.\] /);
    const empty = path.join(scratch, 'empty-src');
    fs.mkdirSync(empty);
    const none = scan(undefined, empty);
    for (const id of PRODUCED_CONTROLS) {
      if (SHARED_WITH_SOURCE_PROBES.has(id)) assert.equal(none.controls[id], undefined, id);
      else assert.equal(none.controls[id].status, 'UNEXECUTED', id);
    }
  });

  it('21. No forms ⇒ UX-03.2 / UX-04.1 / UX-04.2 are N/A with an evidence-based reason', () => {
    const r = scan(freshSite(dir => write(dir, 'contacto/index.html', page('contacto/index.html', { ...PAGES['contacto/index.html'], form: false }))));
    for (const id of ['UX-03.2', 'UX-04.1', 'UX-04.2']) {
      assert.equal(r.controls[id].status, 'N/A', id);
      assert.match(r.controls[id].na_reason, /No form controls found in 4 built page/);
    }
    assert.equal(r.controls['UX-03.1'].status, 'PASS', 'WhatsApp/tel CTAs still count as the primary flow');
  });

  it('22. Registered in the orchestrator; FAIL from the built site wins the evidence merge', () => {
    const names = new AnalyzerOrchestrator().probes.map(p => p.name);
    assert.ok(names.includes('CastleRenderedSiteProbe'));
    const broken = freshSite(dir => write(dir, 'robots.txt', 'User-agent: *\nDisallow: /\n'));
    const res = withRendered(broken, () => new AnalyzerOrchestrator([new RenderedSiteProbe()]).runAllProbes(source));
    assert.equal(res.raw_evidence['SEO-01.1'].status, 'FAIL');
    assert.equal(res.raw_evidence['UX-03.1'].status, 'PASS');
  });
});
