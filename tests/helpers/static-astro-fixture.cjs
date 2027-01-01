'use strict';
/**
 * Test fixture: a realistic STATIC Astro + Vercel site (source tree + a good rendered build).
 * Copied from the owner's coverage fixture (fixtures/astro-vercel + build-site.cjs); the 404
 * page is completed so the fixture carries no FAIL unrelated to evidence coverage.
 * Static output => the deploy-config / rendered-site probes legitimately report N/A (with
 * evidence) for server routes, logins, sessions, cookies, health endpoints and HTTP 500 pages.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert');
const { TITLE_RANGE, DESCRIPTION_RANGE } = require('../../castle-gate/analyzers/rendered-site-probe');

const HOST = 'https://www.ejemplo-castillo.mx';
const pad = (text, min, max) => {
  let out = text;
  const filler = ' Atención profesional, garantía por escrito y cobertura en toda la Ciudad de México.';
  while (out.length < min) out += filler;
  out = out.slice(0, max).trim();
  assert.ok(out.length >= min && out.length <= max, `fixture text length ${out.length}`);
  return out;
};

const SOURCE_FILES = Object.freeze({
  "astro.config.mjs": "import { defineConfig } from 'astro/config';\n\nexport default defineConfig({\n  site: 'https://example.com',\n  output: 'static',\n});\n",
  "package-lock.json": "{ \"name\": \"sitio-astro\", \"version\": \"1.0.0\", \"lockfileVersion\": 3, \"requires\": true,\n  \"packages\": { \"\": { \"name\": \"sitio-astro\", \"version\": \"1.0.0\", \"dependencies\": { \"astro\": \"^5.1.0\" } } } }\n",
  "package.json": "{ \"name\": \"sitio-astro\", \"version\": \"1.0.0\", \"private\": true, \"type\": \"module\",\n  \"scripts\": { \"dev\": \"astro dev\", \"build\": \"astro build\" },\n  \"dependencies\": { \"astro\": \"^5.1.0\" } }\n",
  "public/robots.txt": "User-agent: *\nAllow: /\n",
  "src/layouts/Layout.astro": "---\nconst { title, description } = Astro.props;\n---\n<!doctype html>\n<html lang=\"es\">\n  <head>\n    <meta charset=\"utf-8\" />\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n    <title>{title}</title>\n    <meta name=\"description\" content={description} />\n  </head>\n  <body>\n    <header><nav aria-label=\"Principal\"><a href=\"/\">Inicio</a></nav></header>\n    <main><slot /></main>\n    <footer><p>Sitio</p></footer>\n  </body>\n</html>\n",
  "src/pages/index.astro": "---\nimport Layout from '../layouts/Layout.astro';\n---\n<Layout title=\"Inicio\" description=\"Página de inicio\">\n  <h1>Bienvenidos</h1>\n  <p>Contenido estático.</p>\n</Layout>\n",
  "vercel.json": "{\n  \"cleanUrls\": true,\n  \"trailingSlash\": false,\n  \"headers\": [\n    { \"source\": \"/(.*)\", \"headers\": [\n      { \"key\": \"Content-Security-Policy\", \"value\": \"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'\" },\n      { \"key\": \"Strict-Transport-Security\", \"value\": \"max-age=63072000; includeSubDomains; preload\" },\n      { \"key\": \"X-Frame-Options\", \"value\": \"DENY\" },\n      { \"key\": \"X-Content-Type-Options\", \"value\": \"nosniff\" },\n      { \"key\": \"Referrer-Policy\", \"value\": \"strict-origin-when-cross-origin\" },\n      { \"key\": \"Permissions-Policy\", \"value\": \"camera=(), microphone=(), geolocation=(), payment=()\" }\n    ] },\n    { \"source\": \"/_astro/(.*)\", \"headers\": [ { \"key\": \"Cache-Control\", \"value\": \"public, max-age=31536000, immutable\" } ] }\n  ]\n}\n"
});

const webp = size => {
  const b = Buffer.alloc(size, 7);
  b.write('RIFF', 0, 'ascii');
  b.writeUInt32LE(size - 8, 4);
  b.write('WEBPVP8 ', 8, 'ascii');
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
    // Complete 404 (landmarks, viewport, description) so the fixture has no unrelated FAIL.
    '404.html': '<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Página no encontrada | Cerrajería Castillo</title><meta name="description" content="La página que buscas no existe. Vuelve al inicio de Cerrajería Castillo."><meta name="robots" content="noindex"></head><body><header><nav aria-label="Principal"><a href="/">Inicio</a></nav></header><main><h1>404</h1><p><a href="/">Volver al inicio</a></p></main><footer><p>Cerrajería Castillo</p></footer></body></html>',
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

/** Writes the static Astro + Vercel source tree into a fresh temp dir. */
function makeStaticAstroSource(prefix = 'castle-astro-src-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  for (const [rel, content] of Object.entries(SOURCE_FILES)) write(dir, rel, content);
  return dir;
}

/** Builds the good rendered site (what `astro build` would ship) into a fresh temp dir. */
function makeRenderedSite(prefix = 'castle-astro-dist-') {
  return buildGoodSite(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

/** Runs fn with CASTLE_RENDERED_DIR set, restoring the previous value afterwards. */
function withRenderedDir(dir, fn) {
  const before = process.env.CASTLE_RENDERED_DIR;
  process.env.CASTLE_RENDERED_DIR = dir;
  try { return fn(); } finally {
    if (before === undefined) delete process.env.CASTLE_RENDERED_DIR; else process.env.CASTLE_RENDERED_DIR = before;
  }
}

module.exports = { SOURCE_FILES, makeStaticAstroSource, makeRenderedSite, buildGoodSite, withRenderedDir };
