'use strict';
/**
 * TEST-ONLY "Vercel deployment" for ci/central-e2e.test.cjs, run as a separate process (the bridge
 * blocks its own event loop while the engine runs). HTTPS (HTTP/2 + HTTP/1.1) serving a built
 * site that REQUIRES the protection-bypass header, and a plain-HTTP server answering 308.
 * Each request is appended as one JSON line to E2E_SEEN_LOG; the ports are printed on stdout.
 * Env: E2E_DIST, E2E_CERT, E2E_KEY, E2E_ORIGIN, E2E_SECRET, E2E_SEEN_LOG.
 */
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const http2 = require('node:http2');
const zlib = require('node:zlib');

const { E2E_DIST: dist, E2E_ORIGIN: ORIGIN, E2E_SECRET: SECRET, E2E_SEEN_LOG: LOG } = process.env;
const seen = (entry) => fs.appendFileSync(LOG, JSON.stringify(entry) + '\n');
const SECURITY_HEADERS = {
  'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
  'strict-transport-security': 'max-age=63072000; includeSubDomains; preload',
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=()'
};
const TYPES = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.xml': 'application/xml', '.txt': 'text/plain', '.svg': 'image/svg+xml', '.webp': 'image/webp' };

function site(req, res) {
  const url = new URL(req.url, ORIGIN);
  const bypass = req.headers['x-vercel-protection-bypass'] || null;
  seen({ scheme: 'https', path: url.pathname, bypass, host: req.headers.host || req.headers[':authority'] || null });
  if (bypass !== SECRET) { res.writeHead(401, { 'content-type': 'text/plain' }); res.end('Authentication Required'); return; }
  let rel = decodeURIComponent(url.pathname).replace(/^\/+/, '');
  if (rel === '' || rel.endsWith('/')) rel += 'index.html';
  let file = path.join(dist, rel);
  let status = 200;
  if (!file.startsWith(dist) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { file = path.join(dist, '404.html'); status = 404; }
  let body = fs.readFileSync(file);
  const type = TYPES[path.extname(file)] || 'application/octet-stream';
  const headers = { ...SECURITY_HEADERS, 'content-type': type,
    'cache-control': rel.startsWith('assets/') ? 'public, max-age=31536000, immutable' : 'public, max-age=0, must-revalidate' };
  if (/text|javascript|xml|svg/.test(type) && /br/.test(String(req.headers['accept-encoding'] || ''))) { body = zlib.brotliCompressSync(body); headers['content-encoding'] = 'br'; }
  headers['content-length'] = body.length;
  res.writeHead(status, headers);
  res.end(body);
}

const secure = http2.createSecureServer({ cert: fs.readFileSync(process.env.E2E_CERT), key: fs.readFileSync(process.env.E2E_KEY), allowHTTP1: true }, site);
const plain = http.createServer((req, res) => {
  seen({ scheme: 'http', path: req.url, bypass: req.headers['x-vercel-protection-bypass'] || null });
  res.writeHead(308, { location: ORIGIN + req.url });
  res.end();
});
secure.listen(0, '127.0.0.1', () => plain.listen(0, '127.0.0.1', () => {
  process.stdout.write(JSON.stringify({ https: secure.address().port, http: plain.address().port }) + '\n');
}));
