/**
 * Castle Gate — monitor sensors added on top of the daily site monitor:
 *
 *   - certificate watch on every watched hostname (tls_all_hosts) and every resolved edge
 *     (tls_each_ip), the 60-day LOW expiry tier and revocation pointers recorded as evidence;
 *   - defacement extensions: page-blanked, identity-changed, foreign-redirect, favicon-changed and
 *     the extended (en/es/pt) defacement marker phrases, with negative examples;
 *   - security.txt (RFC 9116), exposed sensitive files (content signatures only), mixed content and
 *     cookie flags.
 *
 * Everything runs locally: HTTPS servers on 127.0.0.1 / 127.0.0.2 with a throwaway CA made by the
 * `openssl` CLI (same pattern as tests/monitor.test.js), an injected DNS resolver stub and
 * synthetic observations for the pure evaluator. Nothing reaches the internet.
 */

'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const https = require('node:https');
const tls = require('node:tls');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');

const monitor = require('../castle-gate/monitor');
const live = require('../castle-gate/evidence/live/live-site-probe');
const { observeSite, normalizeConfig } = require('../castle-gate/monitor/site-observer');
const { evaluate, EXPIRY_TIERS, CONTROL_COVERED_BY } = require('../castle-gate/monitor/evaluator');
const { extractDom, DEFACE_RE } = require('../castle-gate/monitor/dom-integrity');
const { extractPolicy } = require('../castle-gate/monitor/header-policy');
const { parseSecurityTxt } = require('../castle-gate/monitor/security-txt');
const { watchedHosts } = require('../castle-gate/monitor/tls-watch');
const exposed = require('../castle-gate/monitor/exposed-files');
const { generateKeyPair } = require('../castle-gate/crypto/signing-key');

const NO_OPENSSL = (() => {
  try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); return false; } catch (e) { return 'openssl CLI not available: TLS sensor tests skipped'; }
})();
const NO_LOOPBACK2 = (() => (process.platform === 'linux' ? false : '127.0.0.2 is not a loopback address on this platform'))();

let WORK; let PKI; let KEYS;
const servers = [];
const tmp = (p) => fs.mkdtempSync(path.join(WORK, p));
const byType = (alerts, t) => alerts.filter(a => a.type === t);
const titles = (alerts) => JSON.stringify(alerts.map(a => `${a.severity} ${a.type} ${a.title}`), null, 1);
const DAY = 86400000;

function makePki() {
  const dir = tmp('pki-');
  const o = (...a) => execFileSync('openssl', a, { cwd: dir, stdio: 'ignore' });
  const ca = (name, cn) => o('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', `${name}.key`, '-out', `${name}.pem`, '-days', '3650',
    '-subj', `/CN=${cn}`, '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
  ca('ca', 'Castle Gate Sensor Test CA');
  ca('rogue-ca', 'Rogue Edge CA');
  const leaf = (name, sans, days, signer = 'ca') => {
    fs.writeFileSync(path.join(dir, `${name}.cnf`), `subjectAltName=${sans.map(s => `DNS:${s}`).join(',')}\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n` +
      'authorityInfoAccess=OCSP;URI:http://ocsp.castle-test.invalid\ncrlDistributionPoints=URI:http://crl.castle-test.invalid/ca.crl\n');
    o('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', `${name}.key`, '-out', `${name}.csr`, '-subj', `/CN=${sans[0]}`);
    o('x509', '-req', '-in', `${name}.csr`, '-CA', `${signer}.pem`, '-CAkey', `${signer}.key`, '-CAcreateserial', '-out', `${name}.pem`, '-days', String(days), '-extfile', `${name}.cnf`);
    return { key: fs.readFileSync(path.join(dir, `${name}.key`)), cert: fs.readFileSync(path.join(dir, `${name}.pem`)) };
  };
  return {
    caPath: path.join(dir, 'ca.pem'),
    main: leaf('main', ['localhost', 'www.localhost', 'shop.localhost'], 365),
    short: leaf('short', ['localhost', 'www.localhost', 'shop.localhost'], 10),
    nowww: leaf('nowww', ['localhost'], 365),
    rogue: leaf('rogue', ['localhost'], 365, 'rogue-ca')
  };
}

function listen(server, port = 0, host = '127.0.0.1') {
  servers.push(server);
  return new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, host, () => resolve(server.address().port)); });
}

const GOOD_HEADERS = {
  'strict-transport-security': 'max-age=63072000; includeSubDomains',
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=()',
  'content-security-policy': "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
};
const PARA = '<p>Cerrajeria profesional en la ciudad con atencion las veinticuatro horas, cambio de chapas y aperturas.</p>';
const PAGE = (o = {}) => '<!doctype html><html lang="es"><head>' +
  `<title>${o.title || 'Cerrajeria Castle'}</title><meta name="description" content="${o.desc || 'Cerrajeria 24 horas'}">` +
  `<meta property="og:title" content="${o.og || 'Cerrajeria Castle'}"><link rel="icon" href="${o.icon || '/favicon.ico'}">${o.head || ''}</head>` +
  `<body><main><h1>${o.h1 || 'Bienvenido a Cerrajeria Castle'}</h1>${o.body !== undefined ? o.body : PARA.repeat(6)}</main></body></html>`;

/** Mutable local site: certificates chosen by SNI, pages and well-known files from `state`. */
async function startSite(opts = {}) {
  const state = {
    certFor: { localhost: PKI.main, 'www.localhost': PKI.main, 'shop.localhost': PKI.main },
    home: PAGE(), homeStatus: 200, homeHeaders: {},
    files: {}, // path -> { status, type, body }
    securityTxt: null
  };
  const ctxCache = new Map();
  const sctx = (c) => { if (!ctxCache.has(c)) ctxCache.set(c, tls.createSecureContext({ key: c.key, cert: c.cert })); return ctxCache.get(c); };
  const handler = (req, res) => {
    const url = new URL(req.url, 'https://localhost');
    const send = (status, type, body, extra = {}) => {
      for (const [k, v] of Object.entries({ ...GOOD_HEADERS, 'content-type': type, ...extra })) if (v !== null && v !== undefined) res.setHeader(k, v);
      res.statusCode = status;
      res.end(body);
    };
    if (url.pathname === '/') return send(state.homeStatus, 'text/html; charset=utf-8', state.home, state.homeHeaders);
    if (url.pathname === '/app.js') return send(200, 'text/javascript', 'window.app=1;\n');
    if (url.pathname === '/.well-known/security.txt' && state.securityTxt) return send(state.securityTxt.status || 200, state.securityTxt.type || 'text/plain; charset=utf-8', state.securityTxt.body);
    const f = state.files[url.pathname];
    if (f) return send(f.status || 200, f.type || 'application/octet-stream', f.body);
    if (/sitemap|robots/.test(url.pathname)) return send(404, 'text/plain', 'not found');
    // Single-page-app catch-all: 200 + the HTML shell for EVERY other path (must never alert).
    return send(200, 'text/html; charset=utf-8', PAGE({ body: '<div id="app"></div>' }));
  };
  const mk = (pick) => https.createServer({ ...PKI.main, SNICallback: (name, cb) => cb(null, sctx(pick(name))) }, handler);
  const server = mk((name) => state.certFor[name] || PKI.main);
  state.port = await listen(server);
  let edge2 = null;
  if (opts.edge2) {
    state.edge2Cert = PKI.main;
    edge2 = mk(() => state.edge2Cert);
    await listen(edge2, state.port, '127.0.0.2');
  }
  return { state, server, edge2, url: `https://localhost:${state.port}/` };
}

function resolverStub(extra = {}) {
  const records = {
    localhost: { A: ['127.0.0.1'] },
    'www.localhost': { A: ['127.0.0.1'] },
    'shop.localhost': { A: ['127.0.0.1'] },
    'castle-test.example': { NS: ['ns1.dns.example'] },
    ...extra
  };
  const nx = () => Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
  const nodata = () => Object.assign(new Error('ENODATA'), { code: 'ENODATA' });
  const get = (type) => async (name) => {
    const n = type === 'NS' && name === 'localhost' ? 'castle-test.example' : name;
    const r = (records[n] || {})[type];
    if (r === undefined) { if (records[n] === undefined) throw nx(); throw nodata(); }
    return r;
  };
  return { resolve4: get('A'), resolve6: get('AAAA'), resolveCname: get('CNAME'), resolveNs: get('NS'), resolveMx: get('MX'), resolveCaa: get('CAA'), resolveTxt: get('TXT') };
}

const ALL_ON = { tls_all_hosts: true, tls_each_ip: true, check_security_txt: true, check_exposed_files: true };
const observe = (site, config, extra = {}) => observeSite({ siteUrl: site.url, config, ca: live.internals.readLiveCa(PKI.caPath), resolver: resolverStub(extra.dns), skip: new Set(['http', ...(extra.skip || [])]), maxRequests: extra.maxRequests || 60, ...extra.opts });
const secTxt = (contact, expiresMs) => `# security contact\nContact: ${contact}\nExpires: ${new Date(expiresMs).toISOString()}\nPreferred-Languages: es, en\n`;

before(() => {
  WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-sensors-test-'));
  if (!NO_OPENSSL) PKI = makePki();
  KEYS = generateKeyPair();
});
after(() => {
  for (const s of servers) { try { s.close(); } catch (e) { /* ignore */ } }
  fs.rmSync(WORK, { recursive: true, force: true });
});

// ------------------------------------------------------------------------------------------------
// Pure units: config, markers, parsers, evaluator on synthetic observations
// ------------------------------------------------------------------------------------------------

describe('sensors: configuration and pure helpers', () => {
  it('new sensors that add requests are OFF by default and strictly typed', () => {
    const c = normalizeConfig({});
    for (const k of ['tls_all_hosts', 'tls_each_ip', 'check_security_txt', 'check_exposed_files']) assert.strictEqual(c[k], false, k);
    assert.throws(() => normalizeConfig({ tls_all_hosts: 'yes' }), /tls_all_hosts must be true or false/);
    assert.throws(() => normalizeConfig({ check_robots: true }), /unknown monitor config key/);
  });

  it('expiry tiers keep 30/14/7/expired and add a 60-day LOW tier; controls map to CQS ids', () => {
    assert.deepStrictEqual(EXPIRY_TIERS.map(t => [t[0], t[1], t[2]]), [[0, 'CRITICAL', 'expired'], [7, 'CRITICAL', '<= 7 days'], [14, 'HIGH', '<= 14 days'], [30, 'MEDIUM', '<= 30 days'], [60, 'LOW', '<= 60 days']]);
    assert.ok(CONTROL_COVERED_BY['SEC-01.1'].includes('tls-hostname-mismatch') && CONTROL_COVERED_BY['SEC-01.1'].includes('tls-edge-mismatch'));
    assert.ok(CONTROL_COVERED_BY['SEC-04.3'].includes('cookie-insecure'));
    assert.ok(CONTROL_COVERED_BY['SEC-05.1'].includes('exposed-file'));
  });

  it('watched hosts: apex and www. variant plus subdomains, site host excluded, capped', () => {
    assert.deepStrictEqual(watchedHosts('www.example.com', ['docs.example.com']), ['example.com', 'docs.example.com']);
    assert.deepStrictEqual(watchedHosts('shop.cliente.com.mx', []), ['cliente.com.mx', 'www.cliente.com.mx']);
    assert.deepStrictEqual(watchedHosts('localhost', ['shop.localhost']), ['www.localhost', 'shop.localhost']);
    assert.deepStrictEqual(watchedHosts('127.0.0.1', []), []);
    assert.strictEqual(watchedHosts('example.com', Array.from({ length: 30 }, (_, i) => `s${i}.example.com`)).length, 12);
  });

  it('defacement markers (en/es/pt) fire on signature phrases, not on articles ABOUT hacking', () => {
    const marker = (text, title = 'Inicio') => extractDom(`<html><head><title>${title}</title></head><body><p>${text}</p></body></html>`, 'https://a.example/').defacement_marker;
    for (const t of ['Hacked by Cyb3r Army', 'h4ck3d by ghost', 'Hackeado por el grupo Z', 'Página hackeada por Anonymous', 'Este sitio ha sido hackeado', 'Este site foi hackeado', 'Site invadido por Anonymous', 'Sitio invadido por Z', 'Security breached by z3r0', 'Your site has been owned', 'Hackeado pelo grupo X', 'Segurança violada por Y']) {
      assert.ok(marker(t), `should flag: ${t}`);
    }
    assert.ok(marker('x', 'Sitio hackeado'), 'a title that is only the banner');
    assert.ok(marker('x', 'HACKED!!!'));
    // Negative examples: normal content about security, pests, owners, recovery guides.
    for (const t of ['How to know if your site was hacked', 'Qué hacer si tu sitio fue hackeado', '5 señales de un sitio hackeado', 'O jardim foi invadido por formigas', 'El jardín fue invadido por hormigas: control de plagas', 'Owned by the Garcia family since 1990', 'Our security team breached nothing', 'Recupera tu web hackeada hoy']) {
      assert.strictEqual(marker(t), null, `should NOT flag: ${t}`);
    }
    assert.strictEqual(marker('x', 'Sitio hackeado: guía de recuperación'), null, 'headline about hacking is not a banner');
    // Documented tradeoff: the bare "hacked by" signature still matches inside prose.
    assert.ok(DEFACE_RE.test('my site was hacked by a bot last year'));
  });

  it('extractDom records identity, visible text, error pages, script redirects and http media', () => {
    const d = extractDom(PAGE({ head: '<meta property="og:image" content="/og.png">', body: '<script>window.location.href = "https://evil.example/landing";</script><style>p{}</style><p>Hola mundo visible</p><img src="http://cdn.example/a.png"><video poster="http://cdn.example/p.jpg"></video>' }), 'https://localhost/');
    assert.strictEqual(d.og_title, 'Cerrajeria Castle');
    assert.strictEqual(d.og_image, 'https://localhost/og.png');
    assert.strictEqual(d.favicon, 'https://localhost/favicon.ico');
    assert.strictEqual(d.h1, 'Bienvenido a Cerrajeria Castle');
    assert.strictEqual(d.meta_description, 'Cerrajeria 24 horas');
    assert.strictEqual(d.visible_text_length, 'Bienvenido a Cerrajeria Castle'.length + 'Hola mundo visible'.length, 'script/style text is not visible text');
    assert.deepStrictEqual(d.script_redirects, ['https://evil.example/landing']);
    assert.deepStrictEqual(d.http_subresources.map(r => r.tag), ['img', 'video']);
    const err = (t, h) => extractDom(`<html><head><title>${t}</title></head><body><h1>${h}</h1></body></html>`, 'https://a.example/').error_page_marker;
    assert.strictEqual(err('404 Not Found', 'Not Found'), '404 Not Found');
    assert.strictEqual(err('Inicio', 'Welcome to nginx!'), 'Welcome to nginx!');
    assert.strictEqual(err('Account Suspended', 'x'), 'Account Suspended');
    assert.strictEqual(err('500 Pesos Tacos', 'Menu'), null, 'a number in a business name is not an error page');
    assert.strictEqual(err('Cerrajeria', 'Servicio 24/7'), null);
  });

  it('security.txt parser: fields, PGP envelope, RFC problems', () => {
    const p = parseSecurityTxt('-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nContact: mailto:sec@example.com\nContact: https://example.com/report\nExpires: 2027-06-01T00:00:00.000Z\nPolicy: https://example.com/policy\n-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n');
    assert.strictEqual(p.signed, true);
    assert.deepStrictEqual(p.contacts, ['https://example.com/report', 'mailto:sec@example.com']);
    assert.strictEqual(p.expires, '2027-06-01T00:00:00.000Z');
    assert.deepStrictEqual(p.problems, []);
    const bad = parseSecurityTxt('Contact: mailto:a@b.c\nExpires: someday\n');
    assert.ok(bad.problems.some(x => /not an RFC 3339 date/.test(x)));
    assert.ok(parseSecurityTxt('Hiring: x\n').problems.some(x => /no Contact/.test(x)));
  });

  it('exposed-file probes reuse Castle Hunter signatures and never accept an HTML shell', () => {
    const html = PAGE({ body: '<div id="app"></div>' });
    for (const p of exposed.PROBES) assert.strictEqual(!!p.validate(Buffer.from(html), html), false, `${p.path} must not match an SPA shell`);
    const v = (p, body) => exposed.PROBES.find(x => x.path === p).validate(Buffer.from(body), body);
    assert.ok(v('/.env', 'DB_HOST=db\nDB_PASSWORD=hunter2\n'));
    assert.ok(v('/.git/HEAD', 'ref: refs/heads/main\n'));
    assert.ok(v('/.aws/credentials', '[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = x\n'));
    assert.ok(v('/wp-config.php.bak', "<?php\ndefine('DB_PASSWORD', 'x');\n"));
    assert.ok(v('/.svn/entries', '12\n\ndir\n0\n'));
    assert.ok(v('/phpinfo.php', '<html><head><title>PHP 8.2.1 - phpinfo()</title></head></html>'));
    assert.ok(!v('/.env', 'just one LINE=1'));
    assert.deepStrictEqual(exposed.sourceMapPaths([{ dom: { scripts: [{ src: 'https://s.example/a.js' }, { src: 'https://cdn.example/b.js' }, { src: 'https://s.example/c.mjs?v=1' }] } }], 'https://s.example'), ['/a.js.map', '/c.mjs.map']);
  });
});

/** Minimal observation for the pure evaluator. */
function synthObs({ html = PAGE(), url = 'https://castle.example/', at = '2026-12-31T00:00:00.000Z', leaf = null, cookies = [], extra = {}, redirects = [] } = {}) {
  const chain = leaf ? [leaf] : [];
  return {
    site_url: 'https://castle.example/', site_host: 'castle.example', observed_at: at,
    config: normalizeConfig({}),
    tls: { verified: { ok: true, authorized: true, chain }, unverified: null },
    cqs_controls: {},
    pages: html === null ? [] : [{ path: '/', url, status: 200, policy: extractPolicy([], { cookies }), dom: extractDom(html, url) }],
    redirects, resources: [], dns: null, ct: null, blocklist: null, coverage: {}, notes: [],
    ...extra
  };
}
const certOf = (fp, days, issuer = 'CN=Castle CA', at = '2026-12-31T00:00:00.000Z') => ({ fingerprint_sha256: fp, subject: 'CN=castle.example', issuer, valid_to: new Date(Date.parse(at) + days * DAY).toUTCString(), key_type: 'ec', key_bits: 256, signature_algorithm: 'ecdsa-with-SHA256', spki_sha256: `spki-${fp}` });

describe('sensors: evaluator on synthetic observations', () => {
  it('main leaf 45 days from expiry => LOW "<= 60 days" tier only', () => {
    const leaf = certOf('AA', 45);
    const a = evaluate(synthObs({ leaf }), synthObs({ leaf }));
    const e = byType(a, 'tls-expiry');
    assert.strictEqual(e.length, 1, titles(a));
    assert.strictEqual(e[0].severity, 'LOW');
    assert.strictEqual(e[0].evidence.tier, '<= 60 days');
  });

  it('defacement: identity-changed MEDIUM/HIGH, favicon-changed LOW, page-blanked HIGH', () => {
    const base = synthObs();
    let a = evaluate(base, synthObs({ html: PAGE({ title: 'Nuevo nombre', h1: 'Nueva marca', og: 'Nuevo nombre' }) }));
    assert.deepStrictEqual(byType(a, 'identity-changed').map(x => x.severity), ['MEDIUM'], titles(a));
    assert.strictEqual(byType(a, 'page-blanked').length, 0);
    a = evaluate(base, synthObs({ html: PAGE({ title: 'Hacked', h1: 'Owned by Z Cyber Army', og: 'x', icon: '/evil.ico', body: '<p>greetz to all the crew, nothing left here</p>' }) }));
    assert.deepStrictEqual(byType(a, 'identity-changed').map(x => x.severity), ['HIGH'], titles(a));
    assert.ok(byType(a, 'possible-defacement').length && byType(a, 'defacement-marker').length);
    assert.deepStrictEqual(byType(a, 'favicon-changed').map(x => [x.severity, x.evidence.now]), [['LOW', 'https://castle.example/evil.ico']]);
    assert.deepStrictEqual(byType(a, 'page-blanked').map(x => x.severity), ['HIGH'], 'visible text shrank by more than 80%');
    a = evaluate(base, synthObs({ html: PAGE({ body: '' , h1: '' }) }));
    assert.ok(byType(a, 'page-blanked').some(x => /empty|shrank/.test(x.title)), titles(a));
    a = evaluate(base, synthObs({ html: PAGE({ title: '503 Service Unavailable', h1: 'Service Unavailable', og: 'Cerrajeria Castle' }) }));
    assert.ok(byType(a, 'page-blanked').some(x => /error\/placeholder page/.test(x.title)), titles(a));
    // A normal edit (one paragraph changed) raises none of the new alerts.
    a = evaluate(base, synthObs({ html: PAGE({ body: PARA.repeat(5) + '<p>Nueva sucursal en Coyoacan abierta desde enero.</p>' }) }));
    for (const t of ['identity-changed', 'page-blanked', 'favicon-changed', 'foreign-redirect']) assert.strictEqual(byType(a, t).length, 0, `${t}: ${titles(a)}`);
  });

  it('foreign-redirect CRITICAL: meta refresh, inline location, HTTP 3xx; same registrable domain is fine', () => {
    const base = synthObs();
    let a = evaluate(base, synthObs({ html: PAGE({ head: '<meta http-equiv="refresh" content="0; url=https://casino-spam.example/">' }) }));
    assert.deepStrictEqual(byType(a, 'foreign-redirect').map(x => [x.severity, x.evidence.mechanism, x.evidence.target_domain]), [['CRITICAL', 'meta refresh', 'casino-spam.example']], titles(a));
    a = evaluate(base, synthObs({ html: PAGE({ body: PARA.repeat(6) + '<script>if(document.referrer.indexOf("google")>-1){location.replace("https://pharma.example/x")}</script>' }) }));
    assert.deepStrictEqual(byType(a, 'foreign-redirect').map(x => x.evidence.mechanism), ['inline script location'], titles(a));
    a = evaluate(base, synthObs({ html: PAGE({ head: '<meta http-equiv="refresh" content="0; url=https://www.castle.example/es/">' }) }));
    assert.strictEqual(byType(a, 'foreign-redirect').length, 0, 'www./apex of the same registrable domain is not foreign');
    a = evaluate(base, synthObs({ html: null, redirects: [{ path: '/', hops: [{ status: 302, location: 'https://evil.example/' }], final_url: 'https://castle.example/', blocked: { reason: 'leaves host', url: 'https://evil.example/', cross_host: true } }] }));
    assert.deepStrictEqual(byType(a, 'foreign-redirect').map(x => [x.evidence.mechanism, x.evidence.target_domain]), [['HTTP 3xx', 'evil.example']], titles(a));
    a = evaluate(base, synthObs({ html: null, redirects: [{ path: '/', hops: [{ status: 301, location: 'https://www.castle.example/' }], final_url: 'https://castle.example/', blocked: { reason: 'leaves host', url: 'https://www.castle.example/', cross_host: true } }] }));
    assert.strictEqual(byType(a, 'foreign-redirect').length, 0);
  });

  it('mixed content (iframe/form HIGH, media MEDIUM) and cookie flags (names only)', () => {
    const cur = synthObs({
      html: PAGE({ body: PARA.repeat(6) + '<iframe src="http://maps.example/embed"></iframe><form action="http://crm.example/lead" method="post"><input type="password" name="p"></form><img src="http://cdn.example/logo.png">' }),
      cookies: [{ name: 'sessionid', attributes: ['Path=/'] }, { name: 'prefs', attributes: ['Secure', 'SameSite=Lax'] }, { name: 'tracking', attributes: ['Secure', 'HttpOnly'] }]
    });
    const a = evaluate(synthObs(), cur);
    const mc = byType(a, 'mixed-content').map(x => [x.severity, x.evidence.kind]).sort();
    assert.deepStrictEqual(mc, [['HIGH', 'form-action'], ['HIGH', 'iframe/embed'], ['MEDIUM', 'passive (img)']], titles(a));
    assert.ok(byType(a, 'mixed-content').find(x => x.evidence.kind === 'form-action').evidence.sensitive_fields);
    const ck = byType(a, 'cookie-insecure');
    assert.deepStrictEqual(ck.map(x => [x.evidence.cookie, x.evidence.missing]), [['sessionid', ['Secure', 'HttpOnly', 'SameSite']], ['tracking', ['SameSite']]], titles(a));
    assert.ok(ck.every(x => x.severity === 'MEDIUM' && x.standards.includes('CQS SEC-04.3')));
  });

  it('tls_hosts / tls_edges evaluation: per-host tiers, SAN and chain; edge mismatch only when it matters', () => {
    const at = '2026-12-31T00:00:00.000Z';
    const main = certOf('MAIN', 200);
    const host = (h, leaf, more = {}) => ({ host: h, address: '192.0.2.1', ok: true, chain_valid: true, chain_error: null, hostname_covered: true, identity_error: null, leaf, ...more });
    const cur = synthObs({
      leaf: main,
      extra: {
        tls_hosts: { status: 'OBSERVED', hosts: [
          host('www.castle.example', main), // same cert as the main host: its expiry is not re-alerted
          host('shop.castle.example', certOf('SHOP', 5)),
          host('old.castle.example', certOf('OLD', 300), { hostname_covered: false, identity_error: "Host: old.castle.example. is not in the cert's altnames" }),
          host('bad.castle.example', certOf('BAD', 300), { chain_valid: false, chain_error: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' }),
          { host: 'gone.castle.example', address: null, ok: false, not_resolving: true }
        ] },
        tls_edges: { status: 'OBSERVED', edges: [
          { ...host('castle.example', main), address: '192.0.2.10' },
          { ...host('castle.example', certOf('RENEWED', 50)), address: '192.0.2.11' }, // staggered renewal, same issuer: expiry tier only, no mismatch
          { ...host('castle.example', certOf('STALE', -3)), address: '192.0.2.12' },
          { ...host('castle.example', certOf('FOREIGN', 90, 'CN=Unknown CA')), address: '2001:db8::1' },
          { host: 'castle.example', address: '192.0.2.13', ok: false, error: { code: 'ECONNREFUSED', class: 'network' } }
        ] }
      }
    });
    const a = evaluate(synthObs({ leaf: main }), cur);
    const exp = byType(a, 'tls-expiry').map(x => [x.dedup_key, x.severity]).sort();
    assert.deepStrictEqual(exp, [['tls-expiry:edge:192.0.2.11', 'LOW'], ['tls-expiry:edge:192.0.2.12', 'CRITICAL'], ['tls-expiry:host:shop.castle.example', 'CRITICAL']], titles(a));
    assert.deepStrictEqual(byType(a, 'tls-hostname-mismatch').map(x => x.dedup_key), ['tls-hostname-mismatch:host:old.castle.example']);
    assert.deepStrictEqual(byType(a, 'tls-invalid').map(x => [x.dedup_key, x.severity]), [['tls-invalid:host:bad.castle.example', 'HIGH']]);
    const mm = byType(a, 'tls-edge-mismatch');
    assert.deepStrictEqual(mm.map(x => x.dedup_key).sort(), ['tls-edge-mismatch:edge:192.0.2.12', 'tls-edge-mismatch:edge:2001:db8::1'], titles(a));
    assert.ok(mm.every(x => x.severity === 'HIGH'));
    assert.ok(mm.find(x => x.dedup_key.endsWith('192.0.2.12')).evidence.reasons.includes('expired'));
    assert.ok(mm.find(x => x.dedup_key.endsWith('db8::1')).evidence.reasons.some(r => /different issuer/.test(r)));
    assert.strictEqual(at, cur.observed_at);
  });

  it('security.txt: missing INFO (LOW if it vanished), expired MEDIUM, expiring LOW, contact changed MEDIUM; UNEXECUTED is silent', () => {
    const now = Date.parse('2026-12-31T00:00:00.000Z');
    const st = (o) => ({ security_txt: { status: 'OBSERVED', path: '/.well-known/security.txt', http_status: 200, found: true, contacts: ['mailto:sec@castle.example'], expires: new Date(now + 200 * DAY).toISOString(), ...o } });
    const run = (b, c) => evaluate(synthObs({ extra: b }), synthObs({ extra: c }));
    assert.deepStrictEqual(run({}, { security_txt: { status: 'OBSERVED', path: '/.well-known/security.txt', http_status: 404, found: false } }).map(x => [x.type, x.severity]), [['security-txt-missing', 'INFO']]);
    assert.deepStrictEqual(run(st({}), { security_txt: { status: 'OBSERVED', path: '/.well-known/security.txt', http_status: 404, found: false } }).map(x => [x.type, x.severity]), [['security-txt-missing', 'LOW']]);
    assert.deepStrictEqual(run(st({}), st({ expires: new Date(now - DAY).toISOString() })).map(x => [x.type, x.severity]), [['security-txt-expired', 'MEDIUM']]);
    assert.deepStrictEqual(run(st({}), st({ expires: new Date(now + 10 * DAY).toISOString() })).map(x => [x.type, x.severity]), [['security-txt-expiring', 'LOW']]);
    assert.deepStrictEqual(run(st({}), st({ contacts: ['mailto:attacker@evil.example'] })).map(x => [x.type, x.severity]), [['security-txt-changed', 'MEDIUM']]);
    assert.deepStrictEqual(run(st({}), { security_txt: { status: 'UNEXECUTED', reason: 'LIVE_BUDGET' } }), []);
  });

  it('exposed-file alerts only on a content-signature match, with path/status/length/hash only', () => {
    const checks = [
      { path: '/.env', kind: 'dotenv', severity: 'CRITICAL', status: 200, length: 40, first_4k_sha256: 'ab'.repeat(32), signature_matched: true },
      { path: '/.git/HEAD', kind: 'git-repository', severity: 'CRITICAL', status: 200, length: 900, first_4k_sha256: 'cd'.repeat(32), signature_matched: false },
      { path: '/backup.zip', kind: 'backup-archive', severity: 'CRITICAL', status: null, unexecuted: 'LIVE_BUDGET: exhausted' }
    ];
    const a = evaluate(synthObs(), synthObs({ extra: { exposed_files: { status: 'OBSERVED', checks } } }));
    assert.deepStrictEqual(a.map(x => [x.type, x.severity, x.subject || x.dedup_key]), [['exposed-file', 'CRITICAL', 'exposed-file:/.env']]);
    assert.deepStrictEqual(Object.keys(a[0].evidence).sort(), ['first_4k_sha256', 'kind', 'length', 'path', 'status']);
  });
});

// ------------------------------------------------------------------------------------------------
// Local TLS end to end
// ------------------------------------------------------------------------------------------------

describe('sensors: local HTTPS end to end', { skip: NO_OPENSSL || NO_LOOPBACK2 }, () => {
  it('healthy site with every opt-in sensor: no alert, every check EXECUTED, SPA catch-all never alerts', async () => {
    const site = await startSite({ edge2: true });
    site.state.securityTxt = { body: secTxt('mailto:seguridad@castle.example', Date.now() + 200 * DAY) };
    site.state.home = PAGE({ head: '<script src="/app.js"></script>' });
    const dns = { localhost: { A: ['127.0.0.1', '127.0.0.2'] } };
    const base = await observe(site, ALL_ON, { dns });
    const cur = await observe(site, ALL_ON, { dns });
    const a = evaluate(base, cur);
    assert.deepStrictEqual(a.filter(x => x.severity !== 'INFO').map(x => x.title), [], titles(a));
    assert.match(cur.coverage.tls_hosts, /^EXECUTED \(1 hostname/);
    assert.match(cur.coverage.tls_edges, /^EXECUTED \(2 edge/);
    assert.strictEqual(cur.coverage.security_txt, 'EXECUTED');
    assert.match(cur.coverage.exposed_files, /^EXECUTED \(10 path/, 'fixed list + /app.js.map');
    assert.ok(cur.exposed_files.checks.every(c => c.status === 200 && c.signature_matched === false), 'catch-all 200 HTML is never an exposure');
    assert.strictEqual(cur.security_txt.found, true);
    assert.deepStrictEqual(cur.security_txt.contacts, ['mailto:seguridad@castle.example']);
    const www = cur.tls_hosts.hosts.find(h => h.host === 'www.localhost');
    assert.ok(www.ok && www.chain_valid && www.hostname_covered, JSON.stringify(www));
    assert.deepStrictEqual(www.leaf.revocation, { has_ocsp_url: true, ocsp_urls: ['http://ocsp.castle-test.invalid'], has_crl_url: true, crl_urls: ['http://crl.castle-test.invalid/ca.crl'] }, 'revocation pointers recorded as evidence only');
    assert.deepStrictEqual(cur.tls.verified.chain[0].revocation.ocsp_urls, ['http://ocsp.castle-test.invalid']);
    assert.ok(cur.limits.requests_used <= cur.limits.max_requests);
    assert.ok(!cur.requests.some(r => /ocsp|crl/.test(r.url)), 'no revocation request is ever made');
  });

  it('broken hosts, a stale edge, an expired security.txt, exposed files, cookies and mixed content => alerts', async () => {
    const site = await startSite({ edge2: true });
    site.state.securityTxt = { body: secTxt('mailto:seguridad@castle.example', Date.now() + 200 * DAY) };
    const dns = { localhost: { A: ['127.0.0.1', '127.0.0.2'] } };
    const config = { ...ALL_ON, subdomains: ['shop.localhost'] };
    const base = await observe(site, config, { dns });
    assert.strictEqual(evaluate(base, base).filter(x => x.severity !== 'INFO').length, 0);

    site.state.certFor['www.localhost'] = PKI.short; // 10 days left on www only
    site.state.certFor['shop.localhost'] = PKI.nowww; // SAN does not cover shop.localhost
    site.state.edge2Cert = PKI.rogue; // second edge: untrusted chain, other issuer
    site.state.securityTxt = { body: secTxt('mailto:attacker@evil.example', Date.now() - 2 * DAY) };
    site.state.files['/.env'] = { type: 'text/plain', body: 'DB_HOST=db.internal\nDB_PASSWORD=s3cr3t-value-never-stored\nSTRIPE_KEY=sk_live_never_stored\n' };
    site.state.files['/.git/HEAD'] = { type: 'text/plain', body: 'ref: refs/heads/main\n' };
    site.state.homeHeaders = { 'set-cookie': ['sessionid=abcdef0123456789-value; Path=/'] };
    site.state.home = PAGE({ body: PARA.repeat(6) + '<iframe src="http://maps.example/embed"></iframe><img src="http://cdn.example/logo.png">' });
    const cur = await observe(site, config, { dns });
    const a = evaluate(base, cur);

    assert.ok(byType(a, 'tls-expiry').some(x => x.dedup_key === 'tls-expiry:host:www.localhost' && x.severity === 'HIGH'), titles(a));
    assert.ok(byType(a, 'tls-hostname-mismatch').some(x => x.dedup_key === 'tls-hostname-mismatch:host:shop.localhost'), titles(a));
    const mm = byType(a, 'tls-edge-mismatch');
    assert.strictEqual(mm.length, 1, titles(a));
    assert.strictEqual(mm[0].evidence.address, '127.0.0.2');
    assert.ok(mm[0].evidence.reasons.some(r => /invalid chain/.test(r)) && mm[0].evidence.reasons.some(r => /different issuer/.test(r)));
    assert.deepStrictEqual(byType(a, 'security-txt-expired').map(x => x.severity), ['MEDIUM']);
    assert.deepStrictEqual(byType(a, 'security-txt-changed').map(x => x.severity), ['MEDIUM']);
    assert.deepStrictEqual(byType(a, 'exposed-file').map(x => x.evidence.path).sort(), ['/.env', '/.git/HEAD']);
    assert.ok(byType(a, 'exposed-file').every(x => x.severity === 'CRITICAL'));
    assert.deepStrictEqual(byType(a, 'cookie-insecure').map(x => x.evidence.cookie), ['sessionid']);
    assert.deepStrictEqual(byType(a, 'mixed-content').map(x => x.severity).sort(), ['HIGH', 'MEDIUM']);
    assert.ok(!byType(a, 'cqs-control-regression').length, titles(a));
    const stored = JSON.stringify(cur);
    for (const secret of ['s3cr3t-value-never-stored', 'sk_live_never_stored', 'abcdef0123456789-value', 'DB_PASSWORD']) assert.ok(!stored.includes(secret), `${secret} must never be stored`);
    const env = cur.exposed_files.checks.find(c => c.path === '/.env');
    assert.match(env.first_4k_sha256, /^[0-9a-f]{64}$/);
    assert.strictEqual(env.length, Buffer.byteLength(site.state.files['/.env'].body));
  });

  it('defacement end to end: banner + identity swap, blanking, injected meta refresh, HTTP redirect off-domain', async () => {
    const site = await startSite();
    const config = {};
    const base = await observe(site, config, { skip: ['dns'] });
    site.state.home = PAGE({ title: 'HACKED', h1: 'Hackeado por Grupo Z', og: 'pwned', icon: '/z.png', body: '<p>Este sitio ha sido hackeado. Saludos.</p>' });
    let a = evaluate(base, await observe(site, config, { skip: ['dns'] }));
    assert.ok(byType(a, 'defacement-marker').some(x => x.severity === 'CRITICAL'), titles(a));
    assert.deepStrictEqual(byType(a, 'identity-changed').map(x => x.severity), ['HIGH']);
    assert.deepStrictEqual(byType(a, 'page-blanked').map(x => x.severity), ['HIGH']);
    assert.deepStrictEqual(byType(a, 'favicon-changed').map(x => x.severity), ['LOW']);

    site.state.home = PAGE({ head: '<meta http-equiv="refresh" content="3;url=https://apuestas-spam.example/">' });
    a = evaluate(base, await observe(site, config, { skip: ['dns'] }));
    assert.deepStrictEqual(byType(a, 'foreign-redirect').map(x => [x.severity, x.evidence.target_domain]), [['CRITICAL', 'apuestas-spam.example']], titles(a));

    site.state.home = '';
    site.state.homeStatus = 302;
    site.state.homeHeaders = { location: 'https://evil-redirect.example/landing' };
    const cur = await observe(site, config, { skip: ['dns'] });
    a = evaluate(base, cur);
    assert.match(cur.coverage.pages, /^UNEXECUTED/);
    assert.deepStrictEqual(byType(a, 'foreign-redirect').map(x => [x.evidence.mechanism, x.evidence.target_domain]), [['HTTP 3xx', 'evil-redirect.example']], titles(a));
    assert.strictEqual(cur.redirects[0].blocked.cross_host, true);

    site.state.homeHeaders = { location: `https://www.localhost:${site.state.port}/` };
    a = evaluate(base, await observe(site, config, { skip: ['dns'] }));
    assert.strictEqual(byType(a, 'foreign-redirect').length, 0, 'apex -> www of the same site is not foreign');
  });

  it('fail closed: budget exhaustion, skipped DNS and a 5xx security.txt are UNEXECUTED, never PASS or alerts', async () => {
    const site = await startSite();
    const plain = await observe(site, {}, { skip: ['dns'] });
    const used = plain.limits.requests_used;
    site.state.securityTxt = { status: 503, body: 'maintenance' };
    // Enough budget for the core observation plus one handshake: the rest must starve visibly.
    const cur = await observe(site, ALL_ON, { skip: ['dns'], maxRequests: used + 1 });
    assert.match(cur.coverage.tls_hosts, /^EXECUTED \(1 hostname/);
    assert.match(cur.coverage.tls_edges, /^UNEXECUTED: no DNS snapshot/);
    assert.match(cur.coverage.security_txt, /^UNEXECUTED: LIVE_BUDGET/);
    assert.match(cur.coverage.exposed_files, /^UNEXECUTED: no path could be requested \(LIVE_BUDGET\)/);
    const a = evaluate(cur, cur);
    for (const t of ['security-txt-missing', 'exposed-file', 'tls-edge-mismatch']) assert.strictEqual(byType(a, t).length, 0, t);

    const more = await observe(site, ALL_ON, { skip: ['dns'], maxRequests: used + 3 });
    assert.match(more.coverage.security_txt, /^UNEXECUTED: server answered 503/);
    assert.match(more.coverage.exposed_files, /^PARTIAL: 1\/9 path/);
    assert.strictEqual(byType(evaluate(more, more), 'security-txt-missing').length, 0, 'a 5xx is not proof of absence');
  });

  it('signed monitor run carries the new sensors through baseline and history', async () => {
    const site = await startSite();
    site.state.securityTxt = { body: secTxt('mailto:seguridad@castle.example', Date.now() + 15 * DAY) };
    const common = { siteUrl: site.url, ca: live.internals.readLiveCa(PKI.caPath), resolver: resolverStub(), skip: new Set(['http']), maxRequests: 60 };
    const { doc } = await monitor.createBaseline({ ...common, config: { check_security_txt: true, check_exposed_files: true }, privateKeyPem: KEYS.privateKeyPem });
    const bfile = path.join(tmp('b-'), 'baseline.json');
    fs.writeFileSync(bfile, JSON.stringify(doc));
    const r = await monitor.runSiteMonitor({ ...common, baselinePath: bfile, stateDir: tmp('state-'), privateKeyPem: KEYS.privateKeyPem });
    assert.deepStrictEqual(r.alerts.map(x => [x.type, x.severity, x.status]), [['security-txt-expiring', 'LOW', 'new']], titles(r.alerts));
    assert.strictEqual(r.observation.site.config.check_security_txt, true);
    assert.ok(r.observation.site.exposed_files.checks.length >= 9);
    assert.strictEqual(monitor.exitCodeFor(r.alerts), 2);
  });
});
