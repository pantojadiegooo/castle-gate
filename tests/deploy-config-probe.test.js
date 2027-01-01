/**
 * Castle Gate — Deploy Configuration Probe (vercel.json / netlify.toml / _headers / astro.config)
 *
 * The probe reads deploy configuration as data only (JSON.parse, line parsers, regexes over the
 * astro config text) and must never execute anything from the scanned tree. These tests build
 * fixture sites in temporary directories and check PASS/FAIL/N/A/UNEXECUTED decisions, the
 * server-surface classification and fail-closed handling of malformed configuration.
 */

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const gate = require('../castle-gate/index');
const { DeployConfigProbe } = require('../castle-gate/analyzers/deploy-config-probe');
const helpers = require('./helpers/complete-evidence.cjs');

const HEADER_IDS = ['SEC-02.1', 'SEC-02.2', 'SEC-02.3', 'SEC-02.4', 'SEC-02.5', 'SEC-02.6'];
const SERVER_IDS = ['SEC-03.1', 'SEC-04.3', 'SEC-04.4', 'SEC-04.5', 'REL-01.1', 'REL-01.2'];

const GOOD_HEADERS = [
  { key: 'Content-Security-Policy', value: "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" },
  { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=(), payment=()' }
];

function vercelJson(headerRules, extra = {}) {
  return JSON.stringify({ cleanUrls: true, trailingSlash: false, headers: headerRules, ...extra }, null, 2);
}
const goodVercel = (extra) => vercelJson([{ source: '/(.*)', headers: GOOD_HEADERS }], extra);
const withHeader = (key, value) => GOOD_HEADERS.map(h => (h.key === key ? { key, value } : h));

const ASTRO_STATIC = {
  'package.json': JSON.stringify({ name: 'site', private: true, type: 'module', dependencies: { astro: '^5.0.0' } }, null, 2),
  'package-lock.json': JSON.stringify({ name: 'site', lockfileVersion: 3, requires: true, packages: { '': { name: 'site', dependencies: { astro: '^5.0.0' } } } }, null, 2),
  'astro.config.mjs': "import { defineConfig } from 'astro/config';\n\nexport default defineConfig({\n  site: 'https://example.com',\n});\n",
  'src/layouts/Layout.astro': '---\nconst { title } = Astro.props;\n---\n<html lang="es"><head><meta charset="utf-8"><title>{title}</title></head><body><main><slot /></main></body></html>\n',
  'src/pages/index.astro': '---\nimport Layout from "../layouts/Layout.astro";\n---\n<Layout title="Inicio"><h1>Hola</h1><form action="/buscar" method="get"><input name="q" aria-label="Buscar"></form></Layout>\n'
};

function site(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-deploy-'));
  for (const [name, body] of Object.entries(files)) {
    const file = path.join(dir, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, body);
  }
  return dir;
}
function rm(dir) { try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* ignore */ } }
function probe(files) {
  const dir = site(files);
  try { return new DeployConfigProbe().run(dir); } finally { rm(dir); }
}
function status(result, id) { return result.controls[id] && result.controls[id].status; }

describe('Castle Gate — Deploy Configuration Probe', () => {

  describe('1. Security headers (SEC-02.x)', () => {
    it('a complete vercel.json for all routes passes all six header controls', () => {
      const r = probe({ ...ASTRO_STATIC, 'vercel.json': goodVercel() });
      for (const id of HEADER_IDS) assert.strictEqual(status(r, id), 'PASS', `${id}: ${r.controls[id].details}`);
      assert.ok(r.controls['SEC-02.1'].source_files.includes('vercel.json'));
      assert.match(r.controls['SEC-02.2'].details, /max-age=63072000; includeSubDomains/);
      assert.strictEqual(r.complete, true, JSON.stringify(r.integrity_issues));
    });

    it("a CSP with 'unsafe-eval' fails SEC-02.1", () => {
      const r = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', headers: withHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-eval'") }]) });
      assert.strictEqual(status(r, 'SEC-02.1'), 'FAIL');
      assert.match(r.controls['SEC-02.1'].details, /unsafe-eval/);
    });

    it("'unsafe-inline' scripts fail without a hash, a static nonce fails, and wildcard script sources fail", () => {
      const inline = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', headers: withHeader('Content-Security-Policy', "default-src 'self' 'unsafe-inline'") }]) });
      assert.strictEqual(status(inline, 'SEC-02.1'), 'FAIL');
      const nonce = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', headers: withHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'nonce-abc123'") }]) });
      assert.strictEqual(status(nonce, 'SEC-02.1'), 'FAIL');
      assert.match(nonce.controls['SEC-02.1'].details, /replayable/);
      const wild = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', headers: withHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' https:") }]) });
      assert.strictEqual(status(wild, 'SEC-02.1'), 'FAIL');
      const noScript = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', headers: withHeader('Content-Security-Policy', "img-src 'self'") }]) });
      assert.strictEqual(status(noScript, 'SEC-02.1'), 'FAIL');
      const hashed = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', headers: withHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline' 'sha256-AbCdEf0123456789AbCdEf0123456789AbCdEf01234='") }]) });
      assert.strictEqual(status(hashed, 'SEC-02.1'), 'PASS', hashed.controls['SEC-02.1'].details);
    });

    it('headers set only on "/" fail every header control and name the pattern', () => {
      const r = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/', headers: GOOD_HEADERS }]) });
      for (const id of HEADER_IDS) {
        assert.strictEqual(status(r, id), 'FAIL', id);
        assert.match(r.controls[id].details, /"\/"/, id);
      }
    });

    it('a conditional (has/missing) catch-all does not cover all routes', () => {
      const r = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', has: [{ type: 'host', value: 'www.example.com' }], headers: GOOD_HEADERS }]) });
      for (const id of HEADER_IDS) assert.strictEqual(status(r, id), 'FAIL', id);
    });

    it('a later, narrower rule that weakens a header fails even when the catch-all is good', () => {
      const r = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([
        { source: '/(.*)', headers: GOOD_HEADERS },
        { source: '/blog/(.*)', headers: [{ key: 'Content-Security-Policy', value: "default-src *" }, { key: 'Referrer-Policy', value: 'unsafe-url' }] }
      ]) });
      assert.strictEqual(status(r, 'SEC-02.1'), 'FAIL');
      assert.match(r.controls['SEC-02.1'].details, /\/blog\/\(\.\*\)/);
      assert.strictEqual(status(r, 'SEC-02.5'), 'FAIL');
      assert.strictEqual(status(r, 'SEC-02.3'), 'PASS', 'X-Frame-Options DENY on all routes still protects framing');
    });

    it('validates HSTS, nosniff, Referrer-Policy, Permissions-Policy and framing values', () => {
      const cases = [
        ['SEC-02.2', 'Strict-Transport-Security', 'max-age=3600; includeSubDomains'],
        ['SEC-02.2', 'Strict-Transport-Security', 'max-age=31536000'],
        ['SEC-02.4', 'X-Content-Type-Options', 'nosniff, foo'],
        ['SEC-02.5', 'Referrer-Policy', 'no-referrer-when-downgrade'],
        ['SEC-02.6', 'Permissions-Policy', 'camera=(), microphone=()'],
        ['SEC-02.6', 'Permissions-Policy', 'camera=*, microphone=(), geolocation=()']
      ];
      for (const [id, key, value] of cases) {
        const r = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', headers: withHeader(key, value) }]) });
        assert.strictEqual(status(r, id), 'FAIL', `${key}: ${value}`);
      }
      const xfo = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', headers: GOOD_HEADERS.filter(h => h.key !== 'X-Frame-Options').map(h => h.key === 'Content-Security-Policy' ? { key: h.key, value: "default-src 'self'; frame-ancestors *" } : h) }]) });
      assert.strictEqual(status(xfo, 'SEC-02.3'), 'FAIL');
      const faOnly = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/:path*', headers: GOOD_HEADERS.filter(h => h.key !== 'X-Frame-Options') }]) });
      assert.strictEqual(status(faOnly, 'SEC-02.3'), 'PASS', faOnly.controls['SEC-02.3'].details);
    });

    it('no headers config at all fails (the site ships without them), not UNEXECUTED', () => {
      const r = probe(ASTRO_STATIC);
      for (const id of HEADER_IDS) {
        assert.strictEqual(status(r, id), 'FAIL', id);
        assert.match(r.controls[id].details, /ships without security headers/);
      }
    });

    it('netlify.toml [[headers]] (with a multi-line CSP) and public/_headers are honoured on Netlify', () => {
      const toml = [
        '[build]', '  publish = "dist"', '  command = "astro build"', '',
        '[[headers]]', '  for = "/*"', '  [headers.values]',
        "    Content-Security-Policy = '''", "      default-src 'self';", "      frame-ancestors 'none'", "    '''",
        '    Strict-Transport-Security = "max-age=63072000; includeSubDomains"',
        '    X-Content-Type-Options = "nosniff"',
        '    Referrer-Policy = "no-referrer"',
        '    Permissions-Policy = "camera=(), microphone=(), geolocation=()"', '',
        '[[headers]]', '  for = "/_astro/*"', '  [headers.values]', '    Cache-Control = "public, max-age=31536000, immutable"', ''
      ].join('\n');
      const r = probe({ ...ASTRO_STATIC, 'netlify.toml': toml });
      for (const id of HEADER_IDS) assert.strictEqual(status(r, id), 'PASS', `${id}: ${r.controls[id].details}`);
      assert.strictEqual(status(r, 'PER-05.1'), 'PASS', r.controls['PER-05.1'].details);
      assert.strictEqual(status(r, 'SEC-01.2'), 'PASS', r.controls['SEC-01.2'].details);

      const headers = '/*\n  X-Frame-Options: DENY\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: same-origin\n  Permissions-Policy: camera=(), microphone=(), geolocation=()\n  Strict-Transport-Security: max-age=31536000; includeSubDomains\n  Content-Security-Policy: default-src \'self\'\n';
      const g = probe({ ...ASTRO_STATIC, 'public/_headers': headers });
      for (const id of HEADER_IDS) assert.strictEqual(status(g, id), 'PASS', `${id}: ${g.controls[id].details}`);
      assert.strictEqual(status(g, 'SEC-01.2'), 'UNEXECUTED', 'no platform file: HTTPS redirect needs a live check');
    });

    it('public/_headers is not counted for a Vercel deployment', () => {
      const headers = '/*\n  X-Frame-Options: DENY\n';
      const r = probe({ ...ASTRO_STATIC, 'public/_headers': headers, 'vercel.json': JSON.stringify({ cleanUrls: true }) });
      assert.strictEqual(status(r, 'SEC-02.3'), 'FAIL');
      assert.ok(r.findings.notes.some(n => /ignored by Vercel/.test(n)));
    });
  });

  describe('2. HTTPS, caching and disclosure', () => {
    it('SEC-01.2 passes only with a detected platform and HSTS; plaintext redirects fail', () => {
      assert.strictEqual(status(probe({ ...ASTRO_STATIC, 'vercel.json': goodVercel() }), 'SEC-01.2'), 'PASS');
      const noHsts = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', headers: GOOD_HEADERS.filter(h => h.key !== 'Strict-Transport-Security') }]) });
      assert.strictEqual(status(noHsts, 'SEC-01.2'), 'UNEXECUTED');
      assert.match(noHsts.controls['SEC-01.2'].details, /needs live check/);
      const plain = probe({ ...ASTRO_STATIC, 'vercel.json': goodVercel({ redirects: [{ source: '/old', destination: 'http://example.com/new', permanent: true }] }) });
      assert.strictEqual(status(plain, 'SEC-01.2'), 'FAIL');
    });

    it('PER-05.1: explicit immutable /_astro/ passes, immutable HTML fails, Vercel default passes with a documented assumption', () => {
      const explicit = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', headers: GOOD_HEADERS }, { source: '/_astro/(.*)', headers: [{ key: 'Cache-Control', value: 'public, max-age=31536000, immutable' }] }]) });
      assert.strictEqual(status(explicit, 'PER-05.1'), 'PASS');
      const html = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', headers: GOOD_HEADERS.concat([{ key: 'Cache-Control', value: 'public, max-age=31536000, immutable' }]) }]) });
      assert.strictEqual(status(html, 'PER-05.1'), 'FAIL');
      const def = probe({ ...ASTRO_STATIC, 'vercel.json': goodVercel() });
      assert.strictEqual(status(def, 'PER-05.1'), 'PASS');
      assert.match(def.controls['PER-05.1'].details, /platform default/);
      assert.match(def.controls['PER-05.1'].details, /Assumption/);
      const weak = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', headers: GOOD_HEADERS }, { source: '/_astro/(.*)', headers: [{ key: 'Cache-Control', value: 'public, max-age=600' }] }]) });
      assert.strictEqual(status(weak, 'PER-05.1'), 'FAIL');
    });

    it('SEC-05.3 fails on configured X-Powered-By / versioned Server and passes on a detected static platform', () => {
      const bad = probe({ ...ASTRO_STATIC, 'vercel.json': vercelJson([{ source: '/(.*)', headers: GOOD_HEADERS.concat([{ key: 'X-Powered-By', value: 'Astro 5.1' }]) }]) });
      assert.strictEqual(status(bad, 'SEC-05.3'), 'FAIL');
      assert.strictEqual(status(probe({ ...ASTRO_STATIC, 'vercel.json': goodVercel() }), 'SEC-05.3'), 'PASS');
    });
  });

  describe('3. Server surface and honest N/A', () => {
    it('a static Astro site marks server-only controls N/A with an evidence-based reason', () => {
      const r = probe({ ...ASTRO_STATIC, 'vercel.json': goodVercel() });
      assert.strictEqual(r.findings.server_surface.kind, 'static');
      for (const id of SERVER_IDS.concat(['SEC-03.2'])) {
        assert.strictEqual(status(r, id), 'N/A', `${id}: ${r.controls[id].details}`);
        assert.match(r.controls[id].na_reason, /static output: no server routes/);
      }
    });

    it('src/pages/api routes keep server controls applicable (UNEXECUTED, never N/A)', () => {
      const r = probe({ ...ASTRO_STATIC, 'vercel.json': goodVercel(), 'src/pages/api/contact.ts': 'export async function POST() { return new Response("ok"); }\n' });
      assert.strictEqual(r.findings.server_surface.kind, 'server');
      for (const id of SERVER_IDS.concat(['SEC-03.2'])) {
        assert.strictEqual(status(r, id), 'UNEXECUTED', id);
        assert.match(r.controls[id].details, /server routes present; requires dedicated evidence/i);
      }
    });

    it("astro.config with output: 'server' (or hybrid, or prerender=false pages) is not static", () => {
      for (const extra of [
        { 'astro.config.mjs': "import { defineConfig } from 'astro/config';\nimport vercel from '@astrojs/vercel';\nexport default defineConfig({ output: 'server', adapter: vercel() });\n" },
        { 'astro.config.mjs': "export default { output: \"hybrid\" };\n" },
        { 'src/pages/dashboard.astro': '---\nexport const prerender = false;\n---\n<h1>x</h1>\n' },
        { 'api/hello.js': 'export default function handler(req, res) { res.end("hi"); }\n' },
        { 'src/middleware.ts': 'export const onRequest = (ctx, next) => next();\n' }
      ]) {
        const r = probe({ ...ASTRO_STATIC, 'vercel.json': goodVercel(), ...extra });
        for (const id of SERVER_IDS) assert.notStrictEqual(status(r, id), 'N/A', `${Object.keys(extra)[0]} ${id}`);
      }
    });

    it('a config whose output or routes cannot be read literally is not classified as static', () => {
      for (const config of [
        "const mode = process.env.MODE;\nexport default { output: mode };\n",
        "import base from './base.config.mjs';\nexport default { ...base };\n",
        "export default { srcDir: './app' };\n"
      ]) {
        const r = probe({ ...ASTRO_STATIC, 'vercel.json': goodVercel(), 'astro.config.mjs': config });
        assert.strictEqual(r.findings.server_surface.kind, 'unknown', config);
        for (const id of SERVER_IDS) assert.strictEqual(status(r, id), 'UNEXECUTED', id);
      }
    });

    it('a form that posts to a backend keeps SEC-03.2 applicable on a static site', () => {
      const r = probe({ ...ASTRO_STATIC, 'vercel.json': goodVercel(), 'src/pages/contacto.astro': '<form action="https://formspree.io/f/abc" method="post"><button>Enviar</button></form>\n' });
      assert.strictEqual(status(r, 'SEC-03.2'), 'UNEXECUTED');
      assert.strictEqual(status(r, 'SEC-03.1'), 'N/A');
    });

    it('Netlify header rules do not cover function responses', () => {
      const headers = '/*\n  X-Content-Type-Options: nosniff\n';
      const r = probe({ ...ASTRO_STATIC, 'netlify.toml': '[build]\n  publish = "dist"\n', 'public/_headers': headers, 'netlify/functions/send.js': 'exports.handler = async () => ({ statusCode: 200 });\n' });
      assert.strictEqual(status(r, 'SEC-02.4'), 'UNEXECUTED', r.controls['SEC-02.4'].details);
    });
  });

  describe('4. Fail-closed parsing and execution safety', () => {
    it('a malformed vercel.json never passes: integrity issue, UNEXECUTED controls, EVIDENCE_PENDING at C4', () => {
      const dir = site({ ...ASTRO_STATIC, 'vercel.json': '{ "headers": [ { "source": "/(.*)", ' });
      try {
        const r = new DeployConfigProbe().run(dir);
        assert.strictEqual(r.complete, false);
        assert.ok(r.integrity_issues.some(i => i.type === 'MALFORMED_DEPLOY_CONFIG'));
        for (const [id, c] of Object.entries(r.controls)) assert.notStrictEqual(c.status, 'PASS', id);
        for (const id of HEADER_IDS) assert.strictEqual(status(r, id), 'UNEXECUTED', id);

        const scan = gate.runNativeScan(dir);
        assert.strictEqual(scan.scan_integrity.complete, false);
        assert.ok(scan.scan_integrity.incomplete_reasons.includes('MALFORMED_DEPLOY_CONFIG'));
        const execution = gate.executeCastleGate({
          target_system: { name: 'malformed-deploy', environment: 'production', source_dir: dir },
          gate_level: 'C4',
          // Only this probe's evidence (other probes judge the fixture markup on their own).
          raw_evidence: helpers.supplementEvidence(r.controls),
          gate_evidence: scan.gate_evidence,
          detailed_findings: scan.detailed_findings,
          supply_chain_evidence: helpers.completeSupplyChainEvidence()
        });
        assert.notStrictEqual(execution.gate_decision.gate_state, 'PASSED');
        assert.ok(execution.gate_decision.blockers.some(b => b.type === 'SCAN_INCOMPLETE' && b.reasons.includes('MALFORMED_DEPLOY_CONFIG')));
        assert.strictEqual(execution.gate_decision.gate_state, 'EVIDENCE_PENDING', JSON.stringify(execution.gate_decision.blockers.map(b => b.code || b.type)));
        assert.strictEqual(execution.release_certificate, null);
      } finally { rm(dir); }
    });

    it('structurally invalid vercel.json and netlify.toml are reported, not ignored', () => {
      const a = probe({ ...ASTRO_STATIC, 'vercel.json': JSON.stringify({ headers: { source: '/(.*)' } }) });
      assert.ok(a.integrity_issues.some(i => i.type === 'MALFORMED_DEPLOY_CONFIG'));
      const b = probe({ ...ASTRO_STATIC, 'netlify.toml': '[[headers]]\n  for = "/*"\n  [headers.values]\n    X-Frame-Options = DENY\n' });
      assert.ok(b.integrity_issues.some(i => i.type === 'MALFORMED_DEPLOY_CONFIG'));
      assert.notStrictEqual(status(b, 'SEC-02.3'), 'PASS');
    });

    it('a malicious astro.config.mjs is never executed (sentinel file is not created)', () => {
      const sentinelDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-sentinel-'));
      const sentinel = path.join(sentinelDir, 'PWNED');
      const evil = [
        "import fs from 'node:fs';",
        `fs.writeFileSync(${JSON.stringify(sentinel)}, 'executed');`,
        "require('fs').writeFileSync(" + JSON.stringify(sentinel) + ", 'executed');",
        "export default { output: 'static' };", ''
      ].join('\n');
      const dir = site({ ...ASTRO_STATIC, 'vercel.json': goodVercel(), 'astro.config.mjs': evil, 'astro.config.cjs': "require('fs').writeFileSync(" + JSON.stringify(sentinel) + ", 'x'); module.exports = {};\n" });
      try {
        const r = new DeployConfigProbe().run(dir);
        assert.ok(r.findings.astro.config_files.includes('astro.config.mjs'));
        gate.runNativeScan(dir);
        assert.strictEqual(fs.existsSync(sentinel), false, 'astro.config.* must be read as text, never executed');
      } finally { rm(dir); rm(sentinelDir); }
    });

    it('an empty tree or a truncated scan never yields a FAIL or PASS from absence of config', () => {
      const empty = probe({});
      for (const [id, c] of Object.entries(empty.controls)) assert.strictEqual(c.status, 'UNEXECUTED', id);
    });
  });
});
