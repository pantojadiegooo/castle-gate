/**
 * Castle Shield — runtime protection suite (castle-gate shield ...).
 *
 * Everything runs locally: the decision engine on synthetic events, the generated Vercel middleware
 * imported into Node with Web-standard Request objects, a collector and a blocklist server on
 * 127.0.0.1, and the CLI against a temporary state directory. Nothing is deployed or sent anywhere.
 */

'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { pathToFileURL } = require('node:url');

const shield = require('../castle-gate/shield');
const history = require('../castle-gate/monitor/history');
const { runCli } = require('../castle-gate/cli/bin');
const { parseShieldArgs } = require('../castle-gate/cli/shield-cmd');

const { createEngine, evaluate, normalizeConfig } = shield.engine;
const SITE = 'example.com';
const SECRET = crypto.randomBytes(32).toString('hex');
const T0 = Date.parse('2026-12-29T12:00:00.000Z');
const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const BROWSER_H = { accept: true, accept_language: true, sec_ch_ua: '"Chromium";v="131", "Google Chrome";v="131", "Not_A Brand";v="24"', sec_fetch_mode: 'navigate' };

let WORK; let KEY_PRIV; let KEY_PUB; let PRIV_PEM;
const servers = [];
let seq = 0;
const ev = (o) => {
  const { t, ...rest } = o;
  return { v: 1, id: `evt-${++seq}-${crypto.randomBytes(3).toString('hex')}`, site: SITE, source: 'test', ts: new Date(t === undefined ? T0 : t).toISOString(), ...rest };
};
const req = (ipAddr, p, t, extra = {}) => ev({ type: 'request', ip: ipAddr, method: 'GET', path: p, t, ua: CHROME, h: BROWSER_H, status: 200, ...extra });
const tmp = (p) => fs.mkdtempSync(path.join(WORK, p));
function listen(server) { servers.push(server); return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port))); }
function writeEvents(file, list, secret = SECRET) { fs.writeFileSync(file, list.map(e => JSON.stringify(shield.events.sealEvent(e, secret))).join('\n') + '\n'); }
async function quiet(fn) {
  const log = console.log; const errl = console.error; const warn = console.warn;
  const out = [];
  console.log = (...a) => out.push(a.join(' ')); console.error = (...a) => out.push(a.join(' ')); console.warn = (...a) => out.push(a.join(' '));
  const wo = process.stdout.write.bind(process.stdout);
  process.stdout.write = (chunk) => { out.push(String(chunk)); return true; };
  try { const code = await fn(); return { code, out: out.join('\n') }; } finally { console.log = log; console.error = errl; console.warn = warn; process.stdout.write = wo; }
}

before(() => {
  WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-shield-'));
  const kp = crypto.generateKeyPairSync('ed25519');
  PRIV_PEM = kp.privateKey.export({ type: 'pkcs8', format: 'pem' });
  KEY_PRIV = path.join(WORK, 'operator-private.pem');
  KEY_PUB = path.join(WORK, 'operator-public.pem');
  fs.writeFileSync(KEY_PRIV, PRIV_PEM, { mode: 0o600 });
  fs.writeFileSync(KEY_PUB, kp.publicKey.export({ type: 'spki', format: 'pem' }));
  process.env.CASTLE_SHIELD_SECRET = SECRET;
});
after(() => {
  for (const s of servers) s.close();
  delete process.env.CASTLE_SHIELD_SECRET;
  for (const k of ['CASTLE_SHIELD_COLLECTOR_URL', 'CASTLE_SHIELD_BLOCKLIST_URL']) delete process.env[k];
  fs.rmSync(WORK, { recursive: true, force: true });
});

describe('decision engine', () => {
  it('honeypot hit => BLOCK for 24 h on the first offense, escalating on a repeat offense', () => {
    const eng = createEngine({ site: SITE });
    const d = eng.process(req('203.0.113.10', '/wp-login.php', T0, { ua: 'Mozilla/5.0', status: 404 }));
    assert.strictEqual(d.verdict, 'BLOCK');
    assert.strictEqual(d.ttl_seconds, 24 * 3600);
    assert.strictEqual(d.offense, 1);
    assert.ok(d.reasons.some(r => r.code === 'honeypot_path'));
    assert.strictEqual(d.mode, 'monitor', 'monitor (dry run) is the default mode');
    assert.strictEqual(d.enforced, false);
    for (const p of ['/.env', '/phpmyadmin/index.php', '/.git/config', '/xmlrpc.php', '/admin.php', '/wp-admin/', '//WP-LOGIN.php', '/%2eenv']) {
      assert.strictEqual(createEngine({ site: SITE }).process(req('203.0.113.11', p)).verdict, 'BLOCK', p);
    }
    // After expiry, a second honeypot hit escalates (x3) and stays capped at 7 days.
    const later = T0 + 25 * 3600 * 1000;
    const d2 = eng.process(ev({ type: 'honeypot', ip: '203.0.113.10', hp_kind: 'path', path: '/.env', t: later }));
    assert.strictEqual(d2.verdict, 'BLOCK');
    assert.strictEqual(d2.offense, 2);
    assert.strictEqual(d2.ttl_seconds, 72 * 3600);
    const d3 = eng.process(ev({ type: 'honeypot', ip: '203.0.113.10', hp_kind: 'trap_link', path: '/_cg/t-0123456789ab', t: later + 73 * 3600 * 1000 }));
    assert.strictEqual(d3.ttl_seconds, 7 * 24 * 3600, 'TTL never exceeds 7 days');
    assert.ok(d3.reasons.some(r => r.code === 'honeypot_trap_link'));
  });

  it('per-site hidden trap link and decoy form field are honeypots', () => {
    const eng = createEngine({ site: SITE, honeypot: { trapPaths: ['/_cg/t-aaaaaaaaaaaa'] } });
    assert.strictEqual(eng.process(req('203.0.113.12', '/_cg/t-aaaaaaaaaaaa')).reasons[0].code, 'honeypot_trap_link');
    const d = eng.process(ev({ type: 'decoy_field', ip: '203.0.113.13', path: '/contact', method: 'POST' }));
    assert.strictEqual(d.verdict, 'BLOCK');
    assert.strictEqual(d.reasons[0].code, 'honeypot_decoy_field');
  });

  it('allowlisted IPs/CIDRs are never challenged or blocked, whatever they do', () => {
    const eng = createEngine({ site: SITE, allowlist: ['198.51.100.0/24', '2001:db8:1::/48'] });
    const ipA = '198.51.100.20';
    const ds = [eng.process(req(ipA, '/.env')), eng.process(req(ipA, '/x', T0, { ua: 'sqlmap/1.8' }))];
    for (let i = 0; i < 40; i++) ds.push(eng.process(ev({ type: 'auth_failure', ip: ipA, account: shield.events.hashAccount(SECRET, `user${i}`), t: T0 + i * 1000 })));
    for (let i = 0; i < 30; i++) ds.push(eng.process(req(ipA, `/scan-${i}`, T0 + i * 100, { status: 404 })));
    ds.push(eng.process(req('2001:db8:1::5', '/wp-admin')));
    assert.ok(ds.every(d => d.verdict === 'ALLOW'), 'allowlisted traffic stays ALLOW');
    assert.ok(ds[0].exemption.startsWith('allowlist:'));
    assert.deepStrictEqual(eng.active(T0 + 60000).blocks, []);
    assert.throws(() => normalizeConfig({ allowlist: ['0.0.0.0/0'] }), /too broad/);
    // Allowlisting an IP that is already blocked releases it on the next run.
    const blocked = createEngine({ site: SITE });
    blocked.process(req('203.0.113.25', '/.env'));
    const later = createEngine({ site: SITE, allowlist: ['203.0.113.25'] }, blocked.state);
    assert.deepStrictEqual(later.expire(T0 + 1000).map(x => [x.ip, x.released]), [['203.0.113.25', 'allowlisted']]);
    assert.deepStrictEqual(later.active(T0 + 1000).blocks, []);
  });

  it('normal browsing (50 page views over 5 minutes with assets) is never challenged or blocked', () => {
    const eng = createEngine({ site: SITE });
    const visitor = '203.0.113.50';
    const decisions = [];
    const assets = ['/_astro/index.Bx1.css', '/_astro/page.C2.js', '/_astro/hoisted.D3.js', '/fonts/inter.woff2', '/images/hero.avif', '/images/logo.svg', '/favicon.ico'];
    let t = T0;
    for (let page = 0; page < 50; page++) {
      t = T0 + page * 6000;
      const p = page % 7 === 0 ? '/' : `/servicios/item-${page % 12}`;
      decisions.push(eng.process(req(visitor, p, t)));
      for (let a = 0; a < 20; a++) decisions.push(eng.process(req(visitor, `${assets[a % assets.length]}?v=${a}`, t + 50 + a * 10, { h: { ...BROWSER_H, sec_fetch_mode: 'no-cors' } })));
      decisions.push(eng.process(req(visitor, `/images/missing-${page}.png`, t + 400, { status: 404 }))); // broken images
      if (page % 17 === 0) decisions.push(eng.process(req(visitor, `/blog/viejo-post-${page}`, t + 500, { status: 404 }))); // stale links
      if (page === 30) decisions.push(eng.process(req(visitor, '/', t + 600, { ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', h: { accept: true } }))); // privacy extension strips Accept-Language
    }
    assert.ok(decisions.length > 1000);
    const bad = decisions.filter(d => d.verdict !== 'ALLOW');
    assert.deepStrictEqual(bad, [], 'a real visitor must never be challenged or blocked');
    // A family behind one IP browsing at the same time (3 visitors) is also fine.
    for (let page = 0; page < 50; page++) for (let k = 0; k < 3; k++) assert.strictEqual(eng.process(req('203.0.113.51', `/p${page}`, T0 + page * 6000 + k)).verdict, 'ALLOW');
  });

  it('path-scanning burst => BLOCK; offensive scanner UA => BLOCK; probes => BLOCK', () => {
    const eng = createEngine({ site: SITE });
    let last;
    for (let i = 0; i < 25; i++) last = eng.process(req('203.0.113.60', `/admin-${i}/`, T0 + i * 1000, { status: 404, ua: 'Mozilla/5.0', h: {} }));
    assert.strictEqual(last.verdict, 'BLOCK');
    assert.ok(eng.state.blocks['203.0.113.60'].reasons.some(r => r.code === 'path_scan_burst'));
    const s = createEngine({ site: SITE }).process(req('203.0.113.61', '/', T0, { ua: 'Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))' }));
    assert.strictEqual(s.verdict, 'BLOCK');
    assert.strictEqual(s.ttl_seconds, 3600);
    const pe = createEngine({ site: SITE });
    let pd;
    ['/index.php', '/backup.zip', '/config.yml', '/cgi-bin/test.cgi', '/../../etc/passwd'].forEach((p, i) => { pd = pe.process(req('203.0.113.62', p, T0 + i * 5000, { status: 404 })); });
    assert.strictEqual(pd.verdict, 'BLOCK');
    assert.ok(pd.reasons.some(r => r.code === 'vulnerability_probing'));
    // A generic library UA (curl) alone never blocks.
    assert.strictEqual(createEngine({ site: SITE }).process(req('203.0.113.63', '/', T0, { ua: 'curl/8.5.0', h: {} })).verdict, 'ALLOW');
  });

  it('login brute force (20 failed logins in 5 min) => CHALLENGE, then BLOCK', () => {
    const eng = createEngine({ site: SITE });
    const acct = shield.events.hashAccount(SECRET, 'admin@example.com');
    const verdicts = [];
    for (let i = 0; i < 20; i++) verdicts.push(eng.process(ev({ type: 'auth_failure', ip: '203.0.113.70', account: acct, t: T0 + i * 14000 })).verdict);
    assert.deepStrictEqual(verdicts.slice(0, 9), new Array(9).fill('ALLOW'));
    assert.strictEqual(verdicts[9], 'CHALLENGE');
    assert.ok(verdicts.slice(9, 19).every(v => v === 'CHALLENGE'));
    assert.strictEqual(verdicts[19], 'BLOCK');
    assert.strictEqual(eng.state.blocks['203.0.113.70'].reasons[0].code, 'login_brute_force');
    // A user who mistypes their password 4 times and then logs in is never challenged.
    const u = createEngine({ site: SITE });
    const mine = shield.events.hashAccount(SECRET, 'ana@example.com');
    for (let i = 0; i < 4; i++) assert.strictEqual(u.process(ev({ type: 'auth_failure', ip: '203.0.113.71', account: mine, t: T0 + i * 5000 })).verdict, 'ALLOW');
    u.process(ev({ type: 'auth_success', ip: '203.0.113.71', account: mine, t: T0 + 30000 }));
    assert.strictEqual(u.state.ips['203.0.113.71'].fails.length, 0);
  });

  it('credential stuffing: many accounts from one IP => BLOCK; one account from many IPs => CHALLENGE + alert', () => {
    const eng = createEngine({ site: SITE });
    let d;
    for (let i = 0; i < 5; i++) d = eng.process(ev({ type: 'auth_failure', ip: '203.0.113.80', account: shield.events.hashAccount(SECRET, `victim${i}@mail.com`), t: T0 + i * 2000 }));
    assert.strictEqual(d.verdict, 'BLOCK');
    assert.ok(d.reasons.some(r => r.code === 'credential_stuffing_many_accounts'));
    assert.strictEqual(d.ttl_seconds, 6 * 3600);
    const target = shield.events.hashAccount(SECRET, 'ceo@example.com');
    const e2 = createEngine({ site: SITE });
    const ds = [];
    for (let i = 0; i < 8; i++) ds.push(e2.process(ev({ type: 'auth_failure', ip: `198.51.100.${10 + i}`, account: target, t: T0 + i * 30000 })));
    assert.ok(ds.slice(0, 7).every(x => x.verdict === 'ALLOW'));
    assert.strictEqual(ds[7].verdict, 'CHALLENGE');
    assert.ok(ds[7].reasons.some(r => r.code === 'credential_stuffing_one_account'));
    assert.deepStrictEqual(e2.active(T0 + 300000).blocks, [], 'distributed attack on one account never blocks the many IPs');
  });

  it('blocks expire on their own; unblock is an explicit undo with a pardon window', () => {
    const eng = createEngine({ site: SITE });
    eng.process(req('203.0.113.90', '/.env'));
    assert.strictEqual(eng.process(req('203.0.113.90', '/', T0 + 3600 * 1000)).verdict, 'BLOCK', 'block persists for benign requests');
    const exp = eng.expire(T0 + 24 * 3600 * 1000 + 1);
    assert.deepStrictEqual(exp.map(x => [x.ip, x.kind]), [['203.0.113.90', 'block']]);
    assert.strictEqual(eng.process(req('203.0.113.90', '/', T0 + 24 * 3600 * 1000 + 5)).verdict, 'ALLOW');

    const u = createEngine({ site: SITE });
    u.process(req('203.0.113.91', '/wp-admin'));
    const r = u.unblock('203.0.113.91', T0 + 1000);
    assert.ok(r.removed.block);
    assert.ok(r.pardon_until);
    assert.deepStrictEqual(u.active(T0 + 2000).blocks, []);
    const again = u.process(req('203.0.113.91', '/wp-admin', T0 + 3000));
    assert.strictEqual(again.verdict, 'CHALLENGE', 'during the pardon an automatic BLOCK is downgraded');
    assert.strictEqual(again.exemption, 'operator_pardon');
    assert.throws(() => u.unblock('not-an-ip', T0), /not an IP/);
  });

  it('verified crawlers are exempt only when the platform verified them; non-public and CGNAT addresses are protected', () => {
    const eng = createEngine({ site: SITE });
    const gb = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
    assert.strictEqual(eng.process(req('66.249.66.1', '/wp-login.php', T0, { ua: gb })).verdict, 'BLOCK', 'Googlebot UA alone is not trusted');
    const v = eng.process(req('66.249.66.2', '/wp-login.php', T0, { ua: gb, verified_bot: true }));
    assert.strictEqual(v.verdict, 'ALLOW');
    assert.strictEqual(v.exemption, 'verified_bot');
    assert.strictEqual(createEngine({ site: SITE, trustVerifiedBots: false }).process(req('66.249.66.3', '/.env', T0, { ua: gb, verified_bot: true })).verdict, 'BLOCK');
    for (const p of ['127.0.0.1', '10.1.2.3', '192.168.1.1', '::1', 'fe80::1']) {
      const d = createEngine({ site: SITE }).process(req(p, '/.env'));
      assert.strictEqual(d.verdict, 'ALLOW', p);
      assert.match(d.exemption, /^non_public_ip/);
    }
    const c = createEngine({ site: SITE }).process(req('100.64.10.20', '/.env'));
    assert.strictEqual(c.verdict, 'CHALLENGE');
    assert.strictEqual(c.exemption, 'shared_address_space:cgnat');
  });

  it('is deterministic and the evaluate() wrapper never mutates its input', () => {
    const events = [req('203.0.113.100', '/.env'), req('203.0.113.101', '/'), ev({ type: 'auth_failure', ip: '203.0.113.101', account: 'a'.repeat(32), t: T0 + 10 })];
    const run = () => { const e = createEngine({ site: SITE }); return events.map(x => e.process(x)); };
    assert.deepStrictEqual(run(), run());
    const st = shield.engine.freshState(SITE);
    const before = JSON.stringify(st);
    const r = evaluate(st, events[0], { site: SITE });
    assert.strictEqual(JSON.stringify(st), before);
    assert.strictEqual(r.decision.verdict, 'BLOCK');
    assert.ok(r.state.blocks['203.0.113.100']);
    assert.ok(createEngine({ site: SITE }, r.state).process(events[0]).duplicate, 'replayed event ids are ignored');
  });

  it('config is conservative: floors on thresholds, TTL hard-capped at 7 days, unknown keys rejected', () => {
    assert.throws(() => normalizeConfig({ thresholds: { loginIp: { block: 3 } } }), /floor/);
    assert.throws(() => normalizeConfig({ ttl: { honeypot: 8 * 24 * 3600 } }), /seconds/);
    assert.throws(() => normalizeConfig({ maxTtl: 30 * 24 * 3600 }), /7 days/);
    assert.throws(() => normalizeConfig({ mode: 'yolo' }), /monitor/);
    assert.throws(() => normalizeConfig({ autoBlockEverything: true }), /unknown/);
    assert.strictEqual(normalizeConfig({}).mode, 'monitor');
  });
});

describe('signed events', () => {
  it('forged or altered event HMACs are rejected', () => {
    const e = ev({ type: 'honeypot', ip: '203.0.113.5', hp_kind: 'path', path: '/.env' });
    const env = shield.events.sealEvent(e, SECRET);
    assert.ok(shield.events.openEnvelope(env, [SECRET], { site: SITE }).ok);
    assert.match(shield.events.openEnvelope({ ...env, sig: '0'.repeat(64) }, [SECRET]).error, /HMAC/);
    assert.match(shield.events.openEnvelope({ ...env, payload: env.payload.replace('203.0.113.5', '203.0.113.6') }, [SECRET]).error, /HMAC/);
    assert.match(shield.events.openEnvelope(shield.events.sealEvent(e, 'x'.repeat(40)), [SECRET]).error, /HMAC/);
    assert.ok(shield.events.openEnvelope(shield.events.sealEvent(e, 'y'.repeat(40)), [SECRET, 'y'.repeat(40)]).ok, 'previous secret accepted during rotation');
    assert.match(shield.events.openEnvelope(shield.events.sealEvent({ ...e, site: 'other.com' }, SECRET), [SECRET], { site: SITE }).error, /not "example.com"/);
    assert.match(shield.events.openEnvelope(shield.events.sealEvent({ ...e, password: 'x' }, SECRET), [SECRET]).error, /unexpected field/);
    assert.match(shield.events.openEnvelope(shield.events.sealEvent({ ...ev({ type: 'auth_failure', ip: '203.0.113.5' }), account: 'ana@example.com' }, SECRET), [SECRET]).error, /HMAC hash/);
    assert.throws(() => shield.events.sealEvent(e, 'short'), /at least 32/);
  });
});

describe('generated Vercel middleware', () => {
  let gen; let mod; let collectorFile; let collectorPort; let blPort; let blBody = '{}';
  const pending = [];
  const ctx = { waitUntil(p) { pending.push(p); } };
  async function settle() { let n = -1; while (n !== pending.length) { n = pending.length; await Promise.allSettled(pending.slice()); } }
  const readCollected = () => (fs.existsSync(collectorFile) ? shield.events.parseEventText(fs.readFileSync(collectorFile, 'utf8')).map(x => shield.events.openEnvelope(x.env, [SECRET], { site: SITE })) : []);
  const mkReq = (p, ipAddr, headers = {}, init = {}) => new Request(`https://example.com${p}`, { headers: { 'x-real-ip': ipAddr, 'user-agent': CHROME, accept: 'text/html', 'accept-language': 'es-MX', ...headers }, ...init });

  before(async () => {
    const dir = tmp('mw-');
    gen = shield.middleware.generateMiddleware({ site: SITE, toolVersion: 'test' });
    // Load the generated file exactly as written (ESM, no dependencies).
    const file = path.join(dir, 'middleware.mjs');
    fs.writeFileSync(file, gen.files['middleware.js']);
    collectorFile = path.join(dir, 'collected.jsonl');
    collectorPort = await listen(http.createServer(shield.node.createCollectorHandler({ site: SITE, secrets: [SECRET], outFile: collectorFile })));
    blPort = await listen(http.createServer((rq, rs) => { rs.writeHead(200, { 'content-type': 'application/json' }); rs.end(blBody); }));
    process.env.CASTLE_SHIELD_COLLECTOR_URL = `http://127.0.0.1:${collectorPort}/events`;
    mod = await import(pathToFileURL(file).href);
  });

  it('parses, exports a default handler + config.matcher, and contains no secret', () => {
    assert.strictEqual(typeof mod.default, 'function');
    assert.ok(Array.isArray(mod.config.matcher));
    assert.ok(!gen.files['middleware.js'].includes(SECRET));
    assert.ok(!/require\(|from ['"]/.test(gen.files['middleware.js']), 'dependency-free');
    assert.strictEqual(gen.config.mode, 'monitor');
    assert.ok(gen.files['castle-shield-snippet.html'].includes(gen.config.honeypot.trapPaths[0]));
    assert.ok(gen.files['castle-shield-snippet.html'].includes(`name="${gen.config.decoyField}"`));
    assert.match(gen.files['robots-castle-shield.txt'], /Disallow: \/_cg\//);
    assert.deepStrictEqual(shield.engine.normalizeConfig(JSON.parse(gen.files['castle-shield.json'])).honeypot.trapPaths, gen.config.honeypot.trapPaths);
  });

  it('honeypot paths get a normal-looking 404 while a signed event is logged; normal pages pass through', async () => {
    const res = await mod.default(mkReq('/wp-login.php?redirect_to=x', '203.0.113.200', { 'user-agent': 'WPScan v3.8' }), ctx);
    assert.strictEqual(res.status, 404);
    const body = await res.text();
    assert.match(body, /404/);
    assert.ok(!/castle|shield|honeypot/i.test(body + JSON.stringify(Object.fromEntries(res.headers))), 'nothing reveals the trap');
    const trap = await mod.default(mkReq(gen.config.honeypot.trapPaths[0], '203.0.113.201'), ctx);
    assert.strictEqual(trap.status, 404);
    assert.strictEqual(await mod.default(mkReq('/', '203.0.113.202'), ctx), undefined);
    assert.strictEqual(await mod.default(mkReq('/servicios', '203.0.113.202'), ctx), undefined);
    await settle();
    const got = readCollected();
    assert.ok(got.every(g => g.ok), 'collector stored only verified events');
    const hp = got.map(g => g.event).filter(e => e.type === 'honeypot');
    assert.deepStrictEqual(hp.map(e => [e.ip, e.hp_kind]).sort(), [['203.0.113.200', 'path'], ['203.0.113.201', 'trap_link']]);
    const first = hp.find(e => e.ip === '203.0.113.200');
    assert.deepStrictEqual(first.query_keys, ['redirect_to'], 'query names only, never values');
    assert.ok(!JSON.stringify(got).includes('redirect_to=x'));
    // The collector's output feeds the engine: honeypot => BLOCK.
    assert.strictEqual(createEngine({ site: SITE, honeypot: gen.config.honeypot }).process(first).verdict, 'BLOCK');
  });

  it('login helpers hash accounts exactly like Node, and checkDecoyField flags form bots', async () => {
    fs.rmSync(collectorFile, { force: true });
    await mod.reportAuthFailure(mkReq('/api/login', '203.0.113.210', {}, { method: 'POST' }), 'Ana@Example.com ', ctx);
    const fd = new FormData(); fd.set('email', 'a@b.c'); fd.set(gen.config.decoyField, 'http://spam');
    assert.strictEqual(mod.checkDecoyField(fd, mkReq('/contacto', '203.0.113.211', {}, { method: 'POST' }), ctx), true);
    const clean = new FormData(); clean.set('email', 'a@b.c'); clean.set(gen.config.decoyField, '');
    assert.strictEqual(mod.checkDecoyField(clean, null, ctx), false);
    await settle();
    const evs = readCollected().map(g => g.event);
    assert.strictEqual(evs.find(e => e.type === 'auth_failure').account, shield.events.hashAccount(SECRET, 'ana@example.com'));
    assert.ok(evs.some(e => e.type === 'decoy_field' && e.ip === '203.0.113.211'));
  });

  it('enforces a signed enforce-mode blocklist, ignores monitor/forged lists, and FAILS OPEN when the list is unreachable', async () => {
    const future = new Date(Date.now() + 3600e3).toISOString();
    const list = (mode, entries) => JSON.stringify(shield.responder.sealBlocklist({ schema: shield.responder.BLOCKLIST_SCHEMA, site: SITE, mode, generated_at: new Date().toISOString(), entries }, SECRET));
    process.env.CASTLE_SHIELD_BLOCKLIST_URL = `http://127.0.0.1:${blPort}/blocklist.json`;
    const I = mod.__castleShieldInternals;

    blBody = list('enforce', [{ ip: '203.0.113.66', until: future }, { ip: '203.0.113.67', until: new Date(Date.now() - 1000).toISOString() }]);
    I.reset(); await I.refreshBlocklist();
    assert.strictEqual((await mod.default(mkReq('/', '203.0.113.66'), ctx)).status, 403);
    assert.strictEqual(await mod.default(mkReq('/', '203.0.113.67'), ctx), undefined, 'expired entries are not enforced');
    assert.strictEqual(await mod.default(mkReq('/', '203.0.113.68'), ctx), undefined);

    blBody = list('monitor', [{ ip: '203.0.113.66', until: future }]);
    I.reset(); await I.refreshBlocklist();
    assert.strictEqual(await mod.default(mkReq('/', '203.0.113.66'), ctx), undefined, 'monitor mode never blocks');

    const forged = JSON.parse(list('enforce', [{ ip: '203.0.113.69', until: future }])); forged.sig = 'f'.repeat(64);
    blBody = JSON.stringify(forged);
    I.reset(); await I.refreshBlocklist();
    assert.strictEqual(await mod.default(mkReq('/', '203.0.113.69'), ctx), undefined, 'forged list is ignored');

    // Unreachable list: visitor allowed immediately (no waiting), event logged.
    fs.rmSync(collectorFile, { force: true });
    process.env.CASTLE_SHIELD_BLOCKLIST_URL = 'http://127.0.0.1:9/blocklist.json';
    I.reset();
    const t = Date.now();
    assert.strictEqual(await mod.default(mkReq('/', '203.0.113.66'), ctx), undefined);
    assert.ok(Date.now() - t < 500, 'the visitor never waits for the blocklist');
    await settle();
    assert.ok(readCollected().some(g => g.ok && g.event.type === 'blocklist_unavailable'));
    delete process.env.CASTLE_SHIELD_BLOCKLIST_URL;
    I.reset();
  });

  it('without a secret it still serves the honeypot 404 and never breaks the site', async () => {
    const saved = process.env.CASTLE_SHIELD_SECRET;
    delete process.env.CASTLE_SHIELD_SECRET;
    mod.__castleShieldInternals.reset();
    try {
      const r = await quiet(async () => (await mod.default(mkReq('/.env', '203.0.113.230'), ctx)).status);
      assert.strictEqual(r.code, 404);
      assert.strictEqual(await mod.default(mkReq('/', '203.0.113.230'), ctx), undefined);
      await settle();
    } finally { process.env.CASTLE_SHIELD_SECRET = saved; mod.__castleShieldInternals.reset(); }
  });
});

describe('collector + responder (shield ingest / unblock / status)', () => {
  it('ingest: dry-run default produces actions marked not enforced; response time < 5 s is recorded; forged events rejected', async () => {
    const state = tmp('state-');
    const evdir = tmp('events-');
    const now = Date.now();
    writeEvents(path.join(evdir, 'a.jsonl'), [
      ev({ type: 'honeypot', ip: '203.0.113.5', hp_kind: 'path', path: '/.env', ua: 'curl/8', t: now - 200 }),
      ev({ type: 'request', ip: '198.51.100.7', path: '/', status: 200, ua: CHROME, h: BROWSER_H, t: now - 150 })
    ]);
    const forged = shield.events.sealEvent(ev({ type: 'honeypot', ip: '203.0.113.99', hp_kind: 'path', path: '/.env', t: now - 100 }), 'z'.repeat(48));
    fs.writeFileSync(path.join(evdir, 'b.log'), `2026-12-29 INFO castle-shield-event ${JSON.stringify(forged)}\nunrelated log line\n`);
    const r = await quiet(() => runCli(['shield', 'ingest', '--site', SITE, '--events', evdir, '--state-dir', state, '--key', KEY_PRIV, '--json']));
    assert.strictEqual(r.code, 1, 'HIGH alert open => exit 1');
    const out = JSON.parse(r.out.slice(r.out.indexOf('{')));
    assert.strictEqual(out.mode, 'monitor');
    assert.deepStrictEqual(out.events, { total: 3, accepted: 2, rejected: 1, duplicates: 0 });
    const block = out.actions.find(a => a.action === 'block');
    assert.strictEqual(block.ip, '203.0.113.5');
    assert.strictEqual(block.enforced, false);
    assert.strictEqual(block.status, 'not_enforced_monitor_mode');
    assert.ok(Date.parse(block.expires_at) - now <= 24 * 3600e3 + 1000);
    assert.ok(!out.actions.some(a => a.ip === '203.0.113.99'), 'forged event never acted on');
    assert.ok(out.alerts.some(a => a.type === 'shield.rejected_events' && a.evidence.bad_hmac === 1));
    const hpAlert = out.alerts.find(a => a.type === 'shield.honeypot');
    assert.strictEqual(hpAlert.schema, 'castle-gate/monitor-alert/v1');
    assert.strictEqual(hpAlert.auto_action, 'none');
    // Time to respond.
    assert.strictEqual(out.response_time.target_ms, 5000);
    assert.ok(out.response_time.met, `time to respond ${out.response_time.max_ms} ms`);
    assert.ok(out.response_time.max_ms < 5000);
    const entries = history.loadVerifiedEntries(state, 'shield-example.com', history.publicPemOf(PRIV_PEM));
    const inc = entries[0].observation.incidents[0];
    assert.ok(Number.isInteger(inc.time_to_respond_ms) && inc.time_to_respond_ms < 5000 && inc.within_target === true);
    assert.ok(inc.decided_at && inc.alert_written_at);
    // Monitor-mode blocklist never blocks anyone; monitor-mode firewall rules only log.
    const bl = shield.responder.openBlocklist(JSON.parse(fs.readFileSync(out.files.blocklist, 'utf8')), SECRET);
    assert.strictEqual(bl.mode, 'monitor');
    assert.deepStrictEqual(bl.entries, []);
    const rulesFile = path.join(state, 'rules.json');
    assert.strictEqual((await quiet(() => runCli(['shield', 'firewall-rules', '--site', SITE, '--out', rulesFile, '--state-dir', state, '--pubkey', KEY_PUB]))).code, 0);
    const rules = JSON.parse(fs.readFileSync(rulesFile, 'utf8'));
    assert.strictEqual(rules.applied, false);
    const blr = rules.requests.find(x => x.purpose === 'blocklist');
    assert.deepStrictEqual(blr.body.value.conditionGroup[0].conditions[0], { type: 'ip_address', op: 'inc', value: ['203.0.113.5'] });
    assert.strictEqual(blr.body.value.action.mitigate.action, 'log');
    assert.strictEqual(blr.body.action, 'rules.insert');
    assert.match(blr.url, /^https:\/\/api\.vercel\.com\/v1\/security\/firewall\/config\?projectId=<PROJECT_ID>/);
    // Re-ingesting the same files: duplicates ignored (replay-safe).
    const again = JSON.parse((await quiet(() => runCli(['shield', 'ingest', '--site', SITE, '--events', evdir, '--state-dir', state, '--key', KEY_PRIV, '--json']))).out.replace(/^[^{]*/, ''));
    assert.strictEqual(again.events.duplicates, 2);
    assert.deepStrictEqual(again.actions, []);
  });

  it('enforce mode: enforced actions, signed blocklist entries and deny rules; allowlist bypass rule first', async () => {
    const state = tmp('state-');
    const evdir = tmp('events-');
    const cfgFile = path.join(evdir, 'castle-shield.json');
    fs.writeFileSync(cfgFile, JSON.stringify({ site: SITE, mode: 'enforce', allowlist: ['198.51.100.0/24'], loginPaths: ['/api/login'] }));
    const now = Date.now();
    writeEvents(path.join(evdir, 'e.jsonl'), [
      ev({ type: 'request', ip: '203.0.113.30', path: '/phpmyadmin/', status: 404, ua: 'Mozilla/5.0', t: now - 50 }),
      ev({ type: 'request', ip: '198.51.100.30', path: '/.env', status: 404, ua: 'Mozilla/5.0', t: now - 40 })
    ]);
    const out = JSON.parse((await quiet(() => runCli(['shield', 'ingest', '--site', SITE, '--events', evdir, '--state-dir', state, '--key', KEY_PRIV, '--config', cfgFile, '--json']))).out.replace(/^[^{]*/, ''));
    assert.strictEqual(out.mode, 'enforce');
    const blk = out.actions.filter(a => a.action === 'block');
    assert.deepStrictEqual(blk.map(a => [a.ip, a.enforced, a.status]), [['203.0.113.30', true, 'pending_operator_apply']]);
    assert.ok(out.alerts.some(a => a.severity === 'INFO' && /allowlist/.test(a.title)), 'allowlisted honeypot hit is informational only');
    const bl = shield.responder.openBlocklist(JSON.parse(fs.readFileSync(out.files.blocklist, 'utf8')), SECRET);
    assert.strictEqual(bl.mode, 'enforce');
    assert.deepStrictEqual(bl.entries.map(e => e.ip), ['203.0.113.30']);
    assert.strictEqual(shield.responder.openBlocklist({ ...JSON.parse(fs.readFileSync(out.files.blocklist, 'utf8')), sig: '1'.repeat(64) }, SECRET), null);
    const rulesFile = path.join(state, 'rules.json');
    await quiet(() => runCli(['shield', 'firewall-rules', '--site', SITE, '--out', rulesFile, '--state-dir', state, '--pubkey', KEY_PUB, '--config', cfgFile]));
    const rules = JSON.parse(fs.readFileSync(rulesFile, 'utf8'));
    assert.deepStrictEqual(rules.requests.map(r => r.purpose), ['allowlist-bypass', 'blocklist', 'login-rate-limit', 'site-rate-limit']);
    assert.strictEqual(rules.requests[0].body.value.action.mitigate.action, 'bypass');
    assert.strictEqual(rules.requests[1].body.value.action.mitigate.action, 'deny');
    assert.deepStrictEqual(rules.requests[2].body.value.action.mitigate.rateLimit, { algo: 'fixed_window', window: 300, limit: 20, keys: ['ip'], action: 'rate_limit' });
    assert.strictEqual(rules.requires_owner_approval, true);
  });

  it('expiry emits unblock actions; operator unblock works and is recorded; status reports it', async () => {
    const state = tmp('state-');
    const evdir = tmp('events-');
    const base = Date.now();
    writeEvents(path.join(evdir, 'e.jsonl'), [ev({ type: 'honeypot', ip: '203.0.113.40', hp_kind: 'path', path: '/xmlrpc.php', t: base - 10 }), ev({ type: 'honeypot', ip: '203.0.113.41', hp_kind: 'path', path: '/admin.php', t: base - 5 })]);
    const common = { site: SITE, stateDir: state, privateKeyPem: PRIV_PEM, secrets: [SECRET], config: { mode: 'enforce' } };
    const r1 = shield.responder.ingest({ ...common, eventsPath: evdir, now: () => base });
    assert.strictEqual(r1.actions.filter(a => a.action === 'block').length, 2);
    // Operator undo for one IP.
    const u = await quiet(() => runCli(['shield', 'unblock', '--site', SITE, '--ip', '203.0.113.41', '--state-dir', state, '--key', KEY_PRIV, '--reason', 'cliente legítimo', '--json']));
    assert.strictEqual(u.code, 0);
    const ua = JSON.parse(u.out.replace(/^[^{]*/, ''));
    assert.strictEqual(ua.action.had_block, true);
    assert.ok(ua.action.pardon_until);
    // 25 h later the other block has expired on its own.
    const empty = path.join(evdir, 'empty'); fs.mkdirSync(empty);
    const r2 = shield.responder.ingest({ ...common, eventsPath: empty, now: () => base + 25 * 3600e3 });
    assert.deepStrictEqual(r2.actions.map(a => [a.action, a.ip, a.reason]), [['unblock', '203.0.113.40', 'expired']]);
    const st = await quiet(() => runCli(['shield', 'status', '--site', SITE, '--state-dir', state, '--pubkey', KEY_PUB, '--json']));
    assert.strictEqual(st.code, 0);
    const sj = JSON.parse(st.out.replace(/^[^{]*/, ''));
    assert.strictEqual(sj.valid, true);
    assert.strictEqual(sj.history.entries, 3);
    const kinds = history.loadVerifiedEntries(state, 'shield-example.com', history.publicPemOf(PRIV_PEM)).map(e => e.kind);
    assert.deepStrictEqual(kinds, ['shield-ingest', 'shield-unblock', 'shield-ingest']);
  });

  it('circuit breaker holds a mass of new blocks instead of enforcing them', () => {
    const state = tmp('state-');
    const evdir = tmp('events-');
    const now = Date.now();
    writeEvents(path.join(evdir, 'e.jsonl'), Array.from({ length: 6 }, (_, i) => ev({ type: 'honeypot', ip: `203.0.113.${150 + i}`, hp_kind: 'path', path: '/.env', t: now - 100 + i })));
    const r = shield.responder.ingest({ site: SITE, stateDir: state, privateKeyPem: PRIV_PEM, secrets: [SECRET], config: { mode: 'enforce', maxNewBlocksPerRun: 5 }, eventsPath: evdir });
    assert.ok(r.breaker && r.breaker.tripped);
    assert.ok(r.actions.every(a => a.status === 'held_by_circuit_breaker' && a.enforced === false));
    assert.ok(r.alerts.some(a => a.type === 'shield.circuit_breaker' && a.severity === 'CRITICAL'));
    assert.deepStrictEqual(shield.responder.openBlocklist(JSON.parse(fs.readFileSync(r.files.blocklist, 'utf8')), SECRET).entries, []);
  });

  it('incident log and state verify, and tampering is detected (fail closed)', async () => {
    const state = tmp('state-');
    const evdir = tmp('events-');
    writeEvents(path.join(evdir, 'e.jsonl'), [ev({ type: 'honeypot', ip: '203.0.113.20', hp_kind: 'path', path: '/.env', t: Date.now() - 10 })]);
    shield.responder.ingest({ site: SITE, stateDir: state, privateKeyPem: PRIV_PEM, secrets: [SECRET], eventsPath: evdir });
    assert.strictEqual(history.verifyHistory(state, history.publicPemOf(PRIV_PEM), { stream: 'shield-example.com' }).valid, true);
    assert.strictEqual((await quiet(() => runCli(['shield', 'status', '--site', SITE, '--state-dir', state, '--pubkey', KEY_PUB]))).code, 0);
    // Tamper with the incident log: change the blocked IP.
    const hfile = path.join(state, 'streams', 'shield-example.com', 'history.jsonl');
    const original = fs.readFileSync(hfile, 'utf8');
    fs.writeFileSync(hfile, original.replace(/203\.0\.113\.20/g, '203.0.113.21'));
    const v = history.verifyHistory(state, history.publicPemOf(PRIV_PEM), { stream: 'shield-example.com' });
    assert.strictEqual(v.valid, false);
    assert.ok(v.errors.some(e => /mismatch|signature invalid/.test(e)));
    assert.strictEqual((await quiet(() => runCli(['shield', 'status', '--site', SITE, '--state-dir', state, '--pubkey', KEY_PUB]))).code, 1);
    const blocked = await quiet(() => runCli(['shield', 'ingest', '--site', SITE, '--events', evdir, '--state-dir', state, '--key', KEY_PRIV]));
    assert.strictEqual(blocked.code, 1);
    assert.match(blocked.out, /SHIELD SECURITY/);
    fs.writeFileSync(hfile, original);
    // Tamper with the signed state: drop the block.
    const sfile = path.join(state, 'shield', SITE, 'state.json');
    const doc = JSON.parse(fs.readFileSync(sfile, 'utf8'));
    doc.state.blocks = {};
    fs.writeFileSync(sfile, JSON.stringify(doc));
    assert.throws(() => shield.responder.loadState(state, SITE, history.publicPemOf(PRIV_PEM)), /signature does not verify/);
    const r = await quiet(() => runCli(['shield', 'unblock', '--site', SITE, '--ip', '203.0.113.20', '--state-dir', state, '--key', KEY_PRIV]));
    assert.strictEqual(r.code, 1);
  });

  it('stale and future-dated events are rejected', () => {
    const state = tmp('state-');
    const evdir = tmp('events-');
    const now = Date.now();
    writeEvents(path.join(evdir, 'e.jsonl'), [ev({ type: 'honeypot', ip: '203.0.113.1', hp_kind: 'path', path: '/.env', t: now - 30 * 3600e3 }), ev({ type: 'honeypot', ip: '203.0.113.2', hp_kind: 'path', path: '/.env', t: now + 3600e3 })]);
    const r = shield.responder.ingest({ site: SITE, stateDir: state, privateKeyPem: PRIV_PEM, secrets: [SECRET], eventsPath: evdir });
    assert.strictEqual(r.accepted, 0);
    assert.deepStrictEqual(r.rejected.map(x => /older|future/.exec(x.error)[0]).sort(), ['future', 'older']);
  });
});

describe('Node adapter (self-hosted)', () => {
  it('honeypot 404 + local engine; enforce mode answers 403 to blocked IPs; collector sink receives signed events', async () => {
    const sunk = [];
    const s = shield.node.createShield({ site: SITE, secret: SECRET, config: { mode: 'enforce', loginPaths: ['/login'] }, sink: (env) => sunk.push(env) });
    const port = await listen(http.createServer(s.wrap((rq, rs) => {
      if (rq.url === '/login' && rq.method === 'POST') { s.recordAuthFailure(rq, 'root'); rs.writeHead(401); rs.end('no'); return; }
      rs.writeHead(rq.url === '/' ? 200 : 404); rs.end('ok');
    })));
    const get = (p, method = 'GET') => fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { 'user-agent': CHROME, accept: 'text/html', 'accept-language': 'es' } });
    assert.strictEqual((await get('/')).status, 200);
    // Loopback is never blocked, even in enforce mode: a honeypot still answers 404 but no block follows.
    assert.strictEqual((await get('/.env')).status, 404);
    assert.strictEqual((await get('/')).status, 200);
    assert.ok(sunk.length >= 2 && sunk.every(e => shield.events.openEnvelope(e, [SECRET], { site: SITE }).ok));
    // Behind one trusted proxy the client IP comes from X-Forwarded-For (right-most hop).
    const p2 = shield.node.createShield({ site: SITE, secret: SECRET, config: { mode: 'enforce', loginPaths: ['/login'] }, trustProxyHops: 1 });
    const port2 = await listen(http.createServer(p2.wrap((rq, rs) => {
      if (rq.url === '/login' && rq.method === 'POST') { p2.recordAuthFailure(rq, 'root'); rs.writeHead(401); rs.end(); return; }
      rs.writeHead(200); rs.end('ok');
    })));
    const asIp = (p, ipAddr, method = 'GET') => fetch(`http://127.0.0.1:${port2}${p}`, { method, headers: { 'x-forwarded-for': `1.1.1.1, ${ipAddr}`, 'user-agent': CHROME } });
    assert.strictEqual((await asIp('/', '203.0.113.140')).status, 200);
    assert.strictEqual((await asIp('/wp-login.php', '203.0.113.140')).status, 404);
    assert.strictEqual((await asIp('/', '203.0.113.140')).status, 403, 'blocked after the honeypot hit');
    assert.strictEqual((await asIp('/', '203.0.113.141')).status, 200, 'other visitors unaffected');
    const codes = [];
    for (let i = 0; i < 12; i++) codes.push((await asIp('/login', '203.0.113.142', 'POST')).status);
    assert.deepStrictEqual(codes.slice(0, 10), new Array(10).fill(401));
    assert.ok(codes.slice(10).every(c => c === 429), 'CHALLENGE => 429 on the login path only');
    assert.strictEqual((await asIp('/', '203.0.113.142')).status, 200, 'page views are never refused for a CHALLENGE');
    p2.unblock('203.0.113.140');
    assert.strictEqual((await asIp('/', '203.0.113.140')).status, 200, 'unblock restores access');
  });
});

describe('CLI', () => {
  it('strict argument parsing and secrets never on the command line', async () => {
    assert.ok(parseShieldArgs(['ingest', '--site', SITE, '--events', 'x', '--state-dir', 'y', '--key', 'k', '--secret', 'abc']).errors.some(e => /Unknown option/.test(e)));
    assert.ok(parseShieldArgs(['ingest', '--site', SITE, '--events', 'x', '--state-dir', 'y', '--key', 'k', '--secret-env', 'not a name']).errors.length);
    assert.ok(parseShieldArgs(['unblock', '--site', SITE, '--ip', '999.1.1.1', '--state-dir', 'y', '--key', 'k']).errors.some(e => /--ip/.test(e)));
    assert.ok(parseShieldArgs(['middleware', '--site', 'https://example.com', '--out', 'd']).errors.some(e => /host name/.test(e)));
    assert.ok(parseShieldArgs(['ingest', '--site', SITE]).errors.some(e => /requires --events/.test(e)));
    assert.ok(parseShieldArgs(['status', '--site', SITE, '--state-dir', 'y', '--pubkey', 'p', '--mode', 'enforce']).errors.some(e => /not valid/.test(e)));
    assert.strictEqual((await quiet(() => runCli(['shield', 'nope']))).code, 3);
    assert.strictEqual((await quiet(() => runCli(['shield', 'help']))).code, 0);
  });

  it('middleware command writes the artifacts and keeps the trap link stable across regenerations', async () => {
    const out = tmp('gen-');
    const r1 = await quiet(() => runCli(['shield', 'middleware', '--site', SITE, '--out', out, '--exclude-honeypot', '/wp-admin', '--json']));
    assert.strictEqual(r1.code, 0);
    const j1 = JSON.parse(r1.out.replace(/^[^{]*/, ''));
    for (const f of ['middleware.js', 'castle-shield.json', 'castle-shield-snippet.html', 'robots-castle-shield.txt']) assert.ok(fs.existsSync(path.join(out, f)), f);
    const cfg = JSON.parse(fs.readFileSync(path.join(out, 'castle-shield.json'), 'utf8'));
    cfg.allowlist = ['198.51.100.9']; cfg.mode = 'enforce';
    fs.writeFileSync(path.join(out, 'castle-shield.json'), JSON.stringify(cfg));
    const j2 = JSON.parse((await quiet(() => runCli(['shield', 'middleware', '--site', SITE, '--out', out, '--json']))).out.replace(/^[^{]*/, ''));
    assert.strictEqual(j2.trap_path, j1.trap_path);
    assert.strictEqual(j2.decoy_field, j1.decoy_field);
    const cfg2 = JSON.parse(fs.readFileSync(path.join(out, 'castle-shield.json'), 'utf8'));
    assert.deepStrictEqual([cfg2.mode, cfg2.allowlist, cfg2.honeypot.exclude], ['enforce', ['198.51.100.9'], ['/wp-admin']], 'operator choices survive regeneration');
    assert.ok(!fs.readFileSync(path.join(out, 'middleware.js'), 'utf8').includes('"/wp-admin"'), 'excluded honeypot is not served');
  });
});
