/**
 * Castle Shield — detection signal catalogue (pure functions, no I/O).
 *
 * Every list here is Castle Gate's own. Strength levels:
 *   honeypot     a path no real visitor of a static/hybrid (Astro) site ever requests      => strong
 *   probe        a path that only vulnerability scanners ask for on such a site            => counted
 *   scanner UA   a User-Agent that names an offensive scanning tool                        => strong
 *   weak UA      default UA of a generic HTTP library (curl, python-requests, ...)         => score only
 *   anomaly      header combination real browsers do not send                              => score only
 * A User-Agent is attacker-controlled: it can make a request MORE suspicious, never trusted.
 */

'use strict';

const DEFAULT_HONEYPOT_PATHS = Object.freeze([
  '/wp-admin', '/wp-login.php', '/.env', '/phpmyadmin', '/.git/config', '/xmlrpc.php', '/admin.php',
  '/.env.local', '/.env.production', '/.env.backup', '/.git/HEAD', '/wp-config.php', '/wp-config.php.bak',
  '/pma', '/myadmin', '/.aws/credentials', '/.htpasswd', '/.svn/entries', '/server-status',
  '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php', '/backup.sql', '/dump.sql', '/database.sql', '/config.php',
  '/shell.php', '/.ssh/id_rsa', '/.docker/config.json', '/actuator/env', '/solr/admin', '/boaform/admin/formLogin'
]);
/** Honeypot entries that also match everything below them ("/wp-admin/..."). */
const PREFIX_HONEYPOTS = new Set(['/wp-admin', '/phpmyadmin', '/pma', '/myadmin', '/.git', '/.svn', '/.aws', '/.ssh']);

const PROBE_PATTERNS = Object.freeze([
  /\.(php\d?|phtml|asp|aspx|jsp|jspa|cgi|pl|do|action)$/i,
  /\/\.(git|svn|hg|bzr|env|aws|ssh|docker|vscode|idea|ds_store)(\/|$|\.)/i,
  /\.(bak|old|orig|sql|sqlite|db|swp|tar|tgz|tar\.gz|7z|rar|zip|war|ini|log|conf|cfg|yml|yaml|pem|key)$/i,
  /(^|\/)(etc\/passwd|proc\/self|win\.ini|boot\.ini)/i,
  /(\.\.\/|\.\.%2f|%2e%2e)/i,
  /\/(cgi-bin|phpunit|vendor\/|wp-includes|wp-content\/plugins\/.+\.php|telescope|_ignition|jmx-console|manager\/html|console\/|druid\/|hudson|jenkins\/script|api\/jsonws|owa\/auth|remote\/login|HNAP1|setup\.cgi)/i
]);

const STATIC_ASSET_RE = /\.(css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|ogg|wav|json|txt|xml|webmanifest|pdf)$/i;
const STATIC_DIR_RE = /^\/(_astro|_next\/static|_vercel|assets|static|images|img|fonts)\//i;

const SCANNER_UA = Object.freeze([
  ['sqlmap', /sqlmap/i], ['nikto', /nikto/i], ['nuclei', /nuclei/i], ['masscan', /masscan/i], ['zgrab', /zgrab/i],
  ['wpscan', /wpscan/i], ['gobuster', /gobuster/i], ['ffuf', /\bffuf\b|Fuzz Faster U Fool/i], ['dirbuster', /dirbuster/i],
  ['dirb', /\bdirb\b/i], ['feroxbuster', /feroxbuster/i], ['wfuzz', /wfuzz/i], ['acunetix', /acunetix|acunetix-wvs/i],
  ['nessus', /nessus/i], ['openvas', /openvas/i], ['w3af', /w3af/i], ['arachni', /arachni/i], ['whatweb', /whatweb/i],
  ['nmap', /nmap scripting engine|\bnmap\b/i], ['zmeu', /zmeu/i], ['jaeles', /jaeles/i], ['hydra', /\bhydra\b/i],
  ['joomscan', /joomscan/i], ['commix', /commix/i], ['xsstrike', /xsstrike/i], ['skipfish', /skipfish/i],
  ['netsparker', /netsparker|invicti/i], ['appscan', /appscan/i], ['burp-collaborator', /burpcollaborator/i]
]);
const WEAK_UA = Object.freeze([
  ['curl', /^curl\//i], ['wget', /^wget\//i], ['python-requests', /python-requests/i], ['python-urllib', /python-urllib/i],
  ['aiohttp', /aiohttp/i], ['httpx-python', /^python-httpx/i], ['go-http-client', /go-http-client/i], ['libwww-perl', /libwww-perl/i],
  ['java', /^java\//i], ['okhttp', /^okhttp/i], ['axios', /^axios\//i], ['node-fetch', /node-fetch|^undici/i], ['scrapy', /scrapy/i],
  ['headless', /headlesschrome|phantomjs|slimerjs/i]
]);
const SEARCH_BOT_UA = /googlebot|bingbot|duckduckbot|yandexbot|baiduspider|applebot|slurp/i;

/**
 * Normalises a request path the way a scanner's variants would land on the same honeypot:
 * one round of percent-decoding, `;params` and query stripped, `//` collapsed, `/./` removed,
 * trailing slash dropped, lower-cased (honeypot comparison only).
 */
function normalizePath(p) {
  let s = typeof p === 'string' ? p : '/';
  const q = s.search(/[?#]/); if (q >= 0) s = s.slice(0, q);
  try { s = decodeURIComponent(s); } catch (e) { /* keep raw */ }
  s = s.replace(/;[^/]*/g, '').replace(/\\/g, '/').replace(/\/{2,}/g, '/').replace(/\/\.(?=\/|$)/g, '');
  if (!s.startsWith('/')) s = `/${s}`;
  if (s.length > 1) s = s.replace(/\/+$/, '');
  return s.toLowerCase().slice(0, 2048);
}

/** Effective honeypot lists for one site: defaults + extra - excluded (normalised). */
function honeypotLists({ extra = [], exclude = [] } = {}) {
  const ex = new Set(exclude.map(normalizePath));
  const exact = new Set(); const prefix = new Set();
  for (const raw of DEFAULT_HONEYPOT_PATHS.concat(extra)) {
    const n = normalizePath(raw);
    if (ex.has(n)) continue;
    exact.add(n);
    if (PREFIX_HONEYPOTS.has(n)) prefix.add(`${n}/`);
  }
  for (const pfx of ['/.git', '/.svn', '/.aws', '/.ssh']) if (!ex.has(pfx) && !Array.from(ex).some(e => e.startsWith(`${pfx}/`))) prefix.add(`${pfx}/`);
  return { exact: Array.from(exact).sort(), prefix: Array.from(prefix).sort() };
}

/** Builds the honeypot matcher for one site (defaults + extra - excluded + per-site trap paths). */
function compileHoneypots({ extra = [], exclude = [], trapPaths = [] } = {}) {
  const lists = honeypotLists({ extra, exclude });
  const exact = new Set(lists.exact); const prefix = lists.prefix;
  const traps = new Set(trapPaths.map(normalizePath));
  return (path) => {
    const n = normalizePath(path);
    if (traps.has(n)) return { kind: 'trap_link', path: n };
    if (exact.has(n) || prefix.some(p => n.startsWith(p))) return { kind: 'path', path: n };
    return null;
  };
}

function isStaticAsset(path) {
  const n = normalizePath(path);
  return STATIC_ASSET_RE.test(n) || STATIC_DIR_RE.test(n);
}

function isProbe(path) {
  const raw = typeof path === 'string' ? path.split(/[?#]/)[0] : '/';
  const n = normalizePath(path);
  return PROBE_PATTERNS.some(re => re.test(n) || re.test(raw));
}

function scannerUa(ua) {
  const s = typeof ua === 'string' ? ua : '';
  const hit = SCANNER_UA.find(([, re]) => re.test(s));
  return hit ? hit[0] : null;
}

function weakUa(ua) {
  if (typeof ua !== 'string' || !ua.trim()) return 'empty';
  const hit = WEAK_UA.find(([, re]) => re.test(ua));
  return hit ? hit[0] : null;
}

const isBrowserUa = (ua) => typeof ua === 'string' && /^Mozilla\/5\.0 \(/.test(ua) && /(Chrome|Firefox|Safari|Edg)\//.test(ua) && !SEARCH_BOT_UA.test(ua);

/**
 * Header anomalies of a request that claims to be a browser. h = { ua, accept, accept_language,
 * sec_ch_ua, sec_fetch_mode } (booleans or short strings, as collected by the adapters).
 * Returns [{code, weight}] — weight 2 = combination no real browser produces, 1 = unusual.
 */
function headerAnomalies(h = {}) {
  const out = [];
  const ua = typeof h.ua === 'string' ? h.ua : '';
  if (SEARCH_BOT_UA.test(ua)) out.push({ code: 'claims_search_bot', weight: 0 });
  if (!isBrowserUa(ua)) return out;
  if (!h.accept_language) out.push({ code: 'browser_ua_without_accept_language', weight: 1 });
  if (!h.accept) out.push({ code: 'browser_ua_without_accept', weight: 1 });
  const chrome = /Chrome\/(\d+)/.exec(ua); const firefox = /Firefox\/(\d+)/.test(ua);
  const chVer = chrome ? Number(chrome[1]) : null;
  if (/Trident\/|MSIE /.test(ua) && chrome) out.push({ code: 'ua_msie_and_chrome', weight: 2 });
  if (/Windows NT/.test(ua) && /iPhone|iPad|Android/.test(ua)) out.push({ code: 'ua_two_operating_systems', weight: 2 });
  if (firefox && chrome && !/Edg|OPR/.test(ua)) out.push({ code: 'ua_firefox_and_chrome', weight: 2 });
  if (chVer !== null && (chVer < 40 || chVer > 400)) out.push({ code: 'ua_impossible_chrome_version', weight: 2 });
  if (firefox && typeof h.sec_ch_ua === 'string' && /Chromium|Google Chrome/.test(h.sec_ch_ua)) out.push({ code: 'firefox_with_chromium_client_hints', weight: 2 });
  if (chrome && typeof h.sec_ch_ua === 'string' && h.sec_ch_ua && !/Chromium|Chrome|Edge|Brave|Opera|Not.?A.?Brand/i.test(h.sec_ch_ua)) out.push({ code: 'chrome_with_foreign_client_hints', weight: 2 });
  return out;
}

module.exports = {
  DEFAULT_HONEYPOT_PATHS, PREFIX_HONEYPOTS, PROBE_PATTERNS, SCANNER_UA, WEAK_UA, SEARCH_BOT_UA, STATIC_ASSET_RE, STATIC_DIR_RE,
  normalizePath, honeypotLists, compileHoneypots, isStaticAsset, isProbe, scannerUa, weakUa, isBrowserUa, headerAnomalies
};
