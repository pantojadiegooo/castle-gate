/**
 * Castle Gate Monitor — DOM integrity of rendered-as-served HTML (no script execution).
 *
 * Normalizes volatile tokens (CSP nonces, CSRF tokens, timestamps, operator patterns), hashes the
 * result and extracts the client-side attack surface that PCI DSS 4.0.1 6.4.3/11.6.1 and Magecart /
 * e-skimming defences care about: external & inline scripts (CSP-style hashes), inline event
 * handlers, stylesheets, iframes, form action targets, <base href>, meta refresh, SRI attributes,
 * outbound link domains, hidden (cloaked) links and spam keywords (SEO-spam / pharma / casino /
 * "slot gacor" injections), plus a defacement score from text-shingle similarity.
 * jsdom is used as a parser only: runScripts is never enabled and no sub-resource is loaded.
 */

'use strict';

const crypto = require('crypto');
const { JSDOM } = require('jsdom');

const DEFAULT_CSRF_NAMES = ['csrf', 'csrf_token', 'csrfmiddlewaretoken', '_csrf', '_token', 'authenticity_token', '__requestverificationtoken', 'xsrf', '_xsrf', 'csrf-token', 'nonce', '__viewstate', '__eventvalidation'];
const DEFAULT_VOLATILE = [
  '\\b\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}(?::\\d{2}(?:\\.\\d+)?)?(?:Z|[+-]\\d{2}:?\\d{2})?\\b',
  '\\bnonce-[A-Za-z0-9+/=_-]{8,}',
  '"buildId"\\s*:\\s*"[^"]*"'
];
const SPAM_RE = /\b(casino|poker|slot ?gacor|slot online|situs slot|judi|togel|sbobet|sportsbook|bet365|viagra|cialis|levitra|kamagra|online pharmacy|payday loans?|replica (?:watches|bags)|porn|xxx|escort service|hentai|cheap (?:ugg|jordans|louis vuitton)|bitcoin doubler)\b/i;
const DEFACE_RE = /(hacked by|defaced by|h[a4]ck[e3]d by|pwned by|greetz|this (?:site|website) (?:has been|was) hacked|owned by [^.\n]{0,30}(?:team|crew|army|cyber))/i;
const HIDDEN_STYLE_RE = /display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|rem)?\s*(?:;|$|!)|(?:left|top|text-indent|margin-left)\s*:\s*-\d{3,}(?:px|em)|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$|!)|(?:width|height)\s*:\s*[01]px[^;]*;[^"]*overflow\s*:\s*hidden|clip\s*:\s*rect\(\s*0/i;
const MAX_LINKS = 3000;
const MAX_SHINGLES = 1500;

const sha256b64 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('base64');
const sha256hex = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const short = (s) => crypto.createHash('sha1').update(s).digest('hex').slice(0, 8);

function compilePatterns(list) {
  return (list || []).map((p) => {
    if (typeof p !== 'string' || p.length > 500) throw new Error(`invalid volatile pattern ${JSON.stringify(p)}`);
    return new RegExp(p, 'g');
  });
}

function originOf(u) { try { const x = new URL(u); return x.origin; } catch (e) { return null; } }
function hostOf(u) { try { return new URL(u).hostname.toLowerCase().replace(/^www\./, ''); } catch (e) { return null; } }

function isHidden(el, win) {
  for (let n = el, depth = 0; n && n.nodeType === 1 && depth < 25; n = n.parentElement, depth++) {
    if (n.hasAttribute('hidden')) return 'hidden attribute';
    const st = n.getAttribute('style');
    if (st && HIDDEN_STYLE_RE.test(st)) return `inline style "${st.slice(0, 80)}"`;
    if (n.tagName === 'NOSCRIPT') return null;
    try {
      const cs = win.getComputedStyle(n);
      if (cs && (cs.display === 'none' || cs.visibility === 'hidden')) return `computed ${cs.display === 'none' ? 'display:none' : 'visibility:hidden'} (stylesheet)`;
    } catch (e) { /* jsdom may not compute every rule */ }
  }
  return null;
}

/**
 * @param {string} html
 * @param {string} pageUrl absolute URL of the page
 * @param {{volatile_patterns?: string[], csrf_field_names?: string[]}} config
 */
function extractDom(html, pageUrl, config = {}) {
  const dom = new JSDOM(html, { url: pageUrl, contentType: 'text/html' }); // runScripts not set => scripts never run
  const doc = dom.window.document;
  const win = dom.window;
  const pageOrigin = new URL(pageUrl).origin;
  const siteHost = hostOf(pageUrl);
  const abs = (v) => { try { return new URL(v, doc.baseURI).href; } catch (e) { return null; } };

  const scripts = [];
  const inline = [];
  for (const s of doc.querySelectorAll('script')) {
    const type = (s.getAttribute('type') || 'text/javascript').toLowerCase();
    if (s.hasAttribute('src')) {
      scripts.push({ src: abs(s.getAttribute('src')), integrity: s.getAttribute('integrity') || null, crossorigin: s.getAttribute('crossorigin'), type });
    } else {
      const code = s.textContent || '';
      inline.push({ hash: `sha256-${sha256b64(code)}`, type, bytes: Buffer.byteLength(code), preview: code.replace(/\s+/g, ' ').trim().slice(0, 120) });
    }
  }
  const handlers = [];
  for (const el of doc.querySelectorAll('*')) {
    for (const a of Array.from(el.attributes)) if (/^on[a-z]+$/i.test(a.name)) handlers.push(`${el.tagName.toLowerCase()}[${a.name.toLowerCase()}]:${sha256b64(a.value).slice(0, 16)}`);
    for (const a of Array.from(el.attributes)) if (/^(href|src|action|formaction)$/i.test(a.name) && /^\s*javascript:/i.test(a.value)) handlers.push(`${el.tagName.toLowerCase()}[${a.name}=javascript:]:${sha256b64(a.value).slice(0, 16)}`);
  }
  const stylesheets = Array.from(doc.querySelectorAll('link[rel~="stylesheet" i], link[rel~="modulepreload" i], link[rel~="preload" i][as="script" i]'))
    .map(l => ({ href: abs(l.getAttribute('href') || ''), integrity: l.getAttribute('integrity') || null, rel: (l.getAttribute('rel') || '').toLowerCase() }))
    .filter(l => l.href);
  const iframes = Array.from(doc.querySelectorAll('iframe[src], frame[src], embed[src], object[data]')).map(f => abs(f.getAttribute('src') || f.getAttribute('data'))).filter(Boolean);
  const forms = Array.from(doc.querySelectorAll('form')).map(f => {
    const a = f.getAttribute('action');
    const target = a === null || a.trim() === '' ? pageUrl : abs(a);
    let t = null; try { const u = new URL(target); t = `${u.origin}${u.pathname}`; } catch (e) { t = String(target); }
    return { action: t, method: (f.getAttribute('method') || 'get').toLowerCase(), has_password: !!f.querySelector('input[type="password" i]'), has_card_field: !!f.querySelector('input[autocomplete^="cc-" i], input[name*="card" i], input[name*="cvv" i], input[name*="cvc" i]') };
  });
  const formButtons = Array.from(doc.querySelectorAll('[formaction]')).map(b => abs(b.getAttribute('formaction'))).filter(Boolean);
  const baseEl = doc.querySelector('base[href]');
  const refresh = Array.from(doc.querySelectorAll('meta[http-equiv="refresh" i]')).map(m => {
    const c = m.getAttribute('content') || '';
    const u = /url\s*=\s*['"]?([^'";]+)/i.exec(c);
    return u ? abs(u[1].trim()) : c.slice(0, 100);
  });

  const outbound = new Set();
  const hiddenLinks = [];
  let n = 0;
  for (const a of doc.querySelectorAll('a[href]')) {
    if (++n > MAX_LINKS) break;
    const href = abs(a.getAttribute('href'));
    if (!href || !/^https?:/i.test(href)) continue;
    const h = hostOf(href);
    const external = h && h !== siteHost;
    if (external) outbound.add(h);
    const text = (a.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 120);
    const why = isHidden(a, win);
    if (why && (external || SPAM_RE.test(text) || SPAM_RE.test(href))) {
      const kw = SPAM_RE.exec(`${text} ${href}`);
      hiddenLinks.push({ href, text, hidden_by: why, external: !!external, spam_keyword: kw ? kw[1].toLowerCase() : null });
    }
  }

  const title = (doc.title || '').trim().slice(0, 300);
  const bodyText = ((doc.body && doc.body.textContent) || '').replace(/\s+/g, ' ').trim().toLowerCase();
  const words = bodyText.split(' ').filter(Boolean);
  const shingles = new Set();
  for (let i = 0; i + 2 < words.length && shingles.size < MAX_SHINGLES; i++) shingles.add(short(`${words[i]} ${words[i + 1]} ${words[i + 2]}`));
  if (words.length && words.length < 3) shingles.add(short(words.join(' ')));
  const spamVisible = new Set();
  const spamG = new RegExp(SPAM_RE.source, 'gi');
  let m;
  while ((m = spamG.exec(`${title} ${bodyText}`)) !== null && spamVisible.size < 20) spamVisible.add(m[1].toLowerCase());
  const deface = DEFACE_RE.exec(`${title} ${bodyText}`);

  // Normalized hash: drop volatile attributes/tokens, then serialize.
  const csrfNames = new Set((config.csrf_field_names || DEFAULT_CSRF_NAMES).map(s => s.toLowerCase()));
  for (const el of doc.querySelectorAll('[nonce]')) el.removeAttribute('nonce');
  for (const el of doc.querySelectorAll('input[name]')) if (csrfNames.has(el.getAttribute('name').toLowerCase())) el.setAttribute('value', '');
  for (const el of doc.querySelectorAll('meta[name]')) if (csrfNames.has(el.getAttribute('name').toLowerCase()) || /^csrf-/i.test(el.getAttribute('name'))) el.setAttribute('content', '');
  let serialized = doc.documentElement ? doc.documentElement.outerHTML : '';
  for (const re of compilePatterns(DEFAULT_VOLATILE.concat(config.volatile_patterns || []))) serialized = serialized.replace(re, '<volatile>');
  const elementCount = doc.getElementsByTagName('*').length;
  dom.window.close();

  return {
    url: pageUrl,
    origin: pageOrigin,
    normalized_sha256: sha256hex(serialized),
    title,
    element_count: elementCount,
    text_words: words.length,
    shingles: Array.from(shingles).sort(),
    scripts,
    inline_scripts: inline,
    inline_handlers: Array.from(new Set(handlers)).sort(),
    stylesheets,
    iframes: Array.from(new Set(iframes)).sort(),
    forms,
    form_action_origins: Array.from(new Set(forms.map(f => originOf(f.action)).concat(formButtons.map(originOf)).filter(Boolean))).sort(),
    base_href: baseEl ? abs(baseEl.getAttribute('href')) : null,
    meta_refresh: refresh,
    outbound_domains: Array.from(outbound).sort(),
    hidden_links: hiddenLinks.slice(0, 50),
    spam_keywords: Array.from(spamVisible).sort(),
    defacement_marker: deface ? deface[1].toLowerCase() : null
  };
}

function jaccard(a, b) {
  const A = new Set(a); const B = new Set(b);
  if (!A.size && !B.size) return 1;
  let inter = 0;
  for (const x of A) if (B.has(x)) inter++;
  return inter / (A.size + B.size - inter);
}

/** 0..100: how much the page looks replaced/defaced compared with its baseline. */
function defacementScore(base, cur) {
  const sim = jaccard(base.shingles, cur.shingles);
  let score = (1 - sim) * 55;
  if (base.title !== cur.title) score += 15;
  if (cur.defacement_marker && !base.defacement_marker) score += 40;
  if (base.element_count > 20 && cur.element_count < base.element_count * 0.3) score += 10;
  return { score: Math.min(100, Math.round(score)), text_similarity: Math.round(sim * 1000) / 1000 };
}

module.exports = { extractDom, defacementScore, jaccard, SPAM_RE, DEFAULT_CSRF_NAMES, DEFAULT_VOLATILE, originOf, hostOf };
