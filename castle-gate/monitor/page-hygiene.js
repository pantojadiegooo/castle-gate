/**
 * Castle Gate Monitor — checks computed from facts the observation already holds (no extra request):
 *
 *   mixed content  an https page that frames, posts forms to, or embeds media from plain http://
 *                  (scripts and stylesheets over http are already alerted from the resource list);
 *   cookie flags   Set-Cookie on the home response without Secure (https), session-looking cookies
 *                  without HttpOnly, and cookies without SameSite. Only cookie NAMES and attribute
 *                  flags are stored by the observer (values are redacted at the source).
 */

'use strict';

const SESSION_COOKIE = /(sess|sid|auth|token|jwt|login|remember)/i;
const isHttp = (u) => /^http:\/\//i.test(String(u || ''));

function evaluateMixedContent(cur, add) {
  const seen = new Set();
  const once = (k) => { if (seen.has(k)) return false; seen.add(k); return true; };
  for (const pg of cur.pages || []) {
    const d = pg.dom;
    if (!d || !/^https:/i.test(pg.url || '')) continue;
    for (const f of d.iframes || []) if (isHttp(f) && once(`frame|${f}`)) add({ type: 'mixed-content', severity: 'HIGH', subject: f, title: `https page ${pg.path} frames plain-http content ${f}`, evidence: { page: pg.path, url: f, kind: 'iframe/embed' }, standards: ['W3C Mixed Content', 'OWASP WSTG-CRYP-03'], action: 'Serve the embedded page over https (browsers block or warn on it).' });
    const formActions = (d.forms || []).map(f => f.action).filter(isHttp);
    const formOrigins = new Set(formActions.map(a => { try { return new URL(a).origin; } catch (e) { return a; } }));
    const actions = new Set(formActions.concat((d.form_action_origins || []).filter(o => isHttp(o) && !formOrigins.has(o)))); // + formaction buttons
    for (const a of actions) {
      if (!once(`form|${a}`)) continue;
      const sensitive = (d.forms || []).some(f => f.action === a && (f.has_password || f.has_card_field));
      add({ type: 'mixed-content', severity: 'HIGH', subject: `form:${a}`, title: `Form on https page ${pg.path} submits to plain http ${a}${sensitive ? ' (password/card fields!)' : ''}`, evidence: { page: pg.path, action: a, kind: 'form-action', sensitive_fields: sensitive }, standards: ['W3C Mixed Content', 'OWASP WSTG-CRYP-03'], action: 'Point the form at an https endpoint: the submitted data travels in clear text.' });
    }
    for (const r of d.http_subresources || []) if (once(`passive|${r.url}`)) add({ type: 'mixed-content', severity: 'MEDIUM', subject: r.url, title: `https page ${pg.path} loads ${r.tag} ${r.url} over plain http`, evidence: { page: pg.path, url: r.url, kind: `passive (${r.tag})` }, standards: ['W3C Mixed Content'], action: 'Load the file over https (browsers upgrade or block it and show the page as not fully secure).' });
  }
}

function evaluateCookies(cur, add) {
  const home = (cur.pages || [])[0];
  if (!home || !home.policy || !Array.isArray(home.policy.cookies)) return;
  const https = /^https:/i.test(home.url || cur.site_url || '');
  for (const c of home.policy.cookies) {
    const missing = [];
    if (https && !c.secure) missing.push('Secure');
    if (SESSION_COOKIE.test(c.name) && !c.httponly) missing.push('HttpOnly');
    if (!c.samesite) missing.push('SameSite');
    if (!missing.length) continue;
    add({ type: 'cookie-insecure', severity: 'MEDIUM', subject: c.name, title: `Cookie ${c.name} set by ${home.path} lacks ${missing.join(', ')}`, evidence: { cookie: c.name, page: home.path, missing, session_like: SESSION_COOKIE.test(c.name), flags: { secure: !!c.secure, httponly: !!c.httponly, samesite: c.samesite || null } }, standards: ['CQS SEC-04.3', 'RFC 6265bis', 'OWASP WSTG-SESS-02'], action: `Set ${missing.join('; ')} on the ${c.name} cookie.` });
  }
}

module.exports = { evaluateMixedContent, evaluateCookies, SESSION_COOKIE };
