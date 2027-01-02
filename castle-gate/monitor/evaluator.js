/**
 * Castle Gate Monitor — turns (baseline observation, current observation) into alert events.
 *
 * Principle: the signed baseline is the operator-approved state. Alerts are (a) deviations from it
 * and (b) time-based or absolute dangers that need no baseline (certificate expiry tiers, SRI
 * mismatch, blocklisting, dangling CNAME, hidden spam links, defacement markers). Posture issues
 * that already existed when the baseline was approved are recorded in the observation, not alerted.
 */

'use strict';

const { makeAlert } = require('./alerts');
const { comparePolicies } = require('./header-policy');
const { defacementScore } = require('./dom-integrity');
const { compareDns } = require('./dns-checks');
const { issuerAuthorizedByCaa } = require('./providers');
const { evaluateTlsWatch, apexOf } = require('./tls-watch');
const { evaluateSecurityTxt } = require('./security-txt');
const { evaluateExposedFiles } = require('./exposed-files');
const { evaluateMixedContent, evaluateCookies } = require('./page-hygiene');

const PCI = ['PCI DSS 4.0.1 6.4.3', 'PCI DSS 4.0.1 11.6.1'];
const EXPIRY_TIERS = [[0, 'CRITICAL', 'expired'], [7, 'CRITICAL', '<= 7 days'], [14, 'HIGH', '<= 14 days'], [30, 'MEDIUM', '<= 30 days'], [60, 'LOW', '<= 60 days']];
const HEADER_SEV = { 'content-security-policy': 'HIGH', 'strict-transport-security': 'HIGH', 'x-frame-options': 'HIGH', 'access-control-allow-origin': 'HIGH', 'access-control-allow-credentials': 'HIGH', 'set-cookie': 'HIGH' };
const CONTROL_COVERED_BY = { 'SEC-01.1': ['tls-expiry', 'tls-invalid', 'tls-weak-crypto', 'site-unreachable', 'tls-hostname-mismatch', 'tls-edge-mismatch'], 'SEC-04.3': ['cookie-insecure', 'header-weakened'], 'SEC-05.1': ['exposed-file'], 'SEC-01.2': ['https-redirect-regression'], 'SEC-02.1': ['header-weakened'], 'SEC-02.2': ['header-weakened'], 'SEC-02.3': ['header-weakened'], 'SEC-02.4': ['header-weakened'], 'SEC-02.5': ['header-weakened'], 'SEC-02.6': ['header-weakened'], 'SEC-05.3': ['header-weakened'] };

const daysLeft = (validTo, nowMs) => { const t = Date.parse(validTo); return Number.isFinite(t) ? Math.floor(((t - nowMs) / 86400000) * 10) / 10 : null; };
const originOf = (u) => { try { return new URL(u).origin; } catch (e) { return null; } };
const norm = (x) => String(x || '').replace(/\s+/g, ' ').trim().toLowerCase();
const PAGE_BLANK_MIN_CHARS = 100;
/** Registrable domain of a URL's host (falls back to the host for non-public names), or null. */
const domainOfUrl = (u) => { try { const x = new URL(u); return /^https?:$/.test(x.protocol) ? apexOf(x.hostname.toLowerCase()) : null; } catch (e) { return null; } };
const chainOf = (obs) => (obs.tls.verified && obs.tls.verified.chain) || (obs.tls.unverified && obs.tls.unverified.chain) || [];

function evaluate(base, cur, opts = {}) {
  const alerts = [];
  const nowMs = Date.parse(cur.observed_at);
  const add = (a) => alerts.push(makeAlert(a));
  const site = cur.site_host;

  // ---- Reachability & TLS ----------------------------------------------------------------
  const hs = cur.tls.verified;
  if (!hs || !hs.ok) {
    const e = hs && hs.error;
    if (e && e.class === 'tls') add({ type: 'tls-invalid', severity: 'CRITICAL', subject: site, title: `TLS certificate of ${site} does not validate (${e.code})`, evidence: { error: e, unverified_chain: cur.tls.unverified && cur.tls.unverified.chain }, standards: ['CQS SEC-01.1'], action: 'Renew/repair the certificate chain or check for interception.' });
    else add({ type: 'site-unreachable', severity: 'HIGH', subject: site, title: `${site} could not be reached over TLS (${e ? e.code : 'unknown'})`, evidence: { error: e || null }, action: 'Check hosting/DNS status; this run could not verify anything else.' });
  } else if (!hs.authorized || hs.identity_error) {
    add({ type: 'tls-invalid', severity: 'CRITICAL', subject: site, title: `TLS of ${site} is not trusted (${hs.authorization_error || hs.identity_error})`, evidence: { authorization_error: hs.authorization_error, identity_error: hs.identity_error }, standards: ['CQS SEC-01.1'] });
  }
  const chain = chainOf(cur);
  chain.forEach((c, i) => {
    if (c.self_signed && i > 0) return; // trust anchors are not judged
    const d = daysLeft(c.valid_to, nowMs);
    if (d !== null) {
      const tier = EXPIRY_TIERS.find(([lim]) => d <= lim);
      if (tier) add({ type: 'tls-expiry', severity: tier[1], subject: i === 0 ? 'leaf' : `chain:${c.fingerprint_sha256}`, title: `${i === 0 ? 'Certificate' : 'Intermediate certificate'} for ${site} ${tier[2] === 'expired' ? 'has EXPIRED' : `expires in ${d} days`} (${tier[2]} tier)`, evidence: { days_left: d, tier: tier[2], valid_to: c.valid_to, subject: c.subject, issuer: c.issuer, fingerprint_sha256: c.fingerprint_sha256 }, standards: ['CQS SEC-01.1'], action: 'Renew the certificate (check ACME/auto-renewal).' });
    }
    if (i === 0 || !c.self_signed) {
      const weakKey = (c.key_type === 'rsa' && c.key_bits && c.key_bits < 2048) || (c.key_type === 'ec' && c.key_bits && c.key_bits < 256) || (c.key_type === 'dsa');
      const weakSig = /sha1|md5|md2/i.test(c.signature_algorithm || '');
      if (weakKey || weakSig) add({ type: 'tls-weak-crypto', severity: 'HIGH', subject: c.fingerprint_sha256, title: `Weak ${weakKey ? `${c.key_type} ${c.key_bits}-bit key` : ''}${weakKey && weakSig ? ' and ' : ''}${weakSig ? `${c.signature_algorithm} signature` : ''} in the certificate chain of ${site}`, evidence: c, standards: ['CQS SEC-01.1', 'NIST SP 800-131A'] });
    }
  });
  const bChain = chainOf(base);
  if (chain[0] && bChain[0] && chain[0].fingerprint_sha256 !== bChain[0].fingerprint_sha256) {
    const sameIssuer = chain[0].issuer === bChain[0].issuer;
    const sameKey = chain[0].spki_sha256 && chain[0].spki_sha256 === bChain[0].spki_sha256;
    const allowed = (base.config.allowed_cert_issuers || []).some(x => chain[0].issuer.includes(x));
    let severity = sameKey ? 'LOW' : sameIssuer || allowed ? 'MEDIUM' : 'HIGH';
    const caa = cur.dns && cur.dns.records ? issuerAuthorizedByCaa(chain[0].issuer, cur.dns.records.CAA) : null;
    if (caa === false) severity = 'CRITICAL';
    add({ type: 'tls-cert-changed', severity, subject: chain[0].fingerprint_sha256, title: `Certificate of ${site} changed since the baseline (${sameKey ? 'renewal with the same key' : sameIssuer ? 'new key, same issuer' : 'NEW ISSUER'}${caa === false ? '; issuer NOT authorized by CAA' : ''})`, evidence: { baseline: { fingerprint_sha256: bChain[0].fingerprint_sha256, issuer: bChain[0].issuer, spki_sha256: bChain[0].spki_sha256, valid_to: bChain[0].valid_to }, current: { fingerprint_sha256: chain[0].fingerprint_sha256, issuer: chain[0].issuer, spki_sha256: chain[0].spki_sha256, valid_to: chain[0].valid_to }, caa_authorized: caa }, standards: ['RFC 6962 (CT)', 'RFC 8659 (CAA)'], action: 'Confirm the rotation was yours (renewal/CDN). If not, treat as possible interception or mis-issuance; re-baseline only after confirming.' });
  }

  // ---- HTTP -> HTTPS & CQS regressions ------------------------------------------------------
  const bC = base.cqs_controls || {}; const cC = cur.cqs_controls || {};
  if (bC['SEC-01.2'] && bC['SEC-01.2'].status === 'PASS' && cC['SEC-01.2'] && cC['SEC-01.2'].status === 'FAIL') {
    add({ type: 'https-redirect-regression', severity: /plaintext/.test(cC['SEC-01.2'].details) ? 'CRITICAL' : 'HIGH', subject: site, title: `HTTP->HTTPS redirect of ${site} regressed`, evidence: { baseline: bC['SEC-01.2'], current: cC['SEC-01.2'] }, standards: ['CQS SEC-01.2'] });
  }

  // ---- Pages --------------------------------------------------------------------------------
  const bPages = new Map((base.pages || []).map(p => [p.path, p]));
  const cPages = new Map((cur.pages || []).map(p => [p.path, p]));
  const bScriptOrigins = new Set(); const bStyleOrigins = new Set(); const bOutbound = new Set();
  for (const p of base.pages || []) if (p.dom) {
    p.dom.scripts.forEach(s => bScriptOrigins.add(originOf(s.src)));
    p.dom.stylesheets.forEach(s => bStyleOrigins.add(originOf(s.href)));
    p.dom.outbound_domains.forEach(d => bOutbound.add(d));
  }
  const bResources = new Map((base.resources || []).map(r => [r.url, r]));
  for (const [path, bp] of bPages) {
    if (!cPages.has(path)) {
      if (cur.pages && cur.pages.length) add({ type: 'page-missing', severity: 'MEDIUM', subject: path, title: `Baseline page ${path} was not observed this run`, evidence: { notes: cur.notes } });
      continue;
    }
    const cp = cPages.get(path);
    const pay = !!(bp.payment_page || cp.payment_page);
    const std = pay ? PCI : [];
    for (const ch of comparePolicies(bp.policy, cp.policy)) {
      if (ch.change === 'strengthened') { add({ type: 'header-strengthened', severity: 'INFO', subject: `${path}|${ch.header}|${ch.detail}`, title: `${ch.header} strengthened on ${path}: ${ch.detail}`, evidence: ch }); continue; }
      const sev = ch.change === 'weakened' ? (HEADER_SEV[ch.header] || 'MEDIUM') : 'MEDIUM';
      add({ type: ch.change === 'weakened' ? 'header-weakened' : 'header-changed', severity: pay && sev === 'HIGH' ? 'CRITICAL' : sev, subject: `${path}|${ch.header}|${ch.detail.replace(/\d{3,}/g, 'N')}`, title: `${ch.header} ${ch.change} on ${path}: ${ch.detail}`, evidence: ch, standards: ['CQS SEC-02.x'].concat(pay ? ['PCI DSS 4.0.1 11.6.1 (HTTP headers)'] : []), action: 'Restore the baseline header policy, or re-baseline if this change was intended and reviewed.' });
    }
    const bd = bp.dom; const cd = cp.dom;
    if (!bd || !cd) continue;
    let df = null;
    if (bd.normalized_sha256 !== cd.normalized_sha256) {
      df = defacementScore(bd, cd);
      const sev = df.score >= 60 ? 'CRITICAL' : df.score >= 35 ? 'HIGH' : 'MEDIUM';
      add({ type: df.score >= 35 ? 'possible-defacement' : 'page-changed', severity: sev, subject: path, title: `Content of ${path} changed since the baseline (defacement score ${df.score}/100, text similarity ${df.text_similarity})`, evidence: { baseline_sha256: bd.normalized_sha256, current_sha256: cd.normalized_sha256, ...df, title_before: bd.title, title_now: cd.title }, standards: std, action: 'If no deploy happened, investigate; if it was a deploy, re-baseline.' });
    }
    if (cd.defacement_marker && !bd.defacement_marker) add({ type: 'defacement-marker', severity: 'CRITICAL', subject: path, title: `Defacement phrase "${cd.defacement_marker}" appeared on ${path}`, evidence: { marker: cd.defacement_marker } });
    // Blanking / soft error page (fields absent in baselines made before they existed: skipped).
    if (bd.visible_text_length !== undefined && cd.visible_text_length !== undefined) {
      const bl = bd.visible_text_length; const cl = cd.visible_text_length;
      const why = [];
      if (bl > 0 && cl === 0) why.push('the page body is now empty');
      else if (bl >= PAGE_BLANK_MIN_CHARS && cl < bl * 0.2) why.push(`visible text shrank ${Math.round((1 - cl / bl) * 100)}% (${bl} -> ${cl} characters)`);
      if (cd.error_page_marker && !bd.error_page_marker) why.push(`a generic error/placeholder page is served ("${cd.error_page_marker}")`);
      if (why.length) add({ type: 'page-blanked', severity: 'HIGH', subject: path, title: `${path} looks blanked: ${why.join('; ')}`, evidence: { visible_text_before: bl, visible_text_now: cl, error_page_marker: cd.error_page_marker || null, title_before: bd.title, title_now: cd.title }, standards: std, action: 'Check the deploy/hosting status; if nobody published this, treat it as an outage or defacement and restore the approved version.' });
    }
    // Identity: title + h1 + og:title replaced at once.
    if (bd.h1 !== undefined && bd.og_title !== undefined && cd.h1 !== undefined) {
      const changed = ['title', 'h1', 'og_title'].filter(k => norm(bd[k]) !== norm(cd[k]));
      if (changed.length === 3) {
        const score = df ? df.score : 0;
        add({ type: 'identity-changed', severity: score >= 35 ? 'HIGH' : 'MEDIUM', subject: path, title: `Title, main heading and og:title of ${path} all changed at once${score >= 35 ? ` (defacement score ${score}/100)` : ''}`, evidence: { before: { title: bd.title, h1: bd.h1, og_title: bd.og_title, meta_description: bd.meta_description, og_image: bd.og_image }, now: { title: cd.title, h1: cd.h1, og_title: cd.og_title, meta_description: cd.meta_description, og_image: cd.og_image }, defacement_score: score }, standards: std, action: 'Confirm a rebrand/redeploy happened; otherwise investigate a takeover of the page.' });
      }
    }
    if (bd.favicon !== undefined && cd.favicon !== undefined && bd.favicon !== cd.favicon) add({ type: 'favicon-changed', severity: 'LOW', subject: path, title: `Favicon of ${path} changed: ${bd.favicon || '(none)'} -> ${cd.favicon || '(none)'}`, evidence: { before: bd.favicon, now: cd.favicon } });
    // Redirects written into the served HTML (meta refresh, location assignments in inline scripts).
    const pageDomain = domainOfUrl(cp.url) || domainOfUrl(cur.site_url);
    const bTargets = new Set([].concat(bd.meta_refresh || [], bd.script_redirects || []));
    for (const [how, list] of [['meta refresh', cd.meta_refresh || []], ['inline script location', cd.script_redirects || []]]) {
      for (const t of list) {
        const dd = domainOfUrl(t);
        if (!dd || dd === pageDomain || bTargets.has(t)) continue;
        add({ type: 'foreign-redirect', severity: 'CRITICAL', subject: `${path}|${dd}`, title: `${path} now redirects visitors to another domain (${dd}) via ${how}`, evidence: { page: path, mechanism: how, target: t, target_domain: dd, site_domain: pageDomain }, standards: ['OWASP WSTG-CLNT-04', 'SEO spam / malicious redirect injection'], action: 'Remove the injected redirect, find how it got in (CMS plugin, compromised account, build), and re-check the hosting.' });
      }
    }
    // scripts
    const bSrc = new Set(bd.scripts.map(s => s.src));
    for (const s of cd.scripts) {
      const o = originOf(s.src);
      if (bSrc.has(s.src)) continue;
      if (o && o !== cd.origin && !bScriptOrigins.has(o)) add({ type: 'new-third-party-script', severity: pay ? 'CRITICAL' : 'HIGH', subject: `${path}|${s.src}`, title: `New third-party script origin ${o} on ${path}`, evidence: { src: s.src, integrity: s.integrity, justification: base.config.script_justifications[s.src] || base.config.script_justifications[o] || null }, standards: PCI.concat(['OWASP Magecart / e-skimming']), action: 'Verify the script is authorized and justified (PCI 6.4.3 inventory); otherwise remove it and investigate the injection path.' });
      else if (o === cd.origin) add({ type: 'new-first-party-script', severity: pay ? 'MEDIUM' : 'LOW', subject: `${path}|${s.src}`, title: `New same-origin script ${s.src} on ${path}`, evidence: s, standards: std });
      else add({ type: 'new-script-url', severity: pay ? 'HIGH' : 'MEDIUM', subject: `${path}|${s.src}`, title: `New script URL ${s.src} on ${path} (known origin)`, evidence: s, standards: PCI });
      if (/^http:/i.test(s.src)) add({ type: 'mixed-content', severity: 'HIGH', subject: s.src, title: `Script loaded over plain http on ${path}`, evidence: s });
    }
    const bInline = new Set(bd.inline_scripts.map(s => s.hash));
    for (const s of cd.inline_scripts) {
      if (bInline.has(s.hash)) continue;
      const data = /json|ld\+json|importmap|speculationrules/.test(s.type);
      add({ type: 'new-inline-script', severity: data ? 'LOW' : (pay ? 'HIGH' : 'MEDIUM'), subject: `${path}|${s.hash}`, title: `New inline ${data ? 'data block' : 'script'} (${s.hash.slice(0, 22)}...) on ${path}`, evidence: s, standards: PCI });
    }
    const bH = new Set(bd.inline_handlers);
    for (const h of cd.inline_handlers) if (!bH.has(h)) add({ type: 'new-inline-handler', severity: pay ? 'HIGH' : 'MEDIUM', subject: `${path}|${h}`, title: `New inline event handler / javascript: URL ${h} on ${path}`, evidence: { handler: h }, standards: PCI });
    const bIf = new Set(bd.iframes.map(originOf));
    for (const f of cd.iframes) if (!bIf.has(originOf(f))) add({ type: 'new-iframe-origin', severity: pay ? 'HIGH' : 'MEDIUM', subject: `${path}|${originOf(f)}`, title: `New iframe/embed origin ${originOf(f)} on ${path}`, evidence: { src: f }, standards: std });
    const bF = new Set(bd.form_action_origins);
    for (const o of cd.form_action_origins) {
      if (bF.has(o)) continue;
      const sensitive = cd.forms.some(f => originOf(f.action) === o && (f.has_password || f.has_card_field));
      add({ type: 'new-form-action-origin', severity: sensitive || pay ? 'CRITICAL' : 'HIGH', subject: `${path}|${o}`, title: `Form on ${path} now submits to ${o}${sensitive ? ' (password/card fields!)' : ''}`, evidence: { origin: o, forms: cd.forms.filter(f => originOf(f.action) === o) }, standards: PCI.concat(['form-jacking']) });
    }
    for (const l of cd.stylesheets) { const o = originOf(l.href); if (o && o !== cd.origin && !bStyleOrigins.has(o)) add({ type: 'new-stylesheet-origin', severity: 'MEDIUM', subject: `${path}|${o}`, title: `New third-party stylesheet origin ${o} on ${path}`, evidence: l, standards: std }); }
    if (cd.base_href !== bd.base_href) add({ type: 'base-href-changed', severity: 'HIGH', subject: path, title: `<base href> on ${path} changed: ${bd.base_href || '(none)'} -> ${cd.base_href || '(none)'}`, evidence: { before: bd.base_href, now: cd.base_href } });
    for (const r of cd.meta_refresh) if (!bd.meta_refresh.includes(r)) add({ type: 'new-meta-refresh', severity: 'HIGH', subject: `${path}|${r}`, title: `New meta refresh redirect on ${path} -> ${r}`, evidence: { target: r } });
    // SRI removed (attribute stripped from a resource that had it)
    const bInt = new Map();
    bd.scripts.concat(bd.stylesheets.map(s => ({ src: s.href, integrity: s.integrity }))).forEach(s => { if (s.integrity) bInt.set(s.src, s.integrity); });
    for (const s of cd.scripts.concat(cd.stylesheets.map(x => ({ src: x.href, integrity: x.integrity })))) {
      if (bInt.has(s.src) && !s.integrity) add({ type: 'sri-removed', severity: pay ? 'CRITICAL' : 'HIGH', subject: `${path}|${s.src}`, title: `Subresource Integrity removed from ${s.src} on ${path}`, evidence: { src: s.src, baseline_integrity: bInt.get(s.src) }, standards: PCI.concat(['W3C SRI']), action: 'Restore the integrity attribute; find out who changed the page.' });
    }
    // hidden links / spam
    const bHidden = new Set(bd.hidden_links.map(h => h.href));
    for (const h of cd.hidden_links) {
      if (h.spam_keyword) add({ type: 'hidden-spam-link', severity: 'HIGH', subject: `${path}|${h.href}`, title: `Hidden link with spam keyword "${h.spam_keyword}" on ${path}`, evidence: h, standards: ['Google spam policies: hidden text and links', 'SEO spam injection'] });
      else if (!bHidden.has(h.href)) add({ type: 'hidden-external-link', severity: 'MEDIUM', subject: `${path}|${h.href}`, title: `New hidden external link to ${h.href} on ${path}`, evidence: h });
    }
    const newSpam = cd.spam_keywords.filter(k => !bd.spam_keywords.includes(k));
    if (newSpam.length) add({ type: 'spam-content', severity: 'HIGH', subject: path, title: `Spam keywords appeared on ${path}: ${newSpam.join(', ')}`, evidence: { keywords: newSpam } });
    const newOut = cd.outbound_domains.filter(d => !bOutbound.has(d));
    if (newOut.length) add({ type: 'new-outbound-domains', severity: newOut.length >= 5 ? 'MEDIUM' : 'LOW', subject: `${path}|${newOut.join(',')}`, title: `${newOut.length} new outbound link domain(s) on ${path}: ${newOut.slice(0, 5).join(', ')}`, evidence: { domains: newOut } });
  }

  // ---- Sub-resource integrity & content pinning ---------------------------------------------
  const tpWatched = !!(cur.third_party_scripts && cur.config && cur.config.hash_third_party_scripts);
  for (const r of cur.resources || []) {
    const pay = r.pages.some(p => (base.config.payment_paths || []).includes(p));
    if (/^http:/i.test(r.url)) { add({ type: 'mixed-content', severity: 'HIGH', subject: r.url, title: `${r.kind} ${r.url} is loaded over plain http`, evidence: r }); continue; }
    if (!r.fetched) continue;
    for (const s of r.sri || []) {
      if (!s.valid_metadata) add({ type: 'sri-invalid', severity: 'MEDIUM', subject: r.url, title: `Unusable integrity metadata on ${r.url}`, evidence: s, standards: ['W3C SRI'] });
      else if (!s.match) add({ type: 'sri-mismatch', severity: r.same_origin && !pay ? 'HIGH' : 'CRITICAL', subject: r.url, title: `SRI MISMATCH: ${r.url} does not match its declared ${s.algorithm} hash (tampered resource, or browsers are blocking it)`, evidence: { url: r.url, declared: s.integrity, observed: { [s.algorithm]: r[s.algorithm] } }, standards: PCI.concat(['W3C SRI']), action: 'Treat as possible supply-chain/Magecart compromise of the resource; compare with the vendor and your build output.' });
    }
    if (r.integrity.length && !r.cors_mode_ok) add({ type: 'sri-cors', severity: 'LOW', subject: r.url, title: `${r.url} has SRI but no CORS header: browsers will refuse it`, evidence: { url: r.url } });
    const b = bResources.get(r.url);
    if (tpWatched && r.kind === 'script' && !r.same_origin) continue; // third-party-script-changed below (hash_third_party_scripts)
    if (b && b.fetched && b.sha256 !== r.sha256 && !(r.sri || []).some(s => s.match)) {
      add({ type: 'resource-content-changed', severity: pay ? 'HIGH' : (r.same_origin ? 'MEDIUM' : 'MEDIUM'), subject: r.url, title: `Content of ${r.same_origin ? 'same-origin' : 'third-party'} ${r.kind} ${r.url} changed since the baseline (no SRI pins it)`, evidence: { url: r.url, baseline_sha256: b.sha256, current_sha256: r.sha256, bytes_before: b.bytes, bytes_now: r.bytes }, standards: PCI, action: 'Review the diff of the script; pin third-party scripts with SRI or self-host them.' });
    }
  }

  // ---- Third-party script content (opt-in hash_third_party_scripts) ----------------------------
  evaluateThirdPartyScripts(base, cur, add);

  // ---- HTTP redirects of monitored pages to another registrable domain -------------------------
  if (Array.isArray(cur.redirects)) {
    const siteDomain = domainOfUrl(cur.site_url);
    const watched = new Set((base.pages || []).map(p => p.path));
    const bRedirect = new Map();
    for (const r of base.redirects || []) for (const u of [].concat((r.hops || []).map(h => h.location), r.blocked ? [r.blocked.url] : [])) { let dd = null; try { dd = u ? domainOfUrl(new URL(u, base.site_url).href) : null; } catch (e) { dd = null; } if (dd) bRedirect.set(`${r.path}|${dd}`, true); }
    for (const r of cur.redirects) {
      if (!watched.has(r.path)) continue;
      const targets = [].concat((r.hops || []).map(h => h.location), r.blocked ? [r.blocked.url] : []).filter(Boolean);
      const reported = new Set();
      for (const u of targets) {
        let abs = null; try { abs = new URL(u, cur.site_url).href; } catch (e) { continue; }
        const dd = domainOfUrl(abs);
        if (!dd || dd === siteDomain || reported.has(dd) || bRedirect.has(`${r.path}|${dd}`)) continue;
        reported.add(dd);
        add({ type: 'foreign-redirect', severity: 'CRITICAL', subject: `${r.path}|${dd}`, title: `${r.path} now answers an HTTP redirect to another domain (${dd})`, evidence: { page: r.path, mechanism: 'HTTP 3xx', location: abs, target_domain: dd, site_domain: siteDomain, hops: r.hops }, standards: ['OWASP WSTG-CLNT-04', 'SEO spam / malicious redirect injection'], action: 'Check the server/CDN redirect rules and .htaccess for injected rules; if the move was yours, re-baseline.' });
      }
    }
  }

  // ---- Opt-in sensors (each evaluates only what was observed this run) -----------------------
  evaluateTlsWatch(base, cur, add, { tiers: EXPIRY_TIERS, mainLeaf: chain[0] || null, nowMs });
  evaluateSecurityTxt(base, cur, add, { nowMs });
  evaluateExposedFiles(base, cur, add);
  evaluateMixedContent(cur, add);
  evaluateCookies(cur, add);

  // ---- CQS control regressions not explained by a specific alert -----------------------------
  const types = new Set(alerts.map(a => a.type));
  for (const [id, b] of Object.entries(bC)) {
    const c = cC[id];
    if (!b || !c || b.status !== 'PASS' || c.status !== 'FAIL') continue;
    if ((CONTROL_COVERED_BY[id] || []).some(t => types.has(t))) continue;
    add({ type: 'cqs-control-regression', severity: 'MEDIUM', subject: id, title: `CQS ${id} regressed PASS -> FAIL on the live site`, evidence: { baseline: b, current: c }, standards: [`CQS ${id}`] });
  }

  // ---- DNS ----------------------------------------------------------------------------------
  const d = cur.dns;
  if (d && d.status === 'OBSERVED') {
    for (const ch of compareDns(base.dns, d)) add({ type: 'dns-drift', severity: ch.severity, subject: `${ch.record}|${ch.added.join(',')}|${ch.removed.join(',')}`, title: `DNS ${ch.record} of ${d.zone || d.host}: ${ch.detail} (+${ch.added.join(', ') || '-'} / -${ch.removed.join(', ') || '-'})`, evidence: ch, standards: ['RFC 8659 (CAA)', 'DMARC RFC 7489'], action: 'Confirm the DNS change at your registrar/DNS host; NS changes you did not make are an emergency.' });
    const leads = [];
    if (d.site_cname_target) leads.push({ name: d.host, target: d.site_cname_target, provider: d.site_cname_provider, nx: d.site_cname_target_nxdomain, marker: d.site_body_takeover_marker || null });
    for (const s of d.subdomains || []) if (s.target) leads.push({ name: s.name, target: s.target, provider: s.provider, nx: s.target_nxdomain, marker: null, nxSignal: s.provider_nxdomain_signal });
    for (const l of leads) {
      if (l.marker) add({ type: 'subdomain-takeover', severity: 'CRITICAL', subject: l.name, title: `${l.name} CNAME -> ${l.target} (${l.provider}) serves the provider's "unclaimed" page: takeover possible`, evidence: l, standards: ['OWASP WSTG-CONF-10'] });
      else if (l.nx && l.provider) add({ type: 'dangling-cname', severity: 'CRITICAL', subject: l.name, title: `${l.name} CNAME -> ${l.target} (${l.provider}) does not resolve: dangling record, likely claimable`, evidence: l, standards: ['OWASP WSTG-CONF-10'], action: 'Delete the DNS record or re-claim the resource at the provider immediately.' });
      else if (l.nx) add({ type: 'dangling-cname', severity: 'HIGH', subject: l.name, title: `${l.name} CNAME -> ${l.target} does not resolve (dangling record)`, evidence: l, standards: ['OWASP WSTG-CONF-10'] });
    }
  } else if (base.dns && base.dns.status === 'OBSERVED') {
    add({ type: 'monitoring-gap', severity: 'LOW', subject: 'dns', title: 'DNS could not be observed this run (it was at baseline)', evidence: { coverage: cur.coverage.dns } });
  }

  // ---- Certificate Transparency ---------------------------------------------------------------
  if (cur.ct && cur.ct.status === 'OBSERVED') {
    const known = new Set([].concat(base.ct && base.ct.entries ? base.ct.entries.map(e => e.id) : [], ...(opts.previousCtIds ? [opts.previousCtIds] : [])));
    const okIssuers = new Set([].concat(base.ct && base.ct.entries ? base.ct.entries.map(e => e.issuer) : [], bChain[0] ? [bChain[0].issuer] : [], chain[0] ? [chain[0].issuer] : []));
    for (const e of cur.ct.entries) {
      if (known.has(e.id)) continue;
      const caa = d && d.records ? issuerAuthorizedByCaa(e.issuer, d.records.CAA) : null;
      const allowed = okIssuers.has(e.issuer) || (base.config.allowed_cert_issuers || []).some(x => e.issuer.includes(x));
      if (caa === false) add({ type: 'ct-unauthorized-issuance', severity: 'CRITICAL', subject: e.id, title: `CT log: certificate for ${e.names.join(', ')} issued by ${e.issuer}, which your CAA records do NOT authorize`, evidence: e, standards: ['RFC 6962', 'RFC 8659'] });
      else if (!allowed) add({ type: 'ct-unexpected-issuer', severity: 'HIGH', subject: e.id, title: `CT log: new certificate for ${e.names.join(', ')} from an issuer never seen for this site (${e.issuer})`, evidence: e, standards: ['RFC 6962'], action: 'Confirm you (or your CDN) requested it; otherwise revoke and investigate (phishing/mis-issuance).' });
      else add({ type: 'ct-new-certificate', severity: 'INFO', subject: e.id, title: `CT log: new certificate for ${e.names.join(', ')} from ${e.issuer}`, evidence: e });
    }
  }

  // ---- Blocklists -------------------------------------------------------------------------------
  evaluateBlocklists(base, cur, add, opts.previousBlocklist || null);

  return alerts;
}

/**
 * Blocklists: `blocklisted` CRITICAL per listed URL (all providers that list it in one alert);
 * `blocklist-cleared` INFO when a URL listed in the previous run (or at baseline) is no longer
 * listed by a provider that DID run this time and checked that URL (an UNEXECUTED provider never
 * "clears" anything).
 */
function evaluateBlocklists(base, cur, add, previous) {
  const bl = cur.blocklist;
  if (!bl || (bl.status !== 'OBSERVED' && bl.status !== 'PARTIAL')) return;
  const byUrl = new Map();
  for (const m of bl.matches || []) {
    const e = byUrl.get(m.url) || { url: m.url, providers: [], threats: [] };
    const prov = m.provider || bl.provider;
    if (!e.providers.includes(prov)) e.providers.push(prov);
    if (!e.threats.includes(m.threat)) e.threats.push(m.threat);
    byUrl.set(m.url, e);
  }
  for (const e of byUrl.values()) add({ type: 'blocklisted', severity: 'CRITICAL', subject: e.url, title: `${e.url} is listed by ${e.providers.join(', ')} (${e.threats.join(', ')})`, evidence: e, action: 'Clean the site, then request a review with the blocklist operator.' });
  const prev = previous || (base.blocklist && (base.blocklist.status === 'OBSERVED' || base.blocklist.status === 'PARTIAL') ? base.blocklist : null);
  if (!prev || !Array.isArray(prev.matches)) return;
  const ranNow = new Set((bl.providers || [{ name: bl.provider, status: 'OBSERVED' }]).filter(p => p.status === 'OBSERVED').map(p => p.name));
  const checked = new Set(bl.urls || []);
  const nowKeys = new Set((bl.matches || []).map(m => `${m.provider || bl.provider}|${m.url}`));
  const done = new Set();
  for (const m of prev.matches) {
    const prov = m.provider || prev.provider;
    const k = `${prov}|${m.url}`;
    if (done.has(k) || nowKeys.has(k) || !ranNow.has(prov) || (checked.size && !checked.has(m.url))) continue;
    done.add(k);
    add({ type: 'blocklist-cleared', severity: 'INFO', subject: k, title: `${m.url} is no longer listed by ${prov} (was: ${m.threat})`, evidence: { url: m.url, provider: prov, previous_threat: m.threat }, action: 'Keep the cause fixed; the listing can come back if the site is compromised again.' });
  }
}

/** Which expected_rotation entry (exact script URL first, then its origin) covers a src, or null. */
function rotationFor(config, src) {
  const rot = (config && config.expected_rotation) || {};
  if (rot[src]) return { key: src, reason: rot[src] };
  const o = originOf(src);
  return o && rot[o] ? { key: o, reason: rot[o] } : null;
}

/**
 * `third-party-script-changed`: the content hash of a third-party script differs from the signed
 * baseline. HIGH; CRITICAL when the script runs on a payment page; LOW when the operator declared
 * the vendor rotates builds (expected_rotation). A script whose declared SRI still matches is
 * pinned by the page (the page change itself is alerted elsewhere) and is skipped here.
 */
function evaluateThirdPartyScripts(base, cur, add) {
  const tp = cur.third_party_scripts;
  if (!tp || !Array.isArray(tp.scripts) || !cur.config || !cur.config.hash_third_party_scripts) return;
  const before = new Map();
  for (const r of base.resources || []) if (r.fetched && r.kind === 'script' && !r.same_origin) before.set(r.url, r);
  for (const s of (base.third_party_scripts && base.third_party_scripts.scripts) || []) if (s.fetched && !before.has(s.src)) before.set(s.src, { sha256: s.sha256, sha384: s.sha384, bytes: s.bytes });
  const resByUrl = new Map((cur.resources || []).map(r => [r.url, r]));
  const payPaths = (base.config && base.config.payment_paths) || [];
  for (const s of tp.scripts) {
    const b = before.get(s.src);
    if (!s.fetched || !b || !b.sha256) continue;
    if (b.sha256 === s.sha256 && (!b.sha384 || !s.sha384 || b.sha384 === s.sha384)) continue;
    const r = resByUrl.get(s.src);
    if (r && (r.sri || []).some(x => x.match)) continue;
    const pay = (s.pages || []).some(p => payPaths.includes(p));
    const rot = rotationFor(base.config, s.src);
    const severity = rot ? 'LOW' : (pay ? 'CRITICAL' : 'HIGH');
    add({ type: 'third-party-script-changed', severity, subject: s.src, title: `Content of third-party script ${s.src} changed since the baseline${pay ? ' (runs on a payment page)' : ''}${rot ? ` — expected rotation: ${rot.reason}` : ''}`, evidence: { src: s.src, origin: s.origin, pages: s.pages, baseline: { sha256: b.sha256, sha384: b.sha384 || null, bytes: b.bytes || null }, current: { sha256: s.sha256, sha384: s.sha384, bytes: s.bytes }, digest_encoding: 'base64', expected_rotation: rot }, standards: PCI.concat(['OWASP Magecart / e-skimming', 'W3C SRI']), action: rot ? 'Vendor declared as rotating builds; spot-check the new build from time to time.' : 'Diff the new script against the vendor\'s published build; if you cannot explain the change, remove the script and investigate. Pin it with SRI or self-host it.' });
  }
}

module.exports = { evaluate, evaluateBlocklists, evaluateThirdPartyScripts, EXPIRY_TIERS, CONTROL_COVERED_BY };
